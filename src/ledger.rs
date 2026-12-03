//! Synchronous, per-run call ledger.
//!
//! This module owns `call_ledger`, `run_state`, and `run_tools`. It is the only
//! writer to those tables. The per-call audit in `audit.rs` is deliberately
//! separate: it keeps its bounded queue and drop behaviour, while a ledger row
//! is written in the same transaction that claims its sequence. An opted-in
//! route therefore pays a Postgres write before dispatch, and a ledger failure
//! is a denial rather than a silent gap.

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, LazyLock, Mutex},
    time::{Duration, Instant},
};

use sqlx::{PgPool, Postgres, QueryBuilder, Row as _};
use time::OffsetDateTime;

use crate::mcp::{SequencePolicy, SequenceRule, tool_pattern_matches};

/// The chain head before a run's first row. Thirty-two zero bytes, not a
/// readable string, because the column is `BYTEA` and the hash input is bytes.
pub(crate) const GENESIS_HASH: [u8; 32] = [0; 32];

/// Bound on optimistic retries. A lost race is normal under concurrency; an
/// unbounded loop is a retry storm with no failure mode.
const MAX_ATTEMPTS: usize = 8;

/// In-process serializers, one per run. A run's writers already contend on the
/// same `run_state` row; letting them race inside one replica only spends the
/// optimistic retry budget and turns contention into a denial. The database
/// CAS remains the cross-replica guard.
const MAX_RUN_LOCKS: usize = 4_096;

type RunLocks = HashMap<String, Arc<tokio::sync::Mutex<()>>>;

static RUN_LOCKS: LazyLock<Mutex<RunLocks>> = LazyLock::new(|| Mutex::new(HashMap::new()));

async fn lock_run(run: &RunKey) -> Option<tokio::sync::OwnedMutexGuard<()>> {
    // NUL cannot occur in either id, so the concatenation is unambiguous.
    let key = run.lock_key();

    let lock = {
        let mut locks = RUN_LOCKS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        run_lock(&mut locks, key)
    }?;

    Some(lock.lock_owned().await)
}

fn run_lock(locks: &mut RunLocks, key: String) -> Option<Arc<tokio::sync::Mutex<()>>> {
    if let Some(lock) = locks.get(&key) {
        return Some(Arc::clone(lock));
    }
    if locks.len() >= MAX_RUN_LOCKS {
        evict_idle_locks(locks);
        if locks.len() >= MAX_RUN_LOCKS {
            // All slots are held or awaited. New runs can use the database
            // CAS directly while existing runs keep their local serializers.
            return None;
        }
    }
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    locks.insert(key, Arc::clone(&lock));
    Some(lock)
}

/// Keeps entries that are held or have a waiter; the map's own Arc is the only
/// other reference to an idle lock.
fn evict_idle_locks(locks: &mut RunLocks) {
    locks.retain(|_, lock| Arc::strong_count(lock) > 1);
}

const VERIFY_PAGE: i64 = 512;
const PRUNE_BATCH: i64 = 100;
const PRUNE_LOCK: i64 = 0x6c65_6467_6572_7072; // "ledgerpr"

/// The complete identity of one ledger run.
///
/// A run id is caller-chosen and unique only inside a `(tenant, principal)`
/// namespace, so these three fields are the only safe handle. A bare `run_id`
/// is never enough to address a run, and three loose strings invite the
/// argument-order mistake this type exists to prevent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RunKey {
    pub(crate) tenant_id: String,
    pub(crate) principal: String,
    pub(crate) run_id: String,
}

impl RunKey {
    pub(crate) fn new(
        tenant_id: impl Into<String>,
        principal: impl Into<String>,
        run_id: impl Into<String>,
    ) -> Self {
        Self {
            tenant_id: tenant_id.into(),
            principal: principal.into(),
            run_id: run_id.into(),
        }
    }

    /// The in-process lock key. `NUL` cannot appear in a run id (the header
    /// validator forbids it) and is vanishingly unlikely in a subject, so the
    /// join cannot alias two different runs. The database key remains the
    /// correctness boundary; this only decides who waits on this replica.
    fn lock_key(&self) -> String {
        format!("{}\0{}\0{}", self.tenant_id, self.principal, self.run_id)
    }
}

/// What one call needs from the authenticated request. Identifiers only; the
/// ledger never sees a payload.
#[derive(Clone, Debug)]
pub(crate) struct LedgerContext {
    pub(crate) run: RunKey,
    pub(crate) subject: Option<String>,
    pub(crate) assistant: Option<String>,
    pub(crate) auth_method: String,
    pub(crate) route_id: String,
    pub(crate) request_id: Option<String>,
    pub(crate) token_id: Option<String>,
    pub(crate) detail: serde_json::Value,
    pub(crate) request_bytes: Option<i64>,
}

/// One `tools/call` to evaluate and record.
#[derive(Clone, Debug)]
pub(crate) struct LedgerCall {
    pub(crate) tool_name: String,
    pub(crate) cost_micros: u64,
}

/// The per-call outcome. A denial still consumes a sequence number and writes a
/// ledger row; only the policy counters stay unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LedgerDecision {
    Allow,
    Deny(SequenceRule),
}

impl LedgerDecision {
    pub(crate) fn is_allowed(self) -> bool {
        matches!(self, Self::Allow)
    }

    pub(crate) fn rule(self) -> Option<SequenceRule> {
        match self {
            Self::Allow => None,
            Self::Deny(rule) => Some(rule),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum LedgerError {
    #[error("ledger store unavailable")]
    Store(#[source] sqlx::Error),
    #[error("run `{0}` not found")]
    NotFound(String),
    #[error("ledger contention")]
    Contention,
}

/// The counters a rule is evaluated against. Separate from the chain head so
/// the pure policy function cannot accidentally use a sequence number.
#[derive(Clone, Copy, Debug, Default)]
struct RunCounts {
    calls: u64,
    units: u64,
    distinct_tools: u64,
}

/// One ledger row, shared by the write path and the read/verify path. A second
/// mirror struct was the first drift risk: the SQL column list and the hash
/// material would have had to stay in step by hand.
#[derive(Clone, Debug)]
pub(crate) struct LedgerRow {
    pub(crate) occurred_at: OffsetDateTime,
    pub(crate) run: RunKey,
    /// Hash material version. New rows use 2 (includes `principal`); rows
    /// written before the upgrade verify under their stored version.
    pub(crate) hash_version: i16,
    pub(crate) seq: i64,
    pub(crate) prev_hash: Vec<u8>,
    pub(crate) chain_hash: Vec<u8>,
    pub(crate) subject: Option<String>,
    pub(crate) assistant: Option<String>,
    pub(crate) auth_method: String,
    pub(crate) mcp_method: String,
    pub(crate) route_id: String,
    pub(crate) tool_name: String,
    pub(crate) decision: String,
    pub(crate) rule: Option<String>,
    pub(crate) units: i64,
    pub(crate) unit_kind: String,
    pub(crate) cumulative_units: i64,
    pub(crate) cost_micros: i64,
    pub(crate) cumulative_cost_micros: i64,
    pub(crate) request_bytes: Option<i64>,
    pub(crate) response_bytes: Option<i64>,
    pub(crate) request_id: Option<String>,
    pub(crate) token_id: Option<String>,
    pub(crate) detail: serde_json::Value,
}

/// The read model is the same row. Kept as an alias so the admin adapters do
/// not need to know whether a row came from the writer or the database.
pub(crate) type LedgerEntry = LedgerRow;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LedgerBreak {
    pub(crate) run: RunKey,
    pub(crate) seq: i64,
    pub(crate) reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LedgerReport {
    pub(crate) verified: usize,
    pub(crate) first_seq: Option<i64>,
    pub(crate) last_seq: Option<i64>,
    pub(crate) broken: Option<LedgerBreak>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TenantLedgerReport {
    pub(crate) runs: usize,
    pub(crate) verified: usize,
    /// Runs that disappeared between listing and verification. Whole-run
    /// retention is the usual reason; deleting a whole run is indistinguishable
    /// from retention by design.
    pub(crate) skipped: usize,
    pub(crate) broken: Option<LedgerBreak>,
}

/// Evaluates one call against the run counters and the tools already used.
///
/// Order is fixed: call count, distinct tools, `deny_after`. The first
/// matching rule is the one recorded, so an operator sees a stable reason.
fn decide(
    policy: &SequencePolicy,
    counts: &RunCounts,
    tools: &HashSet<String>,
    tool: &str,
) -> LedgerDecision {
    let already_called = tools.contains(tool);

    if policy
        .max_calls
        .is_some_and(|max| counts.calls >= max)
    {
        return LedgerDecision::Deny(SequenceRule::MaxCalls);
    }

    if policy
        .max_distinct_tools
        .is_some_and(|max| !already_called && counts.distinct_tools >= max)
    {
        return LedgerDecision::Deny(SequenceRule::MaxDistinctTools);
    }

    // A `*` grant has no bounded set of tool names. The hard ceiling keeps
    // `run_tools` from becoming a caller-controlled growth vector.
    if !already_called
        && policy.max_distinct_tools.is_none()
        && counts.distinct_tools >= crate::mcp::MAX_DISTINCT_TOOLS
    {
        return LedgerDecision::Deny(SequenceRule::MaxDistinctTools);
    }

    for rule in &policy.deny_after {
        let triggered = tools
            .iter()
            .any(|seen| tool_pattern_matches(&rule.tool, seen));

        if triggered
            && rule
                .then
                .iter()
                .any(|pattern| tool_pattern_matches(pattern, tool))
        {
            return LedgerDecision::Deny(SequenceRule::DenyAfter);
        }
    }

    LedgerDecision::Allow
}

/// Records a request's calls in one transaction. A batch is evaluated in
/// order, so a partially denied batch still produces a row per call.
pub(crate) async fn record_calls(
    pool: &PgPool,
    policy: &SequencePolicy,
    context: &LedgerContext,
    calls: &[LedgerCall],
) -> Result<Vec<LedgerDecision>, LedgerError> {
    if calls.is_empty() {
        return Ok(Vec::new());
    }

    // One writer per run inside this replica. Requests for different runs
    // never wait for each other.
    let _run = lock_run(&context.run).await;

    for attempt in 0..MAX_ATTEMPTS {
        match try_record(pool, policy, context, calls).await {
            Ok(Some(decisions)) => return Ok(decisions),
            Ok(None) => {
                let delay = retry_delay(attempt);
                tokio::time::sleep(delay).await;
            }
            Err(error) => return Err(LedgerError::Store(error)),
        }
    }

    Err(LedgerError::Contention)
}

fn retry_delay(attempt: usize) -> Duration {
    let base = 1_u64 << attempt.min(5);
    let jitter = fastrand::u64(0..=base);
    Duration::from_millis(base + jitter)
}

/// One optimistic attempt. `Ok(None)` means another writer advanced the run
/// first; the caller retries with fresh counters.
async fn try_record(
    pool: &PgPool,
    policy: &SequencePolicy,
    context: &LedgerContext,
    calls: &[LedgerCall],
) -> Result<Option<Vec<LedgerDecision>>, sqlx::Error> {
    let mut transaction = pool.begin().await?;

    // The row exists before the first call so the counters and chain head have
    // one place to live. `ON CONFLICT` makes the creator cheap to retry.
    sqlx::query(
        "INSERT INTO run_state (tenant_id, principal, run_id, last_seq, last_hash)
         VALUES ($1, $2, $3, 0, $4)
         ON CONFLICT (tenant_id, principal, run_id) DO NOTHING",
    )
    .bind(&context.run.tenant_id)
    .bind(&context.run.principal)
    .bind(&context.run.run_id)
    .bind(GENESIS_HASH.as_slice())
    .execute(&mut *transaction)
    .await?;

    let state = sqlx::query(
        "SELECT last_seq, last_hash, calls, units, distinct_tools, cumulative_cost_micros
         FROM run_state
         WHERE tenant_id = $1 AND principal = $2 AND run_id = $3",
    )
    .bind(&context.run.tenant_id)
    .bind(&context.run.principal)
    .bind(&context.run.run_id)
    .fetch_one(&mut *transaction)
    .await?;

    let last_seq: i64 = state.try_get("last_seq")?;
    let last_hash = hash32(state.try_get::<Vec<u8>, _>("last_hash")?)?;
    let mut counts = RunCounts {
        calls: u64::try_from(state.try_get::<i64, _>("calls")?).unwrap_or(0),
        units: u64::try_from(state.try_get::<i64, _>("units")?).unwrap_or(0),
        distinct_tools: u64::try_from(state.try_get::<i64, _>("distinct_tools")?).unwrap_or(0),
    };
    let mut cumulative_cost_micros =
        u64::try_from(state.try_get::<i64, _>("cumulative_cost_micros")?).unwrap_or(0);

    let existing_tools: Vec<String> = sqlx::query_scalar(
        "SELECT tool_name FROM run_tools
         WHERE tenant_id = $1 AND principal = $2 AND run_id = $3",
    )
    .bind(&context.run.tenant_id)
    .bind(&context.run.principal)
    .bind(&context.run.run_id)
    .fetch_all(&mut *transaction)
    .await?;

    let mut tools: HashSet<String> = existing_tools.into_iter().collect();
    let mut new_tools: Vec<(&str, i64)> = Vec::new();
    let mut seq = last_seq;
    let mut previous_hash = last_hash;
    let occurred_at = truncate_to_micros(OffsetDateTime::now_utc());
    let mut rows = Vec::with_capacity(calls.len());
    let mut decisions = Vec::with_capacity(calls.len());

    for call in calls {
        seq = seq
            .checked_add(1)
            .ok_or_else(|| sqlx::Error::Protocol("ledger sequence exhausted".to_owned()))?;

        let decision = decide(policy, &counts, &tools, &call.tool_name);
        let decision = if decision.is_allowed()
            && policy
                .max_cost_micros
                .is_some_and(|max| cumulative_cost_micros.saturating_add(call.cost_micros) > max)
        {
            LedgerDecision::Deny(SequenceRule::MaxCost)
        } else {
            decision
        };
        let cost = if decision.is_allowed() {
            i64::try_from(call.cost_micros).unwrap_or(i64::MAX)
        } else {
            0
        };

        let (units, new_calls, new_units, new_distinct, new_cost, first_tool) = match decision {
            LedgerDecision::Allow => {
                let first_tool = !tools.contains(&call.tool_name);
                let calls = counts.calls.saturating_add(1);
                let units = counts.units.saturating_add(1);
                let distinct = counts
                    .distinct_tools
                    .saturating_add(u64::from(first_tool));
                let cumulative =
                    cumulative_cost_micros.saturating_add(u64::try_from(cost).unwrap_or(0));

                (1_i64, calls, units, distinct, cumulative, first_tool)
            }
            LedgerDecision::Deny(_) => (
                0,
                counts.calls,
                counts.units,
                counts.distinct_tools,
                cumulative_cost_micros,
                false,
            ),
        };

        let mut row = LedgerRow {
            occurred_at,
            run: context.run.clone(),
            hash_version: HASH_VERSION,
            seq,
            prev_hash: previous_hash.to_vec(),
            chain_hash: GENESIS_HASH.to_vec(),
            subject: context.subject.clone(),
            assistant: context.assistant.clone(),
            auth_method: context.auth_method.clone(),
            mcp_method: "tools/call".to_owned(),
            route_id: context.route_id.clone(),
            tool_name: call.tool_name.clone(),
            decision: if decision.is_allowed() {
                "allow".to_owned()
            } else {
                "deny".to_owned()
            },
            rule: decision
                .rule()
                .map(|rule| rule.as_str().to_owned()),
            units,
            unit_kind: "call".to_owned(),
            cumulative_units: i64::try_from(new_units).unwrap_or(i64::MAX),
            cost_micros: cost,
            cumulative_cost_micros: i64::try_from(new_cost).unwrap_or(i64::MAX),
            request_bytes: context.request_bytes,
            response_bytes: None,
            request_id: context.request_id.clone(),
            token_id: context.token_id.clone(),
            detail: context.detail.clone(),
        };
        let chain_hash = hash_row(&row);
        row.chain_hash = chain_hash.to_vec();

        previous_hash = chain_hash;
        counts = RunCounts {
            calls: new_calls,
            units: new_units,
            distinct_tools: new_distinct,
        };
        cumulative_cost_micros = new_cost;

        if first_tool {
            tools.insert(call.tool_name.clone());
            new_tools.push((call.tool_name.as_str(), seq));
        }

        decisions.push(decision);
        rows.push(row);
    }

    let updated = sqlx::query(
        "UPDATE run_state
         SET last_seq = $4, last_hash = $5, calls = $6, units = $7,
             distinct_tools = $8, cumulative_cost_micros = $9, updated_at = now()
         WHERE tenant_id = $1 AND principal = $2 AND run_id = $3 AND last_seq = $10",
    )
    .bind(&context.run.tenant_id)
    .bind(&context.run.principal)
    .bind(&context.run.run_id)
    .bind(seq)
    .bind(previous_hash.as_slice())
    .bind(i64::try_from(counts.calls).unwrap_or(i64::MAX))
    .bind(i64::try_from(counts.units).unwrap_or(i64::MAX))
    .bind(i64::try_from(counts.distinct_tools).unwrap_or(i64::MAX))
    .bind(i64::try_from(cumulative_cost_micros).unwrap_or(i64::MAX))
    .bind(last_seq)
    .execute(&mut *transaction)
    .await?;

    if updated.rows_affected() == 0 {
        transaction.rollback().await?;
        return Ok(None);
    }

    insert_rows(&mut transaction, &rows).await?;

    if !new_tools.is_empty() {
        let mut membership = QueryBuilder::new(
            "INSERT INTO run_tools (tenant_id, principal, run_id, tool_name, first_seq)
             ",
        );
        membership.push_values(&new_tools, |mut row, &(tool_name, first_seq)| {
            row.push_bind(&context.run.tenant_id)
                .push_bind(&context.run.principal)
                .push_bind(&context.run.run_id)
                .push_bind(tool_name)
                .push_bind(first_seq);
        });
        membership.push(" ON CONFLICT (tenant_id, principal, run_id, tool_name) DO NOTHING");
        membership
            .build()
            .execute(&mut *transaction)
            .await?;
    }

    transaction.commit().await?;

    Ok(Some(decisions))
}

async fn insert_rows(
    transaction: &mut sqlx::Transaction<'_, Postgres>,
    rows: &[LedgerRow],
) -> Result<(), sqlx::Error> {
    let mut query = QueryBuilder::new(
        "INSERT INTO call_ledger
         (occurred_at, tenant_id, principal, run_id, hash_version, seq, prev_hash,
          chain_hash, subject, assistant, auth_method, mcp_method, route_id, tool_name,
          decision, rule, units, unit_kind, cumulative_units, cost_micros,
          cumulative_cost_micros, request_bytes, response_bytes, request_id, token_id,
          detail)
         ",
    );

    query.push_values(rows, |mut row, entry| {
        row.push_bind(entry.occurred_at)
            .push_bind(&entry.run.tenant_id)
            .push_bind(&entry.run.principal)
            .push_bind(&entry.run.run_id)
            .push_bind(entry.hash_version)
            .push_bind(entry.seq)
            .push_bind(entry.prev_hash.as_slice())
            .push_bind(entry.chain_hash.as_slice())
            .push_bind(&entry.subject)
            .push_bind(&entry.assistant)
            .push_bind(&entry.auth_method)
            .push_bind(&entry.mcp_method)
            .push_bind(&entry.route_id)
            .push_bind(&entry.tool_name)
            .push_bind(&entry.decision)
            .push_bind(&entry.rule)
            .push_bind(entry.units)
            .push_bind(&entry.unit_kind)
            .push_bind(entry.cumulative_units)
            .push_bind(entry.cost_micros)
            .push_bind(entry.cumulative_cost_micros)
            .push_bind(entry.request_bytes)
            .push_bind(entry.response_bytes)
            .push_bind(&entry.request_id)
            .push_bind(&entry.token_id)
            .push_bind(sqlx::types::Json(&entry.detail));
    });

    query
        .build()
        .execute(&mut **transaction)
        .await
        .map(|_| ())
}

/// Current hash material version. Stored per row so old chains still verify.
const HASH_VERSION: i16 = 2;

/// Hash of one ledger row, including its predecessor.
///
/// The material is a JSON object so field boundaries cannot be forged by
/// embedding separators. `canonical_json` makes it independent of map order
/// and of how Postgres returns `jsonb`. `occurred_at` is truncated to
/// microseconds before hashing because that is the precision Postgres stores.
fn hash_row(row: &LedgerRow) -> [u8; 32] {
    use sha2::Digest as _;

    let mut material = serde_json::json!({
        "tenant_id": row.run.tenant_id,
        "run_id": row.run.run_id,
        "seq": row.seq,
        "occurred_at": row.occurred_at.unix_timestamp_nanos().to_string(),
        "subject": row.subject,
        "assistant": row.assistant,
        "auth_method": row.auth_method,
        "mcp_method": row.mcp_method,
        "route_id": row.route_id,
        "tool_name": row.tool_name,
        "decision": row.decision,
        "rule": row.rule,
        "units": row.units,
        "unit_kind": row.unit_kind,
        "cumulative_units": row.cumulative_units,
        "cost_micros": row.cost_micros,
        "cumulative_cost_micros": row.cumulative_cost_micros,
        "request_bytes": row.request_bytes,
        "response_bytes": row.response_bytes,
        "request_id": row.request_id,
        "token_id": row.token_id,
        "detail": row.detail,
    });
    // Version 1 predates the principal-in-hash upgrade. Version 2 binds the
    // run key's principal so a writer cannot relocate a whole run.
    if row.hash_version >= 2 {
        material["principal"] = serde_json::Value::String(row.run.principal.clone());
    }

    let mut hasher = sha2::Sha256::new();
    hasher.update(&row.prev_hash);
    hasher.update(crate::canonical::canonical_json(&material).as_bytes());

    let digest = hasher.finalize();
    let mut hash = [0_u8; 32];
    hash.copy_from_slice(&digest);
    hash
}

fn hash32(bytes: Vec<u8>) -> Result<[u8; 32], sqlx::Error> {
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| sqlx::Error::Protocol("ledger hash is not 32 bytes".to_owned()))
}

fn truncate_to_micros(at: OffsetDateTime) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp_nanos(at.unix_timestamp_nanos() / 1_000 * 1_000)
        .unwrap_or(at)
}

/// The one ledger read shape. The page reader and the verifier must not drift
/// into two column lists or two mappings.
async fn select_rows<'e, E>(
    executor: E,
    run: &RunKey,
    after_seq: Option<i64>,
    limit: i64,
) -> Result<Vec<LedgerRow>, LedgerError>
where
    E: sqlx::Executor<'e, Database = Postgres>,
{
    let rows = sqlx::query(
        "SELECT occurred_at, tenant_id, principal, run_id, hash_version, seq, prev_hash,
                chain_hash, subject, assistant, auth_method, mcp_method, route_id, tool_name,
                decision, rule,
                units, unit_kind, cumulative_units, cost_micros, cumulative_cost_micros,
                request_bytes, response_bytes, request_id, token_id, detail
         FROM call_ledger
         WHERE tenant_id = $1 AND principal = $2 AND run_id = $3
           AND ($4::bigint IS NULL OR seq > $4)
         ORDER BY seq ASC
         LIMIT $5",
    )
    .bind(&run.tenant_id)
    .bind(&run.principal)
    .bind(&run.run_id)
    .bind(after_seq)
    .bind(limit)
    .fetch_all(executor)
    .await
    .map_err(LedgerError::Store)?;

    rows.into_iter()
        .map(entry_from_row)
        .collect()
}

/// Reads one run's ledger page, oldest first. Returns `limit + 1` rows so the
/// caller can decide whether another page exists.
pub(crate) async fn list_run(
    pool: &PgPool,
    run: &RunKey,
    after_seq: Option<i64>,
    limit: u32,
) -> Result<Vec<LedgerEntry>, LedgerError> {
    let rows = select_rows(pool, run, after_seq, i64::from(limit.saturating_add(1))).await?;

    if rows.is_empty() && !run_exists(pool, run).await? {
        return Err(LedgerError::NotFound(run.run_id.clone()));
    }

    Ok(rows)
}

async fn run_exists(pool: &PgPool, run: &RunKey) -> Result<bool, LedgerError> {
    let exists: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM run_state
         WHERE tenant_id = $1 AND principal = $2 AND run_id = $3",
    )
    .bind(&run.tenant_id)
    .bind(&run.principal)
    .bind(&run.run_id)
    .fetch_optional(pool)
    .await
    .map_err(LedgerError::Store)?;

    Ok(exists.is_some())
}

/// Walks one run from `seq = 1`. A retained chain is complete because
/// retention deletes whole runs, so the first row must link to genesis.
pub(crate) async fn verify_run(pool: &PgPool, run: &RunKey) -> Result<LedgerReport, LedgerError> {
    // The head and the rows must come from one snapshot. A writer committing
    // between the two reads would otherwise look like a missing tail.
    let mut transaction = pool
        .begin()
        .await
        .map_err(LedgerError::Store)?;

    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *transaction)
        .await
        .map_err(LedgerError::Store)?;

    let report = verify_run_in(&mut transaction, run).await?;

    transaction
        .rollback()
        .await
        .map_err(LedgerError::Store)?;

    Ok(report)
}

async fn verify_run_in(
    transaction: &mut sqlx::Transaction<'_, Postgres>,
    run: &RunKey,
) -> Result<LedgerReport, LedgerError> {
    let head = sqlx::query(
        "SELECT last_seq, last_hash, calls, units, distinct_tools, cumulative_cost_micros
         FROM run_state
         WHERE tenant_id = $1 AND principal = $2 AND run_id = $3",
    )
    .bind(&run.tenant_id)
    .bind(&run.principal)
    .bind(&run.run_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(LedgerError::Store)?
    .ok_or_else(|| LedgerError::NotFound(run.run_id.clone()))?;

    let head_seq: i64 = head
        .try_get("last_seq")
        .map_err(LedgerError::Store)?;
    let head_hash = hash32(
        head.try_get("last_hash")
            .map_err(LedgerError::Store)?,
    )
    .map_err(LedgerError::Store)?;
    let head_calls: i64 = head
        .try_get("calls")
        .map_err(LedgerError::Store)?;
    let head_units: i64 = head
        .try_get("units")
        .map_err(LedgerError::Store)?;
    let head_distinct: i64 = head
        .try_get("distinct_tools")
        .map_err(LedgerError::Store)?;
    let head_cost: i64 = head
        .try_get("cumulative_cost_micros")
        .map_err(LedgerError::Store)?;

    let stored_tools: Vec<(String, i64)> = sqlx::query_as(
        "SELECT tool_name, first_seq FROM run_tools
         WHERE tenant_id = $1 AND principal = $2 AND run_id = $3
         ORDER BY tool_name",
    )
    .bind(&run.tenant_id)
    .bind(&run.principal)
    .bind(&run.run_id)
    .fetch_all(&mut **transaction)
    .await
    .map_err(LedgerError::Store)?;

    let mut report = LedgerReport {
        verified: 0,
        first_seq: None,
        last_seq: None,
        broken: None,
    };
    let mut expected_seq = 1_i64;
    let mut expected_hash = GENESIS_HASH;
    let mut cursor = 0_i64;
    let mut allowed_calls = 0_u64;
    let mut allowed_units = 0_u64;
    let mut derived_tools: HashMap<String, i64> = HashMap::new();
    let mut last_cumulative_units = 0_i64;
    let mut last_cumulative_cost = 0_i64;

    loop {
        let rows = select_rows(&mut **transaction, run, Some(cursor), VERIFY_PAGE).await?;

        if rows.is_empty() {
            break;
        }

        for entry in rows {
            if entry.seq != expected_seq {
                return Ok(broken_at(
                    run,
                    expected_seq,
                    format!("seq gap: expected {expected_seq}, found {}", entry.seq),
                    report,
                ));
            }

            if entry.prev_hash.as_slice() != expected_hash {
                return Ok(broken_at(
                    run,
                    entry.seq,
                    "prev_hash does not match the preceding row".to_owned(),
                    report,
                ));
            }

            let recomputed = hash_row(&entry);
            if recomputed.as_slice() != entry.chain_hash.as_slice() {
                return Ok(broken_at(
                    run,
                    entry.seq,
                    "chain_hash does not match the row's contents".to_owned(),
                    report,
                ));
            }

            if entry.decision == "allow" {
                allowed_calls = allowed_calls.saturating_add(1);
                allowed_units =
                    allowed_units.saturating_add(u64::try_from(entry.units).unwrap_or(0));
                derived_tools
                    .entry(entry.tool_name.clone())
                    .or_insert(entry.seq);
            }

            last_cumulative_units = entry.cumulative_units;
            last_cumulative_cost = entry.cumulative_cost_micros;
            report
                .first_seq
                .get_or_insert(entry.seq);
            report.last_seq = Some(entry.seq);
            report.verified += 1;
            expected_seq = entry.seq + 1;
            expected_hash = recomputed;
            cursor = entry.seq;
        }
    }

    if report.verified == 0 && head_seq > 0 {
        return Ok(broken_at(
            run,
            1,
            format!("run_state records seq {head_seq} but the ledger has no rows"),
            report,
        ));
    }

    if report.last_seq.unwrap_or(0) != head_seq {
        return Ok(broken_at(
            run,
            expected_seq,
            format!(
                "the chain ends at seq {} but run_state records {head_seq}",
                report.last_seq.unwrap_or(0)
            ),
            report,
        ));
    }

    if expected_hash != head_hash {
        return Ok(broken_at(
            run,
            head_seq,
            "the chain head does not match run_state".to_owned(),
            report,
        ));
    }

    // The counters and membership are derived from the rows, so a quiet edit
    // to run_state or run_tools is a break too. It would otherwise let a writer
    // widen a future budget while leaving every chain hash intact.
    let counters_match = allowed_calls == u64::try_from(head_calls).unwrap_or(u64::MAX)
        && allowed_units == u64::try_from(head_units).unwrap_or(u64::MAX)
        && u64::try_from(derived_tools.len()).unwrap_or(u64::MAX)
            == u64::try_from(head_distinct).unwrap_or(u64::MAX)
        && last_cumulative_units == head_units
        && last_cumulative_cost == head_cost;

    if !counters_match {
        return Ok(broken_at(
            run,
            head_seq,
            "run_state counters do not match the ledger".to_owned(),
            report,
        ));
    }

    let tools_match = stored_tools.len() == derived_tools.len()
        && stored_tools
            .iter()
            .all(|(tool, first_seq)| derived_tools.get(tool) == Some(first_seq));

    if !tools_match {
        return Ok(broken_at(
            run,
            head_seq,
            "run_tools membership does not match the ledger".to_owned(),
            report,
        ));
    }

    Ok(report)
}

fn broken_at(run: &RunKey, seq: i64, reason: String, report: LedgerReport) -> LedgerReport {
    metrics::counter!(
        crate::metric_names::LEDGER_CHAIN_BREAKS_TOTAL,
        "tenant" => run.tenant_id.clone(),
    )
    .increment(1);

    LedgerReport {
        broken: Some(LedgerBreak {
            run: run.clone(),
            seq,
            reason,
        }),
        ..report
    }
}

fn entry_from_row(row: sqlx::postgres::PgRow) -> Result<LedgerEntry, LedgerError> {
    Ok(LedgerEntry {
        occurred_at: row
            .try_get("occurred_at")
            .map_err(LedgerError::Store)?,
        hash_version: row
            .try_get("hash_version")
            .map_err(LedgerError::Store)?,
        run: RunKey {
            tenant_id: row
                .try_get("tenant_id")
                .map_err(LedgerError::Store)?,
            principal: row
                .try_get("principal")
                .map_err(LedgerError::Store)?,
            run_id: row
                .try_get("run_id")
                .map_err(LedgerError::Store)?,
        },
        seq: row
            .try_get("seq")
            .map_err(LedgerError::Store)?,
        prev_hash: row
            .try_get("prev_hash")
            .map_err(LedgerError::Store)?,
        chain_hash: row
            .try_get("chain_hash")
            .map_err(LedgerError::Store)?,
        subject: row
            .try_get("subject")
            .map_err(LedgerError::Store)?,
        assistant: row
            .try_get("assistant")
            .map_err(LedgerError::Store)?,
        auth_method: row
            .try_get("auth_method")
            .map_err(LedgerError::Store)?,
        mcp_method: row
            .try_get("mcp_method")
            .map_err(LedgerError::Store)?,
        route_id: row
            .try_get("route_id")
            .map_err(LedgerError::Store)?,
        tool_name: row
            .try_get("tool_name")
            .map_err(LedgerError::Store)?,
        decision: row
            .try_get("decision")
            .map_err(LedgerError::Store)?,
        rule: row
            .try_get("rule")
            .map_err(LedgerError::Store)?,
        units: row
            .try_get("units")
            .map_err(LedgerError::Store)?,
        unit_kind: row
            .try_get("unit_kind")
            .map_err(LedgerError::Store)?,
        cumulative_units: row
            .try_get("cumulative_units")
            .map_err(LedgerError::Store)?,
        cost_micros: row
            .try_get("cost_micros")
            .map_err(LedgerError::Store)?,
        cumulative_cost_micros: row
            .try_get("cumulative_cost_micros")
            .map_err(LedgerError::Store)?,
        request_bytes: row
            .try_get("request_bytes")
            .map_err(LedgerError::Store)?,
        response_bytes: row
            .try_get("response_bytes")
            .map_err(LedgerError::Store)?,
        request_id: row
            .try_get("request_id")
            .map_err(LedgerError::Store)?,
        token_id: row
            .try_get("token_id")
            .map_err(LedgerError::Store)?,
        detail: row
            .try_get("detail")
            .map_err(LedgerError::Store)?,
    })
}

/// Verifies every run in a tenant, stopping at the first break.
pub(crate) async fn verify_tenant(
    pool: &PgPool,
    tenant_id: &str,
) -> Result<TenantLedgerReport, LedgerError> {
    // Small pages in tests exercise the `(principal, run_id)` keyset cursor.
    const RUN_PAGE: i64 = if cfg!(test) { 2 } else { 512 };

    let mut report = TenantLedgerReport {
        runs: 0,
        verified: 0,
        skipped: 0,
        broken: None,
    };
    let mut after: Option<(String, String)> = None;

    loop {
        let runs: Vec<(String, String)> = sqlx::query_as(
            "SELECT principal, run_id FROM run_state
             WHERE tenant_id = $1
               AND ($2::text IS NULL OR principal > $2 OR (principal = $2 AND run_id > $3))
             ORDER BY principal, run_id
             LIMIT $4",
        )
        .bind(tenant_id)
        .bind(
            after
                .as_ref()
                .map(|(principal, _)| principal.as_str()),
        )
        .bind(
            after
                .as_ref()
                .map(|(_, run_id)| run_id.as_str()),
        )
        .bind(RUN_PAGE)
        .fetch_all(pool)
        .await
        .map_err(LedgerError::Store)?;

        if runs.is_empty() {
            break;
        }

        report.runs += runs.len();
        let page_len = runs.len();
        after = runs.last().cloned();

        for (principal, run_id) in runs {
            let run = RunKey::new(tenant_id.to_owned(), principal, run_id);
            match verify_run(pool, &run).await {
                Ok(run) => {
                    report.verified += run.verified;

                    if let Some(broken) = run.broken {
                        report.broken = Some(broken);
                        return Ok(report);
                    }
                }
                // Whole-run retention can delete a run between the listing and
                // the walk. That is not a break; the deletion is the retention
                // unit.
                Err(LedgerError::NotFound(_)) => report.skipped += 1,
                Err(error) => return Err(error),
            }
        }

        if page_len < RUN_PAGE as usize {
            break;
        }
    }

    Ok(report)
}

/// Deletes whole runs older than the retention window. Rows, membership, and
/// the run's head disappear together, so every surviving chain starts at 1.
pub(crate) async fn prune_runs(pool: &PgPool, retention: Duration) -> Result<u64, sqlx::Error> {
    if retention.is_zero() {
        return Ok(0);
    }

    // `run_state.updated_at` is written by the database. Compare it to the
    // database clock, not the replica's, so skew cannot prune a live run or
    // keep a dead one.
    let seconds = retention
        .as_secs()
        .min(100 * 365 * 86_400);
    let seconds = i64::try_from(seconds).unwrap_or(100 * 365 * 86_400);
    let mut removed = 0_u64;

    loop {
        let mut transaction = pool.begin().await?;

        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(PRUNE_LOCK)
            .execute(&mut *transaction)
            .await?;

        let runs = sqlx::query(
            "SELECT tenant_id, principal, run_id
             FROM run_state
             WHERE updated_at < now() - ($1::bigint * interval '1 second')
             ORDER BY updated_at
             LIMIT $2
             FOR UPDATE",
        )
        .bind(seconds)
        .bind(PRUNE_BATCH)
        .fetch_all(&mut *transaction)
        .await?;

        if runs.is_empty() {
            transaction.commit().await?;
            break;
        }

        let tenant_ids: Vec<String> = runs
            .iter()
            .map(|row| row.try_get("tenant_id"))
            .collect::<Result<_, _>>()?;
        let principals: Vec<String> = runs
            .iter()
            .map(|row| row.try_get("principal"))
            .collect::<Result<_, _>>()?;
        let run_ids: Vec<String> = runs
            .iter()
            .map(|row| row.try_get("run_id"))
            .collect::<Result<_, _>>()?;
        let count = runs.len() as u64;

        sqlx::query(
            "DELETE FROM call_ledger
             WHERE (tenant_id, principal, run_id) IN (
                 SELECT * FROM unnest($1::text[], $2::text[], $3::text[])
             )",
        )
        .bind(&tenant_ids)
        .bind(&principals)
        .bind(&run_ids)
        .execute(&mut *transaction)
        .await?;

        sqlx::query(
            "DELETE FROM run_state
             WHERE (tenant_id, principal, run_id) IN (
                 SELECT * FROM unnest($1::text[], $2::text[], $3::text[])
             )",
        )
        .bind(&tenant_ids)
        .bind(&principals)
        .bind(&run_ids)
        .execute(&mut *transaction)
        .await?;

        transaction.commit().await?;
        removed += count;

        if count < PRUNE_BATCH as u64 {
            break;
        }
    }

    Ok(removed)
}

/// Prunes on a timer. Retention is shared with the data-plane audit so a
/// deployment does not grow a second knob that can silently disagree.
pub(crate) async fn run_retention(pool: PgPool, retention: Duration) {
    if retention.is_zero() {
        return;
    }

    let mut ticker = tokio::time::interval(Duration::from_secs(6 * 60 * 60));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        ticker.tick().await;

        let started = Instant::now();

        match prune_runs(&pool, retention).await {
            Ok(0) => {}
            Ok(removed) => tracing::info!(
                runs = removed,
                elapsed_ms = started.elapsed().as_millis(),
                "pruned expired call-ledger runs"
            ),
            Err(error) => tracing::warn!(%error, "call-ledger pruning failed"),
        }
    }
}

/// Test-only cleanup for callers outside this module. Production retention is
/// `prune_runs`, which removes whole runs on a timer.
#[cfg(test)]
pub(crate) async fn delete_run_for_test(pool: &PgPool, tenant_id: &str, run_id: &str) {
    sqlx::query("DELETE FROM call_ledger WHERE tenant_id = $1 AND run_id = $2")
        .bind(tenant_id)
        .bind(run_id)
        .execute(pool)
        .await
        .ok();
    sqlx::query("DELETE FROM run_state WHERE tenant_id = $1 AND run_id = $2")
        .bind(tenant_id)
        .bind(run_id)
        .execute(pool)
        .await
        .ok();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(tenant: &str, run: &str) -> RunKey {
        RunKey::new(tenant, "user-1", run)
    }

    async fn verify(pool: &PgPool, tenant: &str, run: &str) -> Result<LedgerReport, LedgerError> {
        verify_run(pool, &key(tenant, run)).await
    }

    async fn page(
        pool: &PgPool,
        tenant: &str,
        run: &str,
        after: Option<i64>,
        limit: u32,
    ) -> Result<Vec<LedgerEntry>, LedgerError> {
        list_run(pool, &key(tenant, run), after, limit).await
    }

    fn policy() -> SequencePolicy {
        SequencePolicy::default()
    }

    fn tools(names: &[&str]) -> HashSet<String> {
        names
            .iter()
            .map(|name| (*name).to_owned())
            .collect()
    }

    #[test]
    fn an_idle_run_lock_is_evicted_but_a_held_one_is_kept() {
        let idle = Arc::new(tokio::sync::Mutex::new(()));
        let held = Arc::new(tokio::sync::Mutex::new(()));
        let waiter = Arc::clone(&held);
        let mut locks = HashMap::from([("idle".to_owned(), idle), ("held".to_owned(), held)]);

        evict_idle_locks(&mut locks);

        assert!(!locks.contains_key("idle"));
        assert!(locks.contains_key("held"));

        drop(waiter);
    }

    #[test]
    fn a_saturated_lock_registry_preserves_existing_serializers() {
        let held = Arc::new(tokio::sync::Mutex::new(()));
        let mut locks: RunLocks = (0..MAX_RUN_LOCKS)
            .map(|index| (index.to_string(), Arc::clone(&held)))
            .collect();

        assert!(run_lock(&mut locks, "overflow".to_owned()).is_none());
        assert_eq!(locks.len(), MAX_RUN_LOCKS);
        let existing = run_lock(&mut locks, "0".to_owned()).expect("existing run keeps its lock");
        assert!(Arc::ptr_eq(&existing, &held));
    }

    #[test]
    fn max_calls_denies_at_the_limit_and_not_before() {
        let mut policy = policy();
        policy.max_calls = Some(2);

        let mut counts = RunCounts::default();
        assert!(decide(&policy, &counts, &HashSet::new(), "a").is_allowed());
        counts.calls = 1;
        assert!(decide(&policy, &counts, &HashSet::new(), "a").is_allowed());
        counts.calls = 2;
        assert_eq!(
            decide(&policy, &counts, &HashSet::new(), "a"),
            LedgerDecision::Deny(SequenceRule::MaxCalls)
        );
    }

    #[test]
    fn max_distinct_tools_allows_a_repeated_tool() {
        let mut policy = policy();
        policy.max_distinct_tools = Some(1);

        let counts = RunCounts {
            calls: 5,
            units: 5,
            distinct_tools: 1,
        };
        assert!(decide(&policy, &counts, &tools(&["search"]), "search").is_allowed());
        assert_eq!(
            decide(&policy, &counts, &tools(&["search"]), "delete"),
            LedgerDecision::Deny(SequenceRule::MaxDistinctTools)
        );
    }

    #[test]
    fn deny_after_triggers_only_after_the_first_tool() {
        let mut policy = policy();
        policy.deny_after = vec![crate::mcp::DenyAfter {
            tool: "export_*".to_owned(),
            then: vec!["outbound_*".to_owned()],
        }];

        assert!(
            decide(
                &policy,
                &RunCounts::default(),
                &HashSet::new(),
                "outbound_write"
            )
            .is_allowed(),
            "the later tool is allowed when the trigger has not run"
        );
        assert!(
            !decide(
                &policy,
                &RunCounts::default(),
                &tools(&["export_data"]),
                "outbound_write"
            )
            .is_allowed()
        );
        assert_eq!(
            decide(
                &policy,
                &RunCounts::default(),
                &tools(&["export_data"]),
                "outbound_write"
            ),
            LedgerDecision::Deny(SequenceRule::DenyAfter)
        );
        assert!(
            decide(
                &policy,
                &RunCounts::default(),
                &tools(&["export_data"]),
                "read_data"
            )
            .is_allowed(),
            "the rule only names outbound_*"
        );
    }

    #[test]
    fn the_hash_covers_identity_tool_and_detail() {
        let row = LedgerRow {
            occurred_at: OffsetDateTime::UNIX_EPOCH,
            run: RunKey::new("acme", "user-1", "run-1"),
            hash_version: HASH_VERSION,
            seq: 1,
            prev_hash: GENESIS_HASH.to_vec(),
            chain_hash: GENESIS_HASH.to_vec(),
            subject: Some("user-1".to_owned()),
            assistant: Some("chatgpt".to_owned()),
            auth_method: "oauth".to_owned(),
            mcp_method: "tools/call".to_owned(),
            route_id: "mcp".to_owned(),
            tool_name: "search".to_owned(),
            decision: "allow".to_owned(),
            rule: None,
            units: 1,
            unit_kind: "call".to_owned(),
            cumulative_units: 1,
            cost_micros: 0,
            cumulative_cost_micros: 0,
            request_bytes: Some(42),
            response_bytes: None,
            request_id: Some("req-1".to_owned()),
            token_id: Some("jti-1".to_owned()),
            detail: serde_json::json!({"claims": {"project_id": "p"}}),
        };

        let base = hash_row(&row);
        assert_eq!(base, hash_row(&row), "the same row hashes the same way");

        let mut moved = row.clone();
        moved.run.principal = "oauth:other".to_owned();
        assert_ne!(base, hash_row(&moved), "version 2 binds the principal");

        let mut old = row.clone();
        old.hash_version = 1;
        let old_base = hash_row(&old);
        old.run.principal = "oauth:other".to_owned();
        assert_eq!(
            old_base,
            hash_row(&old),
            "version 1 keeps verifying with its original material"
        );

        let mut edited = row.clone();
        edited.tool_name = "delete".to_owned();
        assert_ne!(base, hash_row(&edited));

        let mut edited = row.clone();
        edited.prev_hash = vec![1; 32];
        assert_ne!(base, hash_row(&edited));

        let mut edited = row.clone();
        edited.detail = serde_json::json!({"claims": {"project_id": "q"}});
        assert_ne!(base, hash_row(&edited));
    }

    #[test]
    fn retry_delay_is_bounded() {
        for attempt in 0..MAX_ATTEMPTS {
            assert!(retry_delay(attempt) <= Duration::from_millis(64));
        }
    }

    fn context(tenant: &str, run: &str) -> LedgerContext {
        LedgerContext {
            run: RunKey::new(tenant, "user-1", run),
            subject: Some("user-1".to_owned()),
            assistant: Some("client-1".to_owned()),
            auth_method: "oauth".to_owned(),
            route_id: "mcp".to_owned(),
            request_id: Some("req-1".to_owned()),
            token_id: Some("jti-1".to_owned()),
            detail: serde_json::json!({"claims": {"project_id": "p"}}),
            request_bytes: Some(42),
        }
    }

    /// A context for a different principal than the default `user-1`.
    fn context_for(tenant: &str, principal: &str, run: &str) -> LedgerContext {
        LedgerContext {
            run: RunKey::new(tenant, principal, run),
            subject: Some(principal.to_owned()),
            ..context(tenant, run)
        }
    }

    fn call(tool: &str) -> LedgerCall {
        LedgerCall {
            tool_name: tool.to_owned(),
            cost_micros: 0,
        }
    }

    async fn cleanup(pool: &PgPool, tenant: &str) {
        sqlx::query("DELETE FROM call_ledger WHERE tenant_id = $1")
            .bind(tenant)
            .execute(pool)
            .await
            .ok();
        sqlx::query("DELETE FROM run_state WHERE tenant_id = $1")
            .bind(tenant)
            .execute(pool)
            .await
            .ok();
    }

    /// OAuth subjects are bounded at 256 bytes; the principal column must
    /// accept the namespaced value or a long subject denies every tool call.
    #[tokio::test]
    async fn a_principal_longer_than_the_old_limit_is_recorded() {
        let Some(pool) = crate::testing::pg_pool().await else {
            eprintln!("skipping: DATABASE_URL is not set");
            return;
        };

        let tenant = crate::testing::unique("long-principal");
        let principal = "u".repeat(200);
        let run_id = crate::testing::unique("run");
        let context = context_for(&tenant, &principal, &run_id);

        record_calls(&pool, &policy(), &context, &[call("search")])
            .await
            .expect("a 200-byte principal is a valid run key");

        let run = RunKey::new(tenant.as_str(), principal.as_str(), run_id.as_str());
        let rows = list_run(&pool, &run, None, 10)
            .await
            .expect("page");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].run.principal, principal);

        cleanup(&pool, &tenant).await;
    }

    /// The bug this type exists to prevent: a run id is caller-chosen, so two
    /// principals in one tenant must never share a chain or a budget.
    #[tokio::test]
    async fn two_principals_cannot_share_a_run() {
        let Some(pool) = crate::testing::pg_pool().await else {
            eprintln!("skipping: DATABASE_URL is not set");
            return;
        };

        let tenant = crate::testing::unique("shared-run");
        let run_id = crate::testing::unique("run");
        let policy = policy();

        let alice = context_for(&tenant, "alice", &run_id);
        let bob = context_for(&tenant, "bob", &run_id);

        record_calls(&pool, &policy, &alice, &[call("search")])
            .await
            .expect("alice row");
        record_calls(&pool, &policy, &bob, &[call("search")])
            .await
            .expect("bob row");

        let alice_run = RunKey::new(tenant.as_str(), "alice", run_id.as_str());
        let bob_run = RunKey::new(tenant.as_str(), "bob", run_id.as_str());

        let alice_rows = list_run(&pool, &alice_run, None, 10)
            .await
            .expect("alice page");
        let bob_rows = list_run(&pool, &bob_run, None, 10)
            .await
            .expect("bob page");

        assert_eq!(alice_rows.len(), 1);
        assert_eq!(bob_rows.len(), 1);
        assert_eq!(alice_rows[0].seq, 1, "each principal starts its own chain");
        assert_eq!(bob_rows[0].seq, 1);
        assert_eq!(alice_rows[0].run.principal, "alice");
        assert_eq!(bob_rows[0].run.principal, "bob");

        let alice_report = verify_run(&pool, &alice_run)
            .await
            .expect("alice verify");
        let bob_report = verify_run(&pool, &bob_run)
            .await
            .expect("bob verify");
        assert_eq!(alice_report.verified, 1);
        assert_eq!(bob_report.verified, 1);
        assert_eq!(alice_report.broken, None);
        assert_eq!(bob_report.broken, None);

        cleanup(&pool, &tenant).await;
    }

    #[tokio::test]
    async fn concurrent_writers_produce_a_gap_free_chain_and_runs_do_not_contend() {
        let Some(pool) = crate::testing::pg_pool_with_max(16).await else {
            eprintln!("skipping: DATABASE_URL is not set");
            return;
        };

        let tenant = crate::testing::unique("ledger-concurrent");
        let run_a = crate::testing::unique("run-a");
        let run_b = crate::testing::unique("run-b");
        let policy = SequencePolicy::default();
        let context_a = context(&tenant, &run_a);
        let context_b = context(&tenant, &run_b);
        let calls = [call("search")];

        let mut futures = Vec::new();

        for _ in 0..8 {
            futures.push(record_calls(&pool, &policy, &context_a, &calls));
            futures.push(record_calls(&pool, &policy, &context_b, &calls));
        }

        for result in futures_util::future::join_all(futures).await {
            result.expect("concurrent writer");
        }

        for run_id in [&run_a, &run_b] {
            let report = verify(&pool, &tenant, run_id)
                .await
                .expect("verify");
            assert_eq!(report.verified, 8);
            assert_eq!(report.first_seq, Some(1));
            assert_eq!(report.last_seq, Some(8));
            assert_eq!(report.broken, None);

            let seqs: Vec<i64> = sqlx::query_scalar(
                "SELECT seq FROM call_ledger
                 WHERE tenant_id = $1 AND run_id = $2 ORDER BY seq",
            )
            .bind(&tenant)
            .bind(run_id)
            .fetch_all(&pool)
            .await
            .expect("seqs");

            assert_eq!(seqs, (1..=8).collect::<Vec<_>>());
        }

        cleanup(&pool, &tenant).await;
    }

    #[tokio::test]
    async fn many_writers_to_one_run_are_serialized_rather_than_denied() {
        let Some(pool) = crate::testing::pg_pool_with_max(16).await else {
            eprintln!("skipping: DATABASE_URL is not set");
            return;
        };

        let tenant = crate::testing::unique("ledger-one-run");
        let run_id = crate::testing::unique("run");
        let policy = SequencePolicy::default();
        let context = context(&tenant, &run_id);
        let calls = [call("search")];

        let mut futures = Vec::new();

        for _ in 0..24 {
            futures.push(record_calls(&pool, &policy, &context, &calls));
        }

        for result in futures_util::future::join_all(futures).await {
            result.expect("a same-run writer must not exhaust the retry budget");
        }

        let report = verify(&pool, &tenant, &run_id)
            .await
            .expect("verify");
        assert_eq!(report.verified, 24);
        assert_eq!(report.first_seq, Some(1));
        assert_eq!(report.last_seq, Some(24));
        assert_eq!(report.broken, None);

        cleanup(&pool, &tenant).await;
    }

    #[tokio::test]
    async fn editing_one_row_breaks_the_chain_at_that_row() {
        let Some(pool) = crate::testing::pg_pool().await else {
            eprintln!("skipping: DATABASE_URL is not set");
            return;
        };

        let tenant = crate::testing::unique("ledger-edit");
        let run_id = crate::testing::unique("run");
        let policy = SequencePolicy::default();
        record_calls(
            &pool,
            &policy,
            &context(&tenant, &run_id),
            &[call("search"), call("read"), call("write")],
        )
        .await
        .expect("record");

        sqlx::query(
            "UPDATE call_ledger SET tool_name = tool_name || '-edited'
             WHERE tenant_id = $1 AND run_id = $2 AND seq = 2",
        )
        .bind(&tenant)
        .bind(&run_id)
        .execute(&pool)
        .await
        .expect("tamper");

        let report = verify(&pool, &tenant, &run_id)
            .await
            .expect("verify");
        let broken = report.broken.expect("break");

        assert_eq!(broken.seq, 2);
        assert!(broken.reason.contains("chain_hash"));

        cleanup(&pool, &tenant).await;
    }

    #[tokio::test]
    async fn deleting_a_row_breaks_the_chain() {
        let Some(pool) = crate::testing::pg_pool().await else {
            eprintln!("skipping: DATABASE_URL is not set");
            return;
        };

        let tenant = crate::testing::unique("ledger-delete");
        let run_id = crate::testing::unique("run");
        let policy = SequencePolicy::default();
        record_calls(
            &pool,
            &policy,
            &context(&tenant, &run_id),
            &[call("search"), call("read"), call("write")],
        )
        .await
        .expect("record");

        sqlx::query("DELETE FROM call_ledger WHERE tenant_id = $1 AND run_id = $2 AND seq = 2")
            .bind(&tenant)
            .bind(&run_id)
            .execute(&pool)
            .await
            .expect("delete");

        let report = verify(&pool, &tenant, &run_id)
            .await
            .expect("verify");
        let broken = report.broken.expect("break");

        assert_eq!(broken.seq, 2, "the first missing sequence is named");
        assert!(broken.reason.contains("seq gap"));

        // Removing the tail is caught by run_state, not by a successor row.
        sqlx::query("DELETE FROM call_ledger WHERE tenant_id = $1 AND run_id = $2 AND seq = 3")
            .bind(&tenant)
            .bind(&run_id)
            .execute(&pool)
            .await
            .expect("delete tail");
        let report = verify(&pool, &tenant, &run_id)
            .await
            .expect("verify");
        let broken = report.broken.expect("break");
        assert_eq!(broken.seq, 2);
        assert!(broken.reason.contains("run_state"));

        cleanup(&pool, &tenant).await;
    }

    #[tokio::test]
    async fn editing_run_state_counters_breaks_verification() {
        let Some(pool) = crate::testing::pg_pool().await else {
            eprintln!("skipping: DATABASE_URL is not set");
            return;
        };

        let tenant = crate::testing::unique("ledger-counters");
        let run_id = crate::testing::unique("run");
        let policy = SequencePolicy::default();
        record_calls(
            &pool,
            &policy,
            &context(&tenant, &run_id),
            &[call("search"), call("read"), call("write")],
        )
        .await
        .expect("record");

        // Keep the schema checks satisfied while making the counters lie.
        sqlx::query(
            "UPDATE run_state
             SET calls = 1, units = 1, distinct_tools = 1
             WHERE tenant_id = $1 AND run_id = $2",
        )
        .bind(&tenant)
        .bind(&run_id)
        .execute(&pool)
        .await
        .expect("tamper counters");

        let report = verify(&pool, &tenant, &run_id)
            .await
            .expect("verify");
        let broken = report.broken.expect("break");

        assert_eq!(broken.seq, 3, "the reported point is the run head");
        assert!(broken.reason.contains("counters"));

        cleanup(&pool, &tenant).await;
    }

    #[tokio::test]
    async fn editing_run_tools_membership_breaks_verification() {
        let Some(pool) = crate::testing::pg_pool().await else {
            eprintln!("skipping: DATABASE_URL is not set");
            return;
        };

        let tenant = crate::testing::unique("ledger-tools");
        let run_id = crate::testing::unique("run");
        let policy = SequencePolicy::default();
        record_calls(
            &pool,
            &policy,
            &context(&tenant, &run_id),
            &[call("search"), call("read"), call("write")],
        )
        .await
        .expect("record");

        sqlx::query(
            "DELETE FROM run_tools WHERE tenant_id = $1 AND run_id = $2 AND tool_name = 'read'",
        )
        .bind(&tenant)
        .bind(&run_id)
        .execute(&pool)
        .await
        .expect("tamper membership");

        let report = verify(&pool, &tenant, &run_id)
            .await
            .expect("verify");
        let broken = report.broken.expect("break");

        assert_eq!(broken.seq, 3, "the reported point is the run head");
        assert!(broken.reason.contains("run_tools"));

        cleanup(&pool, &tenant).await;
    }

    #[tokio::test]
    async fn a_denied_call_still_writes_a_row_with_its_rule() {
        let Some(pool) = crate::testing::pg_pool().await else {
            eprintln!("skipping: DATABASE_URL is not set");
            return;
        };

        let tenant = crate::testing::unique("ledger-deny");
        let run_id = crate::testing::unique("run");
        let policy = SequencePolicy {
            max_calls: Some(1),
            ..SequencePolicy::default()
        };
        let decisions = record_calls(
            &pool,
            &policy,
            &context(&tenant, &run_id),
            &[call("search"), call("read")],
        )
        .await
        .expect("record");

        assert_eq!(decisions[0], LedgerDecision::Allow);
        assert_eq!(decisions[1], LedgerDecision::Deny(SequenceRule::MaxCalls));

        let row: (String, Option<String>, i64) = sqlx::query_as(
            "SELECT decision, rule, units FROM call_ledger
             WHERE tenant_id = $1 AND run_id = $2 AND seq = 2",
        )
        .bind(&tenant)
        .bind(&run_id)
        .fetch_one(&pool)
        .await
        .expect("denied row");

        assert_eq!(row.0, "deny");
        assert_eq!(row.1.as_deref(), Some("max_calls"));
        assert_eq!(row.2, 0, "a denial consumes no unit");

        let report = verify(&pool, &tenant, &run_id)
            .await
            .expect("verify");
        assert_eq!(report.verified, 2);
        assert_eq!(report.broken, None);

        cleanup(&pool, &tenant).await;
    }

    #[tokio::test]
    async fn a_run_cost_cap_applies_across_calls_without_charging_denials() {
        let Some(pool) = crate::testing::pg_pool().await else {
            return;
        };
        let tenant = crate::testing::unique("ledger-cost-cap");
        let run_id = crate::testing::unique("run");
        let policy = SequencePolicy {
            max_cost_micros: Some(10),
            unit_cost_micros: std::collections::HashMap::from([("*".to_owned(), 6)]),
            ..SequencePolicy::default()
        };
        let context = context(&tenant, &run_id);
        let first = LedgerCall {
            tool_name: "search".to_owned(),
            cost_micros: 6,
        };
        let denied = LedgerCall {
            tool_name: "write".to_owned(),
            cost_micros: 5,
        };
        let fits = LedgerCall {
            tool_name: "read".to_owned(),
            cost_micros: 4,
        };

        assert_eq!(
            record_calls(&pool, &policy, &context, &[first])
                .await
                .expect("first"),
            vec![LedgerDecision::Allow]
        );
        assert_eq!(
            record_calls(&pool, &policy, &context, &[denied, fits])
                .await
                .expect("remaining"),
            vec![
                LedgerDecision::Deny(SequenceRule::MaxCost),
                LedgerDecision::Allow
            ]
        );
        let rows = page(&pool, &tenant, &run_id, None, 10)
            .await
            .expect("page");
        assert_eq!(rows[1].cumulative_cost_micros, 6);
        assert_eq!(rows[2].cumulative_cost_micros, 10);
        cleanup(&pool, &tenant).await;
    }

    #[tokio::test]
    async fn costs_and_distinct_tools_accumulate_and_denials_do_not() {
        let Some(pool) = crate::testing::pg_pool().await else {
            eprintln!("skipping: DATABASE_URL is not set");
            return;
        };

        let tenant = crate::testing::unique("ledger-cost");
        let run_id = crate::testing::unique("run");
        let policy = SequencePolicy {
            max_calls: Some(2),
            unit_cost_micros: std::collections::HashMap::from([
                ("search".to_owned(), 250),
                ("read".to_owned(), 5),
                ("*".to_owned(), 1),
            ]),
            ..SequencePolicy::default()
        };
        let calls = [
            LedgerCall {
                tool_name: "search".to_owned(),
                cost_micros: policy.cost_for("search"),
            },
            LedgerCall {
                tool_name: "read".to_owned(),
                cost_micros: policy.cost_for("read"),
            },
            LedgerCall {
                tool_name: "write".to_owned(),
                cost_micros: policy.cost_for("write"),
            },
        ];

        let decisions = record_calls(&pool, &policy, &context(&tenant, &run_id), &calls)
            .await
            .expect("record");

        assert_eq!(decisions[0], LedgerDecision::Allow);
        assert_eq!(decisions[1], LedgerDecision::Allow);
        assert_eq!(decisions[2], LedgerDecision::Deny(SequenceRule::MaxCalls));

        let rows = page(&pool, &tenant, &run_id, None, 10)
            .await
            .expect("rows");

        assert_eq!(rows.len(), 3);
        assert_eq!(
            (rows[0].cost_micros, rows[0].cumulative_cost_micros),
            (250, 250)
        );
        assert_eq!(
            (rows[1].cost_micros, rows[1].cumulative_cost_micros),
            (5, 255)
        );
        assert_eq!(rows[2].cost_micros, 0, "a denial consumes no cost");
        assert_eq!(rows[2].cumulative_cost_micros, 255);
        assert_eq!(rows[2].rule.as_deref(), Some("max_calls"));

        let counters: (i64, i64, i64, i64) = sqlx::query_as(
            "SELECT calls, units, distinct_tools, cumulative_cost_micros
             FROM run_state WHERE tenant_id = $1 AND run_id = $2",
        )
        .bind(&tenant)
        .bind(&run_id)
        .fetch_one(&pool)
        .await
        .expect("counters");

        assert_eq!(counters, (2, 2, 2, 255));

        let tools: Vec<String> = sqlx::query_scalar(
            "SELECT tool_name FROM run_tools
             WHERE tenant_id = $1 AND run_id = $2 ORDER BY tool_name",
        )
        .bind(&tenant)
        .bind(&run_id)
        .fetch_all(&pool)
        .await
        .expect("tools");

        assert_eq!(tools, vec!["read".to_owned(), "search".to_owned()]);
        assert_eq!(
            verify(&pool, &tenant, &run_id)
                .await
                .expect("verify")
                .broken,
            None
        );

        cleanup(&pool, &tenant).await;
    }

    #[tokio::test]
    async fn deny_after_uses_the_persisted_tool_set() {
        let Some(pool) = crate::testing::pg_pool().await else {
            eprintln!("skipping: DATABASE_URL is not set");
            return;
        };

        let tenant = crate::testing::unique("ledger-after");
        let run_id = crate::testing::unique("run");
        let policy = SequencePolicy {
            deny_after: vec![crate::mcp::DenyAfter {
                tool: "export_*".to_owned(),
                then: vec!["outbound_*".to_owned()],
            }],
            ..SequencePolicy::default()
        };

        let decisions = record_calls(
            &pool,
            &policy,
            &context(&tenant, &run_id),
            &[
                call("export_data"),
                call("outbound_write"),
                call("read_data"),
            ],
        )
        .await
        .expect("record");

        assert_eq!(decisions[0], LedgerDecision::Allow);
        assert_eq!(decisions[1], LedgerDecision::Deny(SequenceRule::DenyAfter));
        assert_eq!(decisions[2], LedgerDecision::Allow);

        let rows = page(&pool, &tenant, &run_id, None, 10)
            .await
            .expect("rows");
        assert_eq!(rows[1].rule.as_deref(), Some("deny_after"));

        let tools: Vec<String> = sqlx::query_scalar(
            "SELECT tool_name FROM run_tools
             WHERE tenant_id = $1 AND run_id = $2 ORDER BY tool_name",
        )
        .bind(&tenant)
        .bind(&run_id)
        .fetch_all(&pool)
        .await
        .expect("tools");

        assert_eq!(
            tools,
            vec!["export_data".to_owned(), "read_data".to_owned()],
            "the denied tool must not enter the membership set"
        );

        cleanup(&pool, &tenant).await;
    }

    #[tokio::test]
    async fn a_batch_of_sixty_four_calls_is_gap_free() {
        let Some(pool) = crate::testing::pg_pool().await else {
            eprintln!("skipping: DATABASE_URL is not set");
            return;
        };

        let tenant = crate::testing::unique("ledger-batch");
        let run_id = crate::testing::unique("run");
        let policy = SequencePolicy::default();
        let calls: Vec<LedgerCall> = (0..64)
            .map(|index| call(&format!("tool_{index}")))
            .collect();

        let decisions = record_calls(&pool, &policy, &context(&tenant, &run_id), &calls)
            .await
            .expect("record");

        assert_eq!(decisions.len(), 64);
        assert!(
            decisions
                .iter()
                .all(|decision| decision.is_allowed())
        );

        let report = verify(&pool, &tenant, &run_id)
            .await
            .expect("verify");
        assert_eq!(report.verified, 64);
        assert_eq!(report.first_seq, Some(1));
        assert_eq!(report.last_seq, Some(64));
        assert_eq!(report.broken, None);

        let counters: (i64, i64, i64) = sqlx::query_as(
            "SELECT calls, units, distinct_tools FROM run_state
             WHERE tenant_id = $1 AND run_id = $2",
        )
        .bind(&tenant)
        .bind(&run_id)
        .fetch_one(&pool)
        .await
        .expect("counters");
        assert_eq!(counters, (64, 64, 64));

        let tools: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM run_tools WHERE tenant_id = $1 AND run_id = $2",
        )
        .bind(&tenant)
        .bind(&run_id)
        .fetch_one(&pool)
        .await
        .expect("tools");
        assert_eq!(tools, 64);

        cleanup(&pool, &tenant).await;
    }

    #[tokio::test]
    async fn whole_run_retention_removes_one_run_and_leaves_the_other_verifiable() {
        let Some(pool) = crate::testing::pg_pool().await else {
            eprintln!("skipping: DATABASE_URL is not set");
            return;
        };

        let tenant = crate::testing::unique("ledger-retain");
        let old_run = crate::testing::unique("run-old");
        let live_run = crate::testing::unique("run-live");
        let policy = SequencePolicy::default();

        for run_id in [&old_run, &live_run] {
            record_calls(
                &pool,
                &policy,
                &context(&tenant, run_id),
                &[call("search"), call("read")],
            )
            .await
            .expect("record");
        }

        sqlx::query(
            "UPDATE run_state SET updated_at = now() - interval '10 days'
             WHERE tenant_id = $1 AND run_id = $2",
        )
        .bind(&tenant)
        .bind(&old_run)
        .execute(&pool)
        .await
        .expect("age run");

        let removed = prune_runs(&pool, std::time::Duration::from_secs(86_400))
            .await
            .expect("prune");
        assert!(
            removed >= 1,
            "the old run is removed; unrelated stale rows may also be pruned"
        );

        assert!(matches!(
            verify(&pool, &tenant, &old_run).await,
            Err(LedgerError::NotFound(_))
        ));

        let report = verify(&pool, &tenant, &live_run)
            .await
            .expect("verify live");
        assert_eq!(report.verified, 2);
        assert_eq!(report.broken, None);

        cleanup(&pool, &tenant).await;
    }

    #[tokio::test]
    async fn retention_of_one_principal_leaves_the_other_verifiable() {
        let Some(pool) = crate::testing::pg_pool().await else {
            eprintln!("skipping: DATABASE_URL is not set");
            return;
        };

        let tenant = crate::testing::unique("ledger-prune-principal");
        let run_id = crate::testing::unique("run");
        let policy = SequencePolicy::default();

        for principal in ["oauth:alice", "oauth:bob"] {
            record_calls(
                &pool,
                &policy,
                &context_for(&tenant, principal, &run_id),
                &[call("search")],
            )
            .await
            .expect("record");
        }

        sqlx::query(
            "UPDATE run_state SET updated_at = now() - interval '10 days'
             WHERE tenant_id = $1 AND principal = $2 AND run_id = $3",
        )
        .bind(&tenant)
        .bind("oauth:alice")
        .bind(&run_id)
        .execute(&pool)
        .await
        .expect("age alice");

        let removed = prune_runs(&pool, std::time::Duration::from_secs(86_400))
            .await
            .expect("prune");
        assert!(removed >= 1, "alice's run is removed");

        assert!(matches!(
            verify_run(
                &pool,
                &RunKey::new(tenant.as_str(), "oauth:alice", run_id.as_str())
            )
            .await,
            Err(LedgerError::NotFound(_))
        ));

        let bob = verify_run(
            &pool,
            &RunKey::new(tenant.as_str(), "oauth:bob", run_id.as_str()),
        )
        .await
        .expect("bob survives");
        assert_eq!(bob.verified, 1);
        assert_eq!(bob.broken, None);

        cleanup(&pool, &tenant).await;
    }

    #[tokio::test]
    async fn tenant_verification_walks_every_principal_and_page() {
        let Some(pool) = crate::testing::pg_pool().await else {
            eprintln!("skipping: DATABASE_URL is not set");
            return;
        };

        let tenant = crate::testing::unique("ledger-walk");
        let run_id = crate::testing::unique("run");
        let policy = SequencePolicy::default();

        for principal in ["oauth:a", "oauth:b", "oauth:c"] {
            record_calls(
                &pool,
                &policy,
                &context_for(&tenant, principal, &run_id),
                &[call("search")],
            )
            .await
            .expect("record");
        }

        let report = verify_tenant(&pool, &tenant)
            .await
            .expect("verify tenant");
        assert_eq!(report.runs, 3);
        assert_eq!(report.verified, 3);
        assert_eq!(report.broken, None);

        cleanup(&pool, &tenant).await;
    }

    #[tokio::test]
    async fn the_same_run_id_is_isolated_by_tenant() {
        let Some(pool) = crate::testing::pg_pool().await else {
            eprintln!("skipping: DATABASE_URL is not set");
            return;
        };

        let tenant_a = crate::testing::unique("ledger-tenant-a");
        let tenant_b = crate::testing::unique("ledger-tenant-b");
        let run_id = crate::testing::unique("shared-run");
        let policy = SequencePolicy::default();

        record_calls(&pool, &policy, &context(&tenant_a, &run_id), &[call("a")])
            .await
            .expect("tenant a");
        record_calls(&pool, &policy, &context(&tenant_b, &run_id), &[call("b")])
            .await
            .expect("tenant b");

        let a = page(&pool, &tenant_a, &run_id, None, 100)
            .await
            .expect("list a");
        let b = page(&pool, &tenant_b, &run_id, None, 100)
            .await
            .expect("list b");

        assert_eq!(a.len(), 1);
        assert_eq!(b.len(), 1);
        assert_eq!(a[0].tool_name, "a");
        assert_eq!(b[0].tool_name, "b");
        assert_eq!(a[0].seq, 1, "each tenant starts its own chain");
        assert_eq!(b[0].seq, 1);

        cleanup(&pool, &tenant_a).await;
        cleanup(&pool, &tenant_b).await;
    }

    #[tokio::test]
    #[ignore = "manual latency measurement; needs DATABASE_URL"]
    async fn measure_record_calls_latency() {
        let Some(pool) = crate::testing::pg_pool().await else {
            eprintln!("skipping: DATABASE_URL is not set");
            return;
        };

        let tenant = crate::testing::unique("ledger-latency");
        let run_id = crate::testing::unique("run");
        let context = context(&tenant, &run_id);
        let policy = SequencePolicy::default();
        let calls = [call("search")];

        let mut samples = Vec::with_capacity(200);

        for _ in 0..200 {
            let started = Instant::now();
            record_calls(&pool, &policy, &context, &calls)
                .await
                .expect("record");
            samples.push(started.elapsed().as_micros() as u64);
        }

        samples.sort_unstable();
        let p50 = samples[samples.len() / 2];
        let p99 = samples[(samples.len() * 99) / 100];

        println!(
            "record_calls latency over {} samples: p50={}µs p99={}µs",
            samples.len(),
            p50,
            p99
        );

        cleanup(&pool, &tenant).await;
    }

    #[tokio::test]
    async fn the_principal_migrations_can_be_replayed() {
        let Some(pool) = crate::testing::pg_pool().await else {
            eprintln!("skipping: DATABASE_URL is not set");
            return;
        };

        let schema = crate::testing::unique("principal_migration").replace('-', "_");
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA \"{schema}\"")))
            .execute(&pool)
            .await
            .expect("create schema");

        let mut transaction = pool.begin().await.expect("transaction");
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SET LOCAL search_path TO \"{schema}\""
        )))
        .execute(&mut *transaction)
        .await
        .expect("search path");

        sqlx::raw_sql(include_str!(
            "../migrations/20261130120000_call_ledger.up.sql"
        ))
        .execute(&mut *transaction)
        .await
        .expect("base schema");

        sqlx::query(
            "INSERT INTO run_state
             (tenant_id, run_id, last_seq, last_hash, units, calls, distinct_tools, cumulative_cost_micros)
             VALUES ('acme', 'legacy-run', 0, decode(repeat('00', 32), 'hex'), 0, 0, 0, 0)",
        )
        .execute(&mut *transaction)
        .await
        .expect("seed legacy run");

        sqlx::raw_sql(include_str!(
            "../migrations/20261202090000_principal_scoped_runs.up.sql"
        ))
        .execute(&mut *transaction)
        .await
        .expect("principal up");

        let principal: String = sqlx::query_scalar(
            "SELECT principal FROM run_state WHERE tenant_id = 'acme' AND run_id = 'legacy-run'",
        )
        .fetch_one(&mut *transaction)
        .await
        .expect("legacy backfill");
        assert_eq!(principal, "legacy");

        sqlx::query(
            "INSERT INTO run_state
             (tenant_id, principal, run_id, last_seq, last_hash, units, calls, distinct_tools, cumulative_cost_micros)
             VALUES ('acme', 'oauth:alice', 'new-run', 0, decode(repeat('00', 32), 'hex'), 0, 0, 0, 0)",
        )
        .execute(&mut *transaction)
        .await
        .expect("seed namespaced run");

        for migration in [
            include_str!("../migrations/20261202100000_widen_run_principal.up.sql"),
            include_str!("../migrations/20261202110000_bound_run_principal_bytes.up.sql"),
        ] {
            sqlx::raw_sql(migration)
                .execute(&mut *transaction)
                .await
                .expect("widen principal");
        }

        let check: String = sqlx::query_scalar(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint
             WHERE conrelid = 'run_state'::regclass
               AND conname = 'run_state_principal_check'",
        )
        .fetch_one(&mut *transaction)
        .await
        .expect("principal check");
        assert!(
            check.contains("octet_length"),
            "the bound is bytes, not characters: {check}"
        );

        sqlx::raw_sql(include_str!(
            "../migrations/20261202090000_principal_scoped_runs.down.sql"
        ))
        .execute(&mut *transaction)
        .await
        .expect("principal down");

        let remaining: i64 =
            sqlx::query_scalar("SELECT count(*) FROM run_state WHERE tenant_id = 'acme'")
                .fetch_one(&mut *transaction)
                .await
                .expect("count after down");
        assert_eq!(
            remaining, 1,
            "the down path deletes non-legacy runs rather than merging them"
        );

        sqlx::raw_sql(include_str!(
            "../migrations/20261202090000_principal_scoped_runs.up.sql"
        ))
        .execute(&mut *transaction)
        .await
        .expect("principal replay");

        let principal: String = sqlx::query_scalar(
            "SELECT principal FROM run_state WHERE tenant_id = 'acme' AND run_id = 'legacy-run'",
        )
        .fetch_one(&mut *transaction)
        .await
        .expect("legacy backfill after replay");
        assert_eq!(principal, "legacy");

        transaction
            .rollback()
            .await
            .expect("rollback");
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP SCHEMA \"{schema}\" CASCADE"
        )))
        .execute(&pool)
        .await
        .expect("drop schema");
    }

    #[tokio::test]
    async fn the_migration_can_be_replayed() {
        let Some(pool) = crate::testing::pg_pool().await else {
            eprintln!("skipping: DATABASE_URL is not set");
            return;
        };

        let schema = crate::testing::unique("ledger_migration").replace('-', "_");
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA \"{schema}\"")))
            .execute(&pool)
            .await
            .expect("create schema");

        let mut transaction = pool.begin().await.expect("transaction");
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SET LOCAL search_path TO \"{schema}\""
        )))
        .execute(&mut *transaction)
        .await
        .expect("search path");

        sqlx::raw_sql(include_str!(
            "../migrations/20261130120000_call_ledger.up.sql"
        ))
        .execute(&mut *transaction)
        .await
        .expect("first up");
        sqlx::raw_sql(include_str!(
            "../migrations/20261130120000_call_ledger.down.sql"
        ))
        .execute(&mut *transaction)
        .await
        .expect("down");
        sqlx::raw_sql(include_str!(
            "../migrations/20261130120000_call_ledger.up.sql"
        ))
        .execute(&mut *transaction)
        .await
        .expect("second up");

        let tables: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM information_schema.tables
             WHERE table_schema = $1
               AND table_name IN ('call_ledger', 'run_state', 'run_tools')",
        )
        .bind(&schema)
        .fetch_one(&mut *transaction)
        .await
        .expect("count tables");
        assert_eq!(tables, 3);

        transaction
            .rollback()
            .await
            .expect("rollback");
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP SCHEMA \"{schema}\" CASCADE"
        )))
        .execute(&pool)
        .await
        .expect("drop schema");
    }

    #[tokio::test]
    async fn the_sequence_cleanup_migration_rewrites_policies_and_preserves_evidence() {
        let Some(pool) = crate::testing::pg_pool().await else {
            eprintln!("skipping: DATABASE_URL is not set");
            return;
        };

        let schema = crate::testing::unique("sequence_cleanup").replace('-', "_");
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA \"{schema}\"")))
            .execute(&pool)
            .await
            .expect("create schema");

        let mut transaction = pool.begin().await.expect("transaction");
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SET LOCAL search_path TO \"{schema}\""
        )))
        .execute(&mut *transaction)
        .await
        .expect("search path");

        // Only the columns the migration touches. The test is about the data
        // rewrite and the constraint, not about replaying the full schema.
        sqlx::raw_sql(
            "CREATE TABLE routes (id TEXT PRIMARY KEY, tool_policy JSONB NOT NULL);
             CREATE TABLE run_state (
                 tenant_id TEXT NOT NULL,
                 run_id TEXT NOT NULL,
                 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                 updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                 PRIMARY KEY (tenant_id, run_id)
             );
             CREATE TABLE call_ledger (
                 id BIGSERIAL PRIMARY KEY,
                 rule TEXT,
                 CONSTRAINT call_ledger_rule_check CHECK (
                     rule IS NULL
                     OR rule IN (
                         'max_calls',
                         'max_distinct_tools',
                         'max_units',
                         'deny_after',
                         'sequence_approval_required'
                     )
                 )
             );
             INSERT INTO routes (id, tool_policy) VALUES
                 ('both', '{\"mode\":\"allow_list\",\"roles\":{},\"sequence\":{\"window\":\"run\",\"max_calls\":10,\"max_units\":99}}'::jsonb),
                 ('units-tighter', '{\"mode\":\"allow_list\",\"roles\":{},\"sequence\":{\"window\":\"run\",\"max_calls\":99,\"max_units\":10}}'::jsonb),
                 ('units-only', '{\"mode\":\"allow_list\",\"roles\":{},\"sequence\":{\"window\":\"run\",\"max_units\":7}}'::jsonb),
                 ('clean', '{\"mode\":\"off\",\"roles\":{}}'::jsonb);
             INSERT INTO call_ledger (rule) VALUES
                 ('max_units'),
                 ('sequence_approval_required'),
                 ('max_calls');",
        )
        .execute(&mut *transaction)
        .await
        .expect("fixtures");

        sqlx::raw_sql(include_str!(
            "../migrations/20261130130000_simplify_sequence_policy.up.sql"
        ))
        .execute(&mut *transaction)
        .await
        .expect("cleanup up");

        async fn read_policy(
            transaction: &mut sqlx::Transaction<'_, Postgres>,
            id: &str,
        ) -> serde_json::Value {
            sqlx::query_scalar("SELECT tool_policy FROM routes WHERE id = $1")
                .bind(id)
                .fetch_one(&mut **transaction)
                .await
                .expect("policy")
        }

        let both = read_policy(&mut transaction, "both").await;
        assert_eq!(both["sequence"]["max_calls"], 10);
        assert!(
            both["sequence"]
                .get("max_units")
                .is_none(),
            "the alias is removed once max_calls owns the limit"
        );
        assert!(
            both["sequence"].get("window").is_none(),
            "run is the only scope, so the field is removed"
        );

        let units_tighter = read_policy(&mut transaction, "units-tighter").await;
        assert_eq!(
            units_tighter["sequence"]["max_calls"], 10,
            "the effective limit is the smaller of max_calls and max_units"
        );
        assert!(
            units_tighter["sequence"]
                .get("max_units")
                .is_none(),
            "the alias is removed"
        );

        let units_only = read_policy(&mut transaction, "units-only").await;
        assert_eq!(
            units_only["sequence"]["max_calls"], 7,
            "a route that only used the alias keeps its effective limit"
        );
        assert!(
            units_only["sequence"]
                .get("max_units")
                .is_none()
        );

        let clean = read_policy(&mut transaction, "clean").await;
        assert_eq!(clean, serde_json::json!({"mode": "off", "roles": {}}));

        let has_created_at: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM information_schema.columns
                 WHERE table_schema = $1
                   AND table_name = 'run_state'
                   AND column_name = 'created_at'
             )",
        )
        .bind(&schema)
        .fetch_one(&mut *transaction)
        .await
        .expect("column lookup");
        assert!(!has_created_at, "the unused column is dropped");

        let legacy: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM call_ledger
             WHERE rule IN ('max_units', 'sequence_approval_required')",
        )
        .fetch_one(&mut *transaction)
        .await
        .expect("legacy rows");
        assert_eq!(legacy, 2, "historical rule values remain readable");

        for (index, rule) in ["max_units", "sequence_approval_required"]
            .into_iter()
            .enumerate()
        {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "SAVEPOINT removed_rule_{index}"
            )))
            .execute(&mut *transaction)
            .await
            .expect("savepoint");

            let rejected = sqlx::query("INSERT INTO call_ledger (rule) VALUES ($1)")
                .bind(rule)
                .execute(&mut *transaction)
                .await;
            assert!(
                rejected.is_err(),
                "a new row must not use the removed rule `{rule}`"
            );

            sqlx::query(sqlx::AssertSqlSafe(format!(
                "ROLLBACK TO SAVEPOINT removed_rule_{index}"
            )))
            .execute(&mut *transaction)
            .await
            .expect("rollback to savepoint");
        }

        sqlx::query("INSERT INTO call_ledger (rule) VALUES ('max_calls')")
            .execute(&mut *transaction)
            .await
            .expect("a current rule is still accepted");

        // The down migration restores the field names so an older binary can
        // read the policy. It cannot recover the dropped timestamps; they were
        // never read.
        sqlx::raw_sql(include_str!(
            "../migrations/20261130130000_simplify_sequence_policy.down.sql"
        ))
        .execute(&mut *transaction)
        .await
        .expect("cleanup down");

        let has_created_at: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM information_schema.columns
                 WHERE table_schema = $1
                   AND table_name = 'run_state'
                   AND column_name = 'created_at'
             )",
        )
        .bind(&schema)
        .fetch_one(&mut *transaction)
        .await
        .expect("column lookup");
        assert!(has_created_at, "the down migration restores the shape");

        let both = read_policy(&mut transaction, "both").await;
        assert_eq!(both["sequence"]["window"], "run");
        assert_eq!(
            both["sequence"]["max_units"], 10,
            "down reconstructs the alias from the equivalent max_calls"
        );

        let units_tighter = read_policy(&mut transaction, "units-tighter").await;
        assert_eq!(
            units_tighter["sequence"]["max_units"], 10,
            "down restores the effective limit for both directions"
        );

        transaction
            .rollback()
            .await
            .expect("rollback");
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP SCHEMA \"{schema}\" CASCADE"
        )))
        .execute(&pool)
        .await
        .expect("drop schema");
    }
}
