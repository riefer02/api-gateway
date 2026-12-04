//! Per-call audit for the data plane.
//!
//! The request path never waits on Postgres. Events go through a bounded
//! channel; a full queue drops and increments a metric rather than adding
//! latency. `detail` carries identifiers and decisions only — never payloads,
//! tokens, or verifier material.

use std::{pin::Pin, sync::Arc, task::Poll, time::Duration};

use axum::body::{BodyDataStream, Bytes};
use futures_core::Stream;
use sqlx::{PgPool, QueryBuilder, Row as _, postgres::PgRow};
use tokio::sync::mpsc;

/// One proxy call, in the terms a security team asks for.
///
/// This is the one field definition. `DataAuditEntry` adds the durable row id;
/// status and latency are nullable only because old rows predate a value.
#[derive(Clone, Debug)]
pub(crate) struct DataAuditEvent {
    /// When the call finished, not when the batch reached Postgres.
    pub(crate) occurred_at: time::OffsetDateTime,
    pub(crate) tenant_id: String,
    pub(crate) subject: Option<String>,
    pub(crate) assistant: Option<String>,
    pub(crate) auth_method: String,
    pub(crate) mcp_method: Option<String>,
    pub(crate) route_id: Option<String>,
    pub(crate) tool_name: Option<String>,
    pub(crate) decision: String,
    /// Nullable only for rows written before the column carried a value;
    /// `AuditDraft::finish` always sets `Some`.
    pub(crate) status: Option<u16>,
    pub(crate) latency_ms: Option<u32>,
    pub(crate) request_id: Option<String>,
    pub(crate) token_id: Option<String>,
    /// Correlation and policy keys promoted from the free-form detail.
    pub(crate) run_id: Option<String>,
    pub(crate) sequence_rule: Option<String>,
    pub(crate) trace_id: Option<String>,
    pub(crate) span_id: Option<String>,
    /// Identifiers only: configured token claims and the producer metadata
    /// stamped by the sink. The promoted run/trace/rule fields are columns.
    pub(crate) detail: serde_json::Value,
}

/// Version of the evidence envelope written with each row. Additive fields
/// stay in v1; a breaking shape change bumps this.
pub(crate) const EVIDENCE_SCHEMA_VERSION: u8 = 1;

/// A stored event: the durable row identity plus the event itself.
#[derive(Clone, Debug)]
pub(crate) struct DataAuditEntry {
    /// The durable row identity. The evidence envelope uses this as its
    /// `event_id`; it is not a request or run id.
    pub(crate) id: i64,
    pub(crate) event: DataAuditEvent,
}

impl DataAuditEntry {
    /// The durable evidence identity. One row is one event, so this is the
    /// row id with a producer prefix; it is not a request or run id.
    pub(crate) fn event_id(&self) -> String {
        format!("data-audit-{}", self.id)
    }

    /// Decode one stored row. Kept here so the write and read shapes cannot
    /// drift into two column lists.
    pub(crate) fn from_row(row: PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            event: DataAuditEvent {
                occurred_at: row.try_get("occurred_at")?,
                tenant_id: row.try_get("tenant_id")?,
                subject: row.try_get("subject")?,
                assistant: row.try_get("assistant")?,
                auth_method: row.try_get("auth_method")?,
                mcp_method: row.try_get("mcp_method")?,
                route_id: row.try_get("route_id")?,
                tool_name: row.try_get("tool_name")?,
                decision: row.try_get("decision")?,
                status: row
                    .try_get::<Option<i16>, _>("status")?
                    .and_then(|status| u16::try_from(status).ok()),
                latency_ms: row
                    .try_get::<Option<i32>, _>("latency_ms")?
                    .and_then(|latency| u32::try_from(latency).ok()),
                request_id: row.try_get("request_id")?,
                token_id: row.try_get("token_id")?,
                run_id: row.try_get("run_id")?,
                sequence_rule: row.try_get("sequence_rule")?,
                trace_id: row.try_get("trace_id")?,
                span_id: row.try_get("span_id")?,
                detail: row.try_get("detail")?,
            },
        })
    }
}

/// One request's audit state, filled as the pipeline learns more.
#[derive(Default)]
pub(crate) struct AuditDraft {
    tenant_id: Option<String>,
    subject: Option<String>,
    assistant: Option<String>,
    auth_method: Option<&'static str>,
    mcp_method: Option<String>,
    route_id: Option<String>,
    tool_name: Option<String>,
    decision: Option<&'static str>,
    token_id: Option<String>,
    asserted: std::collections::BTreeMap<String, String>,
    run_id: Option<String>,
    runtime_admission: Option<(uuid::Uuid, bool)>,
    /// The first sequence rule that denied a call in this request. Absent for
    /// routes without a sequence policy, which keeps their audit rows
    /// byte-identical to the previous release.
    sequence_rule: Option<String>,
}

impl AuditDraft {
    pub(crate) fn identity(
        &mut self,
        tenant_id: &str,
        subject: Option<&str>,
        assistant: Option<&str>,
        auth_method: &'static str,
        token_id: Option<&str>,
    ) {
        self.tenant_id = Some(tenant_id.to_owned());
        self.subject = subject.map(str::to_owned);
        self.assistant = assistant.map(str::to_owned);
        self.auth_method = Some(auth_method);
        self.token_id = token_id.map(str::to_owned);
    }

    pub(crate) fn route(&mut self, route_id: &str) {
        self.route_id = Some(route_id.to_owned());
    }

    pub(crate) fn mcp(&mut self, method: Option<&str>, tool: Option<&str>) {
        self.mcp_method = method.map(str::to_owned);
        self.tool_name = tool.map(str::to_owned);
    }

    pub(crate) fn deny(&mut self) {
        self.decision = Some("deny");
    }

    /// Claims the token asserted, for attribution. Never authorization.
    pub(crate) fn asserted(&mut self, asserted: &std::collections::BTreeMap<String, String>) {
        self.asserted = asserted.clone();
    }

    /// A caller-supplied correlation id, distinct from the request id the
    /// gateway mints: this one is how the caller joins its own logs to ours.
    pub(crate) fn run_id(&mut self, run_id: Option<&str>) {
        self.run_id = run_id.map(str::to_owned);
    }

    /// Records the rule behind a sequence denial. The ledger has the per-call
    /// rule; this is the request-level summary an operator sees first.
    pub(crate) fn rule(&mut self, rule: &str) {
        self.sequence_rule = Some(rule.to_owned());
    }

    pub(crate) fn runtime_admission(&mut self, headers: &axum::http::HeaderMap) {
        let Some(id) = headers
            .get("x-runtime-job-id")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| uuid::Uuid::parse_str(value).ok())
        else {
            return;
        };
        let Some(created) = headers
            .get("x-runtime-job-created")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<bool>().ok())
        else {
            return;
        };
        self.runtime_admission = Some((id, created));
    }

    /// The remaining free-form detail: configured claims only. Run, rule,
    /// and trace ids are typed fields on the event and the ledger row.
    pub(crate) fn detail(&self) -> serde_json::Value {
        let mut detail = serde_json::Map::new();

        if !self.asserted.is_empty() {
            detail.insert(
                "claims".to_owned(),
                serde_json::to_value(&self.asserted).unwrap_or_default(),
            );
        }
        if let Some((job_id, created)) = self.runtime_admission {
            detail.insert(
                "runtime_job_id".to_owned(),
                serde_json::Value::String(job_id.to_string()),
            );
            detail.insert(
                "runtime_job_created".to_owned(),
                serde_json::Value::Bool(created),
            );
        }

        serde_json::Value::Object(detail)
    }

    pub(crate) fn finish(self, status: u16, latency: Duration) -> Option<DataAuditEvent> {
        let detail = self.detail();
        let tenant_id = self.tenant_id?;
        let auth_method = self.auth_method?;
        // Only requests that reached a route are per-call audit; unauthenticated
        // probes and authenticated 404s would otherwise be an unbounded write
        // amplifier. The status also drives the fallback decision: a 429, 502,
        // or 408 is not an "allow".
        let route_id = self.route_id?;
        let decision = self
            .decision
            .unwrap_or(if status < 400 { "allow" } else { "deny" });

        let run_id = self.run_id;
        let sequence_rule = self.sequence_rule;
        let (trace_id, span_id) = current_trace();

        Some(DataAuditEvent {
            occurred_at: time::OffsetDateTime::now_utc(),
            tenant_id,
            subject: self.subject,
            assistant: self.assistant,
            auth_method: auth_method.to_owned(),
            mcp_method: self.mcp_method,
            route_id: Some(route_id),
            tool_name: self.tool_name,
            decision: decision.to_owned(),
            status: Some(status),
            latency_ms: Some(u32::try_from(latency.as_millis()).unwrap_or(u32::MAX)),
            request_id: crate::request_context::current(),
            token_id: self.token_id,
            run_id,
            sequence_rule,
            trace_id,
            span_id,
            detail,
        })
    }
}

/// The current span's W3C identifiers, when a tracer is installed. With no
/// provider the context is invalid and the envelope omits them.
fn current_trace() -> (Option<String>, Option<String>) {
    use opentelemetry::trace::TraceContextExt as _;
    use tracing_opentelemetry::OpenTelemetrySpanExt as _;

    let context = tracing::Span::current().context();
    let span_context = context.span().span_context().clone();

    if span_context.is_valid() {
        (
            Some(span_context.trace_id().to_string()),
            Some(span_context.span_id().to_string()),
        )
    } else {
        (None, None)
    }
}

/// A sink the pipeline can call without awaiting. Tests use a recorder; the
/// process uses the channel-backed implementation.
pub(crate) trait AuditSink: Send + Sync {
    fn record(&self, event: DataAuditEvent);
}

/// Used when `DATA_AUDIT_ENABLED=false` and in tests that do not care.
pub(crate) struct DisabledAudit;

impl AuditSink for DisabledAudit {
    fn record(&self, _event: DataAuditEvent) {}
}

pub(crate) struct ChannelAudit {
    sender: mpsc::Sender<DataAuditEvent>,
    environment: &'static str,
}

impl ChannelAudit {
    pub(crate) fn new(
        capacity: usize,
        environment: &'static str,
    ) -> (Arc<Self>, mpsc::Receiver<DataAuditEvent>) {
        let (sender, receiver) = mpsc::channel(capacity);
        (
            Arc::new(Self {
                sender,
                environment,
            }),
            receiver,
        )
    }
}

impl AuditSink for ChannelAudit {
    fn record(&self, mut event: DataAuditEvent) {
        // The row, not the later exporter, is the authority on where and by
        // which build it was produced. A rolling deploy would otherwise
        // relabel old rows with the CLI's version.
        if let Some(detail) = event.detail.as_object_mut() {
            detail.insert(
                "environment".to_owned(),
                serde_json::json!(self.environment),
            );
            detail.insert(
                "service_version".to_owned(),
                serde_json::json!(env!("CARGO_PKG_VERSION")),
            );
            detail.insert(
                "schema_version".to_owned(),
                serde_json::json!(EVIDENCE_SCHEMA_VERSION),
            );
        }

        if self.sender.try_send(event).is_err() {
            metrics::counter!(crate::metric_names::DATA_AUDIT_DROPPED_TOTAL).increment(1);
        }
    }
}

/// Records the audit event when the response body finishes, not when its
/// headers arrive. A streamed response can still fail (idle timeout, cap,
/// upstream reset) after a successful status line; recording at header time
/// would call that call an allowed success.
pub(crate) struct CompletionAudit {
    inner: Pin<Box<BodyDataStream>>,
    event: Option<DataAuditEvent>,
    sink: Arc<dyn AuditSink>,
    started: std::time::Instant,
    /// The upstream's promised length, when it declared one. Hyper can stop
    /// polling a body once that many bytes have been read, so a drop after the
    /// last byte is a completion, not a disconnect.
    expected: Option<u64>,
    sent: u64,
}

/// How a response body ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Completion {
    Complete,
    /// The body stream yielded an error after the status line.
    StreamError,
    /// The client stopped reading, or the connection was cancelled.
    Incomplete,
}

impl CompletionAudit {
    pub(crate) fn new(
        inner: BodyDataStream,
        event: DataAuditEvent,
        sink: Arc<dyn AuditSink>,
        started: std::time::Instant,
        expected: Option<u64>,
    ) -> Self {
        Self {
            inner: Box::pin(inner),
            event: Some(event),
            sink,
            started,
            expected,
            sent: 0,
        }
    }

    fn finish(&mut self, completion: Completion) {
        let Some(mut event) = self.event.take() else {
            return;
        };

        let outcome = match completion {
            Completion::Complete => "completed",
            Completion::StreamError => "stream_error",
            Completion::Incomplete => "client_incomplete",
        };
        metrics::counter!(crate::metric_names::RESPONSE_STREAMS_TOTAL, "outcome" => outcome)
            .increment(1);

        match completion {
            Completion::Complete => {}
            Completion::StreamError => {
                event.decision = "deny".to_owned();

                if let Some(detail) = event.detail.as_object_mut() {
                    detail.insert("stream_error".to_owned(), serde_json::Value::Bool(true));
                }
            }
            Completion::Incomplete => {
                if let Some(detail) = event.detail.as_object_mut() {
                    // A client that stops reading is not an upstream failure.
                    // Mark the body incomplete without turning a normal SSE
                    // disconnect into a denial.
                    detail.insert("incomplete".to_owned(), serde_json::Value::Bool(true));
                }
            }
        }

        event.occurred_at = time::OffsetDateTime::now_utc();
        event.latency_ms =
            Some(u32::try_from(self.started.elapsed().as_millis()).unwrap_or(u32::MAX));
        self.sink.record(event);
    }
}

impl Stream for CompletionAudit {
    type Item = Result<Bytes, axum::Error>;

    fn poll_next(
        self: Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();

        match this.inner.as_mut().poll_next(context) {
            Poll::Ready(Some(Ok(chunk))) => {
                this.sent = this
                    .sent
                    .saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
                Poll::Ready(Some(Ok(chunk)))
            }
            Poll::Ready(Some(Err(error))) => {
                this.finish(Completion::StreamError);
                Poll::Ready(Some(Err(error)))
            }
            Poll::Ready(None) => {
                this.finish(Completion::Complete);
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for CompletionAudit {
    fn drop(&mut self) {
        // The client went away, or the connection was cancelled, before the
        // body finished. A body that delivered everything its Content-Length
        // promised is complete even if hyper stopped polling after the last
        // byte; anything else is incomplete.
        let delivered_everything = self
            .expected
            .is_some_and(|expected| self.sent >= expected);

        if delivered_everything {
            self.finish(Completion::Complete);
        } else {
            self.finish(Completion::Incomplete);
        }
    }
}

/// Drains the channel in batches. Retention is a separate task so disabling
/// the writer does not stop pruning an existing table.
pub(crate) async fn run(
    pool: PgPool,
    mut receiver: mpsc::Receiver<DataAuditEvent>,
    batch_size: usize,
) {
    let mut events = Vec::with_capacity(batch_size);
    while receiver
        .recv_many(&mut events, batch_size)
        .await
        != 0
    {
        if let Err(error) = insert(&pool, &events).await {
            let dropped = if rejects_event_data(&error) && events.len() > 1 {
                salvage_batch(&pool, &events).await
            } else {
                events.len()
            };
            metrics::counter!(crate::metric_names::DATA_AUDIT_WRITE_FAILURES_TOTAL)
                .increment(dropped as u64);
            tracing::warn!(%error, rows = events.len(), dropped, "data audit write failed");
        }
        events.clear();
    }
}

fn rejects_event_data(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .is_some_and(|code| code.starts_with("22") || code.starts_with("23"))
}

/// A PostgreSQL data or constraint error rejects the entire statement. Split
/// that batch to isolate invalid rows, keeping the insertion order. Other
/// errors may have an ambiguous commit result and are never replayed here.
async fn salvage_batch(pool: &PgPool, rejected: &[DataAuditEvent]) -> usize {
    const MAX_INSERTS: usize = 64;
    let (left, right) = rejected.split_at(rejected.len() / 2);
    let mut pending = vec![right, left];
    let mut dropped = 0;
    for _ in 0..MAX_INSERTS {
        let Some(batch) = pending.pop() else {
            break;
        };
        match insert(pool, batch).await {
            Ok(()) => {}
            Err(error) if batch.len() > 1 && rejects_event_data(&error) => {
                let (left, right) = batch.split_at(batch.len() / 2);
                pending.extend([right, left]);
            }
            Err(_) => dropped += batch.len(),
        }
    }
    // Leave capacity for subsequent batches even if most of this one is bad.
    dropped
        + pending
            .into_iter()
            .map(<[DataAuditEvent]>::len)
            .sum::<usize>()
}

/// Prunes expired rows on a timer. One advisory-locked batch at a time keeps a
/// rolling deploy from firing N identical full-range deletes.
pub(crate) async fn run_retention(pool: PgPool, retention: Duration) {
    if retention.is_zero() {
        return;
    }

    let mut ticker = tokio::time::interval(Duration::from_secs(6 * 60 * 60));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        ticker.tick().await;

        match prune(&pool, retention).await {
            Ok(0) => {}
            Ok(removed) => tracing::info!(removed, "pruned data audit rows"),
            Err(error) => tracing::warn!(%error, "data audit pruning failed"),
        }
    }
}

async fn insert(pool: &PgPool, events: &[DataAuditEvent]) -> Result<(), sqlx::Error> {
    if events.is_empty() {
        return Ok(());
    }

    let mut query = QueryBuilder::new(
        "INSERT INTO data_audit_events
         (occurred_at, tenant_id, subject, assistant, auth_method, mcp_method, route_id,
          tool_name, decision, status, latency_ms, request_id, token_id, run_id,
          sequence_rule, trace_id, span_id, detail)
         ",
    );

    query.push_values(events, |mut row, event| {
        row.push_bind(event.occurred_at)
            .push_bind(&event.tenant_id)
            .push_bind(&event.subject)
            .push_bind(&event.assistant)
            .push_bind(&event.auth_method)
            .push_bind(&event.mcp_method)
            .push_bind(&event.route_id)
            .push_bind(&event.tool_name)
            .push_bind(&event.decision)
            .push_bind(
                event
                    .status
                    .map(|status| i16::try_from(status).unwrap_or(0)),
            )
            .push_bind(
                event
                    .latency_ms
                    .map(|latency| i32::try_from(latency).unwrap_or(i32::MAX)),
            )
            .push_bind(&event.request_id)
            .push_bind(&event.token_id)
            .push_bind(&event.run_id)
            .push_bind(&event.sequence_rule)
            .push_bind(&event.trace_id)
            .push_bind(&event.span_id)
            .push_bind(sqlx::types::Json(&event.detail));
    });

    query
        .build()
        .execute(pool)
        .await
        .map(|_| ())
}

/// Serialises retention across replicas. The data audit is not hash-chained,
/// so prefix ordering is not required; the lock only stops N replicas from
/// issuing the same full-range delete at once.
const DATA_AUDIT_PRUNE_LOCK: i64 = 0x6175_6469_745f_6474; // "audit_dt"

/// Rows deleted per statement. Keeps one transaction from holding a long lock
/// while still draining a large expired range in bounded steps.
const DATA_AUDIT_PRUNE_BATCH: i64 = 10_000;

async fn prune(pool: &PgPool, retention: Duration) -> Result<u64, sqlx::Error> {
    // One hundred years is longer than any deployment and keeps the duration
    // arithmetic away from overflow.
    let seconds = i64::try_from(
        retention
            .as_secs()
            .min(100 * 365 * 86_400),
    )
    .unwrap_or(100 * 365 * 86_400);
    let cutoff = time::OffsetDateTime::now_utc() - time::Duration::seconds(seconds);

    let mut removed = 0_u64;

    loop {
        // One transaction per batch: the advisory lock is released between
        // batches, so a large retention pass cannot hold it for its full run.
        let mut transaction = pool.begin().await?;

        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(DATA_AUDIT_PRUNE_LOCK)
            .execute(&mut *transaction)
            .await?;

        let result = sqlx::query(
            "DELETE FROM data_audit_events
             WHERE id IN (
                 SELECT id FROM data_audit_events
                 WHERE occurred_at < $1
                 ORDER BY id
                 LIMIT $2
             )",
        )
        .bind(cutoff)
        .bind(DATA_AUDIT_PRUNE_BATCH)
        .execute(&mut *transaction)
        .await?;

        let deleted = result.rows_affected();
        removed += deleted;

        transaction.commit().await?;

        if deleted < DATA_AUDIT_PRUNE_BATCH as u64 {
            break;
        }
    }

    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_draft_without_identity_is_not_recorded() {
        let draft = AuditDraft::default();
        assert!(
            draft
                .finish(200, Duration::from_millis(1))
                .is_none()
        );
    }

    #[test]
    fn a_finished_draft_carries_the_decision_and_attribution() {
        let mut draft = AuditDraft::default();
        draft.identity(
            "acme",
            Some("user-1"),
            Some("chatgpt"),
            "oauth",
            Some("jti-1"),
        );
        draft.route("mcp");
        draft.mcp(Some("tools/call"), Some("search_tickets"));
        draft.deny();

        let event = draft
            .finish(200, Duration::from_millis(12))
            .expect("event");

        assert_eq!(event.tenant_id, "acme");
        assert_eq!(event.subject.as_deref(), Some("user-1"));
        assert_eq!(event.decision, "deny");
        assert_eq!(event.tool_name.as_deref(), Some("search_tickets"));
    }

    #[tokio::test]
    async fn rows_round_trip_through_postgres() {
        let Some(pool) = crate::testing::pg_pool().await else {
            eprintln!("skipping: DATABASE_URL is not set");
            return;
        };

        let tenant = crate::testing::unique("data-audit");
        let mut event = event();
        event.tenant_id = tenant.clone();
        event.run_id = Some("run-1".to_owned());
        event.detail = serde_json::json!({
            "claims": {"project_id": "proj-42"}
        });

        insert(&pool, &[event.clone()])
            .await
            .expect("insert audit row");

        let count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM data_audit_events WHERE tenant_id = $1")
                .bind(&tenant)
                .fetch_one(&pool)
                .await
                .expect("count rows");

        assert_eq!(count, 1);

        // Read the claims and the promoted run id back through the same
        // columns an operator uses, not out of the insert.
        let stored: (String, String, serde_json::Value, Option<String>) = sqlx::query_as(
            "SELECT decision, auth_method, detail, run_id
             FROM data_audit_events WHERE tenant_id = $1",
        )
        .bind(&tenant)
        .fetch_one(&pool)
        .await
        .expect("read row");

        assert_eq!(stored.0, "allow");
        assert_eq!(stored.1, "oauth");
        assert_eq!(stored.2["claims"]["project_id"], "proj-42");
        assert_eq!(stored.3.as_deref(), Some("run-1"));
        assert!(stored.2.get("run_id").is_none());

        sqlx::query("DELETE FROM data_audit_events WHERE tenant_id = $1")
            .bind(&tenant)
            .execute(&pool)
            .await
            .ok();
    }

    #[test]
    fn a_full_channel_drops_without_blocking() {
        let (audit, mut receiver) = ChannelAudit::new(1, "test");

        audit.record(event());
        audit.record(event());

        let received = receiver
            .try_recv()
            .expect("first event");
        assert_eq!(received.detail["environment"], "test");
        assert_eq!(
            received.detail["service_version"],
            env!("CARGO_PKG_VERSION")
        );
        assert_eq!(received.detail["schema_version"], EVIDENCE_SCHEMA_VERSION);
        assert!(receiver.try_recv().is_err());
    }

    #[tokio::test]
    async fn an_invalid_event_does_not_discard_its_batch_neighbors() {
        let Some(pool) = crate::testing::pg_pool().await else {
            return;
        };
        let tenant = crate::testing::unique("audit-batch");
        let mut valid = event();
        valid.tenant_id = tenant.clone();
        valid.request_id = Some("before".to_owned());
        let mut invalid = valid.clone();
        invalid.decision = "invalid".to_owned();
        let mut last = valid.clone();
        last.request_id = Some("after".to_owned());
        let (sink, receiver) = ChannelAudit::new(4, "test");
        for event in [valid, invalid, last] {
            sink.record(event);
        }
        drop(sink);
        run(pool.clone(), receiver, 4).await;
        let stored: Vec<String> = sqlx::query_scalar(
            "SELECT request_id FROM data_audit_events WHERE tenant_id = $1 ORDER BY id",
        )
        .bind(&tenant)
        .fetch_all(&pool)
        .await
        .expect("read written events");
        assert_eq!(stored, ["before", "after"]);
        sqlx::query("DELETE FROM data_audit_events WHERE tenant_id = $1")
            .bind(&tenant)
            .execute(&pool)
            .await
            .expect("clean fixture");
    }

    #[test]
    fn the_detail_carries_claims_and_the_run_id_is_promoted() {
        let mut draft = AuditDraft::default();
        draft.identity("acme", Some("user-1"), Some("client"), "oauth", None);
        draft.route("api");
        draft.asserted(&std::collections::BTreeMap::from([(
            "project_id".to_owned(),
            "proj-42".to_owned(),
        )]));
        draft.run_id(Some("run-1"));

        let event = draft
            .finish(200, Duration::from_millis(5))
            .expect("event");

        assert_eq!(event.detail["claims"]["project_id"], "proj-42");
        assert_eq!(event.run_id.as_deref(), Some("run-1"));
        assert!(event.detail.get("run_id").is_none());
    }

    #[test]
    fn a_sequence_rule_is_promoted_for_an_opted_in_route() {
        let mut draft = AuditDraft::default();
        draft.identity("acme", None, None, "api_key", None);
        draft.route("mcp");
        draft.mcp(Some("tools/call"), Some("search"));
        draft.run_id(Some("run-1"));
        draft.deny();
        draft.rule("max_calls");

        let event = draft
            .finish(200, Duration::from_millis(5))
            .expect("event");

        assert_eq!(event.run_id.as_deref(), Some("run-1"));
        assert_eq!(event.sequence_rule.as_deref(), Some("max_calls"));
    }

    #[test]
    fn detail_is_empty_when_nothing_was_asserted() {
        let mut draft = AuditDraft::default();
        draft.identity("acme", None, None, "api_key", None);
        draft.route("api");

        let event = draft
            .finish(200, Duration::from_millis(5))
            .expect("event");

        assert_eq!(event.detail, serde_json::json!({}));
    }

    #[tokio::test]
    async fn a_stream_error_finishes_the_audit_as_a_denial() {
        use futures_util::StreamExt as _;

        let recorder = Arc::new(crate::testing::RecordingAudit::default());
        let sink: Arc<dyn AuditSink> = recorder.clone();
        let body = axum::body::Body::from_stream(futures_util::stream::once(async {
            Err::<Bytes, axum::Error>(axum::Error::new(std::io::Error::other("boom")))
        }));

        let mut stream = CompletionAudit::new(
            body.into_data_stream(),
            event(),
            sink,
            std::time::Instant::now(),
            None,
        );

        assert!(stream.next().await.is_some());
        drop(stream);

        let events = recorder.events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].decision, "deny");
        assert_eq!(events[0].detail["stream_error"], true);
    }

    #[tokio::test]
    async fn a_fully_delivered_content_length_body_is_not_marked_incomplete() {
        use futures_util::StreamExt as _;

        let recorder = Arc::new(crate::testing::RecordingAudit::default());
        let sink: Arc<dyn AuditSink> = recorder.clone();
        let body =
            axum::body::Body::from_stream(futures_util::stream::iter(vec![
                Ok::<Bytes, axum::Error>(Bytes::from_static(b"hello")),
            ]));

        let mut stream = CompletionAudit::new(
            body.into_data_stream(),
            event(),
            sink,
            std::time::Instant::now(),
            Some(5),
        );

        assert!(stream.next().await.is_some());
        // Hyper may stop polling after the promised bytes; dropping here must
        // still count as a completed body.
        drop(stream);

        let events = recorder.events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].decision, "allow");
        assert!(
            events[0]
                .detail
                .get("incomplete")
                .is_none()
        );
        assert!(
            events[0]
                .detail
                .get("stream_error")
                .is_none()
        );
    }

    fn event() -> DataAuditEvent {
        DataAuditEvent {
            occurred_at: time::OffsetDateTime::now_utc(),
            tenant_id: "acme".to_owned(),
            subject: None,
            assistant: None,
            auth_method: "oauth".to_owned(),
            mcp_method: None,
            route_id: None,
            tool_name: None,
            decision: "allow".to_owned(),
            status: Some(200),
            latency_ms: Some(1),
            request_id: None,
            token_id: None,
            run_id: None,
            sequence_rule: None,
            trace_id: None,
            span_id: None,
            detail: serde_json::json!({}),
        }
    }
}
