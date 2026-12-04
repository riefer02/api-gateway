//! The Postgres job store. One owner for the `jobs` table; no other module
//! queries it.

use std::time::Duration;

use async_trait::async_trait;
use sqlx::{
    Executor as _, PgPool, Postgres, Row,
    migrate::{Migrate as _, MigrateError, Migrator},
    postgres::PgRow,
    types::Json,
};
use time::OffsetDateTime;
use uuid::Uuid;

use super::{Cancellation, Claim, JobCreation, JobStore, QueueAges, StoreError};
use crate::domain::{Actor, Job, JobError, JobState, NewJob, Progress, Transition};

static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

pub(crate) const COLUMNS: &str = "id, tenant_id, job_type, state, customer_id, subject, actor, \
     parent_request_id, parent_trace_id, parent_span_id, parent_trace_flags, input, \
     outcome, error_code, error_message, progress, created_at, updated_at, attempts, \
     lease_id, checkpoint, admitted_scopes, provenance";

#[derive(Clone)]
pub struct PgJobStore {
    pool: PgPool,
    tenant_job_limit: u32,
    tenant_running_limit: u32,
}

impl PgJobStore {
    pub fn new(pool: PgPool) -> Self {
        Self::with_tenant_job_limit(pool, crate::config::DEFAULT_TENANT_JOB_LIMIT)
    }

    pub fn with_tenant_job_limit(pool: PgPool, tenant_job_limit: u32) -> Self {
        Self {
            pool,
            tenant_job_limit,
            tenant_running_limit: crate::config::DEFAULT_TENANT_RUNNING_LIMIT.min(tenant_job_limit),
        }
    }

    pub fn with_tenant_running_limit(mut self, limit: u32) -> Self {
        self.tenant_running_limit = limit;
        self
    }

    /// Embeds `runtime/migrations` at build time and applies what is pending.
    pub async fn migrate(pool: &PgPool) -> Result<(), MigrateError> {
        // Backfills have a larger statement budget than API requests. Closing
        // this session keeps the migration settings out of the serving pool.
        let mut connection = pool.acquire().await?.detach();
        sqlx::raw_sql("SET statement_timeout = '5min'; SET lock_timeout = '5s'")
            .execute(&mut connection)
            .await?;
        MIGRATOR.run(&mut connection).await
    }

    pub async fn verify_schema(pool: &PgPool) -> Result<(), MigrateError> {
        let mut transaction = pool.begin().await?;
        transaction
            .execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .await?;
        let connection = &mut *transaction;
        if let Some(dirty) = connection
            .dirty_version("_sqlx_migrations")
            .await?
        {
            return Err(MigrateError::Dirty(dirty));
        }
        let applied = connection
            .list_applied_migrations("_sqlx_migrations")
            .await?;
        let mut expected = MIGRATOR
            .iter()
            .filter(|entry| entry.migration_type.is_up_migration());
        for actual in applied {
            let entry = expected
                .next()
                .filter(|entry| entry.version == actual.version)
                .ok_or(MigrateError::VersionMissing(actual.version))?;
            if entry.checksum != actual.checksum {
                return Err(MigrateError::VersionMismatch(actual.version));
            }
        }
        if let Some(entry) = expected.next() {
            return Err(MigrateError::VersionNotPresent(entry.version));
        }
        transaction.commit().await?;
        Ok(())
    }
}

impl PgJobStore {
    /// The one insert path for a job. Runs inside the caller's transaction so
    /// admission can add the action and approval rows atomically. `created` is
    /// false when idempotency matched an existing job; the caller must not
    /// create a second approval.
    pub(crate) async fn create_in(
        transaction: &mut sqlx::Transaction<'_, Postgres>,
        new: &NewJob,
        state: JobState,
        tenant_job_limit: u32,
    ) -> Result<JobCreation, StoreError> {
        let id = Uuid::new_v4();
        let actor = new
            .actor
            .as_ref()
            .map(serde_json::to_value)
            .transpose()?
            .map(Json);

        let idempotency_key = new
            .idempotency
            .as_ref()
            .map(|idempotency| idempotency.key.as_str());
        let request_hash = new
            .idempotency
            .as_ref()
            .map(|idempotency| idempotency.request_hash.to_vec());

        // The cap includes running, delayed, and awaiting-approval jobs. All
        // other transitions can only preserve or lower this count. Admission
        // serializes per tenant across replicas, including the approval path.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 270391842))")
            .bind(&new.tenant_id)
            .execute(&mut **transaction)
            .await?;
        let at_capacity: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1 FROM jobs
                WHERE tenant_id = $1 AND state IN ('queued', 'running', 'awaiting_approval')
                OFFSET $2 LIMIT 1
             ) AND NOT EXISTS (
                SELECT 1 FROM jobs
                WHERE tenant_id = $1 AND subject = $3 AND idempotency_key = $4
             )",
        )
        .bind(&new.tenant_id)
        .bind(i64::from(tenant_job_limit.saturating_sub(1)))
        .bind(&new.subject)
        .bind(idempotency_key)
        .fetch_one(&mut **transaction)
        .await?;
        if at_capacity {
            return Err(StoreError::TenantJobLimit);
        }

        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO jobs
             (id, tenant_id, job_type, state, customer_id, subject, actor,
              parent_request_id, parent_trace_id, parent_span_id, parent_trace_flags,
              input, idempotency_key, request_hash, admitted_scopes, provenance)
             VALUES ($1, $2, $3, $14, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $15, $16)
             ON CONFLICT (tenant_id, subject, idempotency_key)
                 WHERE idempotency_key IS NOT NULL
                 DO NOTHING
             RETURNING {COLUMNS}"
        )))
        .bind(id)
        .bind(&new.tenant_id)
        .bind(&new.job_type)
        .bind(&new.customer_id)
        .bind(&new.subject)
        .bind(actor)
        .bind(&new.parent_request_id)
        .bind(&new.parent_trace_id)
        .bind(&new.parent_span_id)
        .bind(new.parent_trace_flags.map(i16::from))
        .bind(Json(&new.input))
        .bind(idempotency_key)
        .bind(request_hash.clone())
        .bind(state.as_str())
        .bind(&new.admitted_scopes)
        .bind(new.provenance.as_ref().map(Json))
        .fetch_optional(&mut **transaction)
        .await?;

        if let Some(row) = row {
            return Ok(JobCreation {
                job: row_to_job(&row)?,
                created: true,
            });
        }

        let Some(idempotency_key) = idempotency_key else {
            return Err(StoreError::Store(sqlx::Error::Protocol(
                "insert returned no row without an idempotency key".to_owned(),
            )));
        };

        let existing = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS}, request_hash FROM jobs
             WHERE tenant_id = $1 AND subject = $2 AND idempotency_key = $3"
        )))
        .bind(&new.tenant_id)
        .bind(&new.subject)
        .bind(idempotency_key)
        .fetch_optional(&mut **transaction)
        .await?
        .ok_or_else(|| {
            StoreError::Store(sqlx::Error::Protocol(
                "idempotent insert conflicted but no row was found".to_owned(),
            ))
        })?;

        let stored_hash: Option<Vec<u8>> = existing.try_get("request_hash")?;
        let job = row_to_job(&existing)?;
        if stored_hash.as_deref() == request_hash.as_deref() && job.customer_id == new.customer_id {
            Ok(JobCreation {
                job,
                created: false,
            })
        } else {
            Err(StoreError::IdempotencyConflict)
        }
    }
}

#[async_trait]
impl JobStore for PgJobStore {
    async fn create_with_status(&self, new: NewJob) -> Result<JobCreation, StoreError> {
        let mut transaction = self.pool.begin().await?;
        let outcome = Self::create_in(
            &mut transaction,
            &new,
            JobState::Queued,
            self.tenant_job_limit,
        )
        .await?;
        transaction.commit().await?;

        Ok(outcome)
    }

    async fn get(&self, tenant_id: &str, id: Uuid) -> Result<Job, StoreError> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM jobs WHERE tenant_id = $1 AND id = $2"
        )))
        .bind(tenant_id)
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;

        row.as_ref()
            .map(row_to_job)
            .transpose()?
            .ok_or(StoreError::NotFound)
    }

    async fn cancel(&self, tenant_id: &str, id: Uuid) -> Result<Cancellation, StoreError> {
        // One statement: a claim that races with the cancel either wins the
        // state transition or is cancelled, never a spurious 409.
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE jobs
             SET state = 'cancelled', claimed_by = NULL, lease_expires_at = NULL,
                 updated_at = now()
             WHERE tenant_id = $1 AND id = $2 AND state IN ('queued', 'running', 'awaiting_approval')
             RETURNING {COLUMNS}"
        )))
        .bind(tenant_id)
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;

        if let Some(row) = row {
            return Ok(Cancellation {
                job: row_to_job(&row)?,
                transitioned: true,
            });
        }

        let job = self.get(tenant_id, id).await?;
        if job.state.is_terminal() {
            Ok(Cancellation {
                job,
                transitioned: false,
            })
        } else {
            Err(StoreError::Conflict {
                from: job.state,
                to: JobState::Cancelled,
            })
        }
    }

    async fn claim_next(
        &self,
        worker_id: &str,
        lease: Duration,
    ) -> Result<Option<Job>, StoreError> {
        let mut transaction = self
            .pool
            .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
            .await?;
        // Skip saturated tenants before walking the globally ordered queue.
        // The candidate is advisory. The final count must use a fresh snapshot
        // after acquiring its per-tenant lock because another claim may commit.
        let tenant: Option<String> = sqlx::query_scalar(
            "WITH saturated AS MATERIALIZED (
                 SELECT tenant_id FROM jobs WHERE state = 'running'
                 GROUP BY tenant_id HAVING count(*) >= $1
             )
             SELECT q.tenant_id FROM jobs q
             WHERE q.state = 'queued' AND (q.retry_at IS NULL OR q.retry_at <= now())
               AND NOT EXISTS (SELECT 1 FROM saturated s WHERE s.tenant_id = q.tenant_id)
             ORDER BY q.created_at, q.id LIMIT 1",
        )
        .bind(i64::from(self.tenant_running_limit))
        .fetch_optional(&mut *transaction)
        .await?;
        let Some(tenant) = tenant else {
            transaction.commit().await?;
            return Ok(None);
        };
        let acquired: bool =
            sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtextextended($1, 371846980))")
                .bind(&tenant)
                .fetch_one(&mut *transaction)
                .await?;
        if !acquired {
            transaction.commit().await?;
            return Ok(None);
        }
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE jobs
             SET state = 'running', claimed_by = $1,
                 attempts = attempts + 1,
                 lease_id = lease_id + 1,
                 lease_expires_at = now() + ($2::bigint * interval '1 millisecond'),
                 retry_at = NULL,
                 updated_at = now()
             WHERE id = (
                 SELECT id FROM jobs
                 WHERE tenant_id = $3 AND state = 'queued'
                   AND (retry_at IS NULL OR retry_at <= now())
                   AND NOT EXISTS (
                       SELECT 1 FROM jobs WHERE tenant_id = $3 AND state = 'running'
                       OFFSET $4 LIMIT 1
                   )
                 ORDER BY created_at, id
                 LIMIT 1
                 FOR UPDATE SKIP LOCKED
             )
             RETURNING {COLUMNS}"
        )))
        .bind(worker_id)
        .bind(i64::try_from(lease.as_millis()).unwrap_or(i64::MAX))
        .bind(tenant)
        .bind(i64::from(
            self.tenant_running_limit
                .saturating_sub(1),
        ))
        .fetch_optional(&mut *transaction)
        .await?;
        let job = row
            .as_ref()
            .map(row_to_job)
            .transpose()
            .map_err(StoreError::from)?;
        transaction.commit().await?;
        Ok(job)
    }

    async fn requeue_expired(&self) -> Result<u64, StoreError> {
        let result = sqlx::query(
            "UPDATE jobs
             SET state = 'queued', claimed_by = NULL, lease_expires_at = NULL,
                 updated_at = now()
             WHERE state = 'running'
               AND lease_expires_at IS NOT NULL
               AND lease_expires_at < now()",
        )
        .execute(&self.pool)
        .await?;

        Ok(result.rows_affected())
    }

    async fn transition(
        &self,
        tenant_id: &str,
        id: Uuid,
        next: Transition,
    ) -> Result<Job, StoreError> {
        self.transition_inner(tenant_id, id, next, None)
            .await
    }

    async fn renew_claimed(
        &self,
        tenant_id: &str,
        id: Uuid,
        lease: Duration,
        claim: &Claim,
    ) -> Result<(), StoreError> {
        let result = sqlx::query(
            "UPDATE jobs
             SET lease_expires_at = now() + ($3::bigint * interval '1 millisecond'),
                 updated_at = now()
             WHERE tenant_id = $1 AND id = $2 AND state = 'running'
               AND claimed_by = $4 AND lease_id = $5",
        )
        .bind(tenant_id)
        .bind(id)
        .bind(i64::try_from(lease.as_millis()).unwrap_or(i64::MAX))
        .bind(&claim.worker_id)
        .bind(claim.lease_id)
        .execute(&self.pool)
        .await?;

        if result.rows_affected() == 0 {
            return Err(StoreError::LeaseLost);
        }

        Ok(())
    }

    async fn retry_claimed(
        &self,
        tenant_id: &str,
        id: Uuid,
        delay: Duration,
        error: crate::domain::JobError,
        claim: &Claim,
    ) -> Result<Job, StoreError> {
        let seconds = i64::try_from(delay.as_secs().min(3600)).unwrap_or(3600);
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE jobs
             SET state = 'queued', claimed_by = NULL, lease_expires_at = NULL,
                 error_code = $3, error_message = $4,
                 retry_at = now() + ($5::bigint * interval '1 second'),
                 updated_at = now()
             WHERE tenant_id = $1 AND id = $2 AND state = 'running'
               AND claimed_by = $6 AND lease_id = $7
             RETURNING {COLUMNS}"
        )))
        .bind(tenant_id)
        .bind(id)
        .bind(&error.code)
        .bind(&error.message)
        .bind(seconds)
        .bind(&claim.worker_id)
        .bind(claim.lease_id)
        .fetch_optional(&self.pool)
        .await?;

        row.as_ref()
            .map(row_to_job)
            .transpose()?
            .ok_or(StoreError::LeaseLost)
    }

    async fn checkpoint_claimed(
        &self,
        tenant_id: &str,
        id: Uuid,
        progress: Progress,
        checkpoint: serde_json::Value,
        claim: &Claim,
    ) -> Result<Job, StoreError> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE jobs
             SET progress = $3, checkpoint = $4, updated_at = now()
             WHERE tenant_id = $1 AND id = $2 AND state = 'running'
               AND claimed_by = $5 AND lease_id = $6
             RETURNING {COLUMNS}"
        )))
        .bind(tenant_id)
        .bind(id)
        .bind(Json(progress))
        .bind(Json(checkpoint))
        .bind(&claim.worker_id)
        .bind(claim.lease_id)
        .fetch_optional(&self.pool)
        .await?;

        row.as_ref()
            .map(row_to_job)
            .transpose()?
            .ok_or(StoreError::LeaseLost)
    }

    async fn transition_claimed(
        &self,
        tenant_id: &str,
        id: Uuid,
        next: Transition,
        claim: &Claim,
    ) -> Result<Job, StoreError> {
        self.transition_inner(tenant_id, id, next, Some(claim))
            .await
    }

    async fn prune_terminal(
        &self,
        retention: Duration,
        approval_retention: Option<Duration>,
    ) -> Result<u64, StoreError> {
        // `updated_at` is written by the database; compare it to the database
        // clock so replica skew cannot prune early.
        let seconds = retention
            .as_secs()
            .min(100 * 365 * 86_400);
        let approval_seconds = approval_retention
            .map(|retention| {
                retention
                    .as_secs()
                    .min(100 * 365 * 86_400)
            })
            .map(|seconds| i64::try_from(seconds).unwrap_or(i64::MAX));
        let mut transaction = self.pool.begin().await?;
        let acquired: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(43521986311500)")
            .fetch_one(&mut *transaction)
            .await?;
        if !acquired {
            transaction.commit().await?;
            return Ok(0);
        }
        let result = sqlx::query(
            "WITH expired AS (
              SELECT id FROM jobs
              WHERE state IN ('succeeded', 'failed', 'cancelled', 'expired')
               AND updated_at < now() - ($1::bigint * interval '1 second')
               AND NOT EXISTS (
                   SELECT 1 FROM unresolved_approval_consumptions u WHERE u.job_id = jobs.id
               )
               AND NOT EXISTS (
                   SELECT 1 FROM approval_requests r
                   WHERE r.job_id = jobs.id
                     AND ($2::bigint IS NULL
                          OR GREATEST(
                              r.created_at,
                              COALESCE((SELECT max(decided_at) FROM approval_decisions
                                        WHERE approval_id = r.id), r.created_at),
                              COALESCE((SELECT max(decided_at) FROM approval_item_decisions
                                        WHERE approval_id = r.id), r.created_at),
                              COALESCE((SELECT max(happened_at) FROM approval_events
                                        WHERE approval_id = r.id), r.created_at),
                              COALESCE((SELECT max(consumed_at) FROM approval_consumptions
                                        WHERE approval_id = r.id), r.created_at)
                          ) > now() - ($2::bigint * interval '1 second'))
               )
              ORDER BY updated_at, id LIMIT $3 FOR UPDATE SKIP LOCKED
             )
             DELETE FROM jobs USING expired WHERE jobs.id = expired.id",
        )
        .bind(i64::try_from(seconds).unwrap_or(i64::MAX))
        .bind(approval_seconds)
        .bind(super::RETENTION_BATCH as i64)
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok(result.rows_affected())
    }

    async fn queue_ages(&self) -> Result<QueueAges, StoreError> {
        let ages = sqlx::query_as(
            "WITH saturated AS (
                SELECT tenant_id FROM jobs WHERE state = 'running'
                GROUP BY tenant_id HAVING count(*) >= $1
             )
             SELECT COALESCE(EXTRACT(EPOCH FROM now() - min(q.created_at)), 0)::float8 AS queued_seconds,
                    COALESCE(EXTRACT(EPOCH FROM now() - min(greatest(q.created_at, q.retry_at))
                        FILTER (WHERE s.tenant_id IS NULL AND (q.retry_at IS NULL OR q.retry_at <= now()))), 0)::float8 AS runnable_seconds
             FROM jobs q LEFT JOIN saturated s USING (tenant_id) WHERE q.state = 'queued'",
        )
        .bind(i64::from(self.tenant_running_limit))
        .fetch_one(&self.pool)
        .await?;
        Ok(ages)
    }

    async fn ping(&self) -> Result<(), StoreError> {
        sqlx::query_scalar::<_, i32>("SELECT 1")
            .fetch_one(&self.pool)
            .await?;

        Ok(())
    }
}

impl PgJobStore {
    async fn transition_inner(
        &self,
        tenant_id: &str,
        id: Uuid,
        next: Transition,
        claim: Option<&Claim>,
    ) -> Result<Job, StoreError> {
        let current = self.get(tenant_id, id).await?;
        let Transition {
            state,
            outcome,
            error,
            progress,
        } = next;

        if !current.state.can_transition(state) {
            return Err(StoreError::Conflict {
                from: current.state,
                to: state,
            });
        }

        let error_code = error
            .as_ref()
            .map(|error| error.code.as_str());
        let error_message = error
            .as_ref()
            .map(|error| error.message.as_str());
        let progress = progress.map(Json);
        let worker_id = claim.map(|claim| claim.worker_id.as_str());
        let lease_id = claim
            .map(|claim| claim.lease_id)
            .unwrap_or(0);

        // `state = $8` is the transition CAS; `$9`/`$10` fence the writer to
        // the claim it still owns. A stale worker gets `LeaseLost`, not a
        // conflict it might retry.
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE jobs
             SET state = $3,
                 outcome = COALESCE($4, outcome),
                 error_code = $5,
                 error_message = $6,
                 progress = COALESCE($7, progress),
                 claimed_by = CASE
                     WHEN $3 IN ('succeeded', 'failed', 'cancelled', 'expired',
                                 'queued', 'awaiting_approval')
                     THEN NULL ELSE claimed_by
                 END,
                 lease_expires_at = CASE
                     WHEN $3 IN ('succeeded', 'failed', 'cancelled', 'expired',
                                 'queued', 'awaiting_approval')
                     THEN NULL ELSE lease_expires_at
                 END,
                 updated_at = now()
             WHERE tenant_id = $1 AND id = $2 AND state = $8
               AND ($9::text IS NULL OR (claimed_by = $9 AND lease_id = $10))
             RETURNING {COLUMNS}"
        )))
        .bind(tenant_id)
        .bind(id)
        .bind(state.as_str())
        .bind(outcome.as_deref())
        .bind(error_code)
        .bind(error_message)
        .bind(progress)
        .bind(current.state.as_str())
        .bind(worker_id)
        .bind(lease_id)
        .fetch_optional(&self.pool)
        .await?;

        match row {
            Some(row) => Ok(row_to_job(&row)?),
            None if claim.is_some() => Err(StoreError::LeaseLost),
            None => {
                // Distinguish a lost race from a vanished job. Re-reading is
                // cheaper than guessing, and the caller sees a conflict.
                let latest = self.get(tenant_id, id).await?;
                Err(StoreError::Conflict {
                    from: latest.state,
                    to: state,
                })
            }
        }
    }
}

pub(crate) fn row_to_job(row: &PgRow) -> Result<Job, sqlx::Error> {
    let state: String = row.try_get("state")?;
    let state = JobState::parse(&state)
        .ok_or_else(|| sqlx::Error::Protocol(format!("unknown job state `{state}`")))?;

    let actor = row
        .try_get::<Option<Json<serde_json::Value>>, _>("actor")?
        .map(|Json(value)| serde_json::from_value::<Actor>(value))
        .transpose()
        .map_err(|error| sqlx::Error::Protocol(error.to_string()))?;

    let input = row
        .try_get::<Json<serde_json::Value>, _>("input")?
        .0;
    let progress = row
        .try_get::<Json<serde_json::Value>, _>("progress")?
        .0;
    let progress = serde_json::from_value::<Progress>(progress)
        .map_err(|error| sqlx::Error::Protocol(format!("invalid job progress: {error}")))?;

    let error_code: Option<String> = row.try_get("error_code")?;
    let error_message: Option<String> = row.try_get("error_message")?;

    Ok(Job {
        id: row.try_get("id")?,
        job_type: row.try_get("job_type")?,
        state,
        tenant_id: row.try_get("tenant_id")?,
        customer_id: row.try_get("customer_id")?,
        subject: row.try_get("subject")?,
        admitted_scopes: row.try_get("admitted_scopes")?,
        provenance: row
            .try_get::<Option<Json<_>>, _>("provenance")?
            .map(|Json(value)| value),
        actor,
        parent_request_id: row.try_get("parent_request_id")?,
        parent_trace_id: row.try_get("parent_trace_id")?,
        parent_span_id: row.try_get("parent_span_id")?,
        parent_trace_flags: row
            .try_get::<Option<i16>, _>("parent_trace_flags")?
            .and_then(|flags| u8::try_from(flags).ok()),
        created_at: row.try_get::<OffsetDateTime, _>("created_at")?,
        updated_at: row.try_get::<OffsetDateTime, _>("updated_at")?,
        progress,
        outcome: row.try_get("outcome")?,
        error: match (error_code, error_message) {
            (Some(code), Some(message)) => Some(JobError { code, message }),
            _ => None,
        },
        input,
        attempts: u32::try_from(row.try_get::<i32, _>("attempts")?).unwrap_or(0),
        lease_id: row.try_get::<i64, _>("lease_id")?,
        checkpoint: row
            .try_get::<Option<Json<serde_json::Value>>, _>("checkpoint")?
            .map(|Json(value)| value),
    })
}

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;

    use tokio::sync::Mutex;

    use super::*;
    use crate::domain::{
        ActionIntent, ApprovalError, ApprovalMode, Decision, Idempotency, RiskClass,
    };
    use crate::store::approval::{
        AdmissionStore, ApprovalSpec, ApprovalStore, ApprovalStoreError, NewApproval,
        PgApprovalStore,
    };

    /// `claim_next` is intentionally global, so DB tests that claim must
    /// serialise; otherwise one test steals the other's queued job.
    fn claim_lock() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    async fn claim_guard() -> tokio::sync::MutexGuard<'static, ()> {
        claim_lock().lock().await
    }

    async fn pool() -> Option<PgPool> {
        let url = std::env::var("RUNTIME_DATABASE_URL").ok()?;
        let pool = PgPool::connect(&url)
            .await
            .expect("connect RUNTIME_DATABASE_URL");
        PgJobStore::migrate(&pool)
            .await
            .expect("runtime migrations");
        // `claim_next` is global; a leftover queued row from a failed local
        // run would make these tests non-hermetic.
        sqlx::query("DELETE FROM jobs")
            .execute(&pool)
            .await
            .expect("clean the jobs table");
        Some(pool)
    }

    fn new_job(tenant: &str) -> NewJob {
        NewJob {
            job_type: "report.generate".to_owned(),
            input: serde_json::json!({"period": "2026-Q4"}),
            tenant_id: tenant.to_owned(),
            customer_id: Some("customer-1".to_owned()),
            subject: Some("user-1".to_owned()),
            actor: Some(Actor {
                sub: "runtime".to_owned(),
                iss: None,
            }),
            parent_request_id: Some("req-1".to_owned()),
            parent_trace_id: None,
            parent_span_id: None,
            parent_trace_flags: None,
            admitted_scopes: Vec::new(),
            provenance: None,
            idempotency: None,
        }
    }

    fn approval_spec() -> ApprovalSpec {
        ApprovalSpec {
            mode: ApprovalMode::Single,
            risk_classes: vec![RiskClass::ArtifactWrite],
            scopes: Vec::new(),
            requested_by: Actor {
                sub: "user-1".to_owned(),
                iss: None,
            },
            policy_version: "test".to_owned(),
            step_id: "job".to_owned(),
            expires_at: OffsetDateTime::now_utc() + time::Duration::hours(1),
        }
    }

    #[tokio::test]
    async fn provenance_queries_read_the_admitted_revision_from_postgres() {
        let _guard = claim_guard().await;
        let Some(pool) = pool().await else {
            return;
        };
        let store = PgJobStore::new(pool.clone());
        for revision in ["revision-1", "revision-2"] {
            let mut new = new_job("provenance");
            new.provenance = Some(crate::domain::job::Provenance {
                model_id: "executor".to_owned(),
                prompt_revision: revision.to_owned(),
                policy_version: "policy-1".to_owned(),
            });
            store.create(new).await.unwrap();
        }
        let revisions: Vec<String> = sqlx::query_scalar(
            "SELECT provenance->>'prompt_revision' FROM jobs
             WHERE tenant_id = 'provenance' ORDER BY provenance->>'prompt_revision'",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(revisions, ["revision-1", "revision-2"]);
    }

    #[tokio::test]
    async fn a_busy_tenant_cannot_claim_every_worker() {
        let _guard = claim_guard().await;
        let Some(pool) = pool().await else {
            return;
        };
        let store = PgJobStore::new(pool.clone());
        for _ in 0..12 {
            store
                .create(new_job("busy"))
                .await
                .unwrap();
        }
        let quiet = store
            .create(new_job("quiet"))
            .await
            .unwrap();
        let workers = (0..12).map(|i| {
            let replica = PgJobStore::new(pool.clone());
            tokio::spawn(async move {
                replica
                    .claim_next(&format!("worker-{i}"), Duration::from_secs(60))
                    .await
                    .unwrap()
            })
        });
        for worker in workers.collect::<Vec<_>>() {
            worker.await.unwrap();
        }
        // A claim that races the final busy slot can retry on the next poll.
        for _ in 0..5 {
            store
                .claim_next("poll", Duration::from_secs(60))
                .await
                .unwrap();
        }
        let busy: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM jobs WHERE tenant_id = 'busy' AND state = 'running'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(busy, 4);
        assert_eq!(
            store
                .get("quiet", quiet.id)
                .await
                .unwrap()
                .state,
            JobState::Running
        );
        let ages = store.queue_ages().await.unwrap();
        assert!(ages.queued_seconds > 0.0);
        assert_eq!(
            ages.runnable_seconds, 0.0,
            "the only backlog belongs to a saturated tenant"
        );
    }

    #[tokio::test]
    async fn retention_releases_the_lock_between_bounded_batches() {
        let _guard = claim_guard().await;
        let Some(pool) = pool().await else {
            return;
        };
        PgJobStore::verify_schema(&pool)
            .await
            .unwrap();
        let store = PgJobStore::new(pool.clone());
        sqlx::query(
            "INSERT INTO jobs (id, tenant_id, job_type, state, input, updated_at)
             SELECT gen_random_uuid(), 'prune', 'read', 'cancelled', '{}'::jsonb, now() - interval '2 days'
             FROM generate_series(1, $1)",
        )
        .bind((super::super::RETENTION_BATCH + 1) as i32)
        .execute(&pool).await.unwrap();
        let mut lock = pool.begin().await.unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock(43521986311500)")
            .execute(&mut *lock)
            .await
            .unwrap();
        let day = Duration::from_secs(86_400);
        assert_eq!(
            store
                .prune_terminal(day, None)
                .await
                .unwrap(),
            0
        );
        lock.commit().await.unwrap();
        assert_eq!(
            store
                .prune_terminal(day, None)
                .await
                .unwrap(),
            super::super::RETENTION_BATCH
        );
        assert_eq!(
            store
                .prune_terminal(day, None)
                .await
                .unwrap(),
            1
        );
    }

    #[tokio::test]
    async fn tenant_capacity_is_shared_by_concurrent_admission_paths() {
        let _guard = claim_guard().await;
        let Some(pool) = pool().await else {
            return;
        };
        let jobs = PgJobStore::with_tenant_job_limit(pool.clone(), 1);
        let approvals = PgApprovalStore::with_tenant_job_limit(pool, 1);
        let mut first = new_job("capacity");
        first.idempotency = Some(Idempotency {
            key: "first".to_owned(),
            request_hash: [1; 32],
        });
        let (ordinary, gated) = tokio::join!(
            jobs.create(first.clone()),
            approvals.create_with_approval(new_job("capacity"), approval_spec()),
        );
        let admitted = match (ordinary, gated) {
            (Ok(job), Err(crate::store::AdmissionError::Job(StoreError::TenantJobLimit))) => {
                assert_eq!(
                    jobs.create(first.clone())
                        .await
                        .expect("replay at capacity")
                        .id,
                    job.id
                );
                job
            }
            (Err(StoreError::TenantJobLimit), Ok((job, _))) => job,
            _ => panic!("exactly one admission must win"),
        };
        assert!(matches!(
            jobs.create(new_job("capacity")).await,
            Err(StoreError::TenantJobLimit)
        ));
        jobs.create(new_job("independent"))
            .await
            .expect("independent tenant");
        jobs.cancel("capacity", admitted.id)
            .await
            .expect("release capacity");
        jobs.create(new_job("capacity"))
            .await
            .expect("released slot");
    }

    #[tokio::test]
    async fn approval_feed_resumes_after_the_request_and_waits_for_older_transactions() {
        use crate::store::approval_feed::{ApprovalFeed, PgApprovalFeed};

        let _guard = claim_guard().await;
        let Some(pool) = pool().await else {
            return;
        };
        let approvals = PgApprovalStore::new(pool.clone());
        let feed = PgApprovalFeed::new(pool.clone());
        let (job, approval) = approvals
            .create_with_approval(new_job("feed"), approval_spec())
            .await
            .expect("admit");
        let page = feed
            .after("feed", (0, 0), 1)
            .await
            .expect("request page");
        let requested = &page[0];
        assert_eq!(requested.kind, "requested");
        assert_eq!(requested.job_id, job.id);
        assert!(
            requested
                .detail
                .get("arguments")
                .is_none()
        );
        let (xid, id) = requested
            .cursor
            .split_once(':')
            .expect("cursor");
        let cursor = (xid.parse().expect("xid"), id.parse().expect("id"));

        let mut slow = pool
            .begin()
            .await
            .expect("older transaction");
        sqlx::query("SELECT pg_current_xact_id()")
            .execute(&mut *slow)
            .await
            .expect("reserve xid");
        approvals
            .decide_and_resume(
                "feed",
                approval.request.id,
                OffsetDateTime::now_utc(),
                Actor {
                    sub: "approver".to_owned(),
                    iss: None,
                },
                Decision::Allow,
                None,
            )
            .await
            .expect("later decision");
        assert!(
            feed.after("feed", cursor, 1)
                .await
                .expect("safe page")
                .is_empty()
        );
        slow.commit()
            .await
            .expect("release watermark");
        let page = feed
            .after("feed", cursor, 1)
            .await
            .expect("decision page");
        assert_eq!(page[0].kind, "decided");
        assert_eq!(page[0].detail["decision"], "allow");
        assert!(
            feed.after("other", (0, 0), 1)
                .await
                .expect("isolated page")
                .is_empty()
        );
    }

    #[tokio::test]
    async fn an_approval_round_trips_and_is_consumed_once_per_attempt() {
        let _guard = claim_guard().await;
        let Some(pool) = pool().await else {
            eprintln!("skipping: RUNTIME_DATABASE_URL is not set");
            return;
        };

        let jobs = PgJobStore::new(pool.clone());
        let approvals = PgApprovalStore::new(pool.clone());
        let tenant = format!("runtime-approval-{}", Uuid::new_v4());
        let job = jobs
            .create(new_job(&tenant))
            .await
            .expect("create job");
        let now = OffsetDateTime::now_utc();
        let action = ActionIntent::new(
            job.id,
            "reconcile",
            0,
            "invoice.update",
            serde_json::json!({"invoice": 1}),
            Some("invoice:1".to_owned()),
            vec![RiskClass::ArtifactWrite],
            "policy-1",
            now,
        )
        .expect("action");

        let created = approvals
            .create(NewApproval {
                job_id: job.id,
                tenant_id: tenant.clone(),
                customer_id: None,
                mode: ApprovalMode::Single,
                actions: vec![action.clone()],
                requested_by: Actor {
                    sub: "user-1".to_owned(),
                    iss: None,
                },
                created_at: now,
                expires_at: now + time::Duration::hours(1),
            })
            .await
            .expect("create approval");

        assert_eq!(created.items.len(), 1);
        assert!(
            created.request.verify_manifest(
                &created
                    .items
                    .iter()
                    .map(|item| item.action.clone())
                    .collect::<Vec<_>>()
            )
        );
        let update = sqlx::query("UPDATE approval_requests SET tenant_id = 'other' WHERE id = $1")
            .bind(created.request.id)
            .execute(&pool)
            .await;
        assert!(update.is_err(), "approval rows are append-only");

        let pending = approvals
            .pending(&tenant, OffsetDateTime::now_utc(), 10)
            .await
            .expect("pending");
        assert_eq!(pending.len(), 0, "a queued job is not awaiting approval");
        assert_eq!(
            approvals
                .for_job(&tenant, job.id)
                .await
                .expect("for job")
                .len(),
            1
        );

        let retry = approvals
            .create(NewApproval {
                job_id: job.id,
                tenant_id: tenant.clone(),
                customer_id: None,
                mode: ApprovalMode::Single,
                actions: vec![action.clone()],
                requested_by: Actor {
                    sub: "user-1".to_owned(),
                    iss: None,
                },
                created_at: now,
                expires_at: now + time::Duration::hours(1),
            })
            .await
            .expect("identical retry");
        assert_eq!(retry.request.id, created.request.id);

        let changed = ActionIntent::new(
            job.id,
            "reconcile",
            0,
            "invoice.update",
            serde_json::json!({"invoice": 1, "amount": 99}),
            Some("invoice:1".to_owned()),
            vec![RiskClass::ArtifactWrite],
            "policy-1",
            now,
        )
        .expect("changed action");
        let changed_request = approvals
            .create(NewApproval {
                job_id: job.id,
                tenant_id: tenant.clone(),
                customer_id: None,
                mode: ApprovalMode::Single,
                actions: vec![changed.clone()],
                requested_by: Actor {
                    sub: "user-1".to_owned(),
                    iss: None,
                },
                created_at: now,
                expires_at: now + time::Duration::hours(1),
            })
            .await
            .expect("changed payload");
        assert_ne!(changed_request.request.id, created.request.id);
        assert_ne!(changed_request.items[0].action.id, action.id);

        assert!(matches!(
            approvals
                .create(NewApproval {
                    job_id: job.id,
                    tenant_id: "another-tenant".to_owned(),
                    customer_id: None,
                    mode: ApprovalMode::Single,
                    actions: vec![
                        ActionIntent::new(
                            job.id,
                            "reconcile",
                            1,
                            "invoice.update",
                            serde_json::json!({"invoice": 2}),
                            None,
                            vec![RiskClass::ArtifactWrite],
                            "policy-1",
                            now,
                        )
                        .expect("action")
                    ],
                    requested_by: Actor {
                        sub: "user-1".to_owned(),
                        iss: None,
                    },
                    created_at: now,
                    expires_at: now + time::Duration::hours(1),
                })
                .await,
            Err(ApprovalStoreError::Approval(
                crate::domain::ApprovalError::NotFound
            ))
        ));

        let decided = approvals
            .decide(
                &tenant,
                created.request.id,
                OffsetDateTime::now_utc(),
                Actor {
                    sub: "approver-1".to_owned(),
                    iss: None,
                },
                Decision::Allow,
                Some("ok".to_owned()),
            )
            .await
            .expect("decide");
        assert_eq!(
            decided
                .decision
                .as_ref()
                .map(|decision| decision.decision),
            Some(Decision::Allow)
        );

        let claimed = jobs
            .claim_next("test-worker", std::time::Duration::from_secs(30))
            .await
            .expect("claim")
            .expect("approved job");
        let claim = Claim {
            worker_id: "test-worker".to_owned(),
            lease_id: claimed.lease_id,
        };

        assert!(matches!(
            approvals
                .decide(
                    &tenant,
                    created.request.id,
                    OffsetDateTime::now_utc(),
                    Actor {
                        sub: "approver-1".to_owned(),
                        iss: None,
                    },
                    Decision::Deny,
                    None,
                )
                .await,
            Err(ApprovalStoreError::Approval(
                crate::domain::ApprovalError::AlreadyDecided
            ))
        ));
        assert!(matches!(
            approvals
                .consume(
                    &tenant,
                    created.request.id,
                    OffsetDateTime::now_utc(),
                    &changed,
                    1,
                    &claim,
                )
                .await,
            Err(ApprovalStoreError::Approval(
                crate::domain::ApprovalError::NotApproved
            ))
        ));

        let action = created.items[0].action.clone();
        approvals
            .consume(
                &tenant,
                created.request.id,
                OffsetDateTime::now_utc(),
                &action,
                1,
                &claim,
            )
            .await
            .expect("consume attempt 1");
        assert!(matches!(
            approvals
                .consume(
                    &tenant,
                    created.request.id,
                    OffsetDateTime::now_utc(),
                    &action,
                    1,
                    &claim
                )
                .await,
            Err(ApprovalStoreError::Approval(
                crate::domain::ApprovalError::AlreadyConsumed
            ))
        ));
        approvals
            .consume(
                &tenant,
                created.request.id,
                OffsetDateTime::now_utc(),
                &action,
                2,
                &claim,
            )
            .await
            .expect("consume attempt 2");
    }

    #[tokio::test]
    async fn admission_and_approval_are_one_transaction() {
        let _guard = claim_guard().await;
        let Some(pool) = pool().await else {
            eprintln!("skipping: RUNTIME_DATABASE_URL is not set");
            return;
        };

        let jobs = PgJobStore::new(pool.clone());
        let approvals = PgApprovalStore::new(pool.clone());
        let tenant = format!("runtime-admission-{}", Uuid::new_v4());
        let now = OffsetDateTime::now_utc();
        let spec = ApprovalSpec {
            mode: ApprovalMode::Single,
            risk_classes: vec![RiskClass::ArtifactWrite],
            scopes: Vec::new(),
            requested_by: Actor {
                sub: "user-1".to_owned(),
                iss: None,
            },
            policy_version: "test".to_owned(),
            step_id: "job".to_owned(),
            expires_at: now + time::Duration::hours(1),
        };

        let (job, _) = approvals
            .create_with_approval(new_job(&tenant), spec.clone())
            .await
            .expect("create with approval");
        assert_eq!(job.state, JobState::AwaitingApproval);
        assert_eq!(
            approvals
                .pending(&tenant, OffsetDateTime::now_utc(), 10)
                .await
                .expect("pending")
                .len(),
            1
        );
        assert!(
            jobs.claim_next("worker", std::time::Duration::from_secs(30))
                .await
                .expect("claim")
                .is_none(),
            "an awaiting job must not be claimable"
        );
        let records = approvals
            .for_job(&tenant, job.id)
            .await
            .expect("records");
        assert_eq!(records.len(), 1);
        let approval_id = records[0].request.id;

        assert!(matches!(
            approvals
                .decide_and_resume(
                    &tenant,
                    approval_id,
                    OffsetDateTime::now_utc(),
                    Actor {
                        sub: "user-1".to_owned(),
                        iss: None,
                    },
                    Decision::Allow,
                    None,
                )
                .await,
            Err(crate::store::AdmissionError::SelfApproval)
        ));

        let (decided, resumed) = approvals
            .decide_and_resume(
                &tenant,
                approval_id,
                OffsetDateTime::now_utc(),
                Actor {
                    sub: "approver-1".to_owned(),
                    iss: Some("https://issuer.test".to_owned()),
                },
                Decision::Allow,
                Some("ok".to_owned()),
            )
            .await
            .expect("allow");
        assert_eq!(
            decided
                .decision
                .as_ref()
                .map(|decision| decision.decision),
            Some(Decision::Allow)
        );
        assert_eq!(resumed.state, JobState::Queued);
        assert!(
            jobs.claim_next("worker", std::time::Duration::from_secs(30))
                .await
                .expect("claim")
                .is_some(),
            "an approved job is claimable"
        );

        let (denied_job, _) = approvals
            .create_with_approval(new_job(&tenant), spec)
            .await
            .expect("second job");
        let denied_approval = approvals
            .for_job(&tenant, denied_job.id)
            .await
            .expect("records")[0]
            .request
            .id;
        let (_, denied) = approvals
            .decide_and_resume(
                &tenant,
                denied_approval,
                OffsetDateTime::now_utc(),
                Actor {
                    sub: "approver-1".to_owned(),
                    iss: None,
                },
                Decision::Deny,
                None,
            )
            .await
            .expect("deny");
        assert_eq!(denied.state, JobState::Failed);
        assert_eq!(
            denied
                .error
                .as_ref()
                .map(|error| error.code.as_str()),
            Some("approval_denied")
        );
    }

    /// The runtime owns a separate database. This test skips unless
    /// `RUNTIME_DATABASE_URL` is set, so `just check` never touches the
    /// gateway's database with runtime migrations.
    #[tokio::test]
    async fn revocation_and_expiry_fail_the_job_atomically() {
        let _guard = claim_guard().await;
        let Some(pool) = pool().await else {
            eprintln!("skipping: RUNTIME_DATABASE_URL is not set");
            return;
        };

        let approvals = PgApprovalStore::new(pool.clone());
        let tenant = format!("runtime-lifecycle-{}", Uuid::new_v4());
        let now = OffsetDateTime::now_utc();
        let spec = |expires_at| ApprovalSpec {
            mode: ApprovalMode::Single,
            risk_classes: vec![RiskClass::ArtifactWrite],
            scopes: Vec::new(),
            requested_by: Actor {
                sub: "user-1".to_owned(),
                iss: None,
            },
            policy_version: "test".to_owned(),
            step_id: "job".to_owned(),
            expires_at,
        };

        let (revoked_job, revoked_record) = approvals
            .create_with_approval(new_job(&tenant), spec(now + time::Duration::hours(1)))
            .await
            .expect("create");
        let (record, job) = approvals
            .revoke_and_fail(
                &tenant,
                revoked_record.request.id,
                now,
                Actor {
                    sub: "approver-1".to_owned(),
                    iss: None,
                },
                Some("changed plan".to_owned()),
            )
            .await
            .expect("revoke");
        assert_eq!(job.id, revoked_job.id);
        assert_eq!(job.state, JobState::Failed);
        assert_eq!(
            job.error
                .as_ref()
                .map(|error| error.code.as_str()),
            Some("approval_revoked")
        );
        assert_eq!(record.events.len(), 1);
        assert_eq!(
            record.events[0].kind,
            crate::domain::ApprovalEventKind::Revoked
        );

        let (expired_job, _) = approvals
            .create_with_approval(new_job(&tenant), spec(now + time::Duration::seconds(1)))
            .await
            .expect("create expiring");
        let expired = approvals
            .expire_overdue(now + time::Duration::seconds(2), 10)
            .await
            .expect("expire");
        let (expired_record, expired_job) = expired
            .into_iter()
            .find(|(record, _)| record.request.job_id == expired_job.id)
            .expect("expired job");
        assert_eq!(expired_job.state, JobState::Failed);
        assert_eq!(
            expired_job
                .error
                .as_ref()
                .map(|error| error.code.as_str()),
            Some("approval_expired")
        );
        assert_eq!(
            expired_record.events[0].kind,
            crate::domain::ApprovalEventKind::Expired
        );
        assert!(matches!(
            approvals
                .for_job(&tenant, expired_job.id)
                .await
                .expect("records")[0]
                .events[0]
                .kind,
            crate::domain::ApprovalEventKind::Expired
        ));
    }

    #[tokio::test]
    async fn a_lease_renewal_is_fenced_to_the_current_claim() {
        let _guard = claim_guard().await;
        let Some(pool) = pool().await else {
            eprintln!("skipping: RUNTIME_DATABASE_URL is not set");
            return;
        };

        let store = PgJobStore::new(pool.clone());
        let tenant = format!("runtime-renew-{}", Uuid::new_v4());
        let job = store
            .create(new_job(&tenant))
            .await
            .expect("create");
        let claimed = store
            .claim_next("worker", std::time::Duration::from_secs(30))
            .await
            .expect("claim")
            .expect("job");
        let claim = Claim {
            worker_id: "worker".to_owned(),
            lease_id: claimed.lease_id,
        };
        let before = OffsetDateTime::now_utc();
        store
            .renew_claimed(&tenant, job.id, std::time::Duration::from_secs(120), &claim)
            .await
            .expect("renew");
        let lease: OffsetDateTime =
            sqlx::query_scalar("SELECT lease_expires_at FROM jobs WHERE id = $1")
                .bind(job.id)
                .fetch_one(&pool)
                .await
                .expect("lease");
        assert!(
            lease >= before + time::Duration::seconds(119)
                && lease <= before + time::Duration::seconds(121)
        );

        let stale = Claim {
            worker_id: "worker".to_owned(),
            lease_id: claim.lease_id - 1,
        };
        assert!(matches!(
            store
                .renew_claimed(&tenant, job.id, std::time::Duration::from_secs(120), &stale)
                .await,
            Err(StoreError::LeaseLost)
        ));
    }

    #[tokio::test]
    async fn a_checkpoint_is_fenced_to_the_current_claim() {
        let _guard = claim_guard().await;
        let Some(pool) = pool().await else {
            eprintln!("skipping: RUNTIME_DATABASE_URL is not set");
            return;
        };

        let store = PgJobStore::new(pool.clone());
        let tenant = format!("runtime-checkpoint-{}", Uuid::new_v4());
        let job = store
            .create(new_job(&tenant))
            .await
            .expect("create");
        let claimed = store
            .claim_next("worker", std::time::Duration::from_secs(30))
            .await
            .expect("claim")
            .expect("job");
        let claim = Claim {
            worker_id: "worker".to_owned(),
            lease_id: claimed.lease_id,
        };
        let updated = store
            .checkpoint_claimed(
                &tenant,
                job.id,
                Progress {
                    steps_completed: 1,
                    steps_total: Some(2),
                    current_step: Some("fetch".to_owned()),
                },
                serde_json::json!({"page": 2}),
                &claim,
            )
            .await
            .expect("checkpoint");
        assert_eq!(updated.progress.steps_completed, 1);
        assert_eq!(updated.checkpoint, Some(serde_json::json!({"page": 2})));

        let stale = Claim {
            worker_id: "worker".to_owned(),
            lease_id: claim.lease_id - 1,
        };
        assert!(matches!(
            store
                .checkpoint_claimed(
                    &tenant,
                    job.id,
                    Progress::default(),
                    serde_json::json!({"stale": true}),
                    &stale,
                )
                .await,
            Err(StoreError::LeaseLost)
        ));
    }

    #[tokio::test]
    async fn parking_a_running_job_creates_an_approval_and_releases_the_claim() {
        let _guard = claim_guard().await;
        let Some(pool) = pool().await else {
            eprintln!("skipping: RUNTIME_DATABASE_URL is not set");
            return;
        };

        let jobs = PgJobStore::new(pool.clone());
        let approvals = PgApprovalStore::new(pool.clone());
        let tenant = format!("runtime-park-{}", Uuid::new_v4());
        let job = jobs
            .create(new_job(&tenant))
            .await
            .expect("create");
        let claimed = jobs
            .claim_next("worker", std::time::Duration::from_secs(30))
            .await
            .expect("claim")
            .expect("job");
        let claim = Claim {
            worker_id: "worker".to_owned(),
            lease_id: claimed.lease_id,
        };
        let now = OffsetDateTime::now_utc();
        let action = ActionIntent::new(
            job.id,
            "reconcile",
            0,
            "invoice.update",
            serde_json::json!({"invoice": 1}),
            None,
            vec![RiskClass::ArtifactWrite],
            "policy-1",
            now,
        )
        .expect("action");
        let (parked, record) = approvals
            .park_for_approval(
                &claimed,
                &claim,
                vec![action.clone()],
                crate::store::ParkSpec {
                    requested_by: Actor {
                        sub: "user-1".to_owned(),
                        iss: None,
                    },
                    expires_at: now + time::Duration::hours(1),
                },
            )
            .await
            .expect("park");
        assert_eq!(parked.state, JobState::AwaitingApproval);
        assert_eq!(record.items.len(), 1);
        assert_eq!(record.items[0].action.id, action.id);
        assert!(
            jobs.claim_next("worker-2", std::time::Duration::from_secs(30))
                .await
                .expect("claim")
                .is_none(),
            "a parked job must not be claimable"
        );

        let (_, resumed) = approvals
            .decide_and_resume(
                &tenant,
                record.request.id,
                now,
                Actor {
                    sub: "approver-1".to_owned(),
                    iss: None,
                },
                Decision::Allow,
                None,
            )
            .await
            .expect("resume");
        assert_eq!(resumed.state, JobState::Queued);
    }

    #[tokio::test]
    async fn cancellation_wins_the_job_state_but_revocation_is_still_recorded() {
        let _guard = claim_guard().await;
        let Some(pool) = pool().await else {
            eprintln!("skipping: RUNTIME_DATABASE_URL is not set");
            return;
        };

        let jobs = PgJobStore::new(pool.clone());
        let approvals = PgApprovalStore::new(pool.clone());
        let tenant = format!("runtime-cancel-revoke-{}", Uuid::new_v4());
        let now = OffsetDateTime::now_utc();
        let (job, record) = approvals
            .create_with_approval(
                new_job(&tenant),
                ApprovalSpec {
                    mode: ApprovalMode::Single,
                    risk_classes: vec![RiskClass::ArtifactWrite],
                    scopes: Vec::new(),
                    requested_by: Actor {
                        sub: "user-1".to_owned(),
                        iss: None,
                    },
                    policy_version: "test".to_owned(),
                    step_id: "job".to_owned(),
                    expires_at: now + time::Duration::hours(1),
                },
            )
            .await
            .expect("create");
        jobs.cancel(&tenant, job.id)
            .await
            .expect("cancel");
        let (record, after) = approvals
            .revoke_and_fail(
                &tenant,
                record.request.id,
                now,
                Actor {
                    sub: "approver-1".to_owned(),
                    iss: None,
                },
                Some("operator cancelled".to_owned()),
            )
            .await
            .expect("revoke");
        assert_eq!(after.state, JobState::Cancelled);
        assert_eq!(
            record.events[0].kind,
            crate::domain::ApprovalEventKind::Revoked
        );
    }

    #[tokio::test]
    async fn a_manifest_item_denial_is_stored_and_blocks_consumption() {
        let _guard = claim_guard().await;
        let Some(pool) = pool().await else {
            eprintln!("skipping: RUNTIME_DATABASE_URL is not set");
            return;
        };

        let jobs = PgJobStore::new(pool.clone());
        let approvals = PgApprovalStore::new(pool.clone());
        let tenant = format!("runtime-items-{}", Uuid::new_v4());
        let job = jobs
            .create(new_job(&tenant))
            .await
            .expect("create");
        let now = OffsetDateTime::now_utc();
        let actions = vec![
            ActionIntent::new(
                job.id,
                "reconcile",
                0,
                "invoice.update",
                serde_json::json!({"invoice": 1}),
                None,
                vec![RiskClass::ArtifactWrite],
                "policy-1",
                now,
            )
            .expect("first"),
            ActionIntent::new(
                job.id,
                "reconcile",
                1,
                "invoice.update",
                serde_json::json!({"invoice": 2}),
                None,
                vec![RiskClass::ArtifactWrite],
                "policy-1",
                now,
            )
            .expect("second"),
        ];
        approvals
            .create(NewApproval {
                job_id: job.id,
                tenant_id: tenant.clone(),
                customer_id: None,
                mode: ApprovalMode::Manifest,
                actions: actions.clone(),
                requested_by: Actor {
                    sub: "user-1".to_owned(),
                    iss: None,
                },
                created_at: now,
                expires_at: now + time::Duration::hours(1),
            })
            .await
            .expect("approval");
        let id = approvals
            .for_job(&tenant, job.id)
            .await
            .expect("records")[0]
            .request
            .id;
        approvals
            .decide(
                &tenant,
                id,
                now,
                Actor {
                    sub: "approver-1".to_owned(),
                    iss: None,
                },
                Decision::Allow,
                None,
            )
            .await
            .expect("request decision");
        approvals
            .decide_item(
                &tenant,
                id,
                &actions[1].id,
                now,
                Actor {
                    sub: "approver-1".to_owned(),
                    iss: None,
                },
                Decision::Deny,
                Some("too risky".to_owned()),
            )
            .await
            .expect("item decision");

        let claimed = jobs
            .claim_next("worker", std::time::Duration::from_secs(30))
            .await
            .expect("claim")
            .expect("job");
        let claim = Claim {
            worker_id: "worker".to_owned(),
            lease_id: claimed.lease_id,
        };
        assert!(matches!(
            approvals
                .consume(&tenant, id, now, &actions[1], 1, &claim)
                .await,
            Err(ApprovalStoreError::Approval(ApprovalError::NotApproved))
        ));
        approvals
            .consume(&tenant, id, now, &actions[0], 1, &claim)
            .await
            .expect("first item");
    }

    /// The runtime owns a separate database. This test skips unless
    /// `RUNTIME_DATABASE_URL` is set, so `just check` never touches the
    /// gateway's database with runtime migrations.
    #[tokio::test]
    async fn a_job_round_trips_and_transitions() {
        let _guard = claim_guard().await;
        let Some(pool) = pool().await else {
            eprintln!("skipping: RUNTIME_DATABASE_URL is not set");
            return;
        };

        let store = PgJobStore::new(pool.clone());
        let tenant = format!("runtime-test-{}", Uuid::new_v4());
        let job = store
            .create(new_job(&tenant))
            .await
            .expect("create");

        assert_eq!(job.state, JobState::Queued);
        assert_eq!(job.actor.expect("actor").sub, "runtime");

        let fetched = store
            .get(&tenant, job.id)
            .await
            .expect("get");
        assert_eq!(fetched.job_type, "report.generate");
        assert!(matches!(
            store
                .get("another-tenant", job.id)
                .await,
            Err(StoreError::NotFound)
        ));

        // The state machine only allows `running -> succeeded`. A test that
        // skipped the claim hid an illegal transition until the DB path ran.
        let claimed = store
            .claim_next("test-worker", std::time::Duration::from_secs(30))
            .await
            .expect("claim")
            .expect("queued job");
        assert_eq!(claimed.id, job.id);
        assert_eq!(claimed.state, JobState::Running);
        assert_eq!(claimed.attempts, 1);

        let done = store
            .transition(
                &tenant,
                job.id,
                Transition {
                    state: JobState::Succeeded,
                    outcome: Some("ok".to_owned()),
                    error: None,
                    progress: Some(Progress {
                        steps_completed: 1,
                        steps_total: Some(1),
                        current_step: None,
                    }),
                },
            )
            .await
            .expect("transition");

        assert_eq!(done.state, JobState::Succeeded);
        assert_eq!(done.outcome.as_deref(), Some("ok"));
        assert_eq!(done.progress.steps_completed, 1);

        sqlx::query("DELETE FROM jobs WHERE tenant_id = $1")
            .bind(&tenant)
            .execute(&pool)
            .await
            .ok();
    }

    #[tokio::test]
    async fn an_idempotency_key_returns_the_original_job_or_conflicts() {
        // The claim tests use a global queue; hold the same guard so they
        // cannot steal this test's queued row.
        let _guard = claim_guard().await;
        let Some(pool) = pool().await else {
            eprintln!("skipping: RUNTIME_DATABASE_URL is not set");
            return;
        };

        let store = PgJobStore::new(pool.clone());
        let tenant = format!("runtime-idem-{}", Uuid::new_v4());
        let mut new = new_job(&tenant);
        new.idempotency = Some(Idempotency {
            key: "k1".to_owned(),
            request_hash: [1; 32],
        });

        let first = store
            .create(new.clone())
            .await
            .expect("first");
        let replayed = store.create(new).await.expect("replay");
        assert_eq!(first.id, replayed.id);

        let mut different = new_job(&tenant);
        different.idempotency = Some(Idempotency {
            key: "k1".to_owned(),
            request_hash: [2; 32],
        });
        assert!(matches!(
            store.create(different).await,
            Err(StoreError::IdempotencyConflict)
        ));

        let mut other = new_job(&tenant);
        other.subject = Some("user-2".to_owned());
        other.idempotency = Some(Idempotency {
            key: "k1".to_owned(),
            request_hash: [1; 32],
        });
        let other_job = store
            .create(other)
            .await
            .expect("different principal");
        assert_ne!(
            first.id, other_job.id,
            "two principals must not share an idempotency key"
        );

        sqlx::query("DELETE FROM jobs WHERE tenant_id = $1")
            .bind(&tenant)
            .execute(&pool)
            .await
            .ok();
    }

    #[tokio::test]
    async fn retention_removes_old_terminal_jobs() {
        let _guard = claim_guard().await;
        let Some(pool) = pool().await else {
            eprintln!("skipping: RUNTIME_DATABASE_URL is not set");
            return;
        };

        let store = PgJobStore::new(pool.clone());
        let tenant = format!("runtime-retention-{}", Uuid::new_v4());
        let job = store
            .create(new_job(&tenant))
            .await
            .expect("create");
        store
            .cancel(&tenant, job.id)
            .await
            .expect("cancel");

        sqlx::query("UPDATE jobs SET updated_at = now() - interval '60 days' WHERE id = $1")
            .bind(job.id)
            .execute(&pool)
            .await
            .expect("age the job");

        let removed = store
            .prune_terminal(Duration::from_secs(30 * 86_400), None)
            .await
            .expect("prune");
        assert_eq!(removed, 1);
        assert!(matches!(
            store.get(&tenant, job.id).await,
            Err(StoreError::NotFound)
        ));
    }

    #[tokio::test]
    async fn approval_retention_keeps_the_job_past_job_retention() {
        let _guard = claim_guard().await;
        let Some(pool) = pool().await else {
            eprintln!("skipping: RUNTIME_DATABASE_URL is not set");
            return;
        };

        let jobs = PgJobStore::new(pool.clone());
        let approvals = PgApprovalStore::new(pool.clone());
        let tenant = format!("runtime-approval-retention-{}", Uuid::new_v4());
        let job = jobs
            .create(new_job(&tenant))
            .await
            .expect("create");
        jobs.cancel(&tenant, job.id)
            .await
            .expect("cancel");
        let now = OffsetDateTime::now_utc();
        let action = ActionIntent::new(
            job.id,
            "job",
            0,
            "invoice.update",
            serde_json::json!({"invoice": 1}),
            None,
            vec![RiskClass::ArtifactWrite],
            "policy-1",
            now,
        )
        .expect("action");
        approvals
            .create(NewApproval {
                job_id: job.id,
                tenant_id: tenant.clone(),
                customer_id: None,
                mode: ApprovalMode::Single,
                actions: vec![action],
                requested_by: Actor {
                    sub: "user-1".to_owned(),
                    iss: None,
                },
                created_at: now,
                expires_at: now + time::Duration::hours(1),
            })
            .await
            .expect("approval");

        sqlx::query("UPDATE jobs SET updated_at = now() - interval '60 days' WHERE id = $1")
            .bind(job.id)
            .execute(&pool)
            .await
            .expect("age the job");

        assert_eq!(
            jobs.prune_terminal(
                Duration::from_secs(30 * 86_400),
                Some(Duration::from_secs(90 * 86_400))
            )
            .await
            .expect("prune"),
            0
        );
        assert!(jobs.get(&tenant, job.id).await.is_ok());

        let old_job = jobs
            .create(new_job(&tenant))
            .await
            .expect("create old");
        jobs.cancel(&tenant, old_job.id)
            .await
            .expect("cancel old");
        let old_action = ActionIntent::new(
            old_job.id,
            "job",
            0,
            "invoice.update",
            serde_json::json!({"invoice": 2}),
            None,
            vec![RiskClass::ArtifactWrite],
            "policy-1",
            now - time::Duration::days(120),
        )
        .expect("old action");
        approvals
            .create(NewApproval {
                job_id: old_job.id,
                tenant_id: tenant.clone(),
                customer_id: None,
                mode: ApprovalMode::Single,
                actions: vec![old_action],
                requested_by: Actor {
                    sub: "user-1".to_owned(),
                    iss: None,
                },
                created_at: now - time::Duration::days(120),
                expires_at: now - time::Duration::days(100),
            })
            .await
            .expect("old approval");
        sqlx::query("UPDATE jobs SET updated_at = now() - interval '60 days'")
            .execute(&pool)
            .await
            .expect("age the jobs");
        jobs.prune_terminal(
            Duration::from_secs(30 * 86_400),
            Some(Duration::from_secs(90 * 86_400)),
        )
        .await
        .expect("prune after approval retention");
        assert!(matches!(
            jobs.get(&tenant, old_job.id).await,
            Err(StoreError::NotFound)
        ));
        assert!(jobs.get(&tenant, job.id).await.is_ok());

        // A late decision is recent activity; the request's age alone must not
        // prune the job and its decision.
        let late_job = jobs
            .create(new_job(&tenant))
            .await
            .expect("create late");
        jobs.cancel(&tenant, late_job.id)
            .await
            .expect("cancel late");
        let late_action = ActionIntent::new(
            late_job.id,
            "job",
            0,
            "invoice.update",
            serde_json::json!({"invoice": 3}),
            None,
            vec![RiskClass::ArtifactWrite],
            "policy-1",
            now - time::Duration::days(100),
        )
        .expect("late action");
        let late = approvals
            .create(NewApproval {
                job_id: late_job.id,
                tenant_id: tenant.clone(),
                customer_id: None,
                mode: ApprovalMode::Single,
                actions: vec![late_action],
                requested_by: Actor {
                    sub: "user-1".to_owned(),
                    iss: None,
                },
                created_at: now - time::Duration::days(100),
                expires_at: now + time::Duration::hours(1),
            })
            .await
            .expect("late approval");
        approvals
            .decide(
                &tenant,
                late.request.id,
                OffsetDateTime::now_utc(),
                Actor {
                    sub: "approver-1".to_owned(),
                    iss: None,
                },
                Decision::Allow,
                None,
            )
            .await
            .expect("late decision");
        sqlx::query("UPDATE jobs SET updated_at = now() - interval '60 days' WHERE id = $1")
            .bind(late_job.id)
            .execute(&pool)
            .await
            .expect("age the late job");
        jobs.prune_terminal(
            Duration::from_secs(30 * 86_400),
            Some(Duration::from_secs(90 * 86_400)),
        )
        .await
        .expect("prune with a recent decision");
        assert!(
            jobs.get(&tenant, late_job.id)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn a_cancelled_consumption_is_retained_until_reconciled() {
        use crate::domain::ApprovalEventKind;
        use crate::store::approval::reconciliation::{
            Reconciliation, ReconciliationStore, VerifiedOutcome,
        };
        use crate::store::approval_feed::{ApprovalFeed, PgApprovalFeed};

        let _guard = claim_guard().await;
        let Some(pool) = pool().await else {
            return;
        };
        let jobs = PgJobStore::new(pool.clone());
        let approvals = PgApprovalStore::new(pool.clone());
        let feed = PgApprovalFeed::new(pool);
        let tenant = "reconciliation";
        let mut new = new_job(tenant);
        new.admitted_scopes = vec!["records:write".to_owned()];
        new.idempotency = Some(Idempotency {
            key: "stable-key".to_owned(),
            request_hash: [3; 32],
        });
        let (creation, approval) = approvals
            .create_with_approval_status(new.clone(), approval_spec())
            .await
            .expect("admit");
        assert!(creation.created);
        let job = creation.job;
        assert_eq!(
            job.admitted_scopes.as_deref(),
            Some(new.admitted_scopes.as_slice())
        );
        let approval = approval.expect("new approval");
        let approval_id = approval.request.id;
        let action = &approval.items[0].action;
        new.admitted_scopes
            .push("new:scope".to_owned());
        let (replay, receipt) = approvals
            .create_with_approval_status(new, approval_spec())
            .await
            .expect("replay");
        assert!(!replay.created && receipt.is_none());
        assert_eq!(replay.job.id, job.id);
        assert_eq!(replay.job.admitted_scopes, job.admitted_scopes);
        let events = feed
            .after(tenant, (0, 0), 20)
            .await
            .expect("feed");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, "requested");

        let now = OffsetDateTime::now_utc();
        let actor = Actor {
            sub: "approver".to_owned(),
            iss: None,
        };
        approvals
            .decide_and_resume(
                tenant,
                approval_id,
                now,
                actor.clone(),
                Decision::Allow,
                None,
            )
            .await
            .expect("allow");
        let claimed = jobs
            .claim_next("worker", Duration::from_secs(30))
            .await
            .expect("claim")
            .expect("job");
        approvals
            .consume(
                tenant,
                approval_id,
                now,
                action,
                claimed.attempts,
                &Claim {
                    worker_id: "worker".to_owned(),
                    lease_id: claimed.lease_id,
                },
            )
            .await
            .expect("consume");
        assert!(
            approvals
                .unresolved(tenant, None, 5)
                .await
                .expect("active queue")
                .is_empty()
        );
        jobs.cancel(tenant, job.id)
            .await
            .expect("cancel");
        let unresolved = approvals
            .unresolved(tenant, Some(job.id), 5)
            .await
            .expect("queue");
        assert_eq!(unresolved.len(), 1);
        assert_eq!(unresolved[0].action_id, action.id.as_str());
        assert_eq!(unresolved[0].job_state, JobState::Cancelled);
        assert!(
            approvals
                .unresolved("other", None, 5)
                .await
                .expect("tenant isolation")
                .is_empty()
        );
        assert_eq!(
            jobs.prune_terminal(Duration::ZERO, Some(Duration::ZERO))
                .await
                .expect("retain"),
            0
        );

        let resolve = || Reconciliation {
            action_id: action.id.clone(),
            attempt: claimed.attempts,
            outcome: VerifiedOutcome::Executed,
            actor: actor.clone(),
            reason: "Verified receipt in the target".to_owned(),
            now: OffsetDateTime::now_utc(),
        };
        let event = approvals
            .reconcile(tenant, approval_id, resolve())
            .await
            .expect("reconcile");
        assert_eq!(event.kind, ApprovalEventKind::ReconciledExecuted);
        assert!(matches!(
            approvals
                .reconcile(tenant, approval_id, resolve())
                .await,
            Err(ApprovalStoreError::Approval(
                ApprovalError::OutcomeAlreadyRecorded
            ))
        ));
        assert!(
            approvals
                .unresolved(tenant, None, 5)
                .await
                .expect("resolved queue")
                .is_empty()
        );
        assert!(
            feed.after(tenant, (0, 0), 20)
                .await
                .expect("feed")
                .iter()
                .any(|e| e.kind == "reconciled_executed")
        );
        assert_eq!(
            jobs.get(tenant, job.id)
                .await
                .expect("job")
                .state,
            JobState::Cancelled
        );
        // Postgres and the test process can have slightly different clocks.
        // The zero-day fixture becomes eligible once the DB clock passes the receipt.
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let pruned = jobs
                    .prune_terminal(Duration::ZERO, Some(Duration::ZERO))
                    .await
                    .expect("prune");
                if pruned != 0 {
                    assert_eq!(pruned, 1);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("resolved job becomes eligible for retention");
    }

    #[tokio::test]
    async fn an_expired_lease_returns_the_job_to_the_queue() {
        let _guard = claim_guard().await;
        let Some(pool) = pool().await else {
            eprintln!("skipping: RUNTIME_DATABASE_URL is not set");
            return;
        };

        let store = PgJobStore::new(pool.clone());
        let tenant = format!("runtime-lease-{}", Uuid::new_v4());
        let job = store
            .create(new_job(&tenant))
            .await
            .expect("create");

        let claimed = store
            .claim_next("worker-1", std::time::Duration::ZERO)
            .await
            .expect("claim")
            .expect("queued job");
        assert_eq!(claimed.id, job.id);

        let requeued = store
            .requeue_expired()
            .await
            .expect("requeue");
        assert_eq!(requeued, 1);

        let reclaimed = store
            .claim_next("worker-2", std::time::Duration::from_secs(30))
            .await
            .expect("claim")
            .expect("queued job");
        assert_eq!(reclaimed.id, job.id);
        assert_eq!(reclaimed.attempts, 2);

        sqlx::query("DELETE FROM jobs WHERE tenant_id = $1")
            .bind(&tenant)
            .execute(&pool)
            .await
            .ok();
    }

    #[tokio::test]
    async fn a_stale_lease_cannot_write_the_terminal_state() {
        let _guard = claim_guard().await;
        let Some(pool) = pool().await else {
            eprintln!("skipping: RUNTIME_DATABASE_URL is not set");
            return;
        };

        let store = PgJobStore::new(pool.clone());
        let tenant = format!("runtime-fence-{}", Uuid::new_v4());
        let job = store
            .create(new_job(&tenant))
            .await
            .expect("create");

        let stale = store
            .claim_next("worker-a", std::time::Duration::ZERO)
            .await
            .expect("claim")
            .expect("queued job");
        assert_eq!(
            store
                .requeue_expired()
                .await
                .expect("requeue"),
            1
        );

        let live = store
            .claim_next("worker-b", std::time::Duration::from_secs(30))
            .await
            .expect("claim")
            .expect("queued job");
        assert_eq!(live.lease_id, stale.lease_id + 1);

        let rejected = store
            .transition_claimed(
                &tenant,
                job.id,
                Transition {
                    state: JobState::Succeeded,
                    outcome: Some("stale".to_owned()),
                    error: None,
                    progress: None,
                },
                &Claim {
                    worker_id: "worker-a".to_owned(),
                    lease_id: stale.lease_id,
                },
            )
            .await;
        assert!(matches!(rejected, Err(StoreError::LeaseLost)));

        let finished = store
            .transition_claimed(
                &tenant,
                job.id,
                Transition {
                    state: JobState::Succeeded,
                    outcome: Some("live".to_owned()),
                    error: None,
                    progress: None,
                },
                &Claim {
                    worker_id: "worker-b".to_owned(),
                    lease_id: live.lease_id,
                },
            )
            .await
            .expect("live transition");
        assert_eq!(finished.state, JobState::Succeeded);
        assert_eq!(finished.outcome.as_deref(), Some("live"));

        sqlx::query("DELETE FROM jobs WHERE tenant_id = $1")
            .bind(&tenant)
            .execute(&pool)
            .await
            .ok();
    }
}
