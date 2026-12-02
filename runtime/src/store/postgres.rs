//! The Postgres job store. One owner for the `jobs` table; no other module
//! queries it.

use async_trait::async_trait;
use sqlx::{PgPool, Row, postgres::PgRow, types::Json};
use time::OffsetDateTime;
use uuid::Uuid;

use super::{JobStore, StoreError};
use crate::domain::{Actor, Job, JobError, JobState, NewJob, Progress, Transition};

const COLUMNS: &str = "id, tenant_id, job_type, state, customer_id, subject, actor, \
     parent_request_id, input, outcome, error_code, error_message, progress, \
     created_at, updated_at";

#[derive(Clone)]
pub struct PgJobStore {
    pool: PgPool,
}

impl PgJobStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Embeds `runtime/migrations` at build time and applies what is pending.
    pub async fn migrate(pool: &PgPool) -> Result<(), sqlx::migrate::MigrateError> {
        sqlx::migrate!("./migrations")
            .run(pool)
            .await
    }
}

#[async_trait]
impl JobStore for PgJobStore {
    async fn create(&self, new: NewJob) -> Result<Job, StoreError> {
        let id = Uuid::new_v4();
        let actor = new
            .actor
            .as_ref()
            .map(serde_json::to_value)
            .transpose()?
            .map(Json);

        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO jobs
             (id, tenant_id, job_type, state, customer_id, subject, actor,
              parent_request_id, input)
             VALUES ($1, $2, $3, 'queued', $4, $5, $6, $7, $8)
             RETURNING {COLUMNS}"
        )))
        .bind(id)
        .bind(&new.tenant_id)
        .bind(&new.job_type)
        .bind(&new.customer_id)
        .bind(&new.subject)
        .bind(actor)
        .bind(&new.parent_request_id)
        .bind(Json(&new.input))
        .fetch_one(&self.pool)
        .await?;

        Ok(row_to_job(&row)?)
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

    async fn cancel(&self, tenant_id: &str, id: Uuid) -> Result<Job, StoreError> {
        let job = self.get(tenant_id, id).await?;
        if job.state.is_terminal() {
            return Ok(job);
        }

        self.transition(
            tenant_id,
            id,
            Transition {
                state: JobState::Cancelled,
                outcome: None,
                error: None,
                progress: None,
            },
        )
        .await
    }

    async fn claim_next(&self) -> Result<Option<Job>, StoreError> {
        // One statement, so the row is selected and moved under the same lock.
        // `SKIP LOCKED` lets replicas claim different jobs instead of queueing.
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE jobs SET state = 'running', updated_at = now()
             WHERE id = (
                 SELECT id FROM jobs
                 WHERE state = 'queued'
                 ORDER BY created_at, id
                 LIMIT 1
                 FOR UPDATE SKIP LOCKED
             )
             RETURNING {COLUMNS}"
        )))
        .fetch_optional(&self.pool)
        .await?;

        row.as_ref()
            .map(row_to_job)
            .transpose()
            .map_err(StoreError::from)
    }

    async fn transition(
        &self,
        tenant_id: &str,
        id: Uuid,
        next: Transition,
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

        // The `AND state = $8` is a compare-and-swap. A concurrent writer that
        // already moved the job loses rather than overwriting it.
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE jobs
             SET state = $3, outcome = $4, error_code = $5, error_message = $6,
                 progress = COALESCE($7, progress), updated_at = now()
             WHERE tenant_id = $1 AND id = $2 AND state = $8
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
        .fetch_optional(&self.pool)
        .await?;

        match row {
            Some(row) => Ok(row_to_job(&row)?),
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

fn row_to_job(row: &PgRow) -> Result<Job, sqlx::Error> {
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
        actor,
        parent_request_id: row.try_get("parent_request_id")?,
        created_at: row.try_get::<OffsetDateTime, _>("created_at")?,
        updated_at: row.try_get::<OffsetDateTime, _>("updated_at")?,
        progress,
        outcome: row.try_get("outcome")?,
        error: match (error_code, error_message) {
            (Some(code), Some(message)) => Some(JobError { code, message }),
            _ => None,
        },
        input,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn pool() -> Option<PgPool> {
        let url = std::env::var("RUNTIME_DATABASE_URL").ok()?;
        let pool = PgPool::connect(&url)
            .await
            .expect("connect RUNTIME_DATABASE_URL");
        PgJobStore::migrate(&pool)
            .await
            .expect("runtime migrations");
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
        }
    }

    /// The runtime owns a separate database. This test skips unless
    /// `RUNTIME_DATABASE_URL` is set, so `just check` never touches the
    /// gateway's database with runtime migrations.
    #[tokio::test]
    async fn a_job_round_trips_and_transitions() {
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
            .claim_next()
            .await
            .expect("claim")
            .expect("queued job");
        assert_eq!(claimed.id, job.id);
        assert_eq!(claimed.state, JobState::Running);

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
}
