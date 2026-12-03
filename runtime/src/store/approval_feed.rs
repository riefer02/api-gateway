//! Cursor-based export of committed approval lifecycle events.

use async_trait::async_trait;
use serde::Serialize;
use sqlx::{PgPool, Row};
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Clone)]
pub struct PgApprovalFeed {
    pool: PgPool,
}

#[derive(Debug, Serialize)]
pub struct ApprovalFeedEvent {
    pub cursor: String,
    pub event_id: String,
    pub approval_id: Uuid,
    pub job_id: Uuid,
    pub kind: String,
    #[serde(with = "time::serde::rfc3339")]
    pub occurred_at: OffsetDateTime,
    pub detail: serde_json::Value,
}

#[async_trait]
pub trait ApprovalFeed: Send + Sync {
    async fn after(
        &self,
        tenant_id: &str,
        after: (u64, i64),
        limit: u32,
    ) -> Result<Vec<ApprovalFeedEvent>, super::StoreError>;
}

impl PgApprovalFeed {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl ApprovalFeed for PgApprovalFeed {
    async fn after(
        &self,
        tenant_id: &str,
        after: (u64, i64),
        limit: u32,
    ) -> Result<Vec<ApprovalFeedEvent>, super::StoreError> {
        let rows = sqlx::query(
            "SELECT id, writer_xid::text AS xid, event_id, approval_id, job_id, kind, occurred_at, detail
             FROM approval_feed
             WHERE tenant_id = $1
               AND (writer_xid, id) > ($2::text::xid8, $3)
               AND writer_xid < pg_snapshot_xmin(pg_current_snapshot())
             ORDER BY writer_xid, id
             LIMIT $4",
        )
        .bind(tenant_id)
        .bind(after.0.to_string())
        .bind(after.1)
        .bind(i64::from(limit.clamp(1, 500)))
        .fetch_all(&self.pool)
        .await?;

        rows.iter()
            .map(|row| {
                let id: i64 = row.try_get("id")?;
                let xid: &str = row.try_get("xid")?;
                Ok(ApprovalFeedEvent {
                    cursor: format!("{xid}:{id}"),
                    event_id: row.try_get("event_id")?,
                    approval_id: row.try_get("approval_id")?,
                    job_id: row.try_get("job_id")?,
                    kind: row.try_get("kind")?,
                    occurred_at: row.try_get("occurred_at")?,
                    detail: row.try_get("detail")?,
                })
            })
            .collect()
    }
}
