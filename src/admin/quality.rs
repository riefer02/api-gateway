use std::io::Read as _;

use clap::{Subcommand, ValueEnum};
use serde_json::{Value, json};

use super::{Actor, AdminError, AdminService, audit};

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum Verdict {
    Pass,
    Fail,
    Corrected,
}

impl Verdict {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Corrected => "corrected",
        }
    }
}

#[derive(Debug, Subcommand)]
pub(crate) enum QualityCommand {
    /// Score yesterday or a specified closed day. Read transient observations from stdin.
    Score {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        day: Option<String>,
    },
    /// List outstanding assignments for one day.
    Queue {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        day: String,
    },
    /// Record a verdict on an assigned artifact.
    Review {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        day: String,
        #[arg(long)]
        artifact: uuid::Uuid,
        #[arg(long)]
        verdict: Verdict,
        #[arg(long)]
        reason: String,
        #[arg(long)]
        reviewer: String,
    },
    /// Read the previous ninety closed UTC days.
    Trend {
        #[arg(long)]
        tenant: String,
    },
}

impl AdminService {
    pub(crate) async fn run_quality(
        &self,
        actor: &Actor,
        command: QualityCommand,
    ) -> Result<(), AdminError> {
        let output: Value = match command {
            QualityCommand::Score { tenant, day } => {
                const MAX_BYTES: u64 = 8 * 1024 * 1024;
                let mut input = Vec::new();
                std::io::stdin().lock().take(MAX_BYTES + 1).read_to_end(&mut input)
                    .map_err(|_| AdminError::Invalid("could not read observations".to_owned()))?;
                if input.len() as u64 > MAX_BYTES {
                    return Err(AdminError::Invalid("observation batch exceeds 8 MiB".to_owned()));
                }
                let observations: Vec<Value> = serde_json::from_slice(&input)
                    .map_err(|_| AdminError::Invalid("expected a JSON array of observations".to_owned()))?;
                let mut transaction = self.pool.begin().await.map_err(AdminError::Store)?;
                let day: String = sqlx::query_scalar(
                    "SELECT coalesce($1::text::date, (now() AT TIME ZONE 'UTC')::date - 1)::text",
                ).bind(day).fetch_one(&mut *transaction).await.map_err(AdminError::Store)?;
                sqlx::query("SELECT score_quality_day($1, $2::text::date, $3)")
                    .bind(&tenant).bind(&day).bind(sqlx::types::Json(observations))
                    .execute(&mut *transaction).await.map_err(AdminError::Store)?;
                audit::insert(&mut transaction, actor, "quality.score", &tenant, &json!({"day": day})).await.map_err(AdminError::Store)?;
                transaction.commit().await.map_err(AdminError::Store)?;
                json!({"scored_day": day})
            }
            QualityCommand::Queue { tenant, day } => sqlx::query_scalar(
                "SELECT coalesce(jsonb_agg(jsonb_build_object('artifact_id', s.artifact_id,
                    'external_ref', a.external_ref, 'priority_slice', s.priority_slice,
                    'random_slice', s.random_slice) ORDER BY s.artifact_id), '[]'::jsonb)
                 FROM quality_human_sample s JOIN artifacts a ON a.id = s.artifact_id
                 WHERE s.tenant_id = $1 AND s.day = $2::text::date AND NOT EXISTS (
                    SELECT 1 FROM quality_verdicts v WHERE v.tenant_id = s.tenant_id AND v.day = s.day
                      AND v.artifact_id = s.artifact_id AND v.stage = 'human'
                 )",
            ).bind(tenant).bind(day).fetch_one(&self.pool).await.map_err(AdminError::Store)?,
            QualityCommand::Review { tenant, day, artifact, verdict, reason, reviewer } => {
                let id = artifact.to_string();
                let mut transaction = self.pool.begin().await.map_err(AdminError::Store)?;
                let result = sqlx::query(
                    "INSERT INTO quality_verdicts (tenant_id, day, artifact_id, stage, verdict, reason, reviewer)
                     SELECT tenant_id, day, artifact_id, 'human', $4, $5, $6 FROM quality_human_sample
                     WHERE tenant_id = $1 AND day = $2::text::date AND artifact_id = $3::text::uuid",
                ).bind(&tenant).bind(&day).bind(&id).bind(verdict.as_str()).bind(&reason).bind(&reviewer)
                 .execute(&mut *transaction).await.map_err(AdminError::Store)?;
                if result.rows_affected() == 0 {
                    return Err(AdminError::NotFound { entity: "review assignment", id });
                }
                audit::insert(&mut transaction, actor, "quality.review", &id, &json!({
                    "tenant_id": tenant, "day": day, "reviewer": reviewer, "reason": reason,
                    "verdict": verdict.as_str(),
                })).await.map_err(AdminError::Store)?;
                transaction.commit().await.map_err(AdminError::Store)?;
                json!({"reviewed": id})
            }
            QualityCommand::Trend { tenant } => sqlx::query_scalar(
                "SELECT coalesce(jsonb_agg(to_jsonb(d) ORDER BY day), '[]'::jsonb)
                 FROM quality_daily_trend d
                 WHERE tenant_id = $1 AND day >= (now() AT TIME ZONE 'UTC')::date - 90",
            ).bind(tenant).fetch_one(&self.pool).await.map_err(AdminError::Store)?,
        };
        println!("{output}");
        Ok(())
    }
}
