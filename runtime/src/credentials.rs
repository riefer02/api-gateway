//! Connector credential resolution.
//!
//! Connectors ask for a credential per job through this seam. The reference
//! connector uses a static development token; a production write connector
//! replaces the provider with a job-scoped exchange/refresh implementation
//! (ADR 0013). Credential material is redacted from `Debug` and never enters
//! errors.

use async_trait::async_trait;
use time::OffsetDateTime;

use crate::{config::SecretString, domain::Job};

#[derive(Clone)]
pub struct ConnectorCredential {
    token: SecretString,
    expires_at: Option<OffsetDateTime>,
}

impl ConnectorCredential {
    pub fn new(token: impl Into<String>, expires_at: Option<OffsetDateTime>) -> Self {
        Self {
            token: SecretString::new(token),
            expires_at,
        }
    }

    pub fn expose(&self) -> &str {
        self.token.expose()
    }

    pub fn expires_at(&self) -> Option<OffsetDateTime> {
        self.expires_at
    }

    pub fn is_expired(&self, now: OffsetDateTime) -> bool {
        self.expires_at
            .is_some_and(|expires_at| expires_at <= now)
    }
}

impl std::fmt::Debug for ConnectorCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectorCredential")
            .field("token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CredentialError {
    #[error("connector credential is unavailable")]
    Unavailable,
    #[error("connector credential has expired")]
    Expired,
    #[error("connector credential was revoked")]
    Revoked,
    #[error("connector credential is invalid: {0}")]
    Invalid(&'static str),
}

/// Resolve a credential for one job. `None` means the connector is
/// unauthenticated. The provider owns caching and refresh; the connector must
/// ask again on every invocation.
#[async_trait]
pub trait CredentialProvider: Send + Sync {
    async fn credential_for(
        &self,
        job: &Job,
        now: OffsetDateTime,
    ) -> Result<Option<ConnectorCredential>, CredentialError>;
}

/// Development/reference provider for a dedicated read-only token. Production
/// write connectors must use a job-scoped provider (ADR 0013).
#[derive(Clone)]
pub struct StaticTokenProvider {
    token: Option<SecretString>,
    partition: Option<(String, String)>,
}

impl StaticTokenProvider {
    pub fn new(token: Option<SecretString>) -> Self {
        Self {
            token,
            partition: None,
        }
    }

    pub fn for_partition(token: Option<SecretString>, tenant: String, customer: String) -> Self {
        Self {
            token,
            partition: Some((tenant, customer)),
        }
    }
}

#[async_trait]
impl CredentialProvider for StaticTokenProvider {
    async fn credential_for(
        &self,
        job: &Job,
        _now: OffsetDateTime,
    ) -> Result<Option<ConnectorCredential>, CredentialError> {
        if self
            .partition
            .as_ref()
            .is_some_and(|(tenant, customer)| {
                job.tenant_id != *tenant || job.customer_id.as_deref() != Some(customer.as_str())
            })
        {
            return Err(CredentialError::Invalid(
                "job is outside the connector data partition",
            ));
        }
        Ok(self
            .token
            .as_ref()
            .map(|token| ConnectorCredential::new(token.expose().to_owned(), None)))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::domain::{Job, JobState, Progress};
    use time::Duration;

    fn job() -> Job {
        Job {
            id: uuid::Uuid::nil(),
            job_type: "report.generate".to_owned(),
            state: JobState::Running,
            tenant_id: "acme".to_owned(),
            customer_id: None,
            subject: Some("user-1".to_owned()),
            admitted_scopes: None,
            provenance: None,
            actor: None,
            parent_request_id: None,
            parent_trace_id: None,
            parent_span_id: None,
            parent_trace_flags: None,
            created_at: OffsetDateTime::UNIX_EPOCH,
            updated_at: OffsetDateTime::UNIX_EPOCH,
            progress: Progress::default(),
            outcome: None,
            error: None,
            input: serde_json::json!({}),
            attempts: 1,
            lease_id: 1,
            checkpoint: None,
        }
    }

    #[test]
    fn credential_debug_is_redacted() {
        let credential = ConnectorCredential::new(
            "super-secret-token",
            Some(OffsetDateTime::now_utc() + Duration::minutes(5)),
        );
        let rendered = format!("{credential:?}");
        assert!(!rendered.contains("super-secret-token"));
        assert!(rendered.contains("<redacted>"));
    }

    #[test]
    fn expiry_is_checked_against_the_caller_clock() {
        let now = OffsetDateTime::now_utc();
        assert!(
            ConnectorCredential::new("token", Some(now - Duration::seconds(1))).is_expired(now)
        );
        assert!(
            !ConnectorCredential::new("token", Some(now + Duration::seconds(1))).is_expired(now)
        );
    }

    #[tokio::test]
    async fn partitioned_credentials_require_the_job_tenant_and_customer() {
        let provider = StaticTokenProvider::for_partition(
            Some(SecretString::new("read-only")),
            "acme".to_owned(),
            "customer-a".to_owned(),
        );
        let mut job = job();
        let now = OffsetDateTime::now_utc();
        assert!(
            provider
                .credential_for(&job, now)
                .await
                .is_err()
        );
        job.customer_id = Some("customer-a".to_owned());
        assert!(
            provider
                .credential_for(&job, now)
                .await
                .expect("credential")
                .is_some()
        );
        job.tenant_id = "other".to_owned();
        assert!(
            provider
                .credential_for(&job, now)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn the_static_provider_returns_the_configured_token() {
        let provider = StaticTokenProvider::new(Some(SecretString::new("read-only")));
        let credential = provider
            .credential_for(&job(), OffsetDateTime::now_utc())
            .await
            .expect("credential")
            .expect("token");
        assert_eq!(credential.expose(), "read-only");
        assert!(credential.expires_at().is_none());
        assert!(
            Arc::new(provider)
                .credential_for(&job(), OffsetDateTime::now_utc())
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn the_static_provider_can_be_unauthenticated() {
        let provider = StaticTokenProvider::new(None);
        assert!(
            provider
                .credential_for(&job(), OffsetDateTime::now_utc())
                .await
                .expect("credential")
                .is_none()
        );
    }
}
