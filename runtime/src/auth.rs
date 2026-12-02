//! Token validation is a trait, not an assumption. The runtime must validate
//! the exchanged token itself and never trust a forwarded identity header.
//!
//! `DenyAll` is the production placeholder until JWKS validation lands: it
//! rejects every request rather than pretending the caller is authenticated.
//! `StaticValidator` exists for tests and local wiring only.

use std::collections::HashMap;

use async_trait::async_trait;

use crate::domain::Actor;

/// The identity the runtime acts for, parsed from a validated token.
#[derive(Clone, Debug)]
pub struct Claims {
    pub subject: String,
    pub tenant_id: String,
    pub customer_id: Option<String>,
    pub parent_request_id: Option<String>,
    /// The delegation chain (`act`), when the IdP issues one.
    pub actor: Option<Actor>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AuthError {
    #[error("missing authorization")]
    Missing,
    #[error("invalid token")]
    Invalid,
    #[error("token validation is not configured")]
    Unavailable,
}

#[async_trait]
pub trait TokenValidator: Send + Sync {
    async fn validate(&self, token: &str) -> Result<Claims, AuthError>;
}

/// The production placeholder. Refuses every token until JWKS validation is
/// implemented; refusing is honest, accepting would not be.
pub struct DenyAll;

#[async_trait]
impl TokenValidator for DenyAll {
    async fn validate(&self, _token: &str) -> Result<Claims, AuthError> {
        Err(AuthError::Unavailable)
    }
}

/// A token-to-claims map for tests and local wiring. Never enable this in a
/// deployed runtime.
#[derive(Default)]
pub struct StaticValidator {
    tokens: HashMap<String, Claims>,
}

impl StaticValidator {
    pub fn new(tokens: impl IntoIterator<Item = (String, Claims)>) -> Self {
        Self {
            tokens: tokens.into_iter().collect(),
        }
    }

    pub fn single(token: &str, claims: Claims) -> Self {
        Self::new([(token.to_owned(), claims)])
    }
}

#[async_trait]
impl TokenValidator for StaticValidator {
    async fn validate(&self, token: &str) -> Result<Claims, AuthError> {
        self.tokens
            .get(token)
            .cloned()
            .ok_or(AuthError::Invalid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims() -> Claims {
        Claims {
            subject: "user-1".to_owned(),
            tenant_id: "acme".to_owned(),
            customer_id: None,
            parent_request_id: None,
            actor: None,
        }
    }

    #[tokio::test]
    async fn the_static_validator_only_accepts_known_tokens() {
        let validator = StaticValidator::single("good", claims());
        assert_eq!(
            validator
                .validate("good")
                .await
                .expect("known")
                .tenant_id,
            "acme"
        );
        assert_eq!(
            validator
                .validate("bad")
                .await
                .unwrap_err(),
            AuthError::Invalid
        );
    }

    #[tokio::test]
    async fn deny_all_reports_that_validation_is_not_configured() {
        assert_eq!(
            DenyAll
                .validate("anything")
                .await
                .unwrap_err(),
            AuthError::Unavailable
        );
    }
}
