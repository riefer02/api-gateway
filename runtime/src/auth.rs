//! Token validation is a trait, not an assumption. The runtime must validate
//! the exchanged token itself and never trust a forwarded identity header.
//!
//! `JwtValidator` is the production validator: JWKS signature, issuer,
//! audience, expiry, `nbf`, leeway, and the configured claim mapping.
//! `StaticValidator` exists for tests and local wiring only.

mod jwks;

pub use jwks::{HttpJwks, JwksProvider, JwtConfig, JwtValidator};

use std::collections::HashMap;

use async_trait::async_trait;

use crate::domain::Actor;

/// The identity the runtime acts for, parsed from a validated token.
#[derive(Clone, Debug)]
pub struct Claims {
    /// The token issuer. Kept so an approver or evidence actor can carry the
    /// issuer, not just the subject string.
    pub issuer: String,
    pub subject: String,
    pub tenant_id: String,
    pub customer_id: Option<String>,
    pub parent_request_id: Option<String>,
    /// Bounded scopes from the configured scope claim.
    pub scopes: Vec<String>,
    /// Bounded roles/groups from the configured roles claim.
    pub roles: Vec<String>,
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

    /// Whether this validator can currently validate a token. Readiness fails
    /// while a JWKS-backed validator has never loaded a key set.
    fn ready(&self) -> bool {
        true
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
            issuer: "https://issuer.test".to_owned(),
            subject: "user-1".to_owned(),
            tenant_id: "acme".to_owned(),
            customer_id: None,
            parent_request_id: None,
            scopes: Vec::new(),
            roles: Vec::new(),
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
}
