use std::sync::Arc;

use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::auth::scopes;

const BEARER_PREFIX: &str = "Bearer ";

#[derive(Debug, Clone)]
pub struct ApiToken {
    tokens: Arc<[NamedToken]>,
}

#[derive(Debug)]
struct NamedToken {
    name: Arc<str>,
    token: SecretString,
    scopes: Arc<[String]>,
    rate_limit_fingerprint: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedApiToken {
    pub name: Arc<str>,
    pub scopes: Arc<[String]>,
    rate_limit_fingerprint: [u8; 32],
}

impl AcceptedApiToken {
    pub fn has_scope(&self, required_scope: &str) -> bool {
        scopes::allows(&self.scopes, required_scope)
    }

    pub(crate) fn rate_limit_fingerprint(&self) -> [u8; 32] {
        self.rate_limit_fingerprint
    }
}

impl ApiToken {
    pub fn new(expected: impl Into<String>) -> Self {
        Self::with_full_access_token("default".to_string(), expected.into())
    }

    pub fn from_config(config: &crate::config::Config) -> Self {
        Self::with_full_access_token(config.token_id.clone(), config.token.clone())
    }

    /// One token limited to `scopes`, for tests of scope enforcement.
    #[cfg(test)]
    pub(crate) fn with_scopes(name: &str, token: &str, scopes: &[&str]) -> Self {
        let scopes = scopes.iter().map(|scope| scope.to_string()).collect();
        Self {
            tokens: vec![named_token(name.to_string(), token.to_string(), scopes)].into(),
        }
    }

    fn with_full_access_token(name: String, token: String) -> Self {
        let tokens = if token.trim().is_empty() {
            Vec::new()
        } else {
            vec![named_token(name, token, vec![scopes::ALL.to_string()])]
        };
        Self {
            tokens: tokens.into(),
        }
    }

    pub fn from_auth_header(&self, header: Option<&str>) -> Option<AcceptedApiToken> {
        let token = header?.strip_prefix(BEARER_PREFIX)?;
        self.accepted_token(token)
    }

    fn accepted_token(&self, token: &str) -> Option<AcceptedApiToken> {
        self.accepted_named_token(token)
            .map(|token| AcceptedApiToken {
                name: token.name.clone(),
                scopes: token.scopes.clone(),
                rate_limit_fingerprint: token.rate_limit_fingerprint,
            })
    }

    fn accepted_named_token(&self, token: &str) -> Option<&NamedToken> {
        self.tokens.iter().find(|expected| {
            let stored = expected.token.expose_secret().as_bytes();
            bool::from(token.as_bytes().ct_eq(stored))
        })
    }
}

fn named_token(name: String, token: String, scopes: Vec<String>) -> NamedToken {
    let mut fingerprint = Sha256::new();
    fingerprint.update(b"api");
    fingerprint.update([0]);
    fingerprint.update(name.as_bytes());
    NamedToken {
        name: Arc::from(name),
        token: SecretString::from(token),
        scopes: scopes.into(),
        rate_limit_fingerprint: fingerprint.finalize().into(),
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Context as _;

    use super::*;

    #[test]
    fn accepts_only_the_matching_bearer_token() {
        let token = ApiToken::new("secret");

        for (header, accepted) in [
            (Some("Bearer secret"), true),
            (Some("Bearer other"), false),
            (Some("secret"), false),
            (None, false),
        ] {
            assert_eq!(
                token.from_auth_header(header).is_some(),
                accepted,
                "unexpected authorization result for {header:?}"
            );
        }
    }

    #[test]
    fn accepts_config_token() -> anyhow::Result<()> {
        let token = ApiToken::from_config(&crate::config::Config {
            token_id: "panel-a".to_string(),
            token: "secret-a".to_string(),
            ..Default::default()
        });

        let accepted = token
            .from_auth_header(Some("Bearer secret-a"))
            .context("expected a value from from_auth_header")?;
        assert_eq!(accepted.name.as_ref(), "panel-a");
        assert!(accepted.has_scope(scopes::INSTANCES_READ));

        Ok(())
    }

    #[test]
    fn debug_output_omits_authentication_secrets() -> anyhow::Result<()> {
        let config = crate::config::Config {
            token: "test-only-bearer-credential".into(),
            jwt_signing_key: "test-only-signing-credential".into(),
            ..Default::default()
        };
        let registry = ApiToken::from_config(&config);
        let runtime = crate::config::RuntimeConfig::new(config)?;
        for output in [format!("{registry:?}"), format!("{runtime:#?}")] {
            assert!(!output.contains(&runtime.token));
            assert!(!output.contains(&runtime.jwt_signing_key));
        }
        Ok(())
    }
}
