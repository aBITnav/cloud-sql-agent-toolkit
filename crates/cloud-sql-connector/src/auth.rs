use std::fmt;
#[cfg(feature = "gcp-adc")]
use std::path::Path;
#[cfg(feature = "gcp-adc")]
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};

#[cfg(feature = "gcp-adc")]
use crate::error::Error;
use crate::error::Result;

/// OAuth2 access token with optional expiration timestamp.
#[derive(Clone)]
pub struct AccessToken {
    /// Raw bearer token string.
    pub value: String,
    /// Expiration timestamp if known by the provider.
    pub expires_at: Option<DateTime<Utc>>,
}

impl fmt::Debug for AccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessToken")
            .field("value", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Asynchronous provider of Google Cloud OAuth2 access tokens.
///
/// Implement this trait to supply custom credentials, Workload Identity Federation tokens,
/// impersonated service accounts, or deterministic mock tokens in tests.
#[async_trait]
pub trait TokenProvider: Send + Sync + fmt::Debug {
    /// Fetch an OAuth2 access token valid for the requested Google API scopes.
    async fn token(&self, scopes: &[&str]) -> Result<AccessToken>;
}

/// A static token provider useful for tests or externally managed OAuth2 tokens.
#[derive(Clone)]
pub struct StaticTokenProvider {
    token: AccessToken,
}

impl StaticTokenProvider {
    /// Create a static token provider returning `token` without an expiration timestamp.
    pub fn new(token: impl Into<String>) -> Self {
        Self {
            token: AccessToken {
                value: token.into(),
                expires_at: None,
            },
        }
    }

    /// Create a static token provider returning `token` with an explicit expiration timestamp.
    pub fn with_expiry(token: impl Into<String>, expires_at: DateTime<Utc>) -> Self {
        Self {
            token: AccessToken {
                value: token.into(),
                expires_at: Some(expires_at),
            },
        }
    }
}

impl fmt::Debug for StaticTokenProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticTokenProvider")
            .field("expires_at", &self.token.expires_at)
            .finish()
    }
}

#[async_trait]
impl TokenProvider for StaticTokenProvider {
    async fn token(&self, _scopes: &[&str]) -> Result<AccessToken> {
        Ok(self.token.clone())
    }
}

/// Google Cloud Application Default Credentials (ADC) token provider powered by `gcp_auth`.
///
/// Automatically discovers credentials from:
/// 1. `GOOGLE_APPLICATION_CREDENTIALS` environment variable (service account or authorized user JSON),
/// 2. `gcloud auth application-default login` local credentials file,
/// 3. GCE / Cloud Run / GKE Metadata Server (including GKE Workload Identity).
#[cfg(feature = "gcp-adc")]
pub struct GcpAdcTokenProvider {
    inner: Arc<dyn gcp_auth::TokenProvider>,
}

#[cfg(feature = "gcp-adc")]
impl fmt::Debug for GcpAdcTokenProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GcpAdcTokenProvider").finish()
    }
}

#[cfg(feature = "gcp-adc")]
impl GcpAdcTokenProvider {
    /// Initialize using Google Cloud Application Default Credentials (ADC).
    pub async fn from_adc() -> Result<Self> {
        let provider = gcp_auth::provider()
            .await
            .map_err(|e| Error::Authentication(format!("failed to load GCP ADC: {e}")))?;
        Ok(Self { inner: provider })
    }

    /// Initialize from a specific service account JSON key file path.
    pub async fn from_service_account_file(path: impl AsRef<Path>) -> Result<Self> {
        let provider = gcp_auth::CustomServiceAccount::from_file(path.as_ref()).map_err(|e| {
            Error::Authentication(format!(
                "failed to load service account file '{}': {e}",
                path.as_ref().display()
            ))
        })?;
        Ok(Self {
            inner: Arc::new(provider),
        })
    }

    /// Initialize from raw service account JSON content.
    pub fn from_service_account_json(json: &str) -> Result<Self> {
        let provider = gcp_auth::CustomServiceAccount::from_json(json).map_err(|e| {
            Error::Authentication(format!("failed to parse service account JSON: {e}"))
        })?;
        Ok(Self {
            inner: Arc::new(provider),
        })
    }
}

#[cfg(feature = "gcp-adc")]
#[async_trait]
impl TokenProvider for GcpAdcTokenProvider {
    async fn token(&self, scopes: &[&str]) -> Result<AccessToken> {
        let tok =
            self.inner.token(scopes).await.map_err(|e| {
                Error::Authentication(format!("failed to fetch GCP OAuth2 token: {e}"))
            })?;

        Ok(AccessToken {
            value: tok.as_str().to_string(),
            expires_at: Some(tok.expires_at()),
        })
    }
}
