//! Google Cloud Secret Manager URI resolver (`sm://projects/{project}/secrets/{secret}/versions/{version}`).
//!
//! Resolves `sm://` secret URIs on demand using any [`TokenProvider`] (ADC, Workload Identity
//! Federation, or Service Account Impersonation) against the public Secret Manager REST API v1
//! (`https://secretmanager.googleapis.com/v1/{resource}:access`), eliminating plaintext secrets
//! from CLI flags and environment variables.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use serde::Deserialize;

use cloudsql_dialer::{Error, Result};
use cloudsql_dialer::{TokenProvider, CLOUD_PLATFORM_SCOPE};

/// Default public Google Cloud Secret Manager REST API base URL.
pub const DEFAULT_SECRET_MANAGER_BASE_URL: &str = "https://secretmanager.googleapis.com";

/// Prefix marking a Google Secret Manager URI (`sm://projects/.../secrets/.../versions/...`).
pub const SECRET_MANAGER_SCHEME: &str = "sm://";

/// Parsed Google Secret Manager resource reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretVersionRef {
    /// Canonical resource path (`projects/{project}/secrets/{secret}/versions/{version}`).
    pub resource_name: String,
}

impl SecretVersionRef {
    /// Parse a `sm://projects/{p}/secrets/{s}/versions/{v}` URI (defaults to `versions/latest`
    /// when `versions/...` is omitted).
    pub fn parse(raw: &str) -> Result<Self> {
        let stripped = raw
            .trim()
            .strip_prefix(SECRET_MANAGER_SCHEME)
            .ok_or_else(|| {
                Error::InvalidInstanceName(format!(
                    "expected secret URI starting with '{SECRET_MANAGER_SCHEME}', got '{raw}'"
                ))
            })?
            .trim_start_matches('/');

        let parts: Vec<&str> = stripped.split('/').collect();
        match parts.as_slice() {
            ["projects", p, "secrets", s] if !p.is_empty() && !s.is_empty() => Ok(Self {
                resource_name: format!("projects/{p}/secrets/{s}/versions/latest"),
            }),
            ["projects", p, "secrets", s, "versions", v]
                if !p.is_empty() && !s.is_empty() && !v.is_empty() =>
            {
                Ok(Self {
                    resource_name: format!("projects/{p}/secrets/{s}/versions/{v}"),
                })
            }
            _ => Err(Error::InvalidInstanceName(format!(
                "invalid Secret Manager URI '{raw}'; expected sm://projects/{{project}}/secrets/{{secret}}[/versions/{{version}}]"
            ))),
        }
    }
}

#[derive(Debug, Deserialize)]
struct AccessSecretVersionResponse {
    payload: Option<SecretPayload>,
}

#[derive(Debug, Deserialize)]
struct SecretPayload {
    data: Option<String>,
}

/// Asynchronous Google Cloud Secret Manager client powered by [`TokenProvider`].
#[derive(Clone)]
pub struct SecretManagerClient {
    http: reqwest::Client,
    token_provider: Arc<dyn TokenProvider>,
    base_url: String,
}

impl SecretManagerClient {
    /// Create a client targeting the public Google Cloud Secret Manager API.
    pub fn new(token_provider: Arc<dyn TokenProvider>) -> Result<Self> {
        Self::with_base_url(token_provider, DEFAULT_SECRET_MANAGER_BASE_URL)
    }

    /// Create a client with a custom base URL (ideal for testing or Private Google Access).
    pub fn with_base_url(
        token_provider: Arc<dyn TokenProvider>,
        base_url: impl Into<String>,
    ) -> Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()?;
        Ok(Self {
            http,
            token_provider,
            base_url: base_url.into().trim_end_matches('/').to_string(),
        })
    }

    /// Resolve a string that may be either a literal value or a `sm://...` Secret Manager URI.
    pub async fn resolve_maybe_secret(&self, value: &str) -> Result<String> {
        if value.trim().starts_with(SECRET_MANAGER_SCHEME) {
            self.access_secret_uri(value).await
        } else {
            Ok(value.to_string())
        }
    }

    /// Fetch and UTF-8 decode a `sm://...` Secret Manager URI.
    pub async fn access_secret_uri(&self, uri: &str) -> Result<String> {
        let secret_ref = SecretVersionRef::parse(uri)?;
        let token = self.token_provider.token(&[CLOUD_PLATFORM_SCOPE]).await?;
        let url = format!("{}/v1/{}:access", self.base_url, secret_ref.resource_name);

        let resp = self.http.get(&url).bearer_auth(&token.value).send().await?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.ok();
            return Err(Error::AdminApi {
                status,
                message: format!(
                    "Secret Manager access failed for '{}'",
                    secret_ref.resource_name
                ),
                body,
            });
        }

        let parsed: AccessSecretVersionResponse = resp.json().await?;
        let b64 = parsed
            .payload
            .and_then(|p| p.data)
            .ok_or_else(|| Error::Authentication("Secret Manager returned empty payload".into()))?;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .map_err(|e| Error::Authentication(format!("invalid base64 secret payload: {e}")))?;
        let text = String::from_utf8(raw)
            .map_err(|e| Error::Authentication(format!("secret payload is not UTF-8: {e}")))?;
        Ok(text.trim_end_matches(['\r', '\n']).to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_secret_manager_uris_with_and_without_version() {
        let a = SecretVersionRef::parse("sm://projects/p1/secrets/mcp-token").unwrap();
        assert_eq!(
            a.resource_name,
            "projects/p1/secrets/mcp-token/versions/latest"
        );

        let b = SecretVersionRef::parse("sm://projects/p1/secrets/db-pass/versions/3").unwrap();
        assert_eq!(b.resource_name, "projects/p1/secrets/db-pass/versions/3");

        assert!(SecretVersionRef::parse("sm://invalid/path").is_err());
    }
}
