use std::time::Duration;
use thiserror::Error;

/// Result type returned by `cloud-sql-connector` operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors returned by the Cloud SQL Rust Connector.
#[derive(Debug, Error)]
pub enum Error {
    /// The provided Cloud SQL instance connection name is invalid.
    /// Expected format: `project:region:instance` (or `domain:project:region:instance`).
    #[error(
        "invalid Cloud SQL instance connection name '{0}': expected 'project:region:instance'"
    )]
    InvalidInstanceName(String),

    /// Failed to acquire Google Cloud OAuth2 credentials or access tokens.
    #[error("authentication error: {0}")]
    Authentication(String),

    /// The Cloud SQL Admin API returned an HTTP error response.
    #[error("Cloud SQL Admin API error (HTTP {status}): {message}")]
    AdminApi {
        /// HTTP status code returned by the Cloud SQL Admin API.
        status: u16,
        /// Extracted error message from the response payload or reason phrase.
        message: String,
        /// Optional raw response body for debugging.
        body: Option<String>,
    },

    /// Transport-level HTTP error while calling the Cloud SQL Admin API.
    #[error("HTTP request to Cloud SQL Admin API failed: {0}")]
    Http(#[from] reqwest::Error),

    /// None of the requested IP types are configured on the Cloud SQL instance.
    #[error("instance '{instance}' has no address matching requested IP preference {requested:?} (available: {available:?})")]
    NoMatchingIp {
        /// Instance connection name.
        instance: String,
        /// Requested IP preference list.
        requested: Vec<String>,
        /// IP types actually present on the instance.
        available: Vec<String>,
    },

    /// The instance region returned by the Admin API did not match the requested region.
    #[error(
        "instance '{instance}' region mismatch: expected '{expected}', server reported '{actual}'"
    )]
    RegionMismatch {
        /// Instance connection name.
        instance: String,
        /// Region parsed from the connection name.
        expected: String,
        /// Region reported by `connectSettings`.
        actual: String,
    },

    /// Failed to generate or encode the in-memory ephemeral RSA keypair.
    #[error("ephemeral RSA key generation failed: {0}")]
    KeyGeneration(String),

    /// Failed to parse a PEM or DER X.509 certificate returned by Cloud SQL.
    #[error("certificate parse error: {0}")]
    CertificateParse(String),

    /// Failed to construct the `rustls` mTLS client configuration.
    #[error("TLS configuration error: {0}")]
    TlsConfig(String),

    /// Failed during the mTLS handshake with the Cloud SQL server-side proxy (port 3307).
    #[error("mTLS handshake with Cloud SQL instance failed: {0}")]
    TlsHandshake(std::io::Error),

    /// Underlying TCP or I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Timed out establishing a TCP + mTLS connection to the Cloud SQL instance.
    #[error("timed out after {timeout:?} dialing Cloud SQL instance '{instance}'")]
    DialTimeout {
        /// Instance connection name.
        instance: String,
        /// Configured dial timeout.
        timeout: Duration,
    },

    /// Refreshing ephemeral certificates or connection metadata failed.
    #[error("failed to refresh metadata/certificates for '{instance}': {message}")]
    RefreshFailed {
        /// Instance connection name.
        instance: String,
        /// Root cause description.
        message: String,
    },

    /// The dialer has been explicitly closed and can no longer open new connections.
    #[error("Cloud SQL dialer is closed")]
    Closed,
}
