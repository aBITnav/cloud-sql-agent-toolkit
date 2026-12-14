//! Native async Rust connector for Google Cloud SQL (mTLS 1.3 + Automatic IAM Authentication).
//!
//! `cloud-sql-connector` brings sidecar-free Cloud SQL connectivity to the Rust async ecosystem,
//! matching the architecture and security guarantees of Google's official Go, Python, Java, and
//! Node.js Cloud SQL Language Connectors:
//!
//! - **In-Memory 2048-bit RSA Keypair & Ephemeral Certificates:** Calls the public Cloud SQL Admin
//!   API (`connectSettings` and `generateEphemeralCert`) without writing private keys to disk.
//! - **Strict `rustls` mTLS 1.3 Verification:** Cryptographically verifies the server certificate
//!   chain against each instance's dedicated `serverCaCert` and validates identity for both
//!   `GOOGLE_MANAGED_INTERNAL_CA` (`CN = project:instance`) and CAS-backed instances
//!   (`GOOGLE_MANAGED_CAS_CA` / `CUSTOMER_MANAGED_CAS_CA` DNS SANs with safe trailing-dot handling).
//! - **Automatic IAM Database Authentication:** Embeds short-lived `sqlservice.login` OAuth2 tokens
//!   directly into ephemeral client certificates and formats PostgreSQL / MySQL IAM usernames.
//! - **Background & Lazy Refresh Engines:** Proactive jittered-backoff refresh for GKE/VMs, plus
//!   zero-background-loop [`RefreshStrategy::Lazy`] ideal for Cloud Run / scale-to-zero serverless.
//!
//! # Quick Start
//!
//! ```no_run
//! use cloud_sql_connector::{Dialer, IpType, RefreshStrategy};
//!
//! # async fn example() -> cloud_sql_connector::Result<()> {
//! let dialer = Dialer::builder()
//!     .with_iam_auth(true)
//!     .with_ip_type(IpType::Private)
//!     .with_refresh_strategy(RefreshStrategy::Lazy)
//!     .build()
//!     .await?;
//!
//! let stream = dialer.connect("my-project:us-central1:prod-pg").await?;
//! println!("Connected to {} via {:?}", stream.instance(), stream.ip_type());
//! # Ok(())
//! # }
//! ```

pub mod admin_api;
pub mod auth;
pub mod cache;
pub mod config;
pub mod crypto;
pub mod diagnostics;
pub mod dialer;
pub mod dns;
pub mod error;
pub mod instance;
pub mod proxy;
pub mod router;
pub mod tls;

pub use admin_api::{BackupConfiguration, BackupRun, DatabaseFlag, InstanceResource, ServerCaMode};
#[cfg(feature = "gcp-adc")]
pub use auth::GcpAdcTokenProvider;
pub use auth::{
    AccessToken, ImpersonatedTokenProvider, StaticTokenProvider, TokenProvider,
    CLOUD_PLATFORM_SCOPE, DEFAULT_IAM_CREDENTIALS_BASE_URL,
};
pub use config::{
    AuthType, DialOptions, IpType, RefreshStrategy, CLOUD_SQL_SERVER_PORT,
    DEFAULT_ADMIN_API_BASE_URL, DEFAULT_DIAL_TIMEOUT, DEFAULT_KEEPALIVE, DEFAULT_REFRESH_BUFFER,
    SQL_ADMIN_SCOPE, SQL_LOGIN_SCOPE,
};
pub use diagnostics::{
    BackupSafetyReport, CheckStatus, DiagOptions, DiagnosticCheck, DiagnosticsReport,
};
pub use dialer::{CloudSqlStream, Dialer, DialerBuilder};
#[cfg(feature = "dns-resolution")]
pub use dns::SystemDnsTxtResolver;
pub use dns::{resolve_instance_target, DnsTxtResolver, StaticDnsTxtResolver};
pub use error::{Error, ErrorCode, Remediation, Result, StructuredError};
pub use instance::{format_mysql_iam_user, format_postgres_iam_user, InstanceConnectionName};
pub use proxy::LocalProxy;
pub use router::ReplicaRouter;
