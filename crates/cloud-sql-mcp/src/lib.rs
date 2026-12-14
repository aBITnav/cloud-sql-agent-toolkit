//! Native zero-sidecar Rust MCP (Model Context Protocol) server and embeddable agent tool
//! registry for Google Cloud SQL.
//!
//! Combines [`cloud_sql_connector`] (mTLS 1.3 + automatic IAM auth) with [`cloud_sql_guard`]
//! (engine-locked `cloudsql_session_read_only=locked`, `sqlparser` AST gate, `EXPLAIN` cost gate,
//! PII redaction, token-budgeted columnar JSON, and W3C `sqlcommenter` Query Insights tags).

pub mod data_api;
pub mod metrics;
pub mod oidc;
pub mod protocol;
pub mod server;
pub mod tools;
pub mod ui;

pub use data_api::{
    bind_named_params, bind_positional_params, DataApiBatchRequest, DataApiConfig,
    DataApiQueryRequest, EndpointCache, NamedEndpoint,
};
pub use metrics::McpMetrics;
pub use oidc::{
    rsa_public_key_to_jwk, sign_hs256_jwt, AuthenticatedPrincipal, JwkRsaKey, JwksDocument,
    OidcJwtVerifier, OidcVerifierConfig,
};
pub use protocol::{
    JsonRpcError, JsonRpcRequest, JsonRpcResponse, McpCallResult, McpContent, McpPrompt,
    McpPromptArgument, McpPromptMessage, McpResource, McpResourceContent, McpResourceTemplate,
    McpToolDefinition, OAuthProtectedResourceMetadata, MCP_PROTOCOL_VERSION,
};
pub use server::McpServer;
pub use tools::CloudSqlToolbox;
pub use ui::render_console_html;
