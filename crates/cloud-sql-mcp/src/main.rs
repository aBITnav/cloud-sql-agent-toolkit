use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, ValueEnum};
use cloud_sql_guard::secrets::{SecretManagerClient, SECRET_MANAGER_SCHEME};
use cloud_sql_guard::{
    AgentContext, ApprovalQueue, ApprovalWebhookConfig, AuditSink, FirewallPolicy,
    GcpCloudLoggingAuditSink, GuardConfig, InMemoryAuditSink, JsonlFileAuditSink,
    SafeMySqlExecutor, SafePgExecutor, SemanticLayer, SessionPolicy, SqliteAgentMemoryStore,
};
use cloud_sql_mcp::{
    CloudSqlToolbox, DataApiConfig, JwksDocument, McpServer, OAuthProtectedResourceMetadata,
    OidcJwtVerifier, OidcVerifierConfig,
};
use cloudsql_dialer::{AlloyDbDialer, Dialer, IpType, RefreshStrategy, ReplicaRouter};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum LogFormatArg {
    /// Human-readable text logs on stderr.
    Text,
    /// GCP Cloud Logging structured JSON on stderr (auto-parsed by Cloud Run & GKE).
    GcpJson,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum TransportMode {
    /// Line-delimited JSON-RPC over stdin/stdout (Antigravity, Claude Code, Cursor, Zed).
    Stdio,
    /// Streamable HTTP endpoint on POST /mcp + GET /healthz (Cloud Run / GKE).
    Http,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum IpArg {
    Public,
    Private,
    Psc,
}

impl From<IpArg> for IpType {
    fn from(value: IpArg) -> Self {
        match value {
            IpArg::Public => IpType::Public,
            IpArg::Private => IpType::Private,
            IpArg::Psc => IpType::Psc,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum EngineArg {
    Postgres,
    Mysql,
}

#[derive(Debug, Parser)]
#[command(
    name = "cloud-sql-mcp",
    version,
    about = "Native zero-sidecar Rust MCP server for Google Cloud SQL (PostgreSQL & MySQL, mTLS 1.3 + IAM + engine-locked agent guardrails)"
)]
struct Cli {
    /// Target Cloud SQL instance connection name (project:region:instance) or DNS TXT alias.
    /// Omit to run in Admin-API-only discovery & diagnostics mode.
    #[arg(short, long, env = "CLOUDSQL_INSTANCE")]
    instance: Option<String>,

    /// Comma-separated read replica connection names for routing AI agent read-only queries away
    /// from the primary write instance.
    #[arg(long, env = "CLOUDSQL_REPLICAS", value_delimiter = ',')]
    replicas: Vec<String>,

    /// Automatically discover attached read replicas from Cloud SQL Admin API.
    #[arg(long, env = "CLOUDSQL_DISCOVER_REPLICAS", default_value_t = false)]
    discover_replicas: bool,

    /// Fail closed if no healthy read replica is available (never fall back to the write primary).
    #[arg(long, env = "CLOUDSQL_REQUIRE_REPLICA", default_value_t = false)]
    require_replica: bool,

    /// Database engine (postgres or mysql).
    #[arg(long, value_enum, env = "CLOUDSQL_ENGINE", default_value_t = EngineArg::Postgres)]
    engine: EngineArg,

    /// Database username (IAM email or service account; auto-normalized).
    #[arg(short, long, env = "CLOUDSQL_USER")]
    user: Option<String>,

    /// Optional password (omit when using --iam).
    #[arg(long, env = "CLOUDSQL_PASSWORD")]
    password: Option<String>,

    /// Database / schema name.
    #[arg(short, long, env = "CLOUDSQL_DB", default_value = "postgres")]
    db: String,

    /// Enable automatic Cloud SQL IAM database authentication.
    #[arg(long, env = "CLOUDSQL_IAM", default_value_t = true)]
    iam: bool,

    /// Impersonate a target GCP service account (e.g., agent-ro@proj.iam.gserviceaccount.com)
    /// without static JSON key files.
    #[arg(long, env = "CLOUDSQL_IMPERSONATE_SA")]
    impersonate_service_account: Option<String>,

    /// Network IP type (public, private, psc).
    #[arg(long, value_enum, env = "CLOUDSQL_IP_TYPE", default_value_t = IpArg::Public)]
    ip: IpArg,

    /// MCP transport mode (stdio or http).
    #[arg(long, value_enum, env = "MCP_TRANSPORT", default_value_t = TransportMode::Stdio)]
    transport: TransportMode,

    /// Bind address when using --transport http. Defaults to `0.0.0.0:$PORT` when Cloud Run's
    /// `PORT` env var is set, otherwise `127.0.0.1:8080`.
    #[arg(long, env = "MCP_BIND")]
    bind: Option<SocketAddr>,

    /// Require `Authorization: Bearer <token>` on POST /mcp in HTTP transport mode.
    #[arg(long, env = "MCP_AUTH_TOKEN")]
    http_auth_token: Option<String>,

    /// Disable pre-flight EXPLAIN cost gate (not recommended for production).
    #[arg(long, default_value_t = false)]
    no_explain_gate: bool,

    /// Maximum rows returned to the LLM per query.
    #[arg(long, default_value_t = 50)]
    max_rows: usize,

    /// Approximate maximum output tokens per tool call.
    #[arg(long, default_value_t = 2000)]
    max_tokens: usize,

    /// Disable automatic PII redaction (not recommended for production).
    #[arg(long, default_value_t = false)]
    no_pii_redaction: bool,

    /// Opt-in: enable transactional dry_run_migration (BEGIN ... ROLLBACK) tool.
    #[arg(long, default_value_t = false)]
    allow_dry_run: bool,

    /// Statement timeout in seconds.
    #[arg(long, default_value_t = 15)]
    statement_timeout_secs: u64,

    /// Agent name recorded in W3C sqlcommenter tags for Cloud SQL Query Insights.
    #[arg(long, env = "CLOUDSQL_AGENT_NAME", default_value = "cloud-sql-mcp")]
    agent_name: String,

    /// Optional LLM model identifier recorded in W3C sqlcommenter tags.
    #[arg(long, env = "CLOUDSQL_AGENT_MODEL")]
    agent_model: Option<String>,

    /// Path to a JSON FirewallPolicy file (table allow/deny lists, tenant scope, quotas).
    #[arg(long, env = "CLOUDSQL_POLICY_FILE")]
    policy_file: Option<PathBuf>,

    /// Mandatory tenant isolation column (requires --tenant-value).
    #[arg(long, env = "CLOUDSQL_TENANT_COLUMN")]
    tenant_column: Option<String>,

    /// Mandatory tenant isolation value matched against --tenant-column.
    #[arg(long, env = "CLOUDSQL_TENANT_VALUE")]
    tenant_value: Option<String>,

    /// Maximum queries per minute per agent (60s sliding window).
    #[arg(long, env = "CLOUDSQL_MAX_QPM")]
    max_qpm: Option<u32>,

    /// Maximum rows returned per minute per agent (60s sliding window).
    #[arg(long, env = "CLOUDSQL_MAX_ROWS_PER_MIN")]
    max_rows_per_min: Option<usize>,

    /// Append structured JSONL audit logs for every allowed/blocked query to this file.
    #[arg(long, env = "CLOUDSQL_AUDIT_LOG")]
    audit_log: Option<PathBuf>,

    /// Enable the Stateless Serverless HTTP Data API (POST /v1/query, POST /v1/batch, /v1/endpoints).
    #[arg(long, env = "CLOUDSQL_ENABLE_DATA_API", default_value_t = false)]
    enable_data_api: bool,

    /// Optional JSON file defining declarative named parameterized HTTP endpoints (implies --enable-data-api).
    #[arg(long, env = "CLOUDSQL_ENDPOINTS_FILE")]
    endpoints_file: Option<PathBuf>,

    /// Advertise RFC 9728 OAuth 2.1 protected resource metadata at /.well-known/oauth-protected-resource
    /// with this canonical resource URL (e.g., https://cloud-sql-mcp-xxx.run.app).
    #[arg(long, env = "MCP_OAUTH_RESOURCE_URL")]
    oauth_resource_url: Option<String>,

    /// Trusted OAuth 2.1 / OIDC authorization server issuer URL(s) (defaults to https://accounts.google.com).
    #[arg(long, env = "MCP_OAUTH_ISSUERS", value_delimiter = ',')]
    oauth_issuers: Vec<String>,

    /// Enable the Human-in-the-Loop (HITL) Write Approval Queue (propose_write, list_proposals,
    /// and HTTP /v1/approvals/* routes).
    #[arg(long, env = "CLOUDSQL_ENABLE_APPROVALS", default_value_t = false)]
    enable_approvals: bool,

    /// Path to a declarative Business Semantic Layer JSON file (enables query_metric tool and
    /// cloudsql://semantic/catalog MCP resource).
    #[arg(long, env = "CLOUDSQL_SEMANTIC_LAYER")]
    semantic_layer: Option<PathBuf>,

    /// Path to a SQLite database for persistent Agent Memory & Workflow Checkpointing
    /// (enables remember_fact and recall_memories MCP tools; use ':memory:' for ephemeral).
    #[arg(long, env = "CLOUDSQL_MEMORY_DB")]
    memory_db: Option<String>,

    /// Audit log formatting mode (text or gcp-json for Cloud Run / GKE Cloud Logging).
    #[arg(long, value_enum, env = "CLOUDSQL_LOG_FORMAT", default_value_t = LogFormatArg::Text)]
    log_format: LogFormatArg,

    /// Optional GCP project ID attached to Cloud Logging trace correlation fields.
    #[arg(long, env = "GOOGLE_CLOUD_PROJECT")]
    gcp_project: Option<String>,

    /// Optional Google Cloud AlloyDB instance URI
    /// (`projects/{project}/locations/{region}/clusters/{cluster}/instances/{instance}`).
    #[arg(long, env = "ALLOYDB_INSTANCE")]
    alloydb_instance: Option<String>,

    /// Connect to AlloyDB Managed Connection Pooling (port 6432 instead of direct port 5433).
    #[arg(long, env = "ALLOYDB_MANAGED_POOL", default_value_t = false)]
    alloydb_managed_pool: bool,

    /// Maximum size of the engine-locked read-only `bb8` session pool (0 disables pooling).
    #[arg(long, env = "CLOUDSQL_READONLY_POOL_SIZE", default_value_t = 0)]
    readonly_pool_size: u32,

    /// Durable file path persisting HITL write proposals across Cloud Run restarts (implies --enable-approvals).
    #[arg(long, env = "CLOUDSQL_APPROVALS_FILE")]
    approvals_file: Option<PathBuf>,

    /// Webhook URL notified whenever an agent stages a write proposal via `propose_write`.
    #[arg(long, env = "CLOUDSQL_APPROVAL_WEBHOOK_URL")]
    approval_webhook_url: Option<String>,

    /// Optional HMAC-SHA256 secret (or `sm://...` URI) signing `X-CloudSQL-Signature-256` on webhooks.
    #[arg(long, env = "CLOUDSQL_APPROVAL_WEBHOOK_SECRET")]
    approval_webhook_secret: Option<String>,

    /// Serve the embedded zero-dependency HITL Approval & Firewall Audit Console at `GET /ui`.
    #[arg(long, env = "CLOUDSQL_ENABLE_UI", default_value_t = false)]
    enable_ui: bool,

    /// Optional OIDC JWKS JSON file path for RS256 Bearer JWT verification.
    #[arg(long, env = "MCP_OIDC_JWKS_FILE")]
    oidc_jwks_file: Option<PathBuf>,

    /// Optional live OIDC JWKS URL (e.g., https://www.googleapis.com/oauth2/v3/certs).
    #[arg(long, env = "MCP_OIDC_JWKS_URL")]
    oidc_jwks_url: Option<String>,

    /// Optional HS256 shared secret (or `sm://...` URI) for JWT verification.
    #[arg(long, env = "MCP_OIDC_HS256_SECRET")]
    oidc_hs256_secret: Option<String>,

    /// Expected JWT `aud` audience when OIDC verification is enabled.
    #[arg(long, env = "MCP_OIDC_AUDIENCE")]
    oidc_audience: Option<String>,

    /// JWT claim name carrying the caller's tenant ID (default: `tenant_id`).
    #[arg(long, env = "MCP_OIDC_TENANT_CLAIM", default_value = "tenant_id")]
    oidc_tenant_claim: String,

    /// SQL column dynamically bound to the verified JWT's tenant claim per request.
    #[arg(long, env = "MCP_OIDC_TENANT_COLUMN")]
    oidc_tenant_column: Option<String>,

    /// Comma-separated verified emails allowed to approve/reject/execute HITL proposals (Separation of Duties).
    #[arg(long, env = "MCP_APPROVER_EMAILS", value_delimiter = ',')]
    approver_emails: Vec<String>,

    /// Comma-separated JWT roles allowed to approve/reject/execute HITL proposals.
    #[arg(long, env = "MCP_APPROVER_ROLES", value_delimiter = ',')]
    approver_roles: Vec<String>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Always write logs to stderr so stdout stays pure JSON-RPC in stdio mode.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    let mut dialer_builder = Dialer::builder()
        .with_iam_auth(cli.iam)
        .with_ip_type(cli.ip.into())
        .with_refresh_strategy(RefreshStrategy::Lazy)
        .with_user_agent_suffix("cloud-sql-mcp");

    if let Some(sa) = &cli.impersonate_service_account {
        dialer_builder = dialer_builder.with_impersonate_service_account(sa);
    }

    let dialer = dialer_builder.build().await?;

    // Resolve optional sm:// Google Secret Manager URIs for passwords and HTTP auth tokens.
    let secret_client = SecretManagerClient::new(dialer.token_provider())?;
    let resolved_password = match &cli.password {
        Some(raw) if raw.trim().starts_with(SECRET_MANAGER_SCHEME) => {
            Some(secret_client.resolve_maybe_secret(raw).await?)
        }
        other => other.clone(),
    };
    let resolved_http_token = match &cli.http_auth_token {
        Some(raw) if raw.trim().starts_with(SECRET_MANAGER_SCHEME) => {
            Some(secret_client.resolve_maybe_secret(raw).await?)
        }
        other => other.clone(),
    };
    let resolved_webhook_secret = match &cli.approval_webhook_secret {
        Some(raw) if raw.trim().starts_with(SECRET_MANAGER_SCHEME) => {
            Some(secret_client.resolve_maybe_secret(raw).await?)
        }
        other => other.clone(),
    };
    let resolved_oidc_hs256 = match &cli.oidc_hs256_secret {
        Some(raw) if raw.trim().starts_with(SECRET_MANAGER_SCHEME) => {
            Some(secret_client.resolve_maybe_secret(raw).await?)
        }
        other => other.clone(),
    };

    let ui_audit_ring = if cli.enable_ui {
        Some(Arc::new(InMemoryAuditSink::new()))
    } else {
        None
    };

    let audit_sink: Option<Arc<dyn AuditSink>> = match (cli.log_format, cli.audit_log) {
        (LogFormatArg::GcpJson, _) => {
            Some(Arc::new(GcpCloudLoggingAuditSink::stderr(cli.gcp_project)))
        }
        (LogFormatArg::Text, Some(log_path)) => Some(Arc::new(JsonlFileAuditSink::new(log_path))),
        (LogFormatArg::Text, None) => ui_audit_ring
            .as_ref()
            .map(|r| Arc::clone(r) as Arc<dyn AuditSink>),
    };

    let target_instance = cli.alloydb_instance.clone().or(cli.instance);
    let alloydb_dialer = if cli.alloydb_instance.is_some() {
        let mut ab = AlloyDbDialer::builder()
            .with_token_provider(dialer.token_provider())
            .with_ip_type(cli.ip.into())
            .with_managed_connection_pool(cli.alloydb_managed_pool);
        if let Some(sa) = &cli.impersonate_service_account {
            ab = ab.with_impersonate_service_account(sa);
        }
        Some(ab.build().await?)
    } else {
        None
    };

    let mut toolbox = match target_instance {
        Some(instance) => {
            let user = cli
                .user
                .ok_or("--user (or CLOUDSQL_USER) is required when --instance or --alloydb-instance is specified")?;

            let mut agent_ctx = AgentContext::new(&cli.agent_name);
            agent_ctx.framework = Some("cloud-sql-mcp".to_string());
            if let Some(model) = cli.agent_model {
                agent_ctx = agent_ctx.with_model(model);
            }

            let mut firewall = match &cli.policy_file {
                Some(path) => FirewallPolicy::from_file(path)?,
                None => FirewallPolicy::default(),
            };
            if let (Some(col), Some(val)) = (&cli.tenant_column, &cli.tenant_value) {
                firewall = firewall.with_tenant_scope(col, val);
            }
            if cli.max_qpm.is_some() || cli.max_rows_per_min.is_some() {
                let qpm = cli.max_qpm.or(firewall.max_queries_per_minute);
                let rpm = cli.max_rows_per_min.or(firewall.max_rows_per_minute);
                firewall = firewall.with_quotas(qpm, rpm);
            }

            let guard_cfg = GuardConfig {
                session_policy: SessionPolicy::read_only_locked()
                    .with_statement_timeout(Duration::from_secs(cli.statement_timeout_secs)),
                enable_explain_gate: !cli.no_explain_gate,
                max_rows: cli.max_rows,
                max_output_tokens: cli.max_tokens,
                redact_pii: !cli.no_pii_redaction,
                allow_dry_run: cli.allow_dry_run,
                agent_context: Some(agent_ctx),
                firewall,
                ..Default::default()
            };

            let replica_router = if alloydb_dialer.is_none()
                && (!cli.replicas.is_empty() || cli.discover_replicas || cli.require_replica)
            {
                let router = ReplicaRouter::new(dialer.clone(), &instance)
                    .with_replicas(cli.replicas.clone())
                    .with_require_replica(cli.require_replica);
                if cli.discover_replicas {
                    let _ = router.discover_replicas().await;
                }
                Some(router)
            } else {
                None
            };

            match cli.engine {
                EngineArg::Postgres => {
                    let mut exec = SafePgExecutor::new(dialer, instance, user, cli.db)
                        .with_guard_config(guard_cfg);
                    if let Some(alloy) = alloydb_dialer {
                        exec = exec.with_alloydb_dialer(alloy);
                    }
                    if let Some(pw) = resolved_password {
                        exec = exec.with_password(pw);
                    }
                    if let Some(router) = replica_router {
                        exec = exec.with_replica_router(router);
                    }
                    if let Some(sink) = audit_sink {
                        exec = exec.with_audit_sink(sink);
                    }
                    if cli.readonly_pool_size > 0 {
                        exec = exec.with_readonly_pool(cli.readonly_pool_size);
                    }
                    CloudSqlToolbox::with_executor(exec)
                }
                EngineArg::Mysql => {
                    let mut exec = SafeMySqlExecutor::new(dialer, instance, user, cli.db)
                        .with_iam_auth(cli.iam)
                        .with_ip_type(cli.ip.into())
                        .with_guard_config(guard_cfg);
                    if let Some(pw) = resolved_password {
                        exec = exec.with_password(pw);
                    }
                    if let Some(router) = replica_router {
                        exec = exec.with_replica_router(router);
                    }
                    if let Some(sink) = audit_sink {
                        exec = exec.with_audit_sink(sink);
                    }
                    CloudSqlToolbox::with_mysql_executor(exec)
                }
            }
        }
        None => CloudSqlToolbox::dialer_only(dialer),
    };

    if cli.enable_approvals || cli.approvals_file.is_some() {
        let mut queue = match &cli.approvals_file {
            Some(p) => ApprovalQueue::open_file(p)?,
            None => ApprovalQueue::new(),
        };
        if let Some(url) = cli.approval_webhook_url {
            queue = queue.with_webhook(ApprovalWebhookConfig {
                url,
                secret: resolved_webhook_secret,
                timeout_secs: 10,
            });
        }
        toolbox = toolbox.with_approval_queue(queue);
    }
    if let Some(sem_path) = cli.semantic_layer {
        let layer = SemanticLayer::from_file(sem_path)?;
        toolbox = toolbox.with_semantic_layer(layer);
    }
    if let Some(mem_path) = cli.memory_db {
        let store = if mem_path == ":memory:" {
            SqliteAgentMemoryStore::in_memory().await?
        } else {
            SqliteAgentMemoryStore::open_file(mem_path).await?
        };
        toolbox = toolbox.with_memory_store(store);
    }

    let mut server = McpServer::new(toolbox);
    if let Some(token) = resolved_http_token {
        server = server.with_http_auth_token(token);
    }
    if cli.enable_ui {
        server = server.with_ui_enabled(true);
        if let Some(ring) = ui_audit_ring {
            server = server.with_audit_viewer(ring);
        }
    }
    if cli.oidc_jwks_file.is_some() || cli.oidc_jwks_url.is_some() || resolved_oidc_hs256.is_some()
    {
        let jwks = if let Some(path) = &cli.oidc_jwks_file {
            OidcJwtVerifier::load_jwks_file(path)?
        } else if let Some(url) = &cli.oidc_jwks_url {
            OidcJwtVerifier::fetch_jwks_url(url)
                .await
                .map_err(std::io::Error::other)?
        } else {
            JwksDocument::default()
        };
        let issuers = if cli.oauth_issuers.is_empty() {
            vec!["https://accounts.google.com".to_string()]
        } else {
            cli.oauth_issuers.clone()
        };
        server = server.with_oidc_verifier(OidcJwtVerifier::new(OidcVerifierConfig {
            allowed_issuers: issuers,
            expected_audience: cli.oidc_audience.clone(),
            jwks,
            hs256_secret: resolved_oidc_hs256,
            tenant_claim: cli.oidc_tenant_claim.clone(),
            tenant_column: cli.oidc_tenant_column.clone(),
            approver_emails: cli.approver_emails.iter().cloned().collect(),
            approver_roles: cli.approver_roles.iter().cloned().collect(),
            clock_skew_secs: 60,
        }));
    }
    if let Some(ep_path) = cli.endpoints_file {
        let data_cfg = DataApiConfig::from_file(ep_path)?;
        server = server.with_data_api(data_cfg);
    } else if cli.enable_data_api {
        server = server.with_data_api(DataApiConfig::enabled());
    }
    if let Some(resource_url) = cli.oauth_resource_url {
        let issuers = if cli.oauth_issuers.is_empty() {
            vec!["https://accounts.google.com".to_string()]
        } else {
            cli.oauth_issuers.clone()
        };
        server = server.with_oauth_metadata(OAuthProtectedResourceMetadata {
            resource: resource_url,
            authorization_servers: issuers,
            bearer_methods_supported: vec!["header".to_string()],
            scopes_supported: vec![
                "openid".to_string(),
                "https://www.googleapis.com/auth/sqlservice.login".to_string(),
            ],
        });
    }

    let bind_addr: SocketAddr = match cli.bind {
        Some(addr) => addr,
        None => match std::env::var("PORT")
            .ok()
            .and_then(|p| p.parse::<u16>().ok())
        {
            Some(port) => SocketAddr::from(([0, 0, 0, 0], port)),
            None => SocketAddr::from(([127, 0, 0, 1], 8080)),
        },
    };

    match cli.transport {
        TransportMode::Stdio => server.serve_stdio().await?,
        TransportMode::Http => {
            let listener = tokio::net::TcpListener::bind(bind_addr).await?;
            server
                .serve_http_with_shutdown(listener, shutdown_signal())
                .await?;
        }
    }

    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
