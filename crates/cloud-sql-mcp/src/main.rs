use std::net::SocketAddr;
use std::time::Duration;

use clap::{Parser, ValueEnum};
use cloud_sql_connector::{Dialer, IpType, RefreshStrategy, ReplicaRouter};
use cloud_sql_guard::{
    AgentContext, GuardConfig, SafeMySqlExecutor, SafePgExecutor, SessionPolicy,
};
use cloud_sql_mcp::{CloudSqlToolbox, McpServer};
use tracing_subscriber::EnvFilter;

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

    /// Bind address when using --transport http (honors Cloud Run PORT via MCP_BIND).
    #[arg(long, env = "MCP_BIND", default_value = "127.0.0.1:8080")]
    bind: SocketAddr,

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

    let toolbox = match cli.instance {
        Some(instance) => {
            let user = cli
                .user
                .ok_or("--user (or CLOUDSQL_USER) is required when --instance is specified")?;

            let mut agent_ctx = AgentContext::new(&cli.agent_name);
            agent_ctx.framework = Some("cloud-sql-mcp".to_string());
            if let Some(model) = cli.agent_model {
                agent_ctx = agent_ctx.with_model(model);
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
                ..Default::default()
            };

            let replica_router =
                if !cli.replicas.is_empty() || cli.discover_replicas || cli.require_replica {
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
                    if let Some(pw) = cli.password {
                        exec = exec.with_password(pw);
                    }
                    if let Some(router) = replica_router {
                        exec = exec.with_replica_router(router);
                    }
                    CloudSqlToolbox::with_executor(exec)
                }
                EngineArg::Mysql => {
                    let mut exec = SafeMySqlExecutor::new(dialer, instance, user, cli.db)
                        .with_iam_auth(cli.iam)
                        .with_ip_type(cli.ip.into())
                        .with_guard_config(guard_cfg);
                    if let Some(pw) = cli.password {
                        exec = exec.with_password(pw);
                    }
                    if let Some(router) = replica_router {
                        exec = exec.with_replica_router(router);
                    }
                    CloudSqlToolbox::with_mysql_executor(exec)
                }
            }
        }
        None => CloudSqlToolbox::dialer_only(dialer),
    };

    let mut server = McpServer::new(toolbox);
    if let Some(token) = cli.http_auth_token {
        server = server.with_http_auth_token(token);
    }

    match cli.transport {
        TransportMode::Stdio => server.serve_stdio().await?,
        TransportMode::Http => server.serve_http(cli.bind).await?,
    }

    Ok(())
}
