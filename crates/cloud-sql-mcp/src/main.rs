use std::net::SocketAddr;
use std::time::Duration;

use clap::{Parser, ValueEnum};
use cloud_sql_connector::{Dialer, IpType, RefreshStrategy};
use cloud_sql_guard::{AgentContext, GuardConfig, SafePgExecutor, SessionPolicy};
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

#[derive(Debug, Parser)]
#[command(
    name = "cloud-sql-mcp",
    version,
    about = "Native zero-sidecar Rust MCP server for Google Cloud SQL (mTLS 1.3 + IAM + engine-locked agent guardrails)"
)]
struct Cli {
    /// Target Cloud SQL instance connection name (project:region:instance).
    /// Omit to run in Admin-API-only discovery & diagnostics mode.
    #[arg(short, long, env = "CLOUDSQL_INSTANCE")]
    instance: Option<String>,

    /// PostgreSQL username (IAM email or service account; .gserviceaccount.com auto-stripped).
    #[arg(short, long, env = "CLOUDSQL_USER")]
    user: Option<String>,

    /// Optional password (omit when using --iam).
    #[arg(long, env = "CLOUDSQL_PASSWORD")]
    password: Option<String>,

    /// PostgreSQL database name.
    #[arg(short, long, env = "CLOUDSQL_DB", default_value = "postgres")]
    db: String,

    /// Enable automatic Cloud SQL IAM database authentication.
    #[arg(long, env = "CLOUDSQL_IAM", default_value_t = true)]
    iam: bool,

    /// Network IP type (public, private, psc).
    #[arg(long, value_enum, env = "CLOUDSQL_IP_TYPE", default_value_t = IpArg::Public)]
    ip: IpArg,

    /// MCP transport mode (stdio or http).
    #[arg(long, value_enum, env = "MCP_TRANSPORT", default_value_t = TransportMode::Stdio)]
    transport: TransportMode,

    /// Bind address when using --transport http.
    #[arg(long, env = "MCP_BIND", default_value = "127.0.0.1:8080")]
    bind: SocketAddr,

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
    // Always write logs to stderr so stdout stays pure JSON-RPC in stdio mode!
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    let dialer = Dialer::builder()
        .with_iam_auth(cli.iam)
        .with_ip_type(cli.ip.into())
        .with_refresh_strategy(RefreshStrategy::Lazy)
        .with_user_agent_suffix("cloud-sql-mcp")
        .build()
        .await?;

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

            let mut exec =
                SafePgExecutor::new(dialer, instance, user, cli.db).with_guard_config(guard_cfg);
            if let Some(pw) = cli.password {
                exec = exec.with_password(pw);
            }
            CloudSqlToolbox::with_executor(exec)
        }
        None => CloudSqlToolbox::dialer_only(dialer),
    };

    let server = McpServer::new(toolbox);
    match cli.transport {
        TransportMode::Stdio => server.serve_stdio().await?,
        TransportMode::Http => server.serve_http(cli.bind).await?,
    }

    Ok(())
}
