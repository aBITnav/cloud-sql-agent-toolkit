use std::process::ExitCode;

use cargo_cloud_sql::{build_child_env, parse_human_duration, ConnectionEnvSpec, EngineKind};
use clap::{Args, Parser, Subcommand, ValueEnum};
use cloud_sql_connector::{CheckStatus, DiagOptions, DialOptions, Dialer, IpType, RefreshStrategy};
use serde_json::json;
use tokio::process::Command;
use tracing_subscriber::EnvFilter;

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

impl From<EngineArg> for EngineKind {
    fn from(value: EngineArg) -> Self {
        match value {
            EngineArg::Postgres => EngineKind::Postgres,
            EngineArg::Mysql => EngineKind::Mysql,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "cargo-cloud-sql",
    version,
    about = "Zero-proxy Cargo subcommand for Google Cloud SQL: sqlx prepare, backup-verified migrations, structured doctor diagnostics, and ephemeral mTLS+IAM tunnels"
)]
struct Cli {
    /// Impersonate a target GCP service account without static JSON key files.
    #[arg(long, global = true, env = "CLOUDSQL_IMPERSONATE_SA")]
    impersonate_service_account: Option<String>,

    /// Override the Cloud SQL Admin API base URL (advanced / testing).
    #[arg(long, global = true, hide = true, env = "CLOUDSQL_ADMIN_API_URL")]
    admin_api_url: Option<String>,

    /// Override the Cloud SQL server-side proxy port (default 3307; testing).
    #[arg(long, global = true, hide = true, env = "CLOUDSQL_SERVER_PORT")]
    server_port: Option<u16>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run `cargo sqlx prepare` against Cloud SQL over an ephemeral mTLS 1.3 + IAM loopback tunnel.
    Prepare(PrepareArgs),

    /// Execute any command (cargo test, sqlx migrate run, diesel, sea-orm-cli, psql) with an
    /// auto-injected Cloud SQL DATABASE_URL and optional pre-migration backup/PITR verification.
    Run(RunArgs),

    /// Run structured connectivity, IAM flag, backup/PITR, and mTLS 1.3 diagnostics (supports --json).
    Doctor(DoctorArgs),

    /// List Google Cloud SQL instances in a GCP project.
    Ls(LsArgs),

    /// Start a lightweight in-process local mTLS+IAM loopback proxy printing the ready DATABASE_URL.
    Proxy(ProxyArgs),
}

#[derive(Debug, Args)]
struct ConnectionCommon {
    /// Cloud SQL instance connection name (project:region:instance).
    #[arg(short, long, env = "CLOUDSQL_INSTANCE")]
    instance: String,

    /// Database username (IAM email or service account; auto-normalized when --iam is set).
    #[arg(short, long, env = "CLOUDSQL_USER", default_value = "postgres")]
    user: String,

    /// Optional database password (omit when using --iam).
    #[arg(long, env = "CLOUDSQL_PASSWORD")]
    password: Option<String>,

    /// Database / schema name.
    #[arg(short, long, env = "CLOUDSQL_DB", default_value = "postgres")]
    db: String,

    /// Database engine (postgres or mysql).
    #[arg(long, value_enum, default_value_t = EngineArg::Postgres)]
    engine: EngineArg,

    /// Enable automatic Cloud SQL IAM database authentication.
    #[arg(long, env = "CLOUDSQL_IAM", default_value_t = false)]
    iam: bool,

    /// Network IP type (public, private, psc).
    #[arg(long, value_enum, env = "CLOUDSQL_IP_TYPE", default_value_t = IpArg::Public)]
    ip: IpArg,
}

#[derive(Debug, Args)]
struct PrepareArgs {
    #[command(flatten)]
    conn: ConnectionCommon,

    /// Pass `--workspace` to `cargo sqlx prepare`.
    #[arg(long, default_value_t = false)]
    workspace: bool,

    /// Extra arguments forwarded verbatim to `cargo sqlx prepare`.
    #[arg(last = true)]
    extra_args: Vec<String>,
}

#[derive(Debug, Args)]
struct RunArgs {
    #[command(flatten)]
    conn: ConnectionCommon,

    /// Lock the PostgreSQL session read-only (`PGOPTIONS=-c cloudsql_session_read_only=locked`).
    #[arg(long, default_value_t = false)]
    readonly_locked: bool,

    /// Verify automated backups, PITR, and a fresh successful backup exist BEFORE running the command.
    /// Exits with code 2 if unsafe.
    #[arg(long, default_value_t = false)]
    verify_backup: bool,

    /// Maximum acceptable backup age when --verify-backup is set (e.g., 24h, 6h, 30m).
    #[arg(long, default_value = "24h")]
    max_backup_age: String,

    /// Emit machine-readable JSON on backup verification failure.
    #[arg(long, default_value_t = false)]
    json: bool,

    /// Command and arguments to run inside the ephemeral tunnel (after `--`).
    #[arg(required = true, last = true)]
    cmd: Vec<String>,
}

#[derive(Debug, Args)]
struct DoctorArgs {
    /// Cloud SQL instance connection name (project:region:instance).
    #[arg(short, long, env = "CLOUDSQL_INSTANCE")]
    instance: String,

    /// Validate IAM database authentication & database flags.
    #[arg(long, env = "CLOUDSQL_IAM", default_value_t = false)]
    iam: bool,

    /// Network IP type to test (public, private, psc).
    #[arg(long, value_enum, env = "CLOUDSQL_IP_TYPE", default_value_t = IpArg::Public)]
    ip: IpArg,

    /// Skip backup/PITR readiness check.
    #[arg(long, default_value_t = false)]
    skip_backup: bool,

    /// Emit structured JSON output (ideal for AI coding agents and CI pipelines).
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Args)]
struct LsArgs {
    /// GCP project ID.
    #[arg(short, long, env = "GOOGLE_CLOUD_PROJECT")]
    project: String,

    /// Emit structured JSON output.
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Args)]
struct ProxyArgs {
    #[command(flatten)]
    conn: ConnectionCommon,

    /// Local TCP port to bind on 127.0.0.1 (0 picks a collision-free ephemeral port).
    #[arg(short, long, default_value_t = 0)]
    port: u16,

    /// Lock the printed PostgreSQL URL to cloudsql_session_read_only=locked.
    #[arg(long, default_value_t = false)]
    readonly_locked: bool,
}

async fn build_dialer(
    cli: &Cli,
    iam: bool,
    ip: IpType,
    strategy: RefreshStrategy,
) -> cloud_sql_connector::Result<Dialer> {
    let mut builder = Dialer::builder()
        .with_iam_auth(iam)
        .with_ip_type(ip)
        .with_refresh_strategy(strategy)
        .with_user_agent_suffix("cargo-cloud-sql");

    if let Some(sa) = &cli.impersonate_service_account {
        builder = builder.with_impersonate_service_account(sa);
    }
    if let Some(url) = &cli.admin_api_url {
        builder = builder.with_admin_api_base_url(url);
    }
    if let Some(port) = cli.server_port {
        builder = builder.with_server_port(port);
    }

    builder.build().await
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
        )
        .init();

    // Support both `cargo cloud-sql <subcommand>` (Cargo passes "cloud-sql" as argv[1])
    // and direct `cargo-cloud-sql <subcommand>`.
    let mut raw_args: Vec<String> = std::env::args().collect();
    if raw_args.get(1).map(String::as_str) == Some("cloud-sql") {
        raw_args.remove(1);
    }

    let cli = Cli::parse_from(raw_args);

    match run_cli(&cli).await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run_cli(cli: &Cli) -> Result<ExitCode, Box<dyn std::error::Error>> {
    match &cli.command {
        Commands::Prepare(args) => {
            let dialer = build_dialer(
                cli,
                args.conn.iam,
                args.conn.ip.into(),
                RefreshStrategy::Lazy,
            )
            .await?;
            let proxy = dialer
                .local_proxy_with_options(
                    &args.conn.instance,
                    DialOptions::new()
                        .with_iam_auth(args.conn.iam)
                        .with_ip_type(args.conn.ip.into()),
                )
                .await?;
            let port = proxy.port().expect("TCP proxy always has a port");

            let env = build_child_env(&ConnectionEnvSpec {
                engine: args.conn.engine.into(),
                port,
                user: args.conn.user.clone(),
                password: args.conn.password.clone(),
                database: args.conn.db.clone(),
                iam_auth: args.conn.iam,
                readonly_locked: false,
            });

            let mut cmd = Command::new("cargo");
            cmd.arg("sqlx").arg("prepare");
            if args.workspace {
                cmd.arg("--workspace");
            }
            cmd.args(&args.extra_args);
            cmd.envs(env);

            let status = cmd.status().await?;
            drop(proxy);
            dialer.close().await;
            Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
        }

        Commands::Run(args) => {
            let dialer = build_dialer(
                cli,
                args.conn.iam,
                args.conn.ip.into(),
                RefreshStrategy::Lazy,
            )
            .await?;

            if args.verify_backup {
                let max_age = parse_human_duration(&args.max_backup_age)?;
                let report = dialer
                    .verify_backup_safety(&args.conn.instance, max_age)
                    .await?;
                if !report.safe {
                    if args.json {
                        println!("{}", serde_json::to_string_pretty(&report)?);
                    } else {
                        eprintln!(
                            "BACKUP SAFETY GUARD BLOCKED EXECUTION for '{}':",
                            report.instance
                        );
                        for issue in &report.issues {
                            eprintln!("  - {issue}");
                        }
                    }
                    dialer.close().await;
                    return Ok(ExitCode::from(2));
                }
            }

            let proxy = dialer
                .local_proxy_with_options(
                    &args.conn.instance,
                    DialOptions::new()
                        .with_iam_auth(args.conn.iam)
                        .with_ip_type(args.conn.ip.into()),
                )
                .await?;
            let port = proxy.port().expect("TCP proxy always has a port");

            let env = build_child_env(&ConnectionEnvSpec {
                engine: args.conn.engine.into(),
                port,
                user: args.conn.user.clone(),
                password: args.conn.password.clone(),
                database: args.conn.db.clone(),
                iam_auth: args.conn.iam,
                readonly_locked: args.readonly_locked,
            });

            let program = &args.cmd[0];
            let mut cmd = Command::new(program);
            cmd.args(&args.cmd[1..]);
            cmd.envs(env);

            let status = cmd.status().await?;
            drop(proxy);
            dialer.close().await;
            Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
        }

        Commands::Doctor(args) => {
            let dialer = build_dialer(cli, args.iam, args.ip.into(), RefreshStrategy::Lazy).await?;
            let report = dialer
                .diagnose(
                    &args.instance,
                    &DiagOptions {
                        iam_auth: Some(args.iam),
                        ip_types: Some(vec![args.ip.into()]),
                        check_backup: !args.skip_backup,
                        ..Default::default()
                    },
                )
                .await;

            if args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("Cloud SQL Doctor Report — {}", report.instance);
                println!("Overall: {:?}", report.overall);
                for check in &report.checks {
                    let badge = match check.status {
                        CheckStatus::Pass => "[PASS]",
                        CheckStatus::Warn => "[WARN]",
                        CheckStatus::Fail => "[FAIL]",
                        CheckStatus::Skip => "[SKIP]",
                    };
                    println!("  {badge} {}: {}", check.title, check.detail);
                    if let Some(rem) = &check.remediation {
                        println!("         Fix: {}", rem.summary);
                        if let Some(cmd) = &rem.command {
                            println!("         Run: {cmd}");
                        }
                    }
                }
            }

            dialer.close().await;
            if report.is_healthy() {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::FAILURE)
            }
        }

        Commands::Ls(args) => {
            let dialer = build_dialer(cli, false, IpType::Public, RefreshStrategy::Lazy).await?;
            let instances = dialer.list_instances(&args.project).await?;
            if args.json {
                println!("{}", serde_json::to_string_pretty(&instances)?);
            } else if instances.is_empty() {
                println!(
                    "No Cloud SQL instances found in project '{}'.",
                    args.project
                );
            } else {
                println!(
                    "{:<42} {:<14} {:<10} {:<14} BACKUP/PITR",
                    "CONNECTION NAME", "VERSION", "STATE", "IPS"
                );
                for inst in &instances {
                    let ips: Vec<&str> = inst
                        .ip_addresses
                        .iter()
                        .map(|i| i.ip_type.as_str())
                        .collect();
                    let backup = inst
                        .settings
                        .as_ref()
                        .and_then(|s| s.backup_configuration.as_ref());
                    let b_str = match backup {
                        Some(b)
                            if b.enabled
                                && (b.point_in_time_recovery_enabled || b.binary_log_enabled) =>
                        {
                            "backup+PITR"
                        }
                        Some(b) if b.enabled => "backup-only",
                        _ => "disabled",
                    };
                    println!(
                        "{:<42} {:<14} {:<10} {:<14} {}",
                        inst.canonical_connection_name(),
                        inst.database_version.as_deref().unwrap_or("-"),
                        inst.state.as_deref().unwrap_or("-"),
                        ips.join(","),
                        b_str
                    );
                }
            }
            dialer.close().await;
            Ok(ExitCode::SUCCESS)
        }

        Commands::Proxy(args) => {
            let dialer = build_dialer(
                cli,
                args.conn.iam,
                args.conn.ip.into(),
                RefreshStrategy::Background,
            )
            .await?;

            // Pre-warm metadata and ephemeral certs so first client connection is instant.
            dialer.warmup(&args.conn.instance).await?;

            let proxy = dialer
                .local_proxy_on_port(
                    &args.conn.instance,
                    DialOptions::new()
                        .with_iam_auth(args.conn.iam)
                        .with_ip_type(args.conn.ip.into()),
                    args.port,
                )
                .await?;
            let port = proxy.port().expect("TCP proxy always has a port");

            let env = build_child_env(&ConnectionEnvSpec {
                engine: args.conn.engine.into(),
                port,
                user: args.conn.user.clone(),
                password: args.conn.password.clone(),
                database: args.conn.db.clone(),
                iam_auth: args.conn.iam,
                readonly_locked: args.readonly_locked,
            });

            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "instance": args.conn.instance,
                    "listen": format!("127.0.0.1:{port}"),
                    "database_url": env.get("DATABASE_URL"),
                    "iam_auth": args.conn.iam,
                    "readonly_locked": args.readonly_locked,
                }))?
            );

            tokio::signal::ctrl_c().await?;
            drop(proxy);
            dialer.close().await;
            Ok(ExitCode::SUCCESS)
        }
    }
}
