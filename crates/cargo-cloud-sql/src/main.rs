use std::path::PathBuf;
use std::process::ExitCode;

use cargo_cloud_sql::{
    audit_iam_chain, build_child_env, check_tf_drift, create_agent_sandbox, execute_doctor,
    execute_guarded_command, execute_insights, execute_lint_path, execute_list_instances,
    execute_schema_diff, format_doctor_human, generate_bq_federated_sql, generate_wif_scaffold,
    list_agent_sandboxes, parse_human_duration, prune_expired_sandboxes, pull_sanitized_sample,
    CloudSqlEmulator, ConnectionEnvSpec, DesiredInstanceSpec, EmulatorConfig, EngineKind,
    PullSampleOptions, RunCommandOptions, RunOutcome, WifScaffoldOptions,
};
use clap::{Args, Parser, Subcommand, ValueEnum};
use cloud_sql_connector::{BranchCreateOptions, DialOptions, Dialer, IpType, RefreshStrategy};
use cloud_sql_guard::{
    format_insights_human, format_lint_report_human, format_plan_diff_human,
    format_schema_diff_human, InsightsConfig, SafePgExecutor, SqlDialectKind,
};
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

    /// Lint SQL migration file(s) for zero-downtime production lock hazards (optionally enriched
    /// with live Cloud SQL table row counts over mTLS).
    Lint(LintArgs),

    /// Zero-proxy schema diff & drift detection between two Cloud SQL instances (e.g., staging vs. prod).
    Diff(DiffArgs),

    /// PlanetScale-style Query Insights, Index Advisor, table bloat, and lock-contention diagnostics.
    Insights(InsightsArgs),

    /// Pull a bounded, PII-redacted local SQLite/JSON sample snapshot from Cloud SQL over mTLS.
    PullSample(PullSampleArgs),

    /// Start a standalone offline Google Cloud SQL Emulator (Admin API + mTLS 1.3 + SQLite) for
    /// zero-credential local dev and CI integration testing.
    Emulator(EmulatorArgs),

    /// Manage Neon-style ephemeral PITR Cloud SQL database branches (create, ls, delete, prune).
    Branch(BranchArgs),

    /// Generate keyless GitHub Actions Workload Identity Federation (WIF) bootstrap commands and
    /// CI migration workflow YAML with hijack-proof numeric repository_id CEL guards.
    WifInit(WifInitArgs),

    /// Audit the end-to-end GCP IAM -> Cloud SQL flag -> PostgreSQL pg_roles privilege chain to
    /// detect over-privileged superuser/BYPASSRLS or unlimited-connection agent accounts.
    IamAudit(IamAuditArgs),

    /// Detect live Cloud SQL flag, backup/PITR, tier, and Managed Connection Pooling drift
    /// against a declarative Terraform / IaC JSON specification.
    TfDrift(TfDriftArgs),

    /// Generate a BigQuery Federated EXTERNAL_QUERY statement for analyzing Cloud SQL operational
    /// tables or agent_checkpoints directly from BigQuery.
    BqQuery(BqQueryArgs),

    /// Manage isolated per-agent TTL-expiring SQLite scratch sandboxes (create, ls, prune),
    /// optionally pre-seeded with PII-scrubbed rows from Cloud SQL.
    Sandbox(SandboxArgs),

    /// Quantitatively compare EXPLAIN (FORMAT JSON) plans for two SQL queries (before vs. after)
    /// to verify cost reduction and sequential-scan elimination.
    ExplainDiff(ExplainDiffArgs),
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

    /// Lint a migration SQL file or directory for zero-downtime lock hazards BEFORE spawning the
    /// command (exits with code 3 if blocking hazards are found).
    #[arg(long)]
    lint: Option<PathBuf>,

    /// Treat migration lint warnings as blocking errors when --lint is set.
    #[arg(long, default_value_t = false)]
    lint_fail_on_warning: bool,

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

#[derive(Debug, Args)]
struct LintArgs {
    /// Path to a .sql migration file or directory containing .sql files.
    path: PathBuf,

    /// Optional Cloud SQL instance connection name to fetch live table row counts over mTLS.
    #[arg(short, long, env = "CLOUDSQL_INSTANCE")]
    instance: Option<String>,

    /// Database user (used only when --instance is provided).
    #[arg(short, long, env = "CLOUDSQL_USER", default_value = "postgres")]
    user: String,

    /// Database password (omit when using --iam).
    #[arg(long, env = "CLOUDSQL_PASSWORD")]
    password: Option<String>,

    /// Database name (used only when --instance is provided).
    #[arg(short, long, env = "CLOUDSQL_DB", default_value = "postgres")]
    db: String,

    /// Target SQL dialect (postgres or mysql).
    #[arg(long, value_enum, default_value_t = EngineArg::Postgres)]
    engine: EngineArg,

    /// Enable IAM database authentication when connecting to --instance.
    #[arg(long, env = "CLOUDSQL_IAM", default_value_t = true)]
    iam: bool,

    /// Network IP type when connecting to --instance.
    #[arg(long, value_enum, env = "CLOUDSQL_IP_TYPE", default_value_t = IpArg::Public)]
    ip: IpArg,

    /// Fail with non-zero exit code on warnings as well as errors.
    #[arg(long, default_value_t = false)]
    fail_on_warning: bool,

    /// Emit structured JSON output.
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Args)]
struct DiffArgs {
    /// Source Cloud SQL instance connection name (e.g., staging).
    #[arg(long)]
    source: String,

    /// Target Cloud SQL instance connection name (e.g., prod).
    #[arg(long)]
    target: String,

    /// Database username.
    #[arg(short, long, env = "CLOUDSQL_USER", default_value = "postgres")]
    user: String,

    /// Optional password (omit when using --iam).
    #[arg(long, env = "CLOUDSQL_PASSWORD")]
    password: Option<String>,

    /// Database name.
    #[arg(short, long, env = "CLOUDSQL_DB", default_value = "postgres")]
    db: String,

    /// Schema to compare (default: public).
    #[arg(long, default_value = "public")]
    schema: String,

    /// Enable IAM database authentication.
    #[arg(long, env = "CLOUDSQL_IAM", default_value_t = true)]
    iam: bool,

    /// Network IP type.
    #[arg(long, value_enum, env = "CLOUDSQL_IP_TYPE", default_value_t = IpArg::Public)]
    ip: IpArg,

    /// Exit with code 1 when schema drift is detected.
    #[arg(long, default_value_t = false)]
    fail_on_drift: bool,

    /// Emit structured JSON output.
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Args)]
struct InsightsArgs {
    #[command(flatten)]
    conn: ConnectionCommon,

    /// Maximum slow query digests to include.
    #[arg(long, default_value_t = 10)]
    top: usize,

    /// Minimum sequential scans before flagging a missing-index candidate.
    #[arg(long, default_value_t = 50)]
    min_seq_scans: i64,

    /// Minimum live rows before flagging table scans or bloat.
    #[arg(long, default_value_t = 1000)]
    min_live_rows: i64,

    /// Emit structured JSON output.
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Args)]
struct PullSampleArgs {
    #[command(flatten)]
    conn: ConnectionCommon,

    /// Schema to sample from (default: public).
    #[arg(long, default_value = "public")]
    schema: String,

    /// Comma-separated table names to sample (omit to sample all non-system tables).
    #[arg(long, value_delimiter = ',')]
    tables: Vec<String>,

    /// Maximum sanitized rows exported per table.
    #[arg(long, default_value_t = 100)]
    rows: usize,

    /// Destination local SQLite database file (e.g., ./dev_sample.sqlite).
    #[arg(long)]
    out: Option<PathBuf>,

    /// Optional destination JSON bundle file (e.g., ./dev_sample.json).
    #[arg(long)]
    json_out: Option<PathBuf>,

    /// Emit structured JSON summary to stdout.
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Args)]
struct EmulatorArgs {
    /// Emulated Cloud SQL instance connection name (`project:region:instance`).
    #[arg(short, long, default_value = "local-dev:us-central1:emulator-pg")]
    instance: String,

    /// Optional persistent SQLite database file path (omit for in-memory SQLite).
    #[arg(long)]
    sqlite: Option<PathBuf>,

    /// Optional SQL initialization file executed on emulator startup.
    #[arg(long)]
    init_sql: Option<PathBuf>,

    /// Local Admin API HTTP port (0 picks a free port).
    #[arg(long, default_value_t = 0)]
    admin_port: u16,

    /// Local mTLS 1.3 proxy port (0 picks a free port; set 3307 for default Cloud SQL port).
    #[arg(long, default_value_t = 0)]
    proxy_port: u16,

    /// Advertise Managed Connection Pooling enabled in emulator metadata.
    #[arg(long, default_value_t = false)]
    managed_pooling: bool,
}

#[derive(Debug, Args)]
struct BranchArgs {
    #[command(subcommand)]
    action: BranchAction,
}

#[derive(Debug, Subcommand)]
enum BranchAction {
    /// Create an ephemeral PITR clone branch with automatic TTL expiration labels.
    Create {
        /// Branch slug (e.g., pr-142).
        name: String,
        /// Source Cloud SQL instance connection name (`project:region:instance`).
        #[arg(long, env = "CLOUDSQL_INSTANCE")]
        from: String,
        /// Branch TTL before `branch prune` deletes it (e.g., 24h, 6h, 7d).
        #[arg(long, default_value = "24h")]
        ttl: String,
        /// Optional RFC 3339 point-in-time timestamp for historical PITR clone.
        #[arg(long)]
        point_in_time: Option<String>,
        /// Emit structured JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// List ephemeral Cloud SQL branches in a GCP project.
    Ls {
        /// GCP project ID.
        #[arg(short, long, env = "GOOGLE_CLOUD_PROJECT")]
        project: String,
        /// Emit structured JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Delete an ephemeral Cloud SQL branch instance.
    Delete {
        /// Branch instance name to delete.
        instance_name: String,
        /// GCP project ID.
        #[arg(short, long, env = "GOOGLE_CLOUD_PROJECT")]
        project: String,
    },
    /// Delete all expired ephemeral Cloud SQL branches in a GCP project.
    Prune {
        /// GCP project ID.
        #[arg(short, long, env = "GOOGLE_CLOUD_PROJECT")]
        project: String,
        /// Preview expired branches without deleting.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        /// Emit structured JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Debug, Args)]
struct WifInitArgs {
    /// GCP project ID.
    #[arg(long, env = "GOOGLE_CLOUD_PROJECT")]
    project: String,

    /// GCP project number (for the full WIF provider resource path).
    #[arg(long)]
    project_number: String,

    /// Cloud SQL instance connection name (`project:region:instance`).
    #[arg(short, long, env = "CLOUDSQL_INSTANCE")]
    instance: String,

    /// GitHub repository (`owner/repo`).
    #[arg(long)]
    repo: String,

    /// Numeric GitHub repository ID (prevents repo-rename hijack in CEL conditions).
    #[arg(long)]
    repo_id: String,

    /// Target GCP service account name (without `@project.iam.gserviceaccount.com`).
    #[arg(long, default_value = "cloudsql-ci-migrator")]
    sa_name: String,

    /// WIF pool ID.
    #[arg(long, default_value = "github-pool")]
    pool_id: String,

    /// WIF provider ID.
    #[arg(long, default_value = "github-oidc")]
    provider_id: String,

    /// Emit structured JSON output containing both bootstrap script and workflow YAML.
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Args)]
struct IamAuditArgs {
    #[command(flatten)]
    conn: ConnectionCommon,

    /// Emit structured JSON output.
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Args)]
struct TfDriftArgs {
    /// Cloud SQL instance connection name (`project:region:instance`).
    #[arg(short, long, env = "CLOUDSQL_INSTANCE")]
    instance: String,

    /// Path to a JSON DesiredInstanceSpec file.
    #[arg(long)]
    spec: PathBuf,

    /// Exit with code 1 if any configuration drift is detected.
    #[arg(long, default_value_t = false)]
    fail_on_drift: bool,

    /// Emit structured JSON output.
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Args)]
struct BqQueryArgs {
    /// BigQuery external connection ID (e.g., `my-proj.us.prod-pg-conn`).
    #[arg(short, long)]
    connection: String,

    /// Inner PostgreSQL/MySQL SELECT SQL query to push down to Cloud SQL.
    #[arg(short, long)]
    sql: String,

    /// Optional outer BigQuery LIMIT clause.
    #[arg(short, long)]
    limit: Option<usize>,
}

#[derive(Debug, Args)]
struct SandboxArgs {
    #[command(subcommand)]
    action: SandboxAction,
}

#[derive(Debug, Args)]
struct ExplainDiffArgs {
    #[command(flatten)]
    conn: ConnectionCommon,

    /// Original read-only SELECT SQL query ("before").
    #[arg(long)]
    before: String,

    /// Rewritten or optimized read-only SELECT SQL query ("after").
    #[arg(long)]
    after: String,

    /// Exit with code 1 if the after plan regressed (higher cost or new Seq Scan).
    #[arg(long, default_value_t = false)]
    fail_on_regression: bool,

    /// Emit structured JSON output.
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Subcommand)]
enum SandboxAction {
    /// Create an isolated per-agent SQLite scratch sandbox (optionally seeded with PII-scrubbed
    /// Cloud SQL rows).
    Create {
        /// Unique agent session identifier (e.g., `agent-42`).
        session_id: String,

        /// Root directory storing agent sandboxes.
        #[arg(long, default_value = ".csql-sandboxes")]
        dir: PathBuf,

        /// Sandbox TTL before `sandbox prune` removes it (e.g., 2h, 30m, 1d).
        #[arg(long, default_value = "2h")]
        ttl: String,

        /// Optional Cloud SQL instance to seed PII-scrubbed sample rows from over mTLS 1.3.
        #[arg(long)]
        from_instance: Option<String>,

        /// Database username (used when --from-instance is provided).
        #[arg(short, long, env = "CLOUDSQL_USER", default_value = "postgres")]
        user: String,

        /// Database password (used when --from-instance is provided).
        #[arg(long, env = "CLOUDSQL_PASSWORD")]
        password: Option<String>,

        /// Database name (used when --from-instance is provided).
        #[arg(short, long, env = "CLOUDSQL_DB", default_value = "postgres")]
        db: String,

        /// Enable IAM authentication when seeding from --from-instance.
        #[arg(long, env = "CLOUDSQL_IAM", default_value_t = true)]
        iam: bool,

        /// Network IP type when seeding from --from-instance.
        #[arg(long, value_enum, env = "CLOUDSQL_IP_TYPE", default_value_t = IpArg::Public)]
        ip: IpArg,

        /// Comma-separated tables to seed when --from-instance is set.
        #[arg(long, value_delimiter = ',')]
        tables: Vec<String>,

        /// Maximum PII-scrubbed rows per table when seeding.
        #[arg(long, default_value_t = 100)]
        rows: usize,

        /// Emit structured JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// List active and expired per-agent scratch sandboxes.
    Ls {
        /// Root directory storing agent sandboxes.
        #[arg(long, default_value = ".csql-sandboxes")]
        dir: PathBuf,

        /// Emit structured JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Remove expired per-agent scratch sandboxes.
    Prune {
        /// Root directory storing agent sandboxes.
        #[arg(long, default_value = ".csql-sandboxes")]
        dir: PathBuf,

        /// Emit structured JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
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

            let max_age = parse_human_duration(&args.max_backup_age)?;
            let outcome = execute_guarded_command(
                &dialer,
                &RunCommandOptions {
                    instance: args.conn.instance.clone(),
                    engine: args.conn.engine.into(),
                    user: args.conn.user.clone(),
                    password: args.conn.password.clone(),
                    database: args.conn.db.clone(),
                    iam_auth: args.conn.iam,
                    ip_type: args.conn.ip.into(),
                    readonly_locked: args.readonly_locked,
                    verify_backup: args.verify_backup,
                    max_backup_age: max_age,
                    lint_path: args.lint.clone(),
                    lint_fail_on_warning: args.lint_fail_on_warning,
                    cmd: args.cmd.clone(),
                },
            )
            .await?;
            dialer.close().await;

            match outcome {
                RunOutcome::BlockedByBackupGuard(report) => {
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
                    Ok(ExitCode::from(2))
                }
                RunOutcome::BlockedByMigrationLint(report) => {
                    if args.json {
                        println!("{}", serde_json::to_string_pretty(&report)?);
                    } else {
                        eprint!("{}", format_lint_report_human(&report));
                    }
                    Ok(ExitCode::from(3))
                }
                RunOutcome::Completed { exit_code, .. } => Ok(ExitCode::from(exit_code)),
            }
        }

        Commands::Doctor(args) => {
            let dialer = build_dialer(cli, args.iam, args.ip.into(), RefreshStrategy::Lazy).await?;
            let report = execute_doctor(
                &dialer,
                &args.instance,
                args.iam,
                args.ip.into(),
                !args.skip_backup,
            )
            .await;

            if args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", format_doctor_human(&report));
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
            let instances = execute_list_instances(&dialer, &args.project).await?;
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

        Commands::Lint(args) => {
            let dialect = match args.engine {
                EngineArg::Postgres => SqlDialectKind::Postgres,
                EngineArg::Mysql => SqlDialectKind::Mysql,
            };
            let report = if let Some(instance) = &args.instance {
                let dialer =
                    build_dialer(cli, args.iam, args.ip.into(), RefreshStrategy::Lazy).await?;
                let mut exec = SafePgExecutor::new(dialer.clone(), instance, &args.user, &args.db);
                if let Some(pw) = &args.password {
                    exec = exec.with_password(pw);
                }
                let r = execute_lint_path(&args.path, dialect, args.fail_on_warning, Some(&exec))
                    .await?;
                dialer.close().await;
                r
            } else {
                execute_lint_path(&args.path, dialect, args.fail_on_warning, None).await?
            };

            if args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", format_lint_report_human(&report));
            }
            if report.passed {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(3))
            }
        }

        Commands::Diff(args) => {
            let dialer = build_dialer(cli, args.iam, args.ip.into(), RefreshStrategy::Lazy).await?;
            let mut src = SafePgExecutor::new(dialer.clone(), &args.source, &args.user, &args.db);
            let mut tgt = SafePgExecutor::new(dialer.clone(), &args.target, &args.user, &args.db);
            if let Some(pw) = &args.password {
                src = src.with_password(pw);
                tgt = tgt.with_password(pw);
            }
            let report = execute_schema_diff(&src, &tgt, Some(&args.schema)).await?;
            dialer.close().await;

            if args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", format_schema_diff_human(&report));
            }
            if args.fail_on_drift && report.has_drift {
                Ok(ExitCode::FAILURE)
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }

        Commands::Insights(args) => {
            let dialer = build_dialer(
                cli,
                args.conn.iam,
                args.conn.ip.into(),
                RefreshStrategy::Lazy,
            )
            .await?;
            let mut exec = SafePgExecutor::new(
                dialer.clone(),
                &args.conn.instance,
                &args.conn.user,
                &args.conn.db,
            );
            if let Some(pw) = &args.conn.password {
                exec = exec.with_password(pw);
            }
            let cfg = InsightsConfig {
                top_queries: args.top,
                min_seq_scans: args.min_seq_scans,
                min_live_rows: args.min_live_rows,
                ..Default::default()
            };
            let report = execute_insights(&exec, &cfg).await?;
            dialer.close().await;

            if args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", format_insights_human(&report));
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::PullSample(args) => {
            let dialer = build_dialer(
                cli,
                args.conn.iam,
                args.conn.ip.into(),
                RefreshStrategy::Lazy,
            )
            .await?;
            let mut exec = SafePgExecutor::new(
                dialer.clone(),
                &args.conn.instance,
                &args.conn.user,
                &args.conn.db,
            );
            if let Some(pw) = &args.conn.password {
                exec = exec.with_password(pw);
            }
            let report = pull_sanitized_sample(
                &exec,
                &PullSampleOptions {
                    schema: Some(args.schema.clone()),
                    tables: args.tables.clone(),
                    max_rows_per_table: args.rows,
                    output_sqlite_path: args.out.clone(),
                    output_json_path: args.json_out.clone(),
                },
            )
            .await?;
            dialer.close().await;

            if args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Pulled {} sanitized rows across {} table(s) from '{}'",
                    report.total_rows_copied,
                    report.tables_copied.len(),
                    report.instance
                );
                if !report.redacted_columns.is_empty() {
                    println!(
                        "  Redacted PII columns: {}",
                        report.redacted_columns.join(", ")
                    );
                }
                if report.prompt_injections_neutralized > 0 {
                    println!(
                        "  Prompt injections neutralized: {}",
                        report.prompt_injections_neutralized
                    );
                }
                if let Some(p) = &report.sqlite_path {
                    println!("  SQLite output: {p}");
                }
                if let Some(p) = &report.json_path {
                    println!("  JSON output: {p}");
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Emulator(args) => {
            let init_sql = match &args.init_sql {
                Some(path) => Some(std::fs::read_to_string(path)?),
                None => None,
            };
            let emulator = CloudSqlEmulator::start(EmulatorConfig {
                instance: args.instance.clone(),
                sqlite_path: args.sqlite.clone(),
                init_sql,
                admin_port: args.admin_port,
                proxy_port: args.proxy_port,
                managed_pooling_enabled: args.managed_pooling,
            })
            .await?;

            let ep = emulator.endpoints();
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "status": "ready",
                    "instance": ep.instance,
                    "admin_api_url": ep.admin_api_url,
                    "server_port": ep.server_port,
                    "env": {
                        "CLOUDSQL_INSTANCE": ep.instance,
                        "CLOUDSQL_ADMIN_API_URL": ep.admin_api_url,
                        "CLOUDSQL_SERVER_PORT": ep.server_port.to_string(),
                    }
                }))?
            );

            tokio::signal::ctrl_c().await?;
            emulator.shutdown().await;
            Ok(ExitCode::SUCCESS)
        }

        Commands::Branch(args) => {
            let dialer = build_dialer(cli, false, IpType::Public, RefreshStrategy::Lazy).await?;
            match &args.action {
                BranchAction::Create {
                    name,
                    from,
                    ttl,
                    point_in_time,
                    json: as_json,
                } => {
                    let ttl_dur = parse_human_duration(ttl)?;
                    let info = dialer
                        .create_branch(&BranchCreateOptions {
                            source_instance: from.clone(),
                            branch_name: name.clone(),
                            ttl: ttl_dur,
                            point_in_time: point_in_time.clone(),
                        })
                        .await?;
                    if *as_json {
                        println!("{}", serde_json::to_string_pretty(&info)?);
                    } else {
                        println!(
                            "Created ephemeral branch '{}' -> {} (expires: {})",
                            info.branch_name,
                            info.connection_name,
                            info.expires_at
                                .map(|t| t.to_rfc3339())
                                .unwrap_or_else(|| "none".to_string())
                        );
                    }
                }
                BranchAction::Ls {
                    project,
                    json: as_json,
                } => {
                    let branches = dialer.list_branches(project).await?;
                    if *as_json {
                        println!("{}", serde_json::to_string_pretty(&branches)?);
                    } else if branches.is_empty() {
                        println!("No ephemeral Cloud SQL branches found in project '{project}'.");
                    } else {
                        println!(
                            "{:<20} {:<36} {:<10} EXPIRES",
                            "BRANCH", "INSTANCE", "EXPIRED"
                        );
                        for b in &branches {
                            println!(
                                "{:<20} {:<36} {:<10} {}",
                                b.branch_name,
                                b.instance_name,
                                b.is_expired,
                                b.expires_at
                                    .map(|t| t.to_rfc3339())
                                    .unwrap_or_else(|| "-".to_string())
                            );
                        }
                    }
                }
                BranchAction::Delete {
                    instance_name,
                    project,
                } => {
                    dialer.delete_branch(project, instance_name).await?;
                    println!("Deleted branch instance '{instance_name}' in project '{project}'.");
                }
                BranchAction::Prune {
                    project,
                    dry_run,
                    json: as_json,
                } => {
                    let report = dialer.prune_expired_branches(project, *dry_run).await?;
                    if *as_json {
                        println!("{}", serde_json::to_string_pretty(&report)?);
                    } else {
                        println!(
                            "Prune ({}): {} expired branch(es), {} active kept.",
                            if report.dry_run { "dry-run" } else { "applied" },
                            report.pruned.len(),
                            report.kept.len()
                        );
                        for b in &report.pruned {
                            println!("  - {} ({})", b.instance_name, b.branch_name);
                        }
                    }
                }
            }
            dialer.close().await;
            Ok(ExitCode::SUCCESS)
        }

        Commands::WifInit(args) => {
            let output = generate_wif_scaffold(&WifScaffoldOptions {
                project: args.project.clone(),
                project_number: args.project_number.clone(),
                instance: args.instance.clone(),
                github_repo: args.repo.clone(),
                github_repo_id: args.repo_id.clone(),
                service_account_name: args.sa_name.clone(),
                pool_id: args.pool_id.clone(),
                provider_id: args.provider_id.clone(),
            });
            if args.json {
                println!("{}", serde_json::to_string_pretty(&output)?);
            } else {
                println!("# === 1. GCP Workload Identity Federation Bootstrap ===");
                println!("{}", output.gcloud_bootstrap_script);
                println!("# === 2. .github/workflows/cloudsql-migrate.yml ===");
                println!("{}", output.github_actions_yaml);
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::IamAudit(args) => {
            let dialer = build_dialer(
                cli,
                args.conn.iam,
                args.conn.ip.into(),
                RefreshStrategy::Lazy,
            )
            .await?;
            let mut exec = SafePgExecutor::new(
                dialer.clone(),
                &args.conn.instance,
                &args.conn.user,
                &args.conn.db,
            );
            if let Some(pw) = &args.conn.password {
                exec = exec.with_password(pw);
            }
            let report = audit_iam_chain(&dialer, &exec).await?;
            dialer.close().await;

            if args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "IAM Chain Audit — {} (iam_flag_enabled={}, passed={})",
                    report.instance, report.iam_flag_enabled, report.passed
                );
                for f in &report.findings {
                    println!(
                        "  [{}] {} ({}): {}",
                        f.severity.to_uppercase(),
                        f.rule_id,
                        f.target,
                        f.message
                    );
                    println!("       Fix: {}", f.remediation);
                }
            }
            if report.passed {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::FAILURE)
            }
        }

        Commands::TfDrift(args) => {
            let desired = DesiredInstanceSpec::from_file(&args.spec)?;
            let dialer = build_dialer(cli, false, IpType::Public, RefreshStrategy::Lazy).await?;
            let parsed = dialer.resolve_target(&args.instance).await?;
            let resource = dialer.admin_api().get_instance(&parsed).await?;
            let report = check_tf_drift(&resource, &desired);
            dialer.close().await;

            if args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else if !report.has_drift {
                println!("No configuration drift detected for '{}'.", report.instance);
            } else {
                println!(
                    "Configuration drift detected for '{}' ({} finding(s)):",
                    report.instance,
                    report.findings.len()
                );
                for f in &report.findings {
                    println!(
                        "  [{}] {}: expected='{}', actual='{}'",
                        f.category, f.key, f.expected, f.actual
                    );
                }
            }
            if args.fail_on_drift && report.has_drift {
                Ok(ExitCode::FAILURE)
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }

        Commands::BqQuery(args) => {
            let sql = generate_bq_federated_sql(&args.connection, &args.sql, args.limit);
            println!("{sql}");
            Ok(ExitCode::SUCCESS)
        }

        Commands::Sandbox(args) => {
            match &args.action {
                SandboxAction::Create {
                    session_id,
                    dir,
                    ttl,
                    from_instance,
                    user,
                    password,
                    db,
                    iam,
                    ip,
                    tables,
                    rows,
                    json: as_json,
                } => {
                    let ttl_dur = parse_human_duration(ttl)?;
                    let info = if let Some(inst) = from_instance {
                        let dialer =
                            build_dialer(cli, *iam, (*ip).into(), RefreshStrategy::Lazy).await?;
                        let mut exec = SafePgExecutor::new(dialer.clone(), inst, user, db);
                        if let Some(pw) = password {
                            exec = exec.with_password(pw);
                        }
                        let res = create_agent_sandbox(
                            dir,
                            session_id,
                            ttl_dur,
                            Some((&exec, *rows, tables.clone())),
                        )
                        .await?;
                        dialer.close().await;
                        res
                    } else {
                        create_agent_sandbox(dir, session_id, ttl_dur, None).await?
                    };

                    if *as_json {
                        println!("{}", serde_json::to_string_pretty(&info)?);
                    } else {
                        println!(
                            "Created agent sandbox '{}' -> {} (seeded_rows={}, expires={})",
                            info.session_id,
                            info.sqlite_path.display(),
                            info.seeded_rows,
                            info.expires_at.to_rfc3339()
                        );
                    }
                }
                SandboxAction::Ls { dir, json: as_json } => {
                    let sandboxes = list_agent_sandboxes(dir)?;
                    if *as_json {
                        println!("{}", serde_json::to_string_pretty(&sandboxes)?);
                    } else if sandboxes.is_empty() {
                        println!("No agent sandboxes found in '{}'.", dir.display());
                    } else {
                        println!(
                            "{:<24} {:<8} {:<10} SQLITE PATH",
                            "SESSION", "ROWS", "EXPIRED"
                        );
                        for s in &sandboxes {
                            println!(
                                "{:<24} {:<8} {:<10} {}",
                                s.session_id,
                                s.seeded_rows,
                                s.is_expired,
                                s.sqlite_path.display()
                            );
                        }
                    }
                }
                SandboxAction::Prune { dir, json: as_json } => {
                    let report = prune_expired_sandboxes(dir)?;
                    if *as_json {
                        println!("{}", serde_json::to_string_pretty(&report)?);
                    } else {
                        println!(
                            "Pruned {} expired sandbox(es); {} active kept.",
                            report.removed.len(),
                            report.kept.len()
                        );
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::ExplainDiff(args) => {
            let dialer = build_dialer(
                cli,
                args.conn.iam,
                args.conn.ip.into(),
                RefreshStrategy::Lazy,
            )
            .await?;
            let mut exec = SafePgExecutor::new(
                dialer.clone(),
                &args.conn.instance,
                &args.conn.user,
                &args.conn.db,
            );
            if let Some(pw) = &args.conn.password {
                exec = exec.with_password(pw);
            }
            let report = exec.compare_plans(&args.before, &args.after).await?;
            dialer.close().await;

            if args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", format_plan_diff_human(&report));
            }

            let regressed = report.cost_delta > 0.01 || !report.seq_scans_introduced.is_empty();
            if args.fail_on_regression && regressed {
                Ok(ExitCode::FAILURE)
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }
    }
}
