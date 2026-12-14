//! Library core for `cargo-cloud-sql`: URL construction, duration parsing, environment injection,
//! pre-migration backup safety verification, and testable command execution helpers.

use std::collections::BTreeMap;
use std::time::Duration;

use cloud_sql_connector::{
    format_mysql_iam_user, format_postgres_iam_user, BackupSafetyReport, CheckStatus, DiagOptions,
    DiagnosticsReport, DialOptions, Dialer, InstanceResource, IpType,
};
use tokio::process::Command;

/// Target database wire protocol for `DATABASE_URL` construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineKind {
    /// PostgreSQL (`postgres://...`).
    Postgres,
    /// MySQL (`mysql://...`).
    Mysql,
}

/// Parameters used to synthesize `DATABASE_URL` and standard driver environment variables for an
/// ephemeral in-process Cloud SQL mTLS loopback proxy.
#[derive(Debug, Clone)]
pub struct ConnectionEnvSpec {
    /// Target database engine (`Postgres` or `Mysql`).
    pub engine: EngineKind,
    /// Ephemeral local loopback port (`127.0.0.1:<port>`).
    pub port: u16,
    /// Raw database user or IAM principal email.
    pub user: String,
    /// Optional password (omit for IAM database auth).
    pub password: Option<String>,
    /// Database / schema name.
    pub database: String,
    /// Whether Cloud SQL IAM database authentication is enabled.
    pub iam_auth: bool,
    /// Whether to inject PostgreSQL `PGOPTIONS=-c cloudsql_session_read_only=locked`.
    pub readonly_locked: bool,
}

/// Outcome of [`execute_guarded_command`].
#[derive(Debug)]
pub enum RunOutcome {
    /// Child command ran and exited with `exit_code`.
    Completed {
        /// Child process exit status code.
        exit_code: u8,
        /// Optional backup safety report when `--verify-backup` was enabled.
        backup_report: Option<BackupSafetyReport>,
    },
    /// Pre-migration `--verify-backup` blocked the child command from executing (exit code 2).
    BlockedByBackupGuard(BackupSafetyReport),
}

/// Options for [`execute_guarded_command`].
#[derive(Debug, Clone)]
pub struct RunCommandOptions {
    /// Target Cloud SQL instance connection name or DNS TXT alias.
    pub instance: String,
    /// Database engine (`Postgres` or `Mysql`).
    pub engine: EngineKind,
    /// Database user or IAM email.
    pub user: String,
    /// Optional password.
    pub password: Option<String>,
    /// Database / schema name.
    pub database: String,
    /// Enable IAM database authentication.
    pub iam_auth: bool,
    /// Network IP preference.
    pub ip_type: IpType,
    /// Inject PostgreSQL `PGOPTIONS=-c cloudsql_session_read_only=locked`.
    pub readonly_locked: bool,
    /// Enforce backup & PITR verification before spawning the child command.
    pub verify_backup: bool,
    /// Maximum acceptable backup age when `verify_backup == true`.
    pub max_backup_age: Duration,
    /// Command and arguments to run (`cmd[0]` is program, `cmd[1..]` are args).
    pub cmd: Vec<String>,
}

/// Percent-encode userinfo components (username/password) safely for RFC 3986 database URLs.
pub fn encode_userinfo_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Build the exact `DATABASE_URL` and companion environment variables (`PGHOST`, `PGPORT`,
/// `PGUSER`, `PGDATABASE`, `PGSSLMODE=disable`, optional `PGOPTIONS`) for child commands such as
/// `cargo sqlx prepare`, `sqlx migrate run`, `cargo test`, `diesel`, or `psql`.
pub fn build_child_env(spec: &ConnectionEnvSpec) -> BTreeMap<String, String> {
    let formatted_user = match (spec.engine, spec.iam_auth) {
        (EngineKind::Postgres, true) => format_postgres_iam_user(&spec.user),
        (EngineKind::Mysql, true) => format_mysql_iam_user(&spec.user),
        (_, false) => spec.user.clone(),
    };

    let encoded_user = encode_userinfo_component(&formatted_user);
    let userinfo = match &spec.password {
        Some(pw) if !pw.is_empty() => {
            format!("{encoded_user}:{}", encode_userinfo_component(pw))
        }
        _ => encoded_user,
    };

    let database_url = match spec.engine {
        EngineKind::Postgres => {
            let mut url = format!(
                "postgres://{userinfo}@127.0.0.1:{}/{}?sslmode=disable",
                spec.port, spec.database
            );
            if spec.readonly_locked {
                url.push_str("&options=-c%20cloudsql_session_read_only%3Dlocked");
            }
            url
        }
        EngineKind::Mysql => format!(
            "mysql://{userinfo}@127.0.0.1:{}/{}?ssl-mode=DISABLED",
            spec.port, spec.database
        ),
    };

    let mut env = BTreeMap::new();
    env.insert("DATABASE_URL".to_string(), database_url);

    if spec.engine == EngineKind::Postgres {
        env.insert("PGHOST".to_string(), "127.0.0.1".to_string());
        env.insert("PGPORT".to_string(), spec.port.to_string());
        env.insert("PGUSER".to_string(), formatted_user);
        env.insert("PGDATABASE".to_string(), spec.database.clone());
        env.insert("PGSSLMODE".to_string(), "disable".to_string());
        if let Some(pw) = &spec.password {
            env.insert("PGPASSWORD".to_string(), pw.clone());
        }
        if spec.readonly_locked {
            env.insert(
                "PGOPTIONS".to_string(),
                "-c cloudsql_session_read_only=locked".to_string(),
            );
        }
    }

    env
}

/// Parse a human-friendly duration string (`"24h"`, `"30m"`, `"3600s"`, `"7d"`).
pub fn parse_human_duration(raw: &str) -> Result<Duration, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("duration cannot be empty".to_string());
    }
    if let Some(days) = trimmed.strip_suffix('d') {
        let n: u64 = days
            .parse()
            .map_err(|_| format!("invalid day duration '{raw}'"))?;
        return Ok(Duration::from_secs(n * 86_400));
    }
    if let Some(hours) = trimmed.strip_suffix('h') {
        let n: u64 = hours
            .parse()
            .map_err(|_| format!("invalid hour duration '{raw}'"))?;
        return Ok(Duration::from_secs(n * 3_600));
    }
    if let Some(mins) = trimmed.strip_suffix('m') {
        let n: u64 = mins
            .parse()
            .map_err(|_| format!("invalid minute duration '{raw}'"))?;
        return Ok(Duration::from_secs(n * 60));
    }
    let secs_str = trimmed.strip_suffix('s').unwrap_or(trimmed);
    let n: u64 = secs_str
        .parse()
        .map_err(|_| format!("invalid duration '{raw}' (expected e.g. 24h, 30m, 3600s, 7d)"))?;
    Ok(Duration::from_secs(n))
}

/// Execute `cargo cloud-sql run` core flow: optional `--verify-backup` Data Protection guard,
/// ephemeral mTLS+IAM loopback proxy, child environment injection, and clean teardown.
pub async fn execute_guarded_command(
    dialer: &Dialer,
    opts: &RunCommandOptions,
) -> Result<RunOutcome, Box<dyn std::error::Error>> {
    let backup_report = if opts.verify_backup {
        let report = dialer
            .verify_backup_safety(&opts.instance, opts.max_backup_age)
            .await?;
        if !report.safe {
            return Ok(RunOutcome::BlockedByBackupGuard(report));
        }
        Some(report)
    } else {
        None
    };

    let proxy = dialer
        .local_proxy_with_options(
            &opts.instance,
            DialOptions::new()
                .with_iam_auth(opts.iam_auth)
                .with_ip_type(opts.ip_type),
        )
        .await?;
    let port = proxy.port().expect("TCP proxy always has a bound port");

    let env = build_child_env(&ConnectionEnvSpec {
        engine: opts.engine,
        port,
        user: opts.user.clone(),
        password: opts.password.clone(),
        database: opts.database.clone(),
        iam_auth: opts.iam_auth,
        readonly_locked: opts.readonly_locked,
    });

    let mut cmd = Command::new(&opts.cmd[0]);
    cmd.args(&opts.cmd[1..]);
    cmd.envs(env);

    let status = cmd.status().await?;
    drop(proxy);

    Ok(RunOutcome::Completed {
        exit_code: status.code().unwrap_or(1) as u8,
        backup_report,
    })
}

/// Run structured `doctor` diagnostics using a provided [`Dialer`].
pub async fn execute_doctor(
    dialer: &Dialer,
    instance: &str,
    iam: bool,
    ip: IpType,
    check_backup: bool,
) -> DiagnosticsReport {
    dialer
        .diagnose(
            instance,
            &DiagOptions {
                iam_auth: Some(iam),
                ip_types: Some(vec![ip]),
                check_backup,
                ..Default::default()
            },
        )
        .await
}

/// Run `ls` instance discovery using a provided [`Dialer`].
pub async fn execute_list_instances(
    dialer: &Dialer,
    project: &str,
) -> cloud_sql_connector::Result<Vec<InstanceResource>> {
    dialer.list_instances(project).await
}

/// Format a [`DiagnosticsReport`] for human-readable terminal output.
pub fn format_doctor_human(report: &DiagnosticsReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("Cloud SQL Doctor Report — {}\n", report.instance));
    out.push_str(&format!("Overall: {:?}\n", report.overall));
    for check in &report.checks {
        let badge = match check.status {
            CheckStatus::Pass => "[PASS]",
            CheckStatus::Warn => "[WARN]",
            CheckStatus::Fail => "[FAIL]",
            CheckStatus::Skip => "[SKIP]",
        };
        out.push_str(&format!("  {badge} {}: {}\n", check.title, check.detail));
        if let Some(rem) = &check.remediation {
            out.push_str(&format!("         Fix: {}\n", rem.summary));
            if let Some(cmd) = &rem.command {
                out.push_str(&format!("         Run: {cmd}\n"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_postgres_iam_and_readonly_env() {
        let env = build_child_env(&ConnectionEnvSpec {
            engine: EngineKind::Postgres,
            port: 54321,
            user: "app-sa@my-proj.iam.gserviceaccount.com".to_string(),
            password: None,
            database: "orders".to_string(),
            iam_auth: true,
            readonly_locked: true,
        });

        assert_eq!(env.get("PGUSER").unwrap(), "app-sa@my-proj.iam");
        assert_eq!(env.get("PGSSLMODE").unwrap(), "disable");
        assert_eq!(
            env.get("PGOPTIONS").unwrap(),
            "-c cloudsql_session_read_only=locked"
        );
        assert_eq!(
            env.get("DATABASE_URL").unwrap(),
            "postgres://app-sa%40my-proj.iam@127.0.0.1:54321/orders?sslmode=disable&options=-c%20cloudsql_session_read_only%3Dlocked"
        );
    }

    #[test]
    fn parses_human_durations() {
        assert_eq!(
            parse_human_duration("24h").unwrap(),
            Duration::from_secs(86_400)
        );
        assert_eq!(
            parse_human_duration("30m").unwrap(),
            Duration::from_secs(1_800)
        );
        assert_eq!(
            parse_human_duration("45s").unwrap(),
            Duration::from_secs(45)
        );
        assert_eq!(
            parse_human_duration("2d").unwrap(),
            Duration::from_secs(172_800)
        );
        assert!(parse_human_duration("bogus").is_err());
    }
}
