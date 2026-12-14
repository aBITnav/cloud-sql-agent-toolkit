//! Ephemeral Per-Agent Scratch Sandboxes (`cargo cloud-sql sandbox create | ls | prune`).
//!
//! Solves multi-agent database contention by giving each autonomous coding agent or CI session
//! its own isolated, TTL-expiring local SQLite scratch database (optionally pre-seeded with
//! PII-scrubbed rows pulled from Cloud SQL via [`crate::pull_sanitized_sample`]) so 20 parallel
//! agents never collide or corrupt a shared dev database.

use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Utc};
use cloud_sql_guard::SafePgExecutor;
use serde::{Deserialize, Serialize};

use crate::sample::{pull_sanitized_sample, PullSampleOptions};

/// Metadata manifest persisted alongside each per-agent scratch sandbox.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSandboxInfo {
    /// Unique agent session identifier (e.g., `agent-42`).
    pub session_id: String,
    /// Isolated SQLite database file path.
    pub sqlite_path: PathBuf,
    /// Optional source Cloud SQL instance it was seeded from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_instance: Option<String>,
    /// Number of PII-scrubbed rows seeded into the sandbox.
    pub seeded_rows: usize,
    /// UTC creation timestamp.
    pub created_at: DateTime<Utc>,
    /// UTC expiration timestamp for `sandbox prune`.
    pub expires_at: DateTime<Utc>,
    /// `true` if `expires_at` is in the past.
    pub is_expired: bool,
}

/// Summary report returned by [`prune_expired_sandboxes`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxPruneReport {
    /// Root sandbox directory scanned.
    pub root_dir: PathBuf,
    /// Removed expired sandboxes.
    pub removed: Vec<AgentSandboxInfo>,
    /// Active sandboxes preserved.
    pub kept: Vec<AgentSandboxInfo>,
}

/// Create an isolated per-agent local SQLite scratch sandbox under `root_dir`, optionally seeding
/// it with PII-redacted sample rows from a live Cloud SQL instance over mTLS 1.3.
pub async fn create_agent_sandbox(
    root_dir: &Path,
    session_id: &str,
    ttl: Duration,
    seed_from: Option<(&SafePgExecutor, usize, Vec<String>)>,
) -> Result<AgentSandboxInfo, Box<dyn std::error::Error>> {
    let safe_id: String = session_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let sandbox_dir = root_dir.join(&safe_id);
    std::fs::create_dir_all(&sandbox_dir)?;

    let sqlite_path = sandbox_dir.join("sandbox.sqlite");
    let mut source_instance = None;
    let mut seeded_rows = 0usize;

    if let Some((exec, rows_per_table, tables)) = seed_from {
        let report = pull_sanitized_sample(
            exec,
            &PullSampleOptions {
                schema: Some("public".to_string()),
                tables,
                max_rows_per_table: rows_per_table,
                output_sqlite_path: Some(sqlite_path.clone()),
                output_json_path: None,
            },
        )
        .await?;
        source_instance = Some(report.instance);
        seeded_rows = report.total_rows_copied;
    } else {
        // Initialize an empty SQLite file so agents can immediately connect.
        let opts = sqlx::sqlite::SqliteConnectOptions::new()
            .filename(&sqlite_path)
            .create_if_missing(true);
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await?;
        pool.close().await;
    }

    let now = Utc::now();
    let expires_at =
        now + chrono::Duration::from_std(ttl).unwrap_or_else(|_| chrono::Duration::hours(2));
    let info = AgentSandboxInfo {
        session_id: safe_id,
        sqlite_path,
        source_instance,
        seeded_rows,
        created_at: now,
        expires_at,
        is_expired: expires_at <= now,
    };

    let manifest_path = sandbox_dir.join("manifest.json");
    std::fs::write(&manifest_path, serde_json::to_string_pretty(&info)?)?;
    Ok(info)
}

/// List all per-agent sandboxes under `root_dir` with refreshed expiration status.
pub fn list_agent_sandboxes(root_dir: &Path) -> std::io::Result<Vec<AgentSandboxInfo>> {
    if !root_dir.exists() {
        return Ok(Vec::new());
    }
    let now = Utc::now();
    let mut out = Vec::new();
    for entry in std::fs::read_dir(root_dir)? {
        let entry = entry?;
        let manifest = entry.path().join("manifest.json");
        if manifest.is_file() {
            if let Ok(raw) = std::fs::read_to_string(&manifest) {
                if let Ok(mut info) = serde_json::from_str::<AgentSandboxInfo>(&raw) {
                    info.is_expired = info.expires_at <= now;
                    out.push(info);
                }
            }
        }
    }
    out.sort_by(|a, b| a.session_id.cmp(&b.session_id));
    Ok(out)
}

/// Reclaim all expired per-agent sandboxes under `root_dir`.
pub fn prune_expired_sandboxes(root_dir: &Path) -> std::io::Result<SandboxPruneReport> {
    let all = list_agent_sandboxes(root_dir)?;
    let mut removed = Vec::new();
    let mut kept = Vec::new();

    for info in all {
        if info.is_expired {
            let dir = root_dir.join(&info.session_id);
            let _ = std::fs::remove_dir_all(&dir);
            removed.push(info);
        } else {
            kept.push(info);
        }
    }

    Ok(SandboxPruneReport {
        root_dir: root_dir.to_path_buf(),
        removed,
        kept,
    })
}
