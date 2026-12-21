//! Neon-style Ephemeral PITR Database Branching for Google Cloud SQL (`cargo cloud-sql branch`).
//!
//! Wraps the public Cloud SQL Admin API v1beta4 (`instances.clone`, `instances.patch`,
//! `instances.list`, `instances.delete`) with standardized GCP resource labels (`csql-branch`,
//! `csql-branch-parent`, `csql-expires-at`) so CI pipelines and developers can spin up isolated
//! per-PR PITR database clones and automatically prune expired branches without cloud spend leaks.

use std::collections::HashMap;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use cloudsql_dialer::{Dialer, InstanceConnectionName, InstanceResource, Result};

/// Extension trait adding PITR branching helpers to [`Dialer`] (moved out of the core connector).
#[allow(async_fn_in_trait)]
pub trait DialerBranchExt {
    /// Create an ephemeral PITR Cloud SQL branch clone labeled with a TTL expiration.
    async fn create_branch(&self, opts: &BranchCreateOptions) -> Result<BranchInfo>;
    /// List all ephemeral Cloud SQL branches (`csql-branch` labeled instances) in `project`.
    async fn list_branches(&self, project: &str) -> Result<Vec<BranchInfo>>;
    /// Delete an ephemeral Cloud SQL branch instance by name.
    async fn delete_branch(&self, project: &str, instance_name: &str) -> Result<()>;
    /// Delete all expired ephemeral Cloud SQL branches in `project` (`dry_run = true` previews).
    async fn prune_expired_branches(
        &self,
        project: &str,
        dry_run: bool,
    ) -> Result<BranchPruneReport>;
}

impl DialerBranchExt for Dialer {
    async fn create_branch(&self, opts: &BranchCreateOptions) -> Result<BranchInfo> {
        create_branch(self, opts).await
    }

    async fn list_branches(&self, project: &str) -> Result<Vec<BranchInfo>> {
        list_branches(self, project).await
    }

    async fn delete_branch(&self, project: &str, instance_name: &str) -> Result<()> {
        delete_branch(self, project, instance_name).await
    }

    async fn prune_expired_branches(
        &self,
        project: &str,
        dry_run: bool,
    ) -> Result<BranchPruneReport> {
        prune_expired_branches(self, project, dry_run).await
    }
}

/// Label identifying the sanitized branch slug (e.g., `pr-142`).
pub const LABEL_BRANCH_NAME: &str = "csql-branch";
/// Label identifying the parent Cloud SQL instance name this branch was cloned from.
pub const LABEL_BRANCH_PARENT: &str = "csql-branch-parent";
/// Label storing the Unix epoch expiration timestamp (seconds) for automatic TTL pruning.
pub const LABEL_EXPIRES_AT: &str = "csql-expires-at";

/// Options for [`create_branch`].
#[derive(Debug, Clone)]
pub struct BranchCreateOptions {
    /// Source Cloud SQL instance connection name (`project:region:instance`).
    pub source_instance: String,
    /// Human-friendly branch slug (e.g., `pr-142`, `feat-checkout`). Normalized to GCP instance
    /// naming rules (`a-z`, `0-9`, `-`).
    pub branch_name: String,
    /// Time-to-live before `prune_expired_branches` reclaims the branch (default: `24h`).
    pub ttl: Duration,
    /// Optional RFC 3339 point-in-time timestamp for historical PITR clones (`None` = latest).
    pub point_in_time: Option<String>,
}

/// Metadata describing an active or expired ephemeral Cloud SQL branch.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BranchInfo {
    /// Logical branch slug (`csql-branch` label).
    pub branch_name: String,
    /// Destination Cloud SQL instance name.
    pub instance_name: String,
    /// Full canonical connection name (`project:region:instance`).
    pub connection_name: String,
    /// Parent source instance name.
    pub parent_instance: String,
    /// Current Cloud SQL instance state (`RUNNABLE`, `PENDING_CREATE`, etc.).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// Expiration timestamp (`None` if missing or unparseable).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    /// `true` if `expires_at` is in the past and eligible for `branch prune`.
    pub is_expired: bool,
}

/// Summary report returned by [`prune_expired_branches`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BranchPruneReport {
    /// GCP project scanned.
    pub project: String,
    /// Whether this was a dry-run (no instances deleted).
    pub dry_run: bool,
    /// Branches deleted (or slated for deletion when `dry_run == true`).
    pub pruned: Vec<BranchInfo>,
    /// Active non-expired branches preserved.
    pub kept: Vec<BranchInfo>,
}

/// Normalize a branch slug to a valid GCP label/instance fragment (`a-z0-9-`, max 32 chars).
pub fn sanitize_branch_slug(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() {
            out.push(lower);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 32 {
            break;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "branch".to_string()
    } else {
        trimmed
    }
}

/// Build the destination Cloud SQL instance name (`<source>-br-<slug>`, capped at 63 chars).
pub fn build_branch_instance_name(source_name: &str, branch_slug: &str) -> String {
    let clean_slug = sanitize_branch_slug(branch_slug);
    let max_prefix = 63usize.saturating_sub(clean_slug.len() + 4);
    let prefix = source_name
        .chars()
        .take(max_prefix)
        .collect::<String>()
        .trim_end_matches('-')
        .to_string();
    format!("{prefix}-br-{clean_slug}")
}

/// Create an ephemeral PITR Cloud SQL branch via `instances.clone` and attach TTL expiration
/// labels via `instances.patch`.
pub async fn create_branch(dialer: &Dialer, opts: &BranchCreateOptions) -> Result<BranchInfo> {
    let parsed: InstanceConnectionName = dialer.resolve_target(&opts.source_instance).await?;
    let slug = sanitize_branch_slug(&opts.branch_name);
    let dest_name = build_branch_instance_name(parsed.name(), &slug);
    let expires_at = Utc::now()
        + chrono::Duration::from_std(opts.ttl).unwrap_or_else(|_| chrono::Duration::hours(24));

    dialer
        .admin_api()
        .clone_instance(
            parsed.project(),
            parsed.name(),
            &dest_name,
            opts.point_in_time.as_deref(),
        )
        .await?;

    let mut labels = HashMap::new();
    labels.insert(LABEL_BRANCH_NAME.to_string(), slug.clone());
    labels.insert(
        LABEL_BRANCH_PARENT.to_string(),
        sanitize_branch_slug(parsed.name()),
    );
    labels.insert(
        LABEL_EXPIRES_AT.to_string(),
        expires_at.timestamp().to_string(),
    );

    let _ = dialer
        .admin_api()
        .patch_instance_labels(parsed.project(), &dest_name, &labels)
        .await?;

    Ok(BranchInfo {
        branch_name: slug,
        instance_name: dest_name.clone(),
        connection_name: format!("{}:{}:{}", parsed.project(), parsed.region(), dest_name),
        parent_instance: parsed.name().to_string(),
        state: Some("RUNNABLE".to_string()),
        expires_at: Some(expires_at),
        is_expired: expires_at <= Utc::now(),
    })
}

/// List all ephemeral Cloud SQL branches (instances carrying the `csql-branch` label) in `project`.
pub async fn list_branches(dialer: &Dialer, project: &str) -> Result<Vec<BranchInfo>> {
    let instances = dialer.list_instances(project).await?;
    let now = Utc::now();
    let mut branches: Vec<BranchInfo> = instances
        .iter()
        .filter_map(|inst| branch_from_resource(inst, now))
        .collect();
    branches.sort_by(|a, b| a.instance_name.cmp(&b.instance_name));
    Ok(branches)
}

/// Delete a Cloud SQL branch instance by name.
pub async fn delete_branch(dialer: &Dialer, project: &str, instance_name: &str) -> Result<()> {
    let _ = dialer
        .admin_api()
        .delete_instance(project, instance_name)
        .await?;
    Ok(())
}

/// Reclaim all expired ephemeral Cloud SQL branches in `project` whose `csql-expires-at` label is
/// in the past.
pub async fn prune_expired_branches(
    dialer: &Dialer,
    project: &str,
    dry_run: bool,
) -> Result<BranchPruneReport> {
    let all = list_branches(dialer, project).await?;
    let mut pruned = Vec::new();
    let mut kept = Vec::new();

    for branch in all {
        if branch.is_expired {
            if !dry_run {
                delete_branch(dialer, project, &branch.instance_name).await?;
            }
            pruned.push(branch);
        } else {
            kept.push(branch);
        }
    }

    Ok(BranchPruneReport {
        project: project.to_string(),
        dry_run,
        pruned,
        kept,
    })
}

fn branch_from_resource(inst: &InstanceResource, now: DateTime<Utc>) -> Option<BranchInfo> {
    let labels = &inst.settings.as_ref()?.user_labels;
    let branch_name = labels.get(LABEL_BRANCH_NAME)?.clone();
    let parent_instance = labels
        .get(LABEL_BRANCH_PARENT)
        .cloned()
        .unwrap_or_else(|| "unknown".to_string());
    let expires_at = labels
        .get(LABEL_EXPIRES_AT)
        .and_then(|s| s.parse::<i64>().ok())
        .and_then(|ts| DateTime::from_timestamp(ts, 0));
    let is_expired = expires_at.is_some_and(|exp| exp <= now);

    Some(BranchInfo {
        branch_name,
        instance_name: inst.name.clone(),
        connection_name: inst.canonical_connection_name(),
        parent_instance,
        state: inst.state.clone(),
        expires_at,
        is_expired,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_branch_slugs_and_bounds_instance_names() {
        assert_eq!(sanitize_branch_slug("feat/PR_142!!"), "feat-pr-142");
        assert_eq!(
            build_branch_instance_name("prod-orders-pg", "PR#142"),
            "prod-orders-pg-br-pr-142"
        );
        let long_name = build_branch_instance_name(&"a".repeat(60), "feature-branch-name");
        assert!(long_name.len() <= 63);
    }
}
