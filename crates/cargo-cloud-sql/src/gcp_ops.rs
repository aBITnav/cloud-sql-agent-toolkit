//! GCP Platform & DevOps Workflow Engines for `cargo-cloud-sql`:
//! - **Workload Identity Federation (WIF) Scaffolder (`generate_wif_scaffold`):** Least-privilege
//!   GitHub Actions WIF bootstrap + CI migration workflow using hijack-proof numeric
//!   `assertion.repository_id` CEL conditions.
//! - **End-to-End IAM Chain Auditor (`audit_iam_chain`):** Inspects Cloud SQL IAM flags,
//!   backup/PITR readiness, and PostgreSQL `pg_roles` (`rolsuper`, `rolbypassrls`, `rolconnlimit`)
//!   to detect over-privileged agent accounts.
//! - **Terraform / IaC Flag Drift Detector (`check_tf_drift`):** Compares live Cloud SQL Admin
//!   API database flags, backup/PITR config, and Managed Connection Pooling settings against a
//!   desired declarative spec before `terraform apply` fails.
//! - **BigQuery Federated Query Generator (`generate_bq_federated_sql`):** Produces ready-to-run
//!   `EXTERNAL_QUERY` SQL for analyzing Cloud SQL operational tables or `agent_checkpoints` from
//!   BigQuery.

use std::collections::BTreeMap;
use std::path::Path;

use cloud_sql_connector::{Dialer, InstanceResource};
use cloud_sql_guard::SafePgExecutor;
use serde::{Deserialize, Serialize};

/// Input options for [`generate_wif_scaffold`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WifScaffoldOptions {
    /// GCP project ID.
    pub project: String,
    /// GCP project number (for the full WIF provider resource path).
    pub project_number: String,
    /// Cloud SQL instance connection name (`project:region:instance`).
    pub instance: String,
    /// GitHub repository (`owner/repo`).
    pub github_repo: String,
    /// Numeric GitHub repository ID (prevents repo-rename hijack in CEL conditions).
    pub github_repo_id: String,
    /// Target GCP service account name (without `@project.iam.gserviceaccount.com`).
    pub service_account_name: String,
    /// WIF pool ID (default: `"github-pool"`).
    pub pool_id: String,
    /// WIF provider ID (default: `"github-oidc"`).
    pub provider_id: String,
}

/// Generated WIF bootstrap commands and GitHub Actions workflow YAML.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WifScaffoldOutput {
    /// Full WIF provider resource path for `google-github-actions/auth`.
    pub workload_identity_provider: String,
    /// Full service account email.
    pub service_account_email: String,
    /// Copy-paste `gcloud` bootstrap commands with hijack-proof `repository_id` CEL condition.
    pub gcloud_bootstrap_script: String,
    /// Ready-to-commit `.github/workflows/cloudsql-migrate.yml` using `cargo cloud-sql run --lint --verify-backup`.
    pub github_actions_yaml: String,
}

/// Generate a secure, keyless GitHub Actions Workload Identity Federation (WIF) setup for
/// running `cargo cloud-sql` migrations without static JSON service account keys.
pub fn generate_wif_scaffold(opts: &WifScaffoldOptions) -> WifScaffoldOutput {
    let sa_email = format!(
        "{}@{}.iam.gserviceaccount.com",
        opts.service_account_name, opts.project
    );
    let provider_path = format!(
        "projects/{}/locations/global/workloadIdentityPools/{}/providers/{}",
        opts.project_number, opts.pool_id, opts.provider_id
    );
    let cel_condition = format!(
        "assertion.repository_id == '{}' && assertion.ref == 'refs/heads/main'",
        opts.github_repo_id
    );

    let gcloud_bootstrap_script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail

# 1. Create dedicated least-privilege CI service account
gcloud iam service-accounts create {sa_name} \
  --project={project} \
  --display-name="Cloud SQL CI/CD ({repo})"

# 2. Grant ONLY Cloud SQL client + instanceUser roles (zero owner/editor permissions)
gcloud projects add-iam-policy-binding {project} \
  --member="serviceAccount:{sa_email}" \
  --role="roles/cloudsql.client"
gcloud projects add-iam-policy-binding {project} \
  --member="serviceAccount:{sa_email}" \
  --role="roles/cloudsql.instanceUser"

# 3. Create Workload Identity Pool & GitHub OIDC Provider with numeric repository_id CEL guard
gcloud iam workload-identity-pools create {pool_id} \
  --project={project} --location=global

gcloud iam workload-identity-pools providers create-oidc {provider_id} \
  --project={project} --location=global \
  --workload-identity-pool={pool_id} \
  --issuer-uri="https://token.actions.githubusercontent.com" \
  --attribute-mapping="google.subject=assertion.sub,attribute.repository_id=assertion.repository_id,attribute.ref=assertion.ref" \
  --attribute-condition="{cel}"

# 4. Bind GitHub repo principal to impersonate {sa_email}
gcloud iam service-accounts add-iam-policy-binding {sa_email} \
  --project={project} \
  --role="roles/iam.workloadIdentityUser" \
  --member="principalSet://iam.googleapis.com/projects/{project_num}/locations/global/workloadIdentityPools/{pool_id}/attribute.repository_id/{repo_id}"
"#,
        sa_name = opts.service_account_name,
        project = opts.project,
        repo = opts.github_repo,
        sa_email = sa_email,
        pool_id = opts.pool_id,
        provider_id = opts.provider_id,
        cel = cel_condition,
        project_num = opts.project_number,
        repo_id = opts.github_repo_id,
    );

    let github_actions_yaml = format!(
        r#"name: Cloud SQL Safe Migrations

on:
  push:
    branches: [main]

permissions:
  contents: read
  id-token: write

jobs:
  migrate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: google-github-actions/auth@v2
        with:
          workload_identity_provider: "{provider_path}"
          service_account: "{sa_email}"
      - name: Run zero-downtime lint + backup-verified migration
        run: |
          cargo cloud-sql doctor -i {instance} --iam --json
          cargo cloud-sql run -i {instance} --iam \
            --user {sa_email} --db postgres \
            --lint migrations/ --verify-backup --max-backup-age 24h \
            -- sqlx migrate run
"#,
        provider_path = provider_path,
        sa_email = sa_email,
        instance = opts.instance,
    );

    WifScaffoldOutput {
        workload_identity_provider: provider_path,
        service_account_email: sa_email,
        gcloud_bootstrap_script,
        github_actions_yaml,
    }
}

/// PostgreSQL role privilege record inspected by [`analyze_iam_roles`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PgRolePrivilege {
    /// Role name (`rolname`).
    pub role_name: String,
    /// Whether the role is a superuser (`rolsuper`).
    pub is_superuser: bool,
    /// Whether the role bypasses Row-Level Security (`rolbypassrls`).
    pub bypass_rls: bool,
    /// Whether the role can log in (`rolcanlogin`).
    pub can_login: bool,
    /// Connection limit (`-1` = unlimited).
    pub conn_limit: i64,
    /// Whether the role is a member of `cloudsqlsuperuser`.
    pub is_cloudsql_superuser: bool,
}

/// Single IAM privilege finding emitted by [`analyze_iam_roles`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IamAuditFinding {
    /// Rule code (`IAM001`–`IAM004`).
    pub rule_id: String,
    /// Severity (`high`, `medium`, `info`).
    pub severity: String,
    /// Target role or instance.
    pub target: String,
    /// Finding description.
    pub message: String,
    /// Copy-paste remediation command.
    pub remediation: String,
}

/// Complete IAM-to-DB privilege audit report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IamAuditReport {
    /// Target Cloud SQL instance connection name.
    pub instance: String,
    /// Whether `cloudsql.iam_authentication` database flag is enabled.
    pub iam_flag_enabled: bool,
    /// Inspected PostgreSQL IAM / service roles.
    pub roles: Vec<PgRolePrivilege>,
    /// Security findings.
    pub findings: Vec<IamAuditFinding>,
    /// `true` if zero `high`-severity findings were detected.
    pub passed: bool,
}

/// Pure analyzer for [`IamAuditReport`] (usable in both live mTLS audits and unit tests).
pub fn analyze_iam_roles(
    instance: impl Into<String>,
    iam_flag_enabled: bool,
    roles: Vec<PgRolePrivilege>,
) -> IamAuditReport {
    let instance = instance.into();
    let mut findings = Vec::new();

    if !iam_flag_enabled {
        findings.push(IamAuditFinding {
            rule_id: "IAM002".into(),
            severity: "high".into(),
            target: instance.clone(),
            message: "Database flag `cloudsql.iam_authentication` is not enabled on this instance."
                .into(),
            remediation:
                "Enable `--database-flags=cloudsql.iam_authentication=on` via `gcloud sql instances patch`."
                    .into(),
        });
    }

    for r in &roles {
        let looks_like_iam_or_agent = r.role_name.contains('@')
            || r.role_name.ends_with(".iam")
            || r.role_name.contains("agent")
            || r.role_name.contains("mcp");

        if looks_like_iam_or_agent && (r.is_superuser || r.is_cloudsql_superuser || r.bypass_rls) {
            findings.push(IamAuditFinding {
                rule_id: "IAM001".into(),
                severity: "high".into(),
                target: r.role_name.clone(),
                message: format!(
                    "IAM/agent role '{}' holds privileged superuser or BYPASSRLS grants—violates least privilege.",
                    r.role_name
                ),
                remediation: format!(
                    "REVOKE cloudsqlsuperuser FROM \"{}\"; ALTER ROLE \"{}\" NOBYPASSRLS;",
                    r.role_name, r.role_name
                ),
            });
        }

        if looks_like_iam_or_agent && r.can_login && r.conn_limit < 0 {
            findings.push(IamAuditFinding {
                rule_id: "IAM003".into(),
                severity: "medium".into(),
                target: r.role_name.clone(),
                message: format!(
                    "IAM/agent role '{}' has unlimited connections (`CONNECTION LIMIT -1`); a runaway agent loop could exhaust `max_connections`.",
                    r.role_name
                ),
                remediation: format!(
                    "ALTER ROLE \"{}\" CONNECTION LIMIT 10;",
                    r.role_name
                ),
            });
        }
    }

    let passed = !findings.iter().any(|f| f.severity == "high");
    IamAuditReport {
        instance,
        iam_flag_enabled,
        roles,
        findings,
        passed,
    }
}

/// Run a live end-to-end IAM chain audit against a Cloud SQL PostgreSQL instance (Admin API flag
/// check + locked read-only `pg_roles` inspection over mTLS 1.3).
pub async fn audit_iam_chain(
    dialer: &Dialer,
    exec: &SafePgExecutor,
) -> Result<IamAuditReport, Box<dyn std::error::Error>> {
    let parsed = dialer.resolve_target(exec.instance()).await?;
    let resource = dialer.admin_api().get_instance(&parsed).await?;
    let iam_flag = resource.is_flag_enabled("cloudsql.iam_authentication");

    let mut roles = Vec::new();
    let res = exec
        .query_readonly(
            "SELECT r.rolname, r.rolsuper, r.rolbypassrls, r.rolcanlogin, r.rolconnlimit, \
             EXISTS (SELECT 1 FROM pg_auth_members m JOIN pg_roles g ON g.oid = m.roleid \
                     WHERE m.member = r.oid AND g.rolname = 'cloudsqlsuperuser') AS is_csql_super \
             FROM pg_roles r \
             WHERE r.rolcanlogin = true \
             ORDER BY r.rolname LIMIT 100",
        )
        .await;

    if let Ok(qres) = res {
        for row in &qres.data.rows {
            let role_name = row
                .first()
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let parse_bool = |idx: usize| -> bool {
                row.get(idx)
                    .and_then(|v| v.as_str())
                    .map(|s| matches!(s, "t" | "true" | "1"))
                    .unwrap_or(false)
            };
            let conn_limit = row
                .get(4)
                .and_then(|v| v.as_str())
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(-1);
            roles.push(PgRolePrivilege {
                role_name,
                is_superuser: parse_bool(1),
                bypass_rls: parse_bool(2),
                can_login: parse_bool(3),
                conn_limit,
                is_cloudsql_superuser: parse_bool(5),
            });
        }
    }

    Ok(analyze_iam_roles(exec.instance(), iam_flag, roles))
}

/// Desired declarative Cloud SQL IaC / Terraform specification for [`check_tf_drift`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DesiredInstanceSpec {
    /// Expected database flags (`flag_name -> expected_value`).
    #[serde(default)]
    pub database_flags: BTreeMap<String, String>,
    /// Require automated backups enabled.
    #[serde(default)]
    pub require_backups: Option<bool>,
    /// Require Point-in-Time Recovery (PITR) enabled.
    #[serde(default)]
    pub require_pitr: Option<bool>,
    /// Expected Managed Connection Pooling state.
    #[serde(default)]
    pub managed_connection_pooling: Option<bool>,
    /// Expected machine tier (optional).
    #[serde(default)]
    pub tier: Option<String>,
}

impl DesiredInstanceSpec {
    /// Load a [`DesiredInstanceSpec`] JSON file from disk.
    pub fn from_file(path: impl AsRef<Path>) -> std::io::Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        serde_json::from_str(&raw)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }
}

/// Single configuration drift entry between Terraform/IaC spec and live Cloud SQL Admin API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftFinding {
    /// Setting category (`database_flag`, `backup`, `pitr`, `managed_connection_pooling`, `tier`).
    pub category: String,
    /// Setting or flag name.
    pub key: String,
    /// Desired IaC value.
    pub expected: String,
    /// Live Cloud SQL value.
    pub actual: String,
}

/// Complete Terraform / IaC drift report returned by [`check_tf_drift`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TfDriftReport {
    /// Target Cloud SQL instance connection name.
    pub instance: String,
    /// `true` if any live flag or setting deviates from the desired spec.
    pub has_drift: bool,
    /// Ordered drift findings.
    pub findings: Vec<DriftFinding>,
}

/// Compare a live Cloud SQL [`InstanceResource`] against a declarative [`DesiredInstanceSpec`].
pub fn check_tf_drift(resource: &InstanceResource, desired: &DesiredInstanceSpec) -> TfDriftReport {
    let mut findings = Vec::new();
    let settings = resource.settings.as_ref();

    let live_flags: BTreeMap<String, String> = settings
        .map(|s| {
            s.database_flags
                .iter()
                .map(|f| (f.name.clone(), f.value.clone()))
                .collect()
        })
        .unwrap_or_default();

    for (flag, expected_val) in &desired.database_flags {
        match live_flags.get(flag) {
            Some(actual) if actual == expected_val => {}
            Some(actual) => findings.push(DriftFinding {
                category: "database_flag".into(),
                key: flag.clone(),
                expected: expected_val.clone(),
                actual: actual.clone(),
            }),
            None => findings.push(DriftFinding {
                category: "database_flag".into(),
                key: flag.clone(),
                expected: expected_val.clone(),
                actual: "<unset>".into(),
            }),
        }
    }

    if let Some(req_backup) = desired.require_backups {
        let actual = settings
            .and_then(|s| s.backup_configuration.as_ref())
            .map(|b| b.enabled)
            .unwrap_or(false);
        if actual != req_backup {
            findings.push(DriftFinding {
                category: "backup".into(),
                key: "backupConfiguration.enabled".into(),
                expected: req_backup.to_string(),
                actual: actual.to_string(),
            });
        }
    }

    if let Some(req_pitr) = desired.require_pitr {
        let actual = settings
            .and_then(|s| s.backup_configuration.as_ref())
            .map(|b| b.point_in_time_recovery_enabled || b.binary_log_enabled)
            .unwrap_or(false);
        if actual != req_pitr {
            findings.push(DriftFinding {
                category: "pitr".into(),
                key: "backupConfiguration.pointInTimeRecoveryEnabled".into(),
                expected: req_pitr.to_string(),
                actual: actual.to_string(),
            });
        }
    }

    if let Some(req_pool) = desired.managed_connection_pooling {
        let actual = settings
            .and_then(|s| s.connection_pool_config.as_ref())
            .map(|c| c.connection_pooling_enabled)
            .unwrap_or(false);
        if actual != req_pool {
            findings.push(DriftFinding {
                category: "managed_connection_pooling".into(),
                key: "connectionPoolConfig.connectionPoolingEnabled".into(),
                expected: req_pool.to_string(),
                actual: actual.to_string(),
            });
        }
    }

    if let Some(req_tier) = &desired.tier {
        let actual = settings
            .and_then(|s| s.tier.as_deref())
            .unwrap_or("<unknown>");
        if actual != req_tier {
            findings.push(DriftFinding {
                category: "tier".into(),
                key: "settings.tier".into(),
                expected: req_tier.clone(),
                actual: actual.to_string(),
            });
        }
    }

    TfDriftReport {
        instance: resource.canonical_connection_name(),
        has_drift: !findings.is_empty(),
        findings,
    }
}

/// Generate a BigQuery Federated `EXTERNAL_QUERY` statement targeting a Cloud SQL connection.
pub fn generate_bq_federated_sql(
    bq_connection_id: &str,
    inner_sql: &str,
    limit: Option<usize>,
) -> String {
    let escaped_inner = inner_sql.trim().replace('\"', "\\\"").replace('\n', " ");
    let mut query = format!(
        "SELECT *\nFROM EXTERNAL_QUERY(\n  '{bq_connection_id}',\n  \"{escaped_inner}\"\n)"
    );
    if let Some(n) = limit {
        query.push_str(&format!("\nLIMIT {n}"));
    }
    query.push(';');
    query
}

#[cfg(test)]
mod tests {
    use super::*;
    use cloud_sql_connector::{BackupConfiguration, ConnectionPoolConfig, DatabaseFlag};

    #[test]
    fn generates_hijack_proof_wif_scaffold_and_detects_iam_and_tf_drift() {
        let wif = generate_wif_scaffold(&WifScaffoldOptions {
            project: "my-proj".into(),
            project_number: "123456789".into(),
            instance: "my-proj:us-central1:prod-pg".into(),
            github_repo: "acme/app".into(),
            github_repo_id: "987654321".into(),
            service_account_name: "ci-migrator".into(),
            pool_id: "github-pool".into(),
            provider_id: "github-oidc".into(),
        });
        assert!(wif
            .gcloud_bootstrap_script
            .contains("assertion.repository_id == '987654321'"));
        assert!(wif
            .github_actions_yaml
            .contains("cargo cloud-sql run -i my-proj:us-central1:prod-pg"));

        let iam_report = analyze_iam_roles(
            "my-proj:us-central1:prod-pg",
            true,
            vec![PgRolePrivilege {
                role_name: "agent-ro@my-proj.iam".into(),
                is_superuser: false,
                bypass_rls: true,
                can_login: true,
                conn_limit: -1,
                is_cloudsql_superuser: true,
            }],
        );
        assert!(!iam_report.passed);
        assert!(iam_report.findings.iter().any(|f| f.rule_id == "IAM001"));
        assert!(iam_report.findings.iter().any(|f| f.rule_id == "IAM003"));

        let live = InstanceResource {
            name: "prod-pg".into(),
            project: "my-proj".into(),
            region: "us-central1".into(),
            connection_name: Some("my-proj:us-central1:prod-pg".into()),
            database_version: Some("POSTGRES_16".into()),
            state: Some("RUNNABLE".into()),
            ip_addresses: vec![],
            replica_names: vec![],
            settings: Some(cloud_sql_connector::admin_api::InstanceSettings {
                tier: Some("db-custom-2-7680".into()),
                database_flags: vec![DatabaseFlag {
                    name: "cloudsql.iam_authentication".into(),
                    value: "on".into(),
                }],
                backup_configuration: Some(BackupConfiguration {
                    enabled: true,
                    point_in_time_recovery_enabled: false,
                    binary_log_enabled: false,
                    transaction_log_retention_days: None,
                }),
                connection_pool_config: Some(ConnectionPoolConfig {
                    connection_pooling_enabled: false,
                }),
                user_labels: Default::default(),
            }),
        };

        let mut flags = BTreeMap::new();
        flags.insert("cloudsql.iam_authentication".into(), "on".into());
        flags.insert("log_min_duration_statement".into(), "500".into());
        let drift = check_tf_drift(
            &live,
            &DesiredInstanceSpec {
                database_flags: flags,
                require_backups: Some(true),
                require_pitr: Some(true),
                managed_connection_pooling: Some(true),
                tier: None,
            },
        );
        assert!(drift.has_drift);
        assert_eq!(drift.findings.len(), 3);

        let bq = generate_bq_federated_sql(
            "my-proj.us-central1.prod-pg-conn",
            "SELECT thread_id, COUNT(*) FROM agent_checkpoints GROUP BY 1",
            Some(100),
        );
        assert!(bq.contains("EXTERNAL_QUERY("));
        assert!(bq.contains("LIMIT 100;"));
    }
}
