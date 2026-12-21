//! End-to-end test for Rank 2 (Standalone Offline Cloud SQL Emulator), Rank 3 (Managed Connection
//! Pooling Doctor Check), and Rank 4 (Ephemeral PITR Cloud SQL Branching create/ls/prune/delete).

use std::sync::Arc;
use std::time::Duration;

use cargo_cloud_sql::{BranchCreateOptions, CloudSqlEmulator, DialerBranchExt, EmulatorConfig};
use cloud_sql_guard::{GuardConfig, SafePgExecutor};
use cloudsql_dialer::{
    CheckStatus, DiagOptions, Dialer, IpType, RefreshStrategy, StaticTokenProvider,
};
use serde_json::json;

#[tokio::test]
async fn offline_emulator_managed_pooling_doctor_and_pitr_branch_lifecycle() {
    let emulator = CloudSqlEmulator::start(EmulatorConfig {
        instance: "local-proj:us-central1:prod-pg".to_string(),
        sqlite_path: None,
        init_sql: Some(
            "CREATE TABLE accounts (id INTEGER PRIMARY KEY, email TEXT NOT NULL, balance INTEGER NOT NULL);
             INSERT INTO accounts (id, email, balance) VALUES (1, 'alice@acme.com', 5000), (2, 'bob@acme.com', 9000);"
                .to_string(),
        ),
        admin_port: 0,
        proxy_port: 0,
        managed_pooling_enabled: true,
    })
    .await
    .unwrap();

    let ep = emulator.endpoints().clone();

    let dialer = Dialer::builder()
        .with_token_provider(Arc::new(StaticTokenProvider::new("offline-tok")))
        .with_admin_api_base_url(&ep.admin_api_url)
        .with_server_port(ep.server_port)
        .with_iam_auth(true)
        .with_ip_type(IpType::Public)
        .with_refresh_strategy(RefreshStrategy::Lazy)
        .build()
        .await
        .unwrap();

    // 1. Query the real SQLite database inside the standalone emulator over strict mTLS 1.3!
    let exec = SafePgExecutor::new(
        dialer.clone(),
        &ep.instance,
        "dev@local-proj.iam.gserviceaccount.com",
        "accounts",
    )
    .with_guard_config(GuardConfig {
        redact_pii: true,
        ..Default::default()
    });

    let res = exec
        .query_readonly("SELECT id, email, balance FROM accounts ORDER BY id")
        .await
        .unwrap();
    assert_eq!(res.data.rows_returned, 2);
    assert_eq!(res.data.rows[0][1], json!("[REDACTED]"));
    assert_eq!(res.data.rows[0][2], json!("5000"));

    // 2. Doctor detects Managed Connection Pooling enabled and advises `.managed_pool_defaults()`!
    let diag = dialer
        .diagnose(
            &ep.instance,
            &DiagOptions {
                iam_auth: Some(true),
                check_backup: true,
                ..Default::default()
            },
        )
        .await;
    let pool_check = diag
        .checks
        .iter()
        .find(|c| c.id == "managed_connection_pooling")
        .expect("managed_connection_pooling check must be present");
    assert_eq!(pool_check.status, CheckStatus::Warn);
    assert!(pool_check
        .remediation
        .as_ref()
        .unwrap()
        .summary
        .contains("managed_pool_defaults"));

    // 3. Full Neon-style Ephemeral PITR Branching lifecycle against the emulator!
    let active_branch = dialer
        .create_branch(&BranchCreateOptions {
            source_instance: ep.instance.clone(),
            branch_name: "PR#142".to_string(),
            ttl: Duration::from_secs(24 * 3600),
            point_in_time: None,
        })
        .await
        .unwrap();
    assert_eq!(active_branch.branch_name, "pr-142");
    assert_eq!(active_branch.instance_name, "prod-pg-br-pr-142");
    assert!(!active_branch.is_expired);

    let expired_branch = dialer
        .create_branch(&BranchCreateOptions {
            source_instance: ep.instance.clone(),
            branch_name: "pr-old".to_string(),
            ttl: Duration::from_secs(0),
            point_in_time: Some("2026-12-13T00:00:00Z".to_string()),
        })
        .await
        .unwrap();
    assert!(expired_branch.is_expired);

    let listed = dialer.list_branches("local-proj").await.unwrap();
    assert_eq!(listed.len(), 2);

    // Dry-run prune previews without deleting
    let dry_prune = dialer
        .prune_expired_branches("local-proj", true)
        .await
        .unwrap();
    assert_eq!(dry_prune.pruned.len(), 1);
    assert_eq!(dry_prune.pruned[0].branch_name, "pr-old");
    assert_eq!(dry_prune.kept.len(), 1);
    assert_eq!(dialer.list_branches("local-proj").await.unwrap().len(), 2);

    // Real prune deletes expired `pr-old` while keeping active `pr-142`
    let applied = dialer
        .prune_expired_branches("local-proj", false)
        .await
        .unwrap();
    assert_eq!(applied.pruned.len(), 1);
    let remaining = dialer.list_branches("local-proj").await.unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].branch_name, "pr-142");

    // Manual delete cleans up remaining branch
    dialer
        .delete_branch("local-proj", &active_branch.instance_name)
        .await
        .unwrap();
    assert!(dialer.list_branches("local-proj").await.unwrap().is_empty());

    dialer.close().await;
    emulator.shutdown().await;
}
