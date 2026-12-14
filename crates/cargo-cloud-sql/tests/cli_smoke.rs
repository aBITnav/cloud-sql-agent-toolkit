use std::process::Command;

#[test]
fn cli_supports_direct_and_cargo_subcommand_invocation() {
    let bin = env!("CARGO_BIN_EXE_cargo-cloud-sql");

    let direct = Command::new(bin).arg("--help").output().unwrap();
    assert!(direct.status.success());
    let stdout = String::from_utf8_lossy(&direct.stdout);
    for cmd in [
        "prepare",
        "run",
        "doctor",
        "ls",
        "proxy",
        "lint",
        "diff",
        "insights",
        "pull-sample",
        "emulator",
        "branch",
        "wif-init",
        "iam-audit",
        "tf-drift",
        "bq-query",
        "sandbox",
        "explain-diff",
    ] {
        assert!(stdout.contains(cmd), "missing subcommand '{cmd}' in --help");
    }

    // Cargo passes "cloud-sql" as argv[1] when invoked via `cargo cloud-sql ...`
    let via_cargo = Command::new(bin)
        .args(["cloud-sql", "run", "--help"])
        .output()
        .unwrap();
    assert!(via_cargo.status.success());
    let run_help = String::from_utf8_lossy(&via_cargo.stdout);
    assert!(run_help.contains("--verify-backup"));
    assert!(run_help.contains("--lint"));
    assert!(run_help.contains("--readonly-locked"));
    assert!(run_help.contains("--impersonate-service-account"));

    // End-to-end offline binary invocation of `cargo cloud-sql lint`
    let tmp = std::env::temp_dir().join(format!("csql_cli_smoke_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp);
    let safe_sql = tmp.join("safe.sql");
    let unsafe_sql = tmp.join("unsafe.sql");
    std::fs::write(
        &safe_sql,
        "SET lock_timeout = '3s';\nALTER TABLE orders ADD COLUMN note TEXT;\nCREATE INDEX CONCURRENTLY idx_orders_note ON orders (note);\n",
    )
    .unwrap();
    std::fs::write(
        &unsafe_sql,
        "CREATE INDEX idx_bad ON orders (status);\nDELETE FROM orders;\n",
    )
    .unwrap();

    let safe_out = Command::new(bin)
        .args(["cloud-sql", "lint", safe_sql.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(
        safe_out.status.success(),
        "expected safe migration to exit 0, stderr: {}",
        String::from_utf8_lossy(&safe_out.stderr)
    );
    assert!(String::from_utf8_lossy(&safe_out.stdout).contains("\"passed\": true"));

    let unsafe_out = Command::new(bin)
        .args(["cloud-sql", "lint", unsafe_sql.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert_eq!(unsafe_out.status.code(), Some(3));
    let unsafe_stdout = String::from_utf8_lossy(&unsafe_out.stdout);
    assert!(unsafe_stdout.contains("CREATE_INDEX_NOT_CONCURRENTLY"));
    assert!(unsafe_stdout.contains("UNFILTERED_MASS_DELETE"));

    // Offline binary invocation of `cargo cloud-sql wif-init --json`
    let wif_out = Command::new(bin)
        .args([
            "cloud-sql",
            "wif-init",
            "--project",
            "demo-proj",
            "--project-number",
            "123456789",
            "--instance",
            "demo-proj:us-central1:prod-pg",
            "--repo",
            "acme/app",
            "--repo-id",
            "987654321",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(wif_out.status.success());
    let wif_stdout = String::from_utf8_lossy(&wif_out.stdout);
    assert!(wif_stdout.contains("assertion.repository_id == '987654321'"));

    // Offline binary invocation of `cargo cloud-sql bq-query`
    let bq_out = Command::new(bin)
        .args([
            "cloud-sql",
            "bq-query",
            "--connection",
            "demo-proj.us.prod-pg",
            "--sql",
            "SELECT count(*) FROM orders",
            "--limit",
            "10",
        ])
        .output()
        .unwrap();
    assert!(bq_out.status.success());
    let bq_stdout = String::from_utf8_lossy(&bq_out.stdout);
    assert!(bq_stdout.contains("EXTERNAL_QUERY("));
    assert!(bq_stdout.contains("LIMIT 10;"));

    // Offline binary invocation of `cargo cloud-sql sandbox create / ls / prune`
    let sb_dir = tmp.join("sandboxes");
    let sb_create = Command::new(bin)
        .args([
            "cloud-sql",
            "sandbox",
            "create",
            "agent-smoke",
            "--dir",
            sb_dir.to_str().unwrap(),
            "--ttl",
            "0s",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(sb_create.status.success());
    assert!(String::from_utf8_lossy(&sb_create.stdout).contains("\"session_id\": \"agent-smoke\""));

    let sb_prune = Command::new(bin)
        .args([
            "cloud-sql",
            "sandbox",
            "prune",
            "--dir",
            sb_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(sb_prune.status.success());
    assert!(String::from_utf8_lossy(&sb_prune.stdout).contains("\"session_id\": \"agent-smoke\""));

    let _ = std::fs::remove_dir_all(&tmp);
}
