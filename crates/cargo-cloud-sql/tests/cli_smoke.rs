use std::process::Command;

#[test]
fn cli_supports_direct_and_cargo_subcommand_invocation() {
    let bin = env!("CARGO_BIN_EXE_cargo-cloud-sql");

    let direct = Command::new(bin).arg("--help").output().unwrap();
    assert!(direct.status.success());
    let stdout = String::from_utf8_lossy(&direct.stdout);
    assert!(stdout.contains("prepare"));
    assert!(stdout.contains("doctor"));
    assert!(stdout.contains("proxy"));

    // Cargo passes "cloud-sql" as argv[1] when invoked via `cargo cloud-sql ...`
    let via_cargo = Command::new(bin)
        .args(["cloud-sql", "run", "--help"])
        .output()
        .unwrap();
    assert!(via_cargo.status.success());
    let run_help = String::from_utf8_lossy(&via_cargo.stdout);
    assert!(run_help.contains("--verify-backup"));
    assert!(run_help.contains("--readonly-locked"));
    assert!(run_help.contains("--impersonate-service-account"));
}
