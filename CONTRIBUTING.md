# Contributing to `cloud-sql-agent-toolkit`

Contributions are welcome across the 4 Rust crates and the Python ADK package.

## Clean-Room Policy

This is an independent open-source project built strictly against publicly documented Google Cloud SQL Admin APIs and IAM Credentials APIs. Do not submit proprietary code, internal-only endpoints, or credentials.

## Local Development

The core dialer dependency is pulled from [`aBITnav/cloud-sql-rust-connector`](https://github.com/aBITnav/cloud-sql-rust-connector). All unit, doc, and mock mTLS tests run locally without Docker or live GCP credentials:

```bash
# Rust checks
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo test --workspace

# Python ADK tests
python3 -m unittest discover -s python/cloud_sql_adk/tests -v
```

## Pull Request Checklist

- All new public Rust items have rustdoc comments (`RUSTDOCFLAGS="-D warnings"` must pass).
- `cargo clippy --workspace --all-targets -- -D warnings` passes cleanly.
- New features include offline unit/integration tests covering happy and failure paths.
- Keep commits focused and use Conventional Commits (`feat:`, `fix:`, `docs:`, `ci:`, `refactor:`).
