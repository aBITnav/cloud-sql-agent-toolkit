# Contributing to `cloud-sql-rust-connector`

Contributions are welcome across all 7 workspace crates!

## Clean-Room Policy

This is an independent open-source project built strictly against publicly documented Google Cloud SQL Admin APIs and IAM Credentials APIs. Do not submit proprietary code, internal-only endpoints, or credentials.

## Local Development

All unit, doc, and end-to-end cryptographic mTLS 1.3 tests run **100% locally** without Docker or live GCP credentials:

```bash
# Format, lint, document, and test the entire workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo test --workspace
```

### Live GCP Smoke Test (Optional)

To verify against a real Cloud SQL instance using Application Default Credentials:

```bash
CLOUDSQL_LIVE_INSTANCE="my-proj:us-central1:my-inst" \
CLOUDSQL_LIVE_IAM=true \
cargo test -p cloud-sql-connector --test live_gcp -- --ignored --nocapture
```

## Pull Request Checklist

- All new public items have rustdoc comments (`RUSTDOCFLAGS="-D warnings"` must pass).
- `cargo clippy --workspace --all-targets -- -D warnings` passes cleanly.
- New features include offline unit/integration tests covering both happy and failure/security paths.
- Keep commits focused and use Conventional Commits (`feat:`, `fix:`, `docs:`, `ci:`, `refactor:`).
