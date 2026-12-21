# Changelog

All notable changes to `cloud-sql-agent-toolkit` are documented in this file.

## [0.1.0] - 2026-12-20

### Split from `aBITnav/cloud-sql-rust-connector`
- Extracted `cloud-sql-guard`, `cloud-sql-mcp`, `cloud-sql-adk`, `cargo-cloud-sql`, and `python/cloud_sql_adk` into a standalone experimental repository.
- Switched core dialer dependencies to `cloudsql-dialer`, `cloudsql-dialer-tokio-postgres`, and `cloudsql-dialer-sqlx` from `aBITnav/cloud-sql-rust-connector` (pinned git rev `3113eb0475c9296e6b969925691dbce018c9523d` on `main`).
- Moved `secrets.rs` (Secret Manager `sm://` client) into `cloud-sql-guard` and `branch.rs` (behind `DialerBranchExt`) into `cargo-cloud-sql`.
- Removed the BigQuery `EXTERNAL_QUERY` generator (`bq-query`, `generate_bq_federated_sql`, `BqQueryArgs`) as out of scope.
- Fixed `Dockerfile` manifest pre-copy to match the 4-crate workspace and added Python ADK unit tests to CI.
