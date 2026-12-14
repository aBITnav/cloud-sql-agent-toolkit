# Changelog

All notable changes to `cloud-sql-rust-connector` are documented in this file.

## [Unreleased] — Phase 3 & Phase 4 Hardening + SQLite-Backed E2E Verification

### Added
- **`cloud-sql-tokio-postgres`**:
  - Added `bb8` managed connection pool adapter (`CloudSqlBb8Manager` / `CloudSqlBb8Pool`, enabled by default via the `bb8` feature) alongside `deadpool` and zero-copy `Config::connect_raw`.
- **`cargo-cloud-sql`**:
  - Exported testable library entrypoints (`execute_doctor`, `execute_list_instances`, `execute_guarded_command`, `format_doctor_human`) and added full end-to-end integration tests (`tests/cli_integration.rs`) covering `doctor`, `ls`, `run --verify-backup --readonly-locked`, and fail-closed backup verification before spawning child processes.
- **End-to-End SQLite-Backed & DR/Failover Test Suite**:
  - `cloud-sql-guard/tests/sqlite_backed_mtls.rs`: In-process mTLS 1.3 PostgreSQL v3 server backed by a real in-memory SQLite database (`sqlx::SqlitePool`), verifying progressive schema discovery, real `GROUP BY` aggregations, `max_rows` truncation, column + inline regex PII redaction, real `BEGIN…ROLLBACK` dry-runs leaving 0 committed rows, AST `DELETE` blocking, and `SQLSTATE 25006` on `connect_readonly_locked`.
  - `cloud-sql-mcp/tests/sqlite_mcp_agent_flow.rs`: Multi-turn MCP `2025-03-26` agent session backed by real SQLite (`list_tables` → `describe_table` → `query_readonly` → PII redaction → `dry_run_migration` rollback check).
  - `cloud-sql-sea-orm/tests/sea_orm_sqlite_crud.rs`: Real SeaORM SQLite CRUD + ACID transaction rollback verification alongside `CloudSqlSeaOrmConnection`.
  - `cloud-sql-connector/tests/phase4_dr_and_replicas.rs`: Live DNS TXT Advanced DR switchover between distinct mTLS 1.3 servers (`primary-a` → `primary-b`) and `ReplicaRouter` automatic failover + `CSQL_NO_REPLICA_AVAILABLE` enforcement.

## [0.3.0] — Enterprise Parity, SeaORM, MySQL MCP & Launch Packaging

### Added
- **`cloud-sql-connector`**:
  - `ImpersonatedTokenProvider` for keyless GCP Service Account Impersonation via IAM Credentials API (`DialerBuilder::with_impersonate_service_account`).
  - `ReplicaRouter` for round-robin read-replica routing, automatic Admin API replica discovery, and fail-closed `--require-replica` primary isolation (`CSQL_NO_REPLICA_AVAILABLE`).
  - `DnsTxtResolver` (`SystemDnsTxtResolver` via `hickory-resolver` + `StaticDnsTxtResolver`) for custom domain names & Advanced DR DNS TXT switchovers (`CSQL_DNS_RESOLUTION_FAILED`).
  - Opt-in live GCP verification test (`tests/live_gcp.rs`).
- **`cloud-sql-guard`**:
  - `SafeMySqlExecutor` and `evaluate_mysql_explain_json` bringing full AST gating, session read-only locking, EXPLAIN cost gates, PII redaction, token budgeting, and safe DML-only dry-runs to Cloud SQL for MySQL 8.0/8.4.
  - `SafePgExecutor::with_replica_router` for isolating agent reads onto replicas.
- **`cloud-sql-mcp`**:
  - `--engine postgres|mysql`, `--replicas`, `--discover-replicas`, `--require-replica`, `--impersonate-service-account`, and constant-time `--http-auth-token` (`MCP_AUTH_TOKEN`) Bearer authentication on `POST /mcp`.
  - `McpServer::serve_io` for deterministic `stdio` framing tests.
- **`cloud-sql-sea-orm`** *(new crate)*:
  - `CloudSqlSeaOrmConnection` (`Deref<Target = sea_orm::DatabaseConnection>`) for PostgreSQL & MySQL with `.iam_auth(true)`, `.cloud_run_defaults()`, and `.readonly_locked(...)`.
- **`cargo-cloud-sql`**:
  - `--impersonate-service-account` flag and binary CLI smoke tests.
- **Deployment & OSS Launch**:
  - Multi-stage distroless `Dockerfile` for Cloud Run `cloud-sql-mcp`, IDE MCP configs (`docs/mcp-configs/`), `llms.txt`, `SKILL.md`, `SECURITY.md`, `CONTRIBUTING.md`, `docs/release-workflow.yml`, and per-crate READMEs.

## [0.2.0] — Agentic Safety, Native MCP Server & Cargo CLI

### Added
- `cloud-sql-guard`: `-c cloudsql_session_read_only=locked`, `sqlparser` AST gate, `EXPLAIN (FORMAT JSON)` cost gate, PII redactor + columnar token budgeter, W3C `sqlcommenter` attribution, `SafePgExecutor`, and transactional `BEGIN…ROLLBACK` dry-runs.
- `cloud-sql-mcp`: Native Rust MCP `2025-03-26` server (`stdio` + Streamable HTTP) and embeddable `CloudSqlToolbox`.
- `cargo-cloud-sql`: Zero-proxy `prepare`, `run --verify-backup`, `doctor --json`, `ls`, and `proxy`.
- Machine-readable `CSQL_*` error codes, `dialer.diagnose()`, `dialer.verify_backup_safety()`, and Cloud Run presets (`cloud_run_builder`, `cloud_run_defaults`, `close_on_sigterm`).

## [0.1.0] — Initial Workspace Implementation

### Added
- `cloud-sql-connector`: Pure async Rust mTLS 1.3 + Automatic IAM dialer with `rustls` CN/CAS-SAN verification and Background/Lazy refresh engines.
- `cloud-sql-tokio-postgres`: Zero-copy `Config::connect_raw` integration and `deadpool` managed pool.
- `cloud-sql-sqlx`: `CloudSqlPgPool` & `CloudSqlMySqlPool` via owned in-process loopback bridge.
