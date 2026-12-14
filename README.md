# cloud-sql-rust-connector

**Agent-Native Async Rust Connector, Guardrail Engine, MCP Server & Cargo CLI for Google Cloud SQL (mTLS 1.3 + Automatic IAM Auth).**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Status: v0.2 Workspace Implemented](https://img.shields.io/badge/Status-v0.2%20Agent--Native-10b981.svg)](#roadmap)
[![Rust](https://img.shields.io/badge/Rust-Async%20%2F%20Tokio%20%2B%20rustls-000000?logo=rust&logoColor=white)](https://www.rust-lang.org/)

> Bringing sidecar-free mTLS 1.3 + Automatic IAM Database Authentication, engine-locked AI agent guardrails, a native Rust MCP server, and zero-proxy `cargo sqlx prepare` tooling to Google Cloud SQL.

---

## Workspace Crates

| Crate | Purpose | Transport / Surface |
| :--- | :--- | :--- |
| **`cloud-sql-connector`** | Core async dialer (`CloudSqlStream: AsyncRead + AsyncWrite + Unpin`), ADC/WIF auth, in-memory 2048-bit RSA keypair, strict `rustls` mTLS 1.3 verifier (Internal CA CN + CAS trailing-dot SAN), **Background** & **Lazy** refresh, Cloud Run preset, machine-readable `CSQL_*` diagnostics, backup/PITR verification, and `LocalProxy`. | Direct mTLS 1.3 (port 3307) |
| **`cloud-sql-tokio-postgres`** | Drop-in `connect()`, `connect_readonly_locked()`, `connect_with_config()`, and `deadpool` managed pool (`CloudSqlDeadpoolManager`) with automatic PostgreSQL IAM username normalization. | **Zero-copy** (`Config::connect_raw`) |
| **`cloud-sql-sqlx`** | `CloudSqlPgPool` & `CloudSqlMySqlPool` (`Deref<Target = sqlx::Pool<_>>`) with `.cloud_run_defaults()`, `.readonly_locked()`, and `.close_on_sigterm()`. | Owned in-process `127.0.0.1:0` bridge |
| **`cloud-sql-guard`** | Defense-in-depth agent SQL execution: irreversible `-c cloudsql_session_read_only=locked` startup lock, `sqlparser` AST read-only & write-CTE gate, pre-flight `EXPLAIN (FORMAT JSON)` cost & SeqScan gate, PII redaction + columnar token budgeter, W3C `sqlcommenter` Query Insights attribution, progressive schema discovery, and `BEGIN…ROLLBACK` dry-runs. | Embedded Rust crate (`SafePgExecutor`) |
| **`cloud-sql-mcp`** | Native zero-sidecar Rust **MCP (2025-03-26)** server (`stdio` + Streamable HTTP `POST /mcp` + `GET /healthz`) and embeddable `CloudSqlToolbox` exposing 7 guardrailed tools for Antigravity, Claude Code, Cursor, Zed, Gemini CLI, and Rust agents. | `cloud-sql-mcp` binary + Rust library |
| **`cargo-cloud-sql`** | Zero-proxy Cargo subcommand solving `cargo sqlx prepare`, `run --verify-backup` (PITR/backup safety guard), `doctor --json` self-healing diagnostics, `ls`, and local `proxy`. | `cargo cloud-sql <cmd>` CLI |

---

## Architecture

```mermaid
flowchart TB
    WebApp["Rust Web Services (Axum / Tokio / sqlx / tokio-postgres)"]
    CodingAgent["Coding Agents (Antigravity / Claude Code / Cursor / Zed)"]
    RuntimeAgent["Autonomous Agents (Cloud Run / Streamable HTTP / Rust Agents)"]

    CargoCLI["cargo-cloud-sql (prepare / run --verify-backup / doctor --json)"]
    McpSrv["cloud-sql-mcp (MCP 2025-03-26: stdio + Streamable HTTP)"]
    Guard["cloud-sql-guard (Engine Lock + AST + EXPLAIN Gate + PII/Token Budget + SQLCommenter)"]
    Core["cloud-sql-connector (mTLS 1.3 + IAM + Lazy/Background Refresh + CSQL_* Diagnostics)"]
    DB["Google Cloud SQL (PostgreSQL / MySQL — Port 3307)"]

    WebApp --> Core
    CodingAgent --> CargoCLI
    CodingAgent --> McpSrv
    RuntimeAgent --> McpSrv
    CargoCLI --> Core
    McpSrv --> Guard
    Guard --> Core
    Core --> DB
```

---

## Quick Start

### 1. Zero-Copy `tokio-postgres` + Automatic IAM Auth

```rust
use cloud_sql_connector::{Dialer, IpType, RefreshStrategy};
use cloud_sql_tokio_postgres::connect;

let dialer = Dialer::builder()
    .with_iam_auth(true)
    .with_ip_type(IpType::Private)
    .with_refresh_strategy(RefreshStrategy::Lazy)
    .build()
    .await?;

let (client, connection) = connect(
    &dialer,
    "my-project:us-central1:prod-pg",
    "app-sa@my-project.iam.gserviceaccount.com", // auto-stripped to app-sa@my-project.iam
    "orders",
)
.await?;
```

### 2. Cloud Run `sqlx::PgPool` with Serverless Preset & `SIGTERM` Drain

```rust
use cloud_sql_connector::Dialer;
use cloud_sql_sqlx::CloudSqlPgPool;

let dialer = Dialer::cloud_run_builder().build().await?;
let pool = CloudSqlPgPool::builder(dialer.clone(), "my-project:us-central1:prod-pg")
    .iam_auth(true)
    .username("app-sa@my-project.iam.gserviceaccount.com")
    .database("orders")
    .cloud_run_defaults() // min_connections(0), max_lifetime(50m) below 60m IAM expiry
    .connect_lazy()
    .await?;
```

### 3. Native Rust MCP Server for Coding & Autonomous Agents (`cloud-sql-mcp`)

```bash
# Local stdio MCP server for Antigravity, Claude Code, Cursor, or Zed:
cloud-sql-mcp \
  --instance my-project:us-central1:prod-pg \
  --user agent-reader@my-project.iam.gserviceaccount.com \
  --db orders \
  --iam \
  --agent-name antigravity

# Hosted Streamable HTTP MCP server on Cloud Run:
cloud-sql-mcp \
  --instance my-project:us-central1:prod-pg \
  --user agent-reader@my-project.iam.gserviceaccount.com \
  --db orders \
  --iam \
  --transport http \
  --bind 0.0.0.0:8080
```

Every `query_readonly` call is protected by:
1. Local `sqlparser` AST gate (blocks DML/DDL, multi-statement smuggling, and write-capable CTEs),
2. Cloud SQL's irreversible engine lock (`-c cloudsql_session_read_only=locked`, `SQLSTATE 25006`),
3. Pre-flight `EXPLAIN (FORMAT JSON)` cost & large `Seq Scan` budget gate with optimization hints,
4. W3C `sqlcommenter` agent attribution (`/*agent='...',model='...',tool='...'*/`) visible in Cloud SQL Query Insights,
5. Automatic PII redaction (emails, SSNs, JWTs, secret columns) & compact token-budgeted columnar JSON.

### 4. Zero-Proxy Rust Dev & CI CLI (`cargo-cloud-sql`)

```bash
# Refresh sqlx offline query cache (.sqlx/) over mTLS 1.3 + IAM — no cloud-sql-proxy needed:
cargo cloud-sql prepare -i my-proj:us-central1:dev-pg --iam --user dev@my-proj.iam --db orders

# Run migrations with pre-flight Backup + PITR verification (exits 2 if backups/PITR are unsafe):
cargo cloud-sql run -i my-proj:us-central1:prod-pg --iam --user ci@my-proj.iam --db orders \
  --verify-backup --max-backup-age 24h -- sqlx migrate run

# Structured machine-readable diagnostics for humans, CI, and AI coding agents:
cargo cloud-sql doctor -i my-proj:us-central1:prod-pg --iam --json
```

---

## Testing & Verification

All 6 crates are verified by a self-contained cryptographic mock test suite (real 2048-bit RSA SPKI cert signing, real mutual-TLS 1.3 `tokio-rustls` handshakes, real PostgreSQL v3 wire-protocol startup & query responders, and real MCP JSON-RPC + Streamable HTTP tests — zero external GCP credentials or Docker required):

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
```

---

## Roadmap

- [x] **v0.1:** Core `cloud-sql-connector` (ADC, `connectSettings`, `generateEphemeralCert`, strict `rustls` mTLS 1.3 verifier, IAM auth, Background & Lazy refresh), `cloud-sql-tokio-postgres` (`connect_raw` + `deadpool`), and `cloud-sql-sqlx` (`PgPool` + `MySqlPool`).
- [x] **v0.2 (Phase 1):** `cloud-sql-guard` (`cloudsql_session_read_only=locked`, `sqlparser` AST gate, `EXPLAIN` cost gate, PII redactor, token budgeter, W3C `sqlcommenter`, `BEGIN…ROLLBACK` dry-runs), structured `CSQL_*` diagnostics & `--verify-backup` PITR verification, and Cloud Run presets.
- [x] **v0.3 (Phase 2):** `cloud-sql-mcp` native Rust MCP 2025-03-26 server (`stdio` + Streamable HTTP) and embeddable `CloudSqlToolbox`.
- [x] **v0.4 (Phase 3):** `cargo-cloud-sql` CLI (`prepare`, `run --verify-backup`, `doctor --json`, `ls`, `proxy`).
- [ ] **v0.5 (Phase 4):** DNS TXT Advanced DR failover, Read-Replica routing pool, `sea-orm` / `diesel-async` adapters, `google-cloud-auth` 1.x WIF/impersonation, live GCP integration CI, and `crates.io` publication.

## Clean-Room & Disclaimer

This is an independent open-source project built strictly against publicly documented Google Cloud SQL Admin APIs. It is not an officially supported Google Cloud product.

## License

MIT — see [LICENSE](LICENSE).
