# cloud-sql-rust-connector

**Enterprise & Agent-Native Async Rust Connector, Guardrail Engine, MCP Server & Cargo CLI for Google Cloud SQL (mTLS 1.3 + Automatic IAM Auth).**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Version: v0.3.0](https://img.shields.io/badge/Version-v0.3.0-10b981.svg)](CHANGELOG.md)
[![Rust](https://img.shields.io/badge/Rust-Async%20%2F%20Tokio%20%2B%20rustls-000000?logo=rust&logoColor=white)](https://www.rust-lang.org/)

> Bringing sidecar-free mTLS 1.3 + Automatic IAM Database Authentication, keyless Service Account Impersonation, DNS TXT Advanced DR failover, Read-Replica isolation, engine-locked AI agent guardrails, a native Rust MCP server (Postgres & MySQL), SeaORM/SQLx/tokio-postgres adapters, and zero-proxy `cargo sqlx prepare` tooling to Google Cloud SQL.

---

## Workspace Crates (7 Crates)

| Crate | Purpose | Transport / Surface |
| :--- | :--- | :--- |
| **`cloud-sql-connector`** | Core async dialer (`CloudSqlStream`), ADC & **Service Account Impersonation**, **DNS TXT Advanced DR failover**, **`ReplicaRouter`** (fail-closed `--require-replica`), strict `rustls` mTLS 1.3 verifier (Internal CA CN + CAS trailing-dot SAN), **Background** & **Lazy** refresh, Cloud Run preset, `CSQL_*` diagnostics, and backup/PITR verification. | Direct mTLS 1.3 (port 3307) |
| **`cloud-sql-tokio-postgres`** | Drop-in `connect()`, `connect_readonly_locked()`, `connect_with_config()`, and `deadpool` managed pool (`CloudSqlDeadpoolManager`). | **Zero-copy** (`Config::connect_raw`) |
| **`cloud-sql-sqlx`** | `CloudSqlPgPool` & `CloudSqlMySqlPool` (`Deref<Target = sqlx::Pool<_>>`) with `.cloud_run_defaults()`, `.readonly_locked()`, and `.close_on_sigterm()`. | Owned in-process `127.0.0.1:0` bridge |
| **`cloud-sql-sea-orm`** | `CloudSqlSeaOrmConnection` (`Deref<Target = sea_orm::DatabaseConnection>`) for PostgreSQL & MySQL with Cloud Run & read-only presets. | Wraps `cloud-sql-sqlx` |
| **`cloud-sql-guard`** | Defense-in-depth agent SQL safety for **PostgreSQL & MySQL**: irreversible `-c cloudsql_session_read_only=locked`, `sqlparser` AST gate, pre-flight `EXPLAIN` cost & full-scan gate, PII redaction, columnar token budgeter, W3C `sqlcommenter` Query Insights attribution, and `BEGIN…ROLLBACK` dry-runs. | `SafePgExecutor` & `SafeMySqlExecutor` |
| **`cloud-sql-mcp`** | Native zero-sidecar Rust **MCP (2025-03-26)** server (`stdio` + Streamable HTTP `POST /mcp` with constant-time Bearer auth + `GET /healthz`) and embeddable `CloudSqlToolbox` (Postgres & MySQL, `--discover-replicas`, `--require-replica`, SA impersonation). | `cloud-sql-mcp` binary + distroless `Dockerfile` |
| **`cargo-cloud-sql`** | Zero-proxy Cargo subcommand solving `cargo sqlx prepare`, `run --verify-backup` (PITR/backup safety guard), `doctor --json`, `ls --json`, and local `proxy`. | `cargo cloud-sql <cmd>` CLI |

---

## Architecture

```mermaid
flowchart TB
    WebApp["Rust Apps (tokio-postgres / deadpool / sqlx / SeaORM)"]
    CodingAgent["Coding Agents (Antigravity / Claude Code / Cursor / Zed)"]
    RuntimeAgent["Autonomous Agents (Cloud Run / Streamable HTTP / Rust Agents)"]

    CargoCLI["cargo-cloud-sql (prepare / run --verify-backup / doctor --json)"]
    McpSrv["cloud-sql-mcp (MCP 2025-03-26: stdio + HTTP Bearer Auth)"]
    Guard["cloud-sql-guard (Engine Lock + AST + EXPLAIN Gate + PII/Token Budget + SQLCommenter)"]
    Router["DNS TXT DR Failover + ReplicaRouter (--require-replica)"]
    Core["cloud-sql-connector (mTLS 1.3 + IAM + SA Impersonation + Lazy/Background Refresh)"]
    Primary["Cloud SQL Primary (Port 3307)"]
    Replica["Cloud SQL Read Replicas (Agent Isolation)"]

    WebApp --> Router
    CodingAgent --> CargoCLI
    CodingAgent --> McpSrv
    RuntimeAgent --> McpSrv
    CargoCLI --> Core
    McpSrv --> Guard
    Guard --> Router
    Router --> Core
    Core --> Primary
    Core --> Replica
```

---

## Quick Start

### 1. Zero-Copy `tokio-postgres` + IAM + Service Account Impersonation + DNS DR Alias

```rust
use cloud_sql_connector::{Dialer, IpType, RefreshStrategy};
use cloud_sql_tokio_postgres::connect;

let dialer = Dialer::builder()
    .with_iam_auth(true)
    .with_impersonate_service_account("app-sa@my-project.iam.gserviceaccount.com")
    .with_ip_type(IpType::Private)
    .with_refresh_strategy(RefreshStrategy::Lazy)
    .build()
    .await?;

// Accepts canonical "project:region:instance" OR a private DNS TXT alias ("primary.db.internal")
let (client, connection) = connect(
    &dialer,
    "primary.db.internal",
    "app-sa@my-project.iam.gserviceaccount.com",
    "orders",
)
.await?;
```

### 2. Cloud Run `sqlx` & `SeaORM` Pools with Serverless Preset

```rust
use cloud_sql_connector::Dialer;
use cloud_sql_sea_orm::CloudSqlSeaOrmConnection;

let dialer = Dialer::cloud_run_builder().build().await?;
let db = CloudSqlSeaOrmConnection::postgres(dialer.clone(), "my-project:us-central1:prod-pg")
    .iam_auth(true)
    .username("app-sa@my-project.iam.gserviceaccount.com")
    .database("orders")
    .cloud_run_defaults() // min_connections(0), max_lifetime(50m) below 60m IAM expiry
    .connect_lazy()
    .await?;
```

### 3. Native Rust MCP Server (Local `stdio` or Cloud Run Distroless HTTP)

```bash
# Local stdio MCP server pinned strictly to read replicas with keyless SA impersonation:
cloud-sql-mcp \
  --instance my-project:us-central1:prod-pg \
  --discover-replicas \
  --require-replica \
  --user agent-reader@my-project.iam.gserviceaccount.com \
  --impersonate-service-account agent-reader@my-project.iam.gserviceaccount.com \
  --db orders \
  --iam

# Cloud Run distroless container (~15 MB, non-root, constant-time Bearer auth on /mcp):
docker build -t cloud-sql-mcp .
```

See [docs/mcp-configs/README.md](docs/mcp-configs/README.md) for copy-paste Antigravity, Claude Code, Cursor, Zed, and Cloud Run deployment configs, and [llms.txt](llms.txt) / [SKILL.md](SKILL.md) for AI agent instructions.

### 4. Zero-Proxy Rust Dev & CI CLI (`cargo-cloud-sql`)

```bash
# Refresh sqlx offline query cache (.sqlx/) over mTLS 1.3 + IAM — zero cloud-sql-proxy needed:
cargo cloud-sql prepare -i my-proj:us-central1:dev-pg --iam --user dev@my-proj.iam --db orders

# Run migrations with mandatory pre-flight Backup + PITR verification (exits 2 if unsafe):
cargo cloud-sql run -i my-proj:us-central1:prod-pg --iam --user ci@my-proj.iam --db orders \
  --verify-backup --max-backup-age 24h -- sqlx migrate run

# Structured machine-readable diagnostics for humans, CI, and AI coding agents:
cargo cloud-sql doctor -i my-proj:us-central1:prod-pg --iam --json
```

---

## Testing & Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo test --workspace

# Optional live GCP verification test:
CLOUDSQL_LIVE_INSTANCE="my-proj:us-central1:my-inst" CLOUDSQL_LIVE_IAM=true \
  cargo test -p cloud-sql-connector --test live_gcp -- --ignored --nocapture
```

---

## Documentation & Governance

- [CHANGELOG.md](CHANGELOG.md) — Release history (`v0.1.0` → `v0.3.0`)
- [SECURITY.md](SECURITY.md) — Security model & private vulnerability reporting
- [CONTRIBUTING.md](CONTRIBUTING.md) — Local workflow & clean-room policy
- [docs/mcp-configs/README.md](docs/mcp-configs/README.md) — IDE & Cloud Run MCP deployment guides
- [docs/release-workflow.yml](docs/release-workflow.yml) — Tag-triggered cross-compile & `crates.io` publish template
- [llms.txt](llms.txt) & [SKILL.md](SKILL.md) — AI coding agent quick reference

## Clean-Room & Disclaimer

This is an independent open-source project built strictly against publicly documented Google Cloud SQL Admin APIs and IAM Credentials APIs. It is not an officially supported Google Cloud product.

## License

MIT — see [LICENSE](LICENSE).
