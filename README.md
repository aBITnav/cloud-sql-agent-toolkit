# cloud-sql-rust-connector

**Native Async Rust Connector for Google Cloud SQL (mTLS 1.3 + Automatic IAM Auth for `tokio-postgres`, `deadpool`, and `sqlx`).**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Status: v0.1 Workspace Implemented](https://img.shields.io/badge/Status-v0.1%20Implemented-10b981.svg)](#roadmap)
[![Rust](https://img.shields.io/badge/Rust-Async%20%2F%20Tokio%20%2B%20rustls-000000?logo=rust&logoColor=white)](https://www.rust-lang.org/)

> Bringing first-class, sidecar-free Cloud SQL mTLS 1.3 & Automatic IAM Database Authentication to the Rust ecosystem — matching the architecture and security guarantees of Google's official Go, Python, Java, and Node.js Cloud SQL Language Connectors.

---

## Why `cloud-sql-rust-connector`?

Google Cloud maintains official in-process Cloud SQL Language Connectors for **Go, Python, Java, and Node.js**, enabling applications to connect over encrypted mTLS 1.3 with automatic IAM authentication and zero static IP allowlisting or separate proxy sidecars.

**Rust** currently has no official native Cloud SQL connector. Rust teams deploying on Cloud Run, GKE, or Compute Engine must otherwise run a separate `cloud-sql-proxy` sidecar container (adding latency, memory overhead, and lifecycle complexity) or manage short-lived certificates and IAM tokens by hand.

`cloud-sql-rust-connector` solves this natively in pure, memory-safe async Rust (`tokio` + `rustls`, zero OpenSSL dependency).

---

## Workspace Crates

| Crate | Description | Transport |
| :--- | :--- | :--- |
| **`cloud-sql-connector`** | Core async dialer (`CloudSqlStream: AsyncRead + AsyncWrite + Unpin`), ADC/WIF auth, in-memory 2048-bit RSA keypair, Admin API (`connectSettings` + `generateEphemeralCert`), strict `rustls` mTLS 1.3 verifier, **Background** & **Lazy** refresh engines, and in-process `LocalProxy`. | Direct mTLS 1.3 (port 3307) |
| **`cloud-sql-tokio-postgres`** | Drop-in `connect()`, `connect_with_config()`, and `deadpool` managed pool (`CloudSqlDeadpoolManager`) with automatic PostgreSQL IAM username normalization. | **Zero-copy** (`Config::connect_raw(stream, NoTls)`) |
| **`cloud-sql-sqlx`** | `CloudSqlPgPool` and `CloudSqlMySqlPool` (`Deref<Target = sqlx::Pool<_>>`) working seamlessly with `sqlx::query!`, `sqlx::migrate!`, and MySQL 8.4 / Postgres 16 with zero forks of `sqlx`. | Owned in-process `127.0.0.1:0` loopback mTLS bridge |

---

## Architecture

```mermaid
flowchart TB
    App["Rust Service (tokio-postgres / deadpool / sqlx)"]
    Dialer["cloud-sql-connector Dialer (Async Rust)"]
    Auth["ADC / GCE Metadata / Workload Identity / Custom TokenProvider"]
    Admin["Cloud SQL Admin API (connectSettings + generateEphemeralCert)"]
    Cache["Singleflight Cert Cache (Background w/ Jittered Backoff or Lazy for Cloud Run)"]
    TLS["rustls mTLS 1.3 Stream (Port 3307 + Strict CN/CAS-SAN Verifier)"]
    DB["Google Cloud SQL (PostgreSQL / MySQL)"]

    App --> Dialer
    Dialer --> Cache
    Cache --> Auth
    Auth --> Admin
    Admin -->|"Server CA + Ephemeral Client Cert + Endpoints"| Cache
    Dialer --> TLS
    TLS --> DB
```

### Security & Reliability Highlights
- **In-Memory Ephemeral RSA-2048 Keys:** Generated off the async executor via `spawn_blocking`; private keys never touch disk.
- **Strict `rustls` Verification (Never Skips Verification):** Cryptographically verifies the server chain against each instance's dedicated `serverCaCert` via `rustls-webpki`, enforcing:
  - `GOOGLE_MANAGED_INTERNAL_CA`: exact Subject `CommonName == "{project}:{instance}"` (including domain-scoped projects like `example.com:my-proj:us-central1:prod-pg`).
  - `GOOGLE_MANAGED_CAS_CA` / `CUSTOMER_MANAGED_CAS_CA`: DNS SAN verification with safe trailing-dot (`.`) normalization and RFC 6125 wildcard matching.
- **Automatic IAM Database Authentication:** Fetches `sqlservice.admin` for Admin API calls and embeds a `sqlservice.login` OAuth2 token in `generateEphemeralCert`, clamping certificate cache TTL to `min(cert_expiry, token_expiry)`.
- **Dual Refresh Strategies:**
  - `RefreshStrategy::Background` (GKE / GCE): proactive refresh-ahead with singleflight deduplication and jittered exponential backoff.
  - `RefreshStrategy::Lazy` (Cloud Run / serverless): zero background loops; refreshes strictly on dial when near expiry.
- **Auto-Recovery on Failover/CA Rotation:** Automatically force-refreshes metadata once and retries if a TLS handshake fails due to a rotated Server CA or failover.

---

## Quick Start

### 1. Zero-Copy `tokio-postgres` + Automatic IAM Auth

```rust
use cloud_sql_connector::{Dialer, IpType, RefreshStrategy};
use cloud_sql_tokio_postgres::connect;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dialer = Dialer::builder()
        .with_iam_auth(true)
        .with_ip_type(IpType::Private)
        .with_refresh_strategy(RefreshStrategy::Lazy) // ideal for Cloud Run
        .build()
        .await?;

    // Automatically normalizes ".gserviceaccount.com" -> "app-sa@my-project.iam"
    let (client, connection) = connect(
        &dialer,
        "my-project:us-central1:prod-pg",
        "app-sa@my-project.iam.gserviceaccount.com",
        "orders",
    )
    .await?;

    tokio::spawn(async move {
        if let Err(e) = connection.await {
            eprintln!("connection error: {e}");
        }
    });

    let row = client.query_one("SELECT NOW()::text", &[]).await?;
    println!("Connected to Cloud SQL! Server time: {}", row.get::<_, String>(0));
    Ok(())
}
```

### 2. Zero-Copy `deadpool` Connection Pool (`cloud-sql-tokio-postgres`)

```rust
use cloud_sql_connector::{Dialer, IpType};
use cloud_sql_tokio_postgres::CloudSqlDeadpoolManager;

let dialer = Dialer::builder()
    .with_iam_auth(true)
    .with_ip_type(IpType::Private)
    .build()
    .await?;

let manager = CloudSqlDeadpoolManager::new_iam(
    dialer,
    "my-project:us-central1:prod-pg",
    "app-sa@my-project.iam.gserviceaccount.com",
    "orders",
);
let pool = manager.pool_builder().max_size(16).build()?;

let client = pool.get().await?;
let row = client.query_one("SELECT 1", &[]).await?;
```

### 3. `sqlx` PostgreSQL & MySQL Pools (`cloud-sql-sqlx`)

```rust
use cloud_sql_connector::{Dialer, IpType, RefreshStrategy};
use cloud_sql_sqlx::CloudSqlPgPool;
use sqlx::postgres::PgPoolOptions;

let dialer = Dialer::builder()
    .with_iam_auth(true)
    .with_ip_type(IpType::Private)
    .with_refresh_strategy(RefreshStrategy::Lazy)
    .build()
    .await?;

let pool = CloudSqlPgPool::builder(dialer.clone(), "my-project:us-central1:prod-pg")
    .iam_auth(true)
    .username("app-sa@my-project.iam.gserviceaccount.com")
    .database("orders")
    .pool_options(PgPoolOptions::new().max_connections(10))
    .connect()
    .await?;

// Deref<Target = sqlx::PgPool> works seamlessly with sqlx::query! / sqlx::migrate!
let (now,): (String,) = sqlx::query_as("SELECT NOW()::text")
    .fetch_one(&*pool)
    .await?;

pool.close().await;
dialer.close().await;
```

---

## Testing & Verification

The workspace ships with a **self-contained end-to-end cryptographic test harness** (zero external GCP credentials or Docker required) that spins up:
- A mock Cloud SQL Admin API HTTP server (`connectSettings` + `generateEphemeralCert`) that signs the connector's real 2048-bit RSA SPKI public keys with an in-memory CA,
- A mutual-TLS 1.3 `tokio-rustls` mock port-3307 server verifying client ephemeral certificates,
- A PostgreSQL v3 wire-protocol responder testing zero-copy `tokio-postgres`, IAM username formatting, and `deadpool` recycling.

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo doc --workspace --no-deps
```

---

## Companion Projects in the Cloud SQL Open-Source DevKit

- **[`csql`](https://github.com/aBITnav/csql)** — Single-binary Go CLI for zero-config Cloud SQL discovery, `csql doctor` diagnostics, GUI launchers, and backup-verified CI migrations.
- **[`cloudsql-edge`](https://github.com/aBITnav/cloudsql-edge)** — Open-source Serverless HTTP Data API & Drizzle/Prisma Edge Driver for Cloud SQL.

---

## Roadmap

- [x] **v0.1:** Core `cloud-sql-connector` crate (ADC auth, `connectSettings`, `generateEphemeralCert`, strict `rustls` mTLS 1.3 dialer to port 3307, CN + CAS trailing-dot SAN verification, domain-scoped projects).
- [x] **v0.2:** Automatic IAM DB authentication (`sqlservice.login` token injection + Postgres/MySQL IAM username helpers) + Background (jittered backoff) & Lazy refresh engines.
- [x] **v0.3:** `cloud-sql-tokio-postgres` (zero-copy `connect_raw`) + `deadpool` managed pool + end-to-end mock-mTLS & PostgreSQL wire-protocol CI tests.
- [x] **v0.4:** `cloud-sql-sqlx` (`CloudSqlPgPool` & `CloudSqlMySqlPool` via in-process loopback mTLS bridge) + runnable examples + GitHub Actions CI.
- [ ] **v0.5:** Live GCP integration test suite (Cloud Run / GKE / Cloud SQL Postgres 16 + MySQL 8.4), OpenTelemetry tracing spans, DNS TXT record custom domain name resolution, and `crates.io` publication.

## Clean-Room & Disclaimer

This is an independent open-source project built strictly against publicly documented Google Cloud SQL Admin APIs. It is not an officially supported Google Cloud product.

## License

MIT — see [LICENSE](LICENSE).
