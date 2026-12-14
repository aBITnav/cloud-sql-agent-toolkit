# cloud-sql-rust-connector

**Native Async Rust Connector for Google Cloud SQL (mTLS 1.3 + Automatic IAM Auth for `tokio-postgres` & `sqlx`).**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Status: Architecture & RFC](https://img.shields.io/badge/Status-Architecture%20%26%20RFC-f97316.svg)](#roadmap)
[![Rust](https://img.shields.io/badge/Rust-Async%20%2F%20Tokio-000000?logo=rust&logoColor=white)](https://www.rust-lang.org/)

> Bringing first-class, sidecar-free Cloud SQL mTLS & IAM Database Authentication to the Rust ecosystem — matching the official Go, Python, Java, and Node.js Cloud SQL Language Connectors.

---

## Why `cloud-sql-rust-connector`?

Google Cloud maintains official in-process Cloud SQL Language Connectors for **Go, Python, Java, and Node.js**, allowing applications to connect over encrypted mTLS 1.3 with automatic IAM authentication and zero static IP allowlisting or separate proxy sidecars.

**Rust** currently has no official native Cloud SQL connector. Rust teams deploying on Cloud Run, GKE, or Compute Engine must either run a separate `cloud-sql-proxy` sidecar container (adding latency, memory overhead, and lifecycle complexity) or manage manual TLS certificates and short-lived IAM tokens by hand.

`cloud-sql-rust-connector` solves this natively in pure, memory-safe async Rust (`tokio` + `rustls`).

---

## Architecture

```mermaid
flowchart TB
    App["Rust Service (sqlx / tokio-postgres / deadpool)"]
    Dialer["cloud-sql-connector Dialer (Async Rust)"]
    Auth["ADC / GCE Metadata / Workload Identity Auth"]
    Admin["Cloud SQL Admin API (connectSettings + generateEphemeralCert)"]
    TLS["rustls mTLS 1.3 Stream (Port 3307)"]
    DB["Google Cloud SQL (PostgreSQL / MySQL)"]

    App --> Dialer
    Dialer --> Auth
    Auth --> Admin
    Admin -->|"Server CA + Ephemeral Client Cert + Target IP"| Dialer
    Dialer --> TLS
    TLS --> DB
```

### Key Technical Components
1. **In-Memory RSA Key & Ephemeral CSR Engine:**
   - Generates a per-process 2048-bit RSA keypair and requests short-lived client certificates via the public Cloud SQL Admin API (`generateEphemeralCert`), never writing private keys to disk.
2. **Background & Lazy Refresh Strategies:**
   - **Background refresh** (long-lived GKE/VM services): proactively rotates ephemeral certs and IAM OAuth2 tokens before expiration with jittered exponential backoff.
   - **Lazy refresh** (Cloud Run / serverless): refreshes strictly on dial when expired to avoid throttled CPU background loops during scale-to-zero / idle periods.
3. **Strict TLS Verification (`rustls`):**
   - Verifies server certificates strictly against the instance's ephemeral Server CA certificate and expected Cloud SQL subject identity, safely handling Cloud SQL certificate quirks (including trailing-dot DNS SAN handling).
4. **Ergonomic Driver Crates (Cargo Workspace):**
   - `cloud-sql-connector` — core async dialer (`AsyncRead + AsyncWrite`), IP type selection (`Public`, `Private`, `PSC`), IAM token injection.
   - `cloud-sql-tokio-postgres` — drop-in `MakeTlsConnect` / custom connector for `tokio-postgres` and `deadpool-postgres`.
   - `cloud-sql-sqlx` — `PgPoolOptions` / `MySqlPoolOptions` builder integration.

---

## Planned Ergonomics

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

    let (client, connection) = connect(
        &dialer,
        "my-project:us-central1:prod-pg",
        "app-sa@my-project.iam",
        "orders",
    ).await?;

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

---

## Companion Projects in the Cloud SQL Open-Source DevKit

- **[`csql`](https://github.com/aBITnav/csql)** *(Active Development)* — Enterprise single-binary Go CLI for zero-config Cloud SQL discovery, `csql doctor` diagnostics, GUI launchers, and backup-verified CI migrations.
- **[`cloudsql-edge`](https://github.com/aBITnav/cloudsql-edge)** — Open-source Serverless HTTP Data API & Drizzle/Prisma Edge Driver for Cloud SQL.

---

## Roadmap

- [ ] **v0.1:** Core `cloud-sql-connector` crate (ADC auth, `connectSettings`, `generateEphemeralCert`, `rustls` mTLS dialer to port 3307).
- [ ] **v0.2:** Automatic IAM DB authentication token injection + Background & Lazy refresh engines.
- [ ] **v0.3:** `cloud-sql-tokio-postgres` + `deadpool-postgres` integration & end-to-end mock-server CI tests.
- [ ] **v0.4:** `cloud-sql-sqlx` integration, MySQL 8.4 `caching_sha2_password` support, and `crates.io` release.

## Clean-Room & Disclaimer

This is an independent open-source project built strictly against publicly documented Google Cloud SQL Admin APIs. It is not an officially supported Google Cloud product.

## License

MIT — see [LICENSE](LICENSE).
