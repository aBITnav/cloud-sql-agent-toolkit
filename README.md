# `cloud-sql-agent-toolkit`

> **Experimental / Pre-Release:** This repository holds the experimental AI-agent, MCP, guardrails, ADK, and developer-CLI crates split out from [`aBITnav/cloud-sql-rust-connector`](https://github.com/aBITnav/cloud-sql-rust-connector).
>
> - **Need only a lightweight mTLS + IAM Cloud SQL dialer?** Use [`aBITnav/cloud-sql-rust-connector`](https://github.com/aBITnav/cloud-sql-rust-connector) (`cloudsql-dialer`, `cloudsql-dialer-tokio-postgres`, `cloudsql-dialer-sqlx`, `cloudsql-dialer-sea-orm`).
> - **Need an officially supported MCP database server?** Use Google's [`googleapis/genai-toolbox`](https://github.com/googleapis/genai-toolbox).
> - **Not yet live-tested:** Tests currently run against local mock servers, loopback TLS, and SQLite. Additionally, `cloud-sql-mcp`'s hand-rolled JWT verifier (`oidc.rs`) should be replaced with a maintained library (such as `jsonwebtoken`) before any production deployment.

## Workspace Layout

| Component | Purpose |
| :--- | :--- |
| `crates/cloud-sql-guard` | Read-only SQL guardrails (`sqlparser` AST validation, `EXPLAIN` cost gates, PII redaction, `sqlcommenter`, semantic metric layer, durable HITL approval queue + HMAC webhooks, SQLite/Postgres agent memory store, Secret Manager `sm://` resolver). |
| `crates/cloud-sql-mcp` | MCP server (stdio & Streamable HTTP), embedded `/ui` console, `/v1/audit`, optional stateless HTTP Data API, and OIDC/RBAC middleware. |
| `crates/cloud-sql-adk` | Importable Rust Google ADK toolset crate (in-process library, no CLI required). |
| `crates/cargo-cloud-sql` | Developer & agent-ops CLI (`doctor`, `explain-diff`, `wif-init`, `iam-audit`, `tf-drift`, sandboxes, branching/emulator helpers). |
| `python/cloud_sql_adk` | Importable Python ADK wrapper (`google_oidc_token_provider`, `InProcessSqliteToolset`). |

## Removed in Split

- Core dialer crates (`cloudsql-dialer*`) live in [`aBITnav/cloud-sql-rust-connector`](https://github.com/aBITnav/cloud-sql-rust-connector) and are referenced here as a pinned git dependency until published to crates.io.
- The BigQuery `EXTERNAL_QUERY` generator (`bq-query`) was dropped as out of scope.

## Local Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo test --workspace
python3 -m unittest discover -s python/cloud_sql_adk/tests -v
```

## License

MIT
