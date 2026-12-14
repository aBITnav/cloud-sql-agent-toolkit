---
name: cloud-sql-rust-connector
description: Connect Rust apps, coding agents, and MCP tools to Google Cloud SQL securely over mTLS 1.3 + IAM without cloud-sql-proxy sidecars. Use when setting up tokio-postgres, sqlx, SeaORM, sqlx prepare, Cloud Run pools, or read-only agent SQL access.
---

# Cloud SQL Rust Connector Skill

## When to Use
- Connecting a Rust service (`tokio-postgres`, `deadpool`, `sqlx`, `sea-orm`) to Google Cloud SQL (PostgreSQL or MySQL).
- Running `cargo sqlx prepare`, `sqlx migrate run`, or `cargo test` against Cloud SQL without installing `cloud-sql-proxy`.
- Giving an AI agent safe, read-only, cost-gated, PII-redacted access to Cloud SQL via `cloud-sql-mcp` or `cloud-sql-guard`.
- Diagnosing Cloud SQL IAM, VPC, Private IP, PSC, or TLS handshake failures (`cargo cloud-sql doctor --json`).

## Procedure
1. **Diagnose first:** Run `cargo cloud-sql doctor -i <project:region:instance> --iam --json` and inspect `checks[].remediation` before changing code or IAM roles.
2. **For `sqlx::query!` compile errors:** Run `cargo cloud-sql prepare -i <instance> --iam --user <iam-user> --db <db>` instead of manually launching `cloud-sql-proxy`.
3. **For production migrations:** Always pass `--verify-backup --max-backup-age 24h` to `cargo cloud-sql run` so automated backups and PITR are verified before DDL runs.
4. **For Cloud Run services:** Use `Dialer::cloud_run_builder()` + `.cloud_run_defaults()` + `.close_on_sigterm()`.
5. **For AI agent / MCP queries:** Always enable `SessionPolicy::read_only_locked()`, `enable_explain_gate: true`, `redact_pii: true`, and `--require-replica` on production instances.
