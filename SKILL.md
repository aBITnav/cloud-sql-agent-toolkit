---
name: cloud-sql-rust-connector
description: Connect Rust apps, coding agents, MCP tools, and serverless edge apps to Google Cloud SQL securely over mTLS 1.3 + IAM without cloud-sql-proxy sidecars. Use when setting up tokio-postgres, deadpool, bb8, sqlx, SeaORM, sqlx prepare, zero-downtime migration linting, schema diffs, query insights, PII-safe local SQLite snapshots, Stateless HTTP Data APIs, or AI-firewalled agent SQL access.
---

# Cloud SQL Rust Connector Skill

## When to Use
- Connecting a Rust service (`tokio-postgres`, `deadpool`, `bb8`, `sqlx`, `sea-orm`) to Google Cloud SQL (PostgreSQL or MySQL).
- Running `cargo sqlx prepare`, `sqlx migrate run`, or `cargo test` against Cloud SQL without installing `cloud-sql-proxy`.
- Linting DDL migrations for lock hazards (`cargo cloud-sql lint`), diffing schemas across environments (`cargo cloud-sql diff`), inspecting slow queries/indexes (`cargo cloud-sql insights`), or pulling a PII-scrubbed local SQLite sample (`cargo cloud-sql pull-sample`).
- Giving an AI agent or serverless edge runtime safe, firewalled, read-only, cost-gated, PII-redacted access to Cloud SQL via `cloud-sql-mcp` (MCP + Stateless HTTP Data API) or `cloud-sql-guard`.
- Diagnosing Cloud SQL IAM, VPC, Private IP, PSC, or TLS handshake failures (`cargo cloud-sql doctor --json`).

## Procedure
1. **Diagnose first:** Run `cargo cloud-sql doctor -i <project:region:instance> --iam --json` and inspect `checks[].remediation` before changing code or IAM roles.
2. **For `sqlx::query!` compile errors:** Run `cargo cloud-sql prepare -i <instance> --iam --user <iam-user> --db <db>` instead of manually launching `cloud-sql-proxy`.
3. **For production migrations:** Pass both `--lint <migrations-dir>` and `--verify-backup --max-backup-age 24h` to `cargo cloud-sql run` so lock hazards and backup/PITR readiness are verified before DDL runs.
4. **For performance tuning:** Run `cargo cloud-sql insights -i <instance> --iam --json` (or MCP `diagnose_performance`) to identify slow queries, missing-index seq scans, unused indexes, and bloat.
5. **For safe offline dev/testing:** Run `cargo cloud-sql pull-sample -i <instance> --iam --rows 200 --out ./dev.sqlite` to create a PII-redacted local SQLite DB.
6. **For Cloud Run services:** Use `Dialer::cloud_run_builder()` + `.cloud_run_defaults()` + `.close_on_sigterm()`.
7. **For AI agent / MCP queries:** Enable `SessionPolicy::read_only_locked()`, `FirewallPolicy` (`--policy-file` + `--tenant-column`/`--tenant-value`), `--audit-log`, `enable_explain_gate: true`, `redact_pii: true`, and `--require-replica` on production instances.
