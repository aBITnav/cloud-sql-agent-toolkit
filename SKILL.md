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
5. **For safe offline dev/testing & multi-agent isolation:** Run `cargo cloud-sql emulator` for a full offline mTLS 1.3 + SQLite Cloud SQL emulator, `cargo cloud-sql pull-sample` for PII-redacted snapshots, or `cargo cloud-sql sandbox create <agent-id> --from-instance <instance> --ttl 2h` so parallel coding agents never collide on a shared dev DB.
6. **For GCP DevOps & security hygiene:** Use `cargo cloud-sql wif-init` (hijack-proof GitHub Actions WIF), `cargo cloud-sql iam-audit` (detect superuser/BYPASSRLS/unlimited-conn agent roles), `cargo cloud-sql tf-drift --spec desired.json` (live flag/PITR/tier drift), and `cargo cloud-sql bq-query` (BigQuery `EXTERNAL_QUERY`).
7. **For Cloud Run services:** Use `Dialer::cloud_run_builder()` + `.cloud_run_defaults()` + `.close_on_sigterm()`, resolve secrets with `sm://projects/.../secrets/.../versions/latest`, and enable `--log-format gcp-json` for native Cloud Logging structured JSON audit entries.
8. **For AI agent / MCP workflows:** Enable `SessionPolicy::read_only_locked()`, `FirewallPolicy`, `--require-replica`, `--enable-approvals` (SHA-256 hash-bound HITL writes via `propose_write` + `/v1/approvals/*`), `--semantic-layer` (deterministic `query_metric`), and `--memory-db` (PII/injection-scrubbed `remember_fact` / `recall_memories`).
9. **For zero-CLI Google ADK agents (direct import):** Import `cloud_sql_adk::CloudSqlAdkToolset` & `CloudSqlAdkMemoryService` directly in Rust (`crates/cloud-sql-adk`), or `from cloud_sql_adk import CloudSqlToolset, CloudSqlApprovalClient, CloudSqlMemoryService` in Python `google-adk` (`python/cloud_sql_adk`).
