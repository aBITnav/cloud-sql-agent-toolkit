# `cargo-cloud-sql`

Zero-proxy Cargo CLI for Google Cloud SQL over mTLS 1.3 + IAM + Service Account Impersonation:

- `cargo cloud-sql prepare` — Refresh `sqlx` offline query cache (`.sqlx/`) without `cloud-sql-proxy`
- `cargo cloud-sql run --lint <dir> --verify-backup -- <cmd>` — Backup/PITR + live-aware lock-hazard guarded command & migration runner
- `cargo cloud-sql lint <path>` — Zero-downtime DDL lock-hazard linter (`MIG001`–`MIG008`) enriched with live table row counts
- `cargo cloud-sql diff --source <a_inst> --target <b_inst>` — Zero-proxy cross-environment schema drift detector
- `cargo cloud-sql insights` — PlanetScale-style slow queries, missing/unused indexes, bloat, and lock contention diagnostics
- `cargo cloud-sql pull-sample --out ./dev.sqlite` — PII-scrubbed, prompt-injection-neutralized local SQLite/JSON dev database exporter
- `cargo cloud-sql doctor --json` / `ls --json` / `proxy`

See the [workspace README](../../README.md) for full documentation and examples.
