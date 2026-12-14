# `cloud-sql-mcp`

Native zero-sidecar Rust **MCP (2025-03-26)** server (9 tools including `lint_migration` & `diagnose_performance`) **+ Stateless Serverless HTTP Data API** (`POST /v1/query`, `POST /v1/batch`, `GET /v1/endpoints`, TTL-cached `POST /v1/endpoints/<name>`) for Google Cloud SQL (PostgreSQL & MySQL).

Includes constant-time Bearer auth, 2 MiB body cap, 30s read timeouts, Cloud Run `PORT` auto-binding, graceful `SIGTERM` draining, read-replica isolation (`--discover-replicas`, `--require-replica`), SA impersonation, `--policy-file` AI Database Firewall, and `--audit-log` JSONL SIEM output.

See the [workspace README](../../README.md) and [MCP & Data API configs](../../docs/mcp-configs/README.md) for setup guides.
