# `cloud-sql-guard`

**AI Database Firewall & Safety Engine** for Google Cloud SQL (PostgreSQL & MySQL):

- Irreversible `-c cloudsql_session_read_only=locked` (`SQLSTATE 25006`) + `statement_timeout` / `lock_timeout`
- Local `sqlparser` AST read-only gate & CTE/subquery-aware `FirewallPolicy` (table/schema allow/deny lists + mandatory conjunctive `WHERE tenant_id = '...'` isolation)
- Indirect prompt-injection detection & neutralization (`PromptInjectionScanner`)
- Per-agent sliding-window QPM & row-exfiltration quotas (`AgentQuotaTracker`) + structured JSONL audit logging (`JsonlFileAuditSink`)
- Pre-flight `EXPLAIN` cost & full-scan gate, PII redaction, token-budgeted columnar JSON, W3C `sqlcommenter` Query Insights attribution
- Live-aware zero-downtime migration lock linter (`MIG001`–`MIG008`), zero-proxy schema diff, PlanetScale-style Query Insights & Index Advisor, and `BEGIN…ROLLBACK` dry-runs

See the [workspace README](../../README.md) for full documentation and examples.
