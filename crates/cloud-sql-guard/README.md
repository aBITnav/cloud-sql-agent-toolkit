# `cloud-sql-guard`

Defense-in-depth agent SQL execution guardrails for Google Cloud SQL (PostgreSQL & MySQL): `-c cloudsql_session_read_only=locked`, local `sqlparser` AST validation, pre-flight `EXPLAIN (FORMAT JSON)` cost & full-table-scan gates, PII redaction, token-budgeted columnar JSON, W3C `sqlcommenter` Query Insights attribution, and `BEGIN…ROLLBACK` dry-runs.

See the [workspace README](../../README.md) for full documentation and examples.
