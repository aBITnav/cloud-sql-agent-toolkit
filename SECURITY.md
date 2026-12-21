# Security Policy

> **Experimental Status:** `cloud-sql-agent-toolkit` is an experimental toolkit. It has **not** been security-audited or validated end-to-end against live Cloud SQL instances. Do **not** deploy directly to production without completing your own review.

## Known Security Gaps

- **Hand-rolled JWT verification (`oidc.rs`):** The OIDC/JWT verifier in `cloud-sql-mcp` should be replaced with a battle-tested crate (e.g. `jsonwebtoken`) before production use.
- **Unvalidated against live GCP:** Integration tests currently use local mock servers, loopback TLS, and SQLite. Live Cloud SQL / AlloyDB tests have not been executed.

## Security Architecture

1. **Engine-Locked Agent Read-Only Sessions:** `cloud-sql-guard` and `cloud-sql-mcp` enforce `-c cloudsql_session_read_only=locked` alongside local `sqlparser` AST validation, pre-flight `EXPLAIN` cost gates, PII redaction, and fail-closed `--require-replica` isolation.
2. **HITL Write Approvals & RBAC:** Durable file-backed write approval queue with HMAC-SHA256 webhook signatures and separation-of-duties role checks.
3. **Least-Privilege Credentials:** Prefer Workload Identity / ADC or service account impersonation over static JSON key files.
4. **HTTP Authentication:** When running `cloud-sql-mcp --transport http`, configure `MCP_AUTH_TOKEN` (verified in constant time) and/or Cloud Run IAM authentication.

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `0.1.x` (experimental) | Best-effort |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Instead, report them privately via **GitHub Security Advisories** (`https://github.com/aBITnav/cloud-sql-agent-toolkit/security/advisories/new`).
