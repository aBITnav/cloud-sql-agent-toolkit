# Security Policy

## Security Architecture

`cloud-sql-rust-connector` is designed with defense-in-depth for both application backends and autonomous AI agents:

1. **In-Memory Ephemeral Key Material:** 2048-bit RSA private keys are generated in memory via `OsRng` and never written to disk.
2. **Strict Mutual TLS 1.3 (`rustls` + `ring`):** Every connection cryptographically verifies the server certificate chain against the instance's dedicated `serverCaCert` returned by the Cloud SQL Admin API, validating `CN == "{project}:{instance}"` (`GOOGLE_MANAGED_INTERNAL_CA`) or normalized DNS SANs (`GOOGLE_MANAGED_CAS_CA` / `CUSTOMER_MANAGED_CAS_CA`). Verification is never bypassed.
3. **Engine-Locked Agent Read-Only Sessions:** `cloud-sql-guard` and `cloud-sql-mcp` enforce Cloud SQL's irreversible `-c cloudsql_session_read_only=locked` startup option (`SQLSTATE 25006`) alongside local `sqlparser` AST gates, pre-flight `EXPLAIN` cost budgets, PII redaction, and fail-closed `--require-replica` isolation.
4. **Least-Privilege Credentials:** Prefer Workload Identity / ADC or `--impersonate-service-account` (`ImpersonatedTokenProvider`) over static service account JSON key files.
5. **Streamable HTTP Authentication:** When deploying `cloud-sql-mcp --transport http`, configure `--http-auth-token` / `MCP_AUTH_TOKEN` (verified in constant time) and/or Cloud Run IAM authentication.

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `0.3.x` | ✅ |
| `< 0.3.0` | ❌ |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Instead, report them privately via **GitHub Security Advisories** (`https://github.com/aBITnav/cloud-sql-rust-connector/security/advisories/new`). We aim to acknowledge reports within 48 hours and publish coordinated fixes promptly.
