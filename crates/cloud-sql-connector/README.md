# `cloud-sql-connector`

Core async Rust connector for Google Cloud SQL: pure-Rust mTLS 1.3 (`tokio` + `rustls`), ephemeral 2048-bit RSA keys, Automatic IAM Database Authentication, Service Account Impersonation (`ImpersonatedTokenProvider`), DNS TXT Advanced DR failover (`DnsTxtResolver`), Read-Replica routing (`ReplicaRouter`), structured `CSQL_*` diagnostics, and backup/PITR verification.

See the [workspace README](../../README.md) for full documentation and examples.
