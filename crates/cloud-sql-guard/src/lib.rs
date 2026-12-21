//! Agent-safe SQL execution guardrails for Google Cloud SQL.
//!
//! `cloud-sql-guard` implements defense-in-depth below the LLM prompt layer so AI coding agents,
//! MCP servers, and autonomous runtime agents can safely inspect schemas, analyze query plans,
//! run read-only analytics, and dry-run migrations against Google Cloud SQL:
//!
//! - **Irreversible Engine Lock:** Injects Cloud SQL's `-c cloudsql_session_read_only=locked`
//!   startup option (`SQLSTATE 25006`) plus `statement_timeout` and `lock_timeout`.
//! - **Local AST Gate (`sqlparser`):** Blocks mutations, DDL, `SET` escapes, multi-statement
//!   smuggling, and write-capable CTEs (`WITH d AS (DELETE ...) SELECT ...`) before touching the
//!   network.
//! - **Pre-Flight `EXPLAIN (FORMAT JSON)` Cost Gate:** Rejects runaway queries and large
//!   sequential scans while returning structured optimization hints to the agent.
//! - **Token-Budgeted Columnar Output & PII Redaction:** Enforces `max_rows`, `max_cell_chars`,
//!   and `max_output_tokens`, while masking sensitive columns and inline emails/SSNs/JWTs.
//! - **W3C `sqlcommenter` Attribution:** Tags every query with `agent`, `model`, `tool`, and
//!   `traceparent` for Google Cloud SQL Query Insights.
//! - **Transactional Dry-Run:** Opt-in `BEGIN ... ROLLBACK` validation for DDL/DML migrations.

pub mod agent_memory;
pub mod approval;
pub mod ast;
pub mod budget;
pub mod error;
pub mod executor;
pub mod explain;
pub mod firewall;
pub mod gcp_logging;
pub mod insights;
pub mod migration_lint;
#[cfg(feature = "mysql")]
pub mod mysql_executor;
pub mod policy;
pub mod rw_router;
pub mod schema_diff;
pub mod secrets;
pub mod semantic;
pub mod telemetry;

#[cfg(feature = "sqlite-memory")]
pub use agent_memory::SqliteAgentMemoryStore;
pub use agent_memory::{
    cosine_similarity, postgres_agent_memory_ddl, AgentMemoryEntry, MemorySearchHit,
    PutMemoryInput, WorkflowCheckpoint,
};
pub use approval::{
    build_approval_webhook_payload, compute_webhook_signature_hex, dispatch_approval_webhook,
    postgres_approvals_ddl, sql_sha256_hex, ApprovalQueue, ApprovalWebhookConfig, ProposalStatus,
    ProposeWriteInput, WriteProposal,
};
pub use ast::{classify_sql, validate_readonly_sql, SqlClassification};
pub use budget::{detect_pgvector_dimensions, format_columnar_result, ColumnarResult, PiiRedactor};
pub use error::{GuardError, Result};
pub use executor::{
    ColumnInfo, DryRunResult, GuardedQueryResult, IndexInfo, SafePgExecutor, TableSchema,
    TableSummary,
};
pub use explain::{
    compare_explain_verdicts, evaluate_explain_json, format_plan_diff_human, ExplainVerdict,
    PlanDiffReport, SeqScanFinding,
};
pub use firewall::{
    validate_firewall_sql, AgentQuotaTracker, AuditDecision, AuditEvent, AuditSink, FirewallPolicy,
    InMemoryAuditSink, InjectionFinding, JsonlFileAuditSink, PromptInjectionScanner, TableRef,
};
pub use gcp_logging::{format_gcp_cloud_logging_entry, GcpCloudLoggingAuditSink};
pub use insights::{
    analyze_insights, attach_vector_index_advice, format_insights_human, ActivitySummary,
    BloatFinding, IndexStatRow, InsightRecommendation, InsightsConfig, InsightsReport,
    MissingIndexCandidate, SlowQueryDigest, TableStatRow, UnusedIndexFinding, VectorColumnStat,
    VectorIndexFinding,
};
pub use migration_lint::{
    format_lint_report_human, lint_migration_sql, LintFinding, LintSeverity, MigrationLintOptions,
    MigrationLintReport,
};
#[cfg(feature = "mysql")]
pub use mysql_executor::{evaluate_mysql_explain_json, SafeMySqlExecutor};
pub use policy::{GuardConfig, SessionPolicy, SqlDialectKind};
pub use rw_router::{ReadWriteRouter, RouteDecision, RouteRole, RwRouterConfig};
pub use schema_diff::{
    diff_schemas, format_schema_diff_human, ColumnChange, SchemaDiffReport, SchemaSnapshot,
    TableDiff,
};
pub use semantic::{
    compile_metric_query, CompiledMetricQuery, MetricFilter, MetricFilterOp, MetricQueryRequest,
    SemanticDimension, SemanticEntity, SemanticJoin, SemanticLayer, SemanticMetric,
};
pub use telemetry::{append_sqlcommenter, AgentContext};
