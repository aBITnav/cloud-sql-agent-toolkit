//! Agent-safe Cloud SQL PostgreSQL executor combining:
//! 1. Cloud SQL engine-locked read-only sessions (`-c cloudsql_session_read_only=locked`),
//! 2. Local AST read-only validation (`sqlparser`),
//! 3. Pre-flight `EXPLAIN (FORMAT JSON)` cost & sequential-scan budget gate,
//! 4. W3C `sqlcommenter` agent attribution for Cloud SQL Query Insights,
//! 5. Columnar token-budgeted formatting & PII redaction,
//! 6. Progressive schema discovery (`list_tables`, `describe_table`), and
//! 7. Opt-in transactional dry-run validation (`BEGIN ... ROLLBACK`).

use cloud_sql_connector::{format_postgres_iam_user, DialOptions, Dialer, ReplicaRouter};
use cloud_sql_tokio_postgres::connect_with_config;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio_postgres::{Client, Config, SimpleQueryMessage};
use tracing::{debug, info};

use crate::ast::{classify_sql, validate_readonly_sql, SqlClassification};
use crate::budget::{format_columnar_result, ColumnarResult, PiiRedactor};
use crate::error::{GuardError, Result};
use crate::explain::{evaluate_explain_json, ExplainVerdict};
use crate::policy::{GuardConfig, SessionPolicy};
use crate::telemetry::append_sqlcommenter;

/// Compact table metadata returned by [`SafePgExecutor::list_tables`] (designed to eliminate
/// schema "token anxiety").
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TableSummary {
    /// Schema name (e.g., `public`).
    pub schema: String,
    /// Table name.
    pub table: String,
    /// Approximate row count from `pg_class.reltuples`.
    pub estimated_rows: i64,
    /// Pretty-printed total relation size (`pg_size_pretty(pg_total_relation_size(...))`).
    pub total_size: String,
}

/// Column definition within [`TableSchema`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ColumnInfo {
    /// Column name.
    pub name: String,
    /// PostgreSQL data type.
    pub data_type: String,
    /// Whether the column allows `NULL`.
    pub nullable: bool,
    /// Optional default expression.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_expr: Option<String>,
}

/// Index definition within [`TableSchema`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexInfo {
    /// Index name.
    pub name: String,
    /// Full `pg_get_indexdef` DDL definition.
    pub definition: String,
}

/// Detailed schema description for a single table returned by [`SafePgExecutor::describe_table`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TableSchema {
    /// Schema name.
    pub schema: String,
    /// Table name.
    pub table: String,
    /// Ordered columns.
    pub columns: Vec<ColumnInfo>,
    /// Indexes defined on the table.
    pub indexes: Vec<IndexInfo>,
}

/// Result of a guarded read-only query execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardedQueryResult {
    /// Optional pre-flight `EXPLAIN` verdict (present when `enable_explain_gate == true`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub explain: Option<ExplainVerdict>,
    /// Compact, token-budgeted, PII-redacted columnar output.
    pub data: ColumnarResult,
    /// Final SQL executed (including W3C `sqlcommenter` tags when configured).
    pub executed_sql: String,
}

/// Result of a transactional `BEGIN ... ROLLBACK` dry-run validation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DryRunResult {
    /// `true` if all statements succeeded inside the rolled-back transaction.
    pub valid: bool,
    /// High-level classification of the submitted SQL.
    pub classification: SqlClassification,
    /// Number of rows reported affected by PostgreSQL (if applicable).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rows_affected: Option<u64>,
    /// Always `true`—confirms the transaction was unconditionally rolled back.
    pub rolled_back: bool,
    /// Error message if PostgreSQL rejected the DDL/DML inside the dry-run transaction.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Agent-safe executor for Cloud SQL for PostgreSQL.
#[derive(Clone, Debug)]
pub struct SafePgExecutor {
    dialer: Dialer,
    instance: String,
    replica_router: Option<ReplicaRouter>,
    user: String,
    password: Option<String>,
    dbname: String,
    dial_options: DialOptions,
    config: GuardConfig,
    redactor: PiiRedactor,
}

impl SafePgExecutor {
    /// Construct a new [`SafePgExecutor`] targeting `instance` with [`GuardConfig::default`]
    /// (engine-locked read-only, EXPLAIN cost gate, 50-row / 2000-token budget, PII redaction).
    pub fn new(
        dialer: Dialer,
        instance: impl Into<String>,
        user: impl Into<String>,
        dbname: impl Into<String>,
    ) -> Self {
        Self {
            dialer,
            instance: instance.into(),
            replica_router: None,
            user: user.into(),
            password: None,
            dbname: dbname.into(),
            dial_options: DialOptions::default(),
            config: GuardConfig::default(),
            redactor: PiiRedactor::new(),
        }
    }

    /// Route all read-only queries (`query_readonly`, `explain_query`, `list_tables`,
    /// `describe_table`) through a [`ReplicaRouter`] so AI agent analytics stay isolated from
    /// the write primary.
    pub fn with_replica_router(mut self, router: ReplicaRouter) -> Self {
        self.replica_router = Some(router);
        self
    }

    /// Set a database password (omit when using IAM database authentication).
    pub fn with_password(mut self, password: impl Into<String>) -> Self {
        self.password = Some(password.into());
        self
    }

    /// Override per-dial options (`IpType`, `AuthType`, timeout).
    pub fn with_dial_options(mut self, options: DialOptions) -> Self {
        self.dial_options = options;
        self
    }

    /// Supply a custom [`GuardConfig`].
    pub fn with_guard_config(mut self, config: GuardConfig) -> Self {
        self.config = config;
        self
    }

    /// Supply a custom [`PiiRedactor`].
    pub fn with_redactor(mut self, redactor: PiiRedactor) -> Self {
        self.redactor = redactor;
        self
    }

    /// Access the active [`GuardConfig`].
    pub fn guard_config(&self) -> &GuardConfig {
        &self.config
    }

    /// Access the underlying [`Dialer`].
    pub fn dialer(&self) -> &Dialer {
        &self.dialer
    }

    /// Target Cloud SQL instance connection name.
    pub fn instance(&self) -> &str {
        &self.instance
    }

    async fn connect_client(&self, policy: &SessionPolicy, use_replica: bool) -> Result<Client> {
        let target_instance = if use_replica {
            match &self.replica_router {
                Some(router) => router.select_read_target().await?,
                None => self.instance.clone(),
            }
        } else {
            self.instance.clone()
        };

        let mut pg_cfg = Config::new();
        let formatted_user = if self.password.is_none() {
            format_postgres_iam_user(&self.user)
        } else {
            self.user.clone()
        };
        pg_cfg.user(formatted_user);
        if let Some(pw) = &self.password {
            pg_cfg.password(pw);
        }
        pg_cfg.dbname(&self.dbname);
        pg_cfg.options(policy.postgres_startup_options());

        let (client, connection) =
            connect_with_config(&self.dialer, &target_instance, &pg_cfg, &self.dial_options)
                .await?;

        tokio::spawn(async move {
            if let Err(err) = connection.await {
                debug!(error = %err, "guarded Cloud SQL PostgreSQL connection closed");
            }
        });

        Ok(client)
    }

    fn tag_sql(&self, sql: &str, tool_override: Option<&str>) -> String {
        match &self.config.agent_context {
            Some(ctx) => {
                let mut cloned = ctx.clone();
                if let Some(tool) = tool_override {
                    cloned.tool = Some(tool.to_string());
                }
                append_sqlcommenter(sql, &cloned)
            }
            None => sql.to_string(),
        }
    }

    /// Run `EXPLAIN (FORMAT JSON)` on a validated read-only SQL statement and evaluate it against
    /// cost, estimated row, and sequential-scan budgets.
    pub async fn explain_query(&self, sql: &str) -> Result<ExplainVerdict> {
        let classification = validate_readonly_sql(sql, self.config.dialect)?;
        if classification == SqlClassification::Explain {
            return Err(GuardError::ReadOnlyViolation {
                statement_kind: "EXPLAIN".to_string(),
                reason: "pass the inner SELECT query to explain_query without a leading EXPLAIN"
                    .to_string(),
            });
        }

        let client = self
            .connect_client(&self.config.session_policy, true)
            .await?;
        self.explain_on_client(&client, sql).await
    }

    async fn explain_on_client(&self, client: &Client, sql: &str) -> Result<ExplainVerdict> {
        let clean = sql.trim().trim_end_matches(';');
        let explain_sql = self.tag_sql(
            &format!("EXPLAIN (FORMAT JSON) {clean}"),
            Some("explain_query"),
        );
        let messages = client.simple_query(&explain_sql).await?;

        let mut json_chunks = Vec::new();
        for msg in messages {
            if let SimpleQueryMessage::Row(row) = msg {
                if let Some(val) = row.get(0) {
                    json_chunks.push(val.to_string());
                }
            }
        }
        let combined = json_chunks.join("\n");
        evaluate_explain_json(&combined, &self.config)
    }

    /// Execute a read-only SQL query through the full defense-in-depth pipeline:
    /// 1. Local AST validation (`sqlparser`)
    /// 2. Engine-locked session (`-c cloudsql_session_read_only=locked`)
    /// 3. Pre-flight `EXPLAIN (FORMAT JSON)` cost/SeqScan gate (when enabled)
    /// 4. W3C `sqlcommenter` agent attribution
    /// 5. PII redaction + compact token-budgeted columnar output
    pub async fn query_readonly(&self, sql: &str) -> Result<GuardedQueryResult> {
        let classification = validate_readonly_sql(sql, self.config.dialect)?;
        let client = self
            .connect_client(&self.config.session_policy, true)
            .await?;

        let explain_verdict =
            if self.config.enable_explain_gate && classification == SqlClassification::ReadOnly {
                let verdict = self.explain_on_client(&client, sql).await?;
                if !verdict.allowed {
                    return Err(GuardError::CostBudgetExceeded {
                        verdict: Box::new(verdict),
                    });
                }
                Some(verdict)
            } else {
                None
            };

        let tagged_sql = self.tag_sql(sql, Some("query_readonly"));
        let messages = client.simple_query(&tagged_sql).await?;

        let mut columns: Vec<String> = Vec::new();
        let mut raw_rows: Vec<Vec<Value>> = Vec::new();

        for msg in messages {
            if let SimpleQueryMessage::Row(row) = msg {
                if columns.is_empty() {
                    columns = row.columns().iter().map(|c| c.name().to_string()).collect();
                }
                let values: Vec<Value> = (0..row.len())
                    .map(|idx| match row.get(idx) {
                        Some(s) => Value::String(s.to_string()),
                        None => Value::Null,
                    })
                    .collect();
                raw_rows.push(values);
            }
        }

        let data = format_columnar_result(columns, raw_rows, &self.config, &self.redactor);
        Ok(GuardedQueryResult {
            explain: explain_verdict,
            data,
            executed_sql: tagged_sql,
        })
    }

    /// Progressive schema discovery: list tables in `schema` (defaults to all non-system schemas)
    /// with approximate row counts and sizes—avoiding full-schema token blowups.
    pub async fn list_tables(&self, schema: Option<&str>) -> Result<Vec<TableSummary>> {
        let client = self
            .connect_client(&self.config.session_policy, true)
            .await?;
        let filter = match schema {
            Some(s) => {
                let escaped = s.replace('\'', "''");
                format!("n.nspname = '{escaped}'")
            }
            None => "n.nspname NOT IN ('pg_catalog', 'information_schema')".to_string(),
        };

        let sql = format!(
            "SELECT n.nspname AS schema_name, c.relname AS table_name, \
             COALESCE(c.reltuples::bigint, 0) AS est_rows, \
             pg_size_pretty(pg_total_relation_size(c.oid)) AS total_size \
             FROM pg_class c \
             JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE c.relkind IN ('r', 'p', 'v', 'm') AND {filter} \
             ORDER BY n.nspname, c.relname \
             LIMIT 200"
        );
        let tagged = self.tag_sql(&sql, Some("list_tables"));
        let messages = client.simple_query(&tagged).await?;

        let mut tables = Vec::new();
        for msg in messages {
            if let SimpleQueryMessage::Row(row) = msg {
                tables.push(TableSummary {
                    schema: row.get(0).unwrap_or_default().to_string(),
                    table: row.get(1).unwrap_or_default().to_string(),
                    estimated_rows: row.get(2).and_then(|s| s.parse::<i64>().ok()).unwrap_or(0),
                    total_size: row.get(3).unwrap_or("0 bytes").to_string(),
                });
            }
        }

        Ok(tables)
    }

    /// Progressive schema discovery: return columns and indexes for a single `(schema, table)`.
    pub async fn describe_table(&self, schema: &str, table: &str) -> Result<TableSchema> {
        let client = self
            .connect_client(&self.config.session_policy, true)
            .await?;
        let s_esc = schema.replace('\'', "''");
        let t_esc = table.replace('\'', "''");

        let cols_sql = self.tag_sql(
            &format!(
                "SELECT column_name, data_type, is_nullable, column_default \
                 FROM information_schema.columns \
                 WHERE table_schema = '{s_esc}' AND table_name = '{t_esc}' \
                 ORDER BY ordinal_position"
            ),
            Some("describe_table"),
        );

        let mut columns = Vec::new();
        for msg in client.simple_query(&cols_sql).await? {
            if let SimpleQueryMessage::Row(row) = msg {
                columns.push(ColumnInfo {
                    name: row.get(0).unwrap_or_default().to_string(),
                    data_type: row.get(1).unwrap_or_default().to_string(),
                    nullable: row
                        .get(2)
                        .map(|v| v.eq_ignore_ascii_case("YES"))
                        .unwrap_or(true),
                    default_expr: row.get(3).map(str::to_string),
                });
            }
        }

        let idx_sql = self.tag_sql(
            &format!(
                "SELECT indexname, indexdef FROM pg_indexes \
                 WHERE schemaname = '{s_esc}' AND tablename = '{t_esc}' \
                 ORDER BY indexname"
            ),
            Some("describe_table"),
        );

        let mut indexes = Vec::new();
        for msg in client.simple_query(&idx_sql).await? {
            if let SimpleQueryMessage::Row(row) = msg {
                indexes.push(IndexInfo {
                    name: row.get(0).unwrap_or_default().to_string(),
                    definition: row.get(1).unwrap_or_default().to_string(),
                });
            }
        }

        Ok(TableSchema {
            schema: schema.to_string(),
            table: table.to_string(),
            columns,
            indexes,
        })
    }

    /// Validate DDL or DML statements inside a transaction that is **unconditionally rolled back**
    /// (`BEGIN; SET LOCAL lock_timeout = '2s'; <sql>; ROLLBACK;`).
    ///
    /// Requires `GuardConfig::allow_dry_run == true`.
    pub async fn dry_run_sql(&self, sql: &str) -> Result<DryRunResult> {
        if !self.config.allow_dry_run {
            return Err(GuardError::DryRunDisabled);
        }

        let classification = classify_sql(sql, self.config.dialect)?;
        let client = self
            .connect_client(&SessionPolicy::standard(), false)
            .await?;

        client
            .batch_execute("BEGIN; SET LOCAL lock_timeout = '2s';")
            .await?;

        let tagged = self.tag_sql(sql, Some("dry_run_migration"));
        let exec_res = client.simple_query(&tagged).await;

        // Always rollback unconditionally before inspecting or returning errors!
        let _ = client.batch_execute("ROLLBACK;").await;

        info!(
            instance = %self.instance,
            classification = ?classification,
            ok = exec_res.is_ok(),
            "completed transactional dry-run (rolled back)"
        );

        match exec_res {
            Ok(messages) => {
                let rows_affected = messages.iter().find_map(|m| match m {
                    SimpleQueryMessage::CommandComplete(n) => Some(*n),
                    _ => None,
                });
                Ok(DryRunResult {
                    valid: true,
                    classification,
                    rows_affected,
                    rolled_back: true,
                    error: None,
                })
            }
            Err(err) => Ok(DryRunResult {
                valid: false,
                classification,
                rows_affected: None,
                rolled_back: true,
                error: Some(err.to_string()),
            }),
        }
    }
}
