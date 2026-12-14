//! Framework-agnostic Rust agent tool registry for Google Cloud SQL.
//!
//! [`CloudSqlToolbox`] powers [`crate::McpServer`] and can also be embedded directly inside
//! Rust AI agent loops (`rig-core`, `adk-rust`, or custom Tokio agents) with zero subprocess
//! overhead.

use std::sync::Arc;

use cloud_sql_connector::{DiagOptions, Dialer};
use cloud_sql_guard::{GuardError, SafePgExecutor};
use serde_json::{json, Value};

use crate::protocol::{McpCallResult, McpToolDefinition};

/// Embeddable, guardrailed Cloud SQL agent toolbox exposing progressive schema discovery,
/// pre-flight `EXPLAIN` cost analysis, engine-locked read-only SQL execution, diagnostics,
/// instance discovery, and optional transactional dry-run validation.
#[derive(Clone, Debug)]
pub struct CloudSqlToolbox {
    dialer: Dialer,
    executor: Option<Arc<SafePgExecutor>>,
}

impl CloudSqlToolbox {
    /// Create a toolbox bound to a target PostgreSQL [`SafePgExecutor`].
    pub fn with_executor(executor: SafePgExecutor) -> Self {
        let dialer = executor.dialer().clone();
        Self {
            dialer,
            executor: Some(Arc::new(executor)),
        }
    }

    /// Create an Admin-API-only toolbox (`list_instances` and `diagnose_connection`) without
    /// configuring a default database connection.
    pub fn dialer_only(dialer: Dialer) -> Self {
        Self {
            dialer,
            executor: None,
        }
    }

    /// Return JSON Schema definitions for all enabled tools.
    pub fn tool_definitions(&self) -> Vec<McpToolDefinition> {
        let mut tools = vec![
            McpToolDefinition {
                name: "list_instances".to_string(),
                description: "List Google Cloud SQL instances in a GCP project with region, version, IP types, state, and backup/PITR status.".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "project": {
                            "type": "string",
                            "description": "GCP project ID to list Cloud SQL instances from."
                        }
                    },
                    "required": ["project"]
                }),
            },
            McpToolDefinition {
                name: "diagnose_connection".to_string(),
                description: "Run structured Cloud SQL connectivity diagnostics (ADC auth, connectSettings, IAM DB flag, backup/PITR readiness, and mTLS 1.3 handshake) returning machine-readable CSQL_* checks and remediation commands.".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "instance": {
                            "type": "string",
                            "description": "Cloud SQL instance connection name (project:region:instance). Defaults to the configured instance if omitted."
                        },
                        "iam_auth": {
                            "type": "boolean",
                            "description": "Check IAM database authentication and flag status."
                        },
                        "check_backup": {
                            "type": "boolean",
                            "description": "Verify automated backups and PITR readiness (default: true)."
                        }
                    }
                }),
            },
        ];

        if let Some(exec) = &self.executor {
            tools.extend([
                McpToolDefinition {
                    name: "list_tables".to_string(),
                    description: "Progressive schema discovery: list tables with approximate row counts and sizes without dumping full DDL (prevents context token bloat).".to_string(),
                    input_schema: json!({
                        "type": "object",
                        "properties": {
                            "schema": {
                                "type": "string",
                                "description": "Optional PostgreSQL schema name (e.g., 'public'). Omit to list all non-system schemas."
                            }
                        }
                    }),
                },
                McpToolDefinition {
                    name: "describe_table".to_string(),
                    description: "Inspect columns, data types, nullability, defaults, and indexes for a single PostgreSQL table.".to_string(),
                    input_schema: json!({
                        "type": "object",
                        "properties": {
                            "schema": {
                                "type": "string",
                                "description": "Schema name (defaults to 'public')."
                            },
                            "table": {
                                "type": "string",
                                "description": "Exact table name to describe."
                            }
                        },
                        "required": ["table"]
                    }),
                },
                McpToolDefinition {
                    name: "explain_query".to_string(),
                    description: "Run PostgreSQL EXPLAIN (FORMAT JSON) on a read-only SELECT query to check estimated cost, row count, sequential scans, and optimization hints before executing.".to_string(),
                    input_schema: json!({
                        "type": "object",
                        "properties": {
                            "sql": {
                                "type": "string",
                                "description": "Single read-only SELECT/WITH SQL query to analyze."
                            }
                        },
                        "required": ["sql"]
                    }),
                },
                McpToolDefinition {
                    name: "query_readonly".to_string(),
                    description: "Execute a single read-only SQL query over mTLS 1.3 inside Cloud SQL's engine-locked read-only session (cloudsql_session_read_only=locked) with EXPLAIN cost gating, PII redaction, SQLCommenter attribution, and token-budgeted columnar output.".to_string(),
                    input_schema: json!({
                        "type": "object",
                        "properties": {
                            "sql": {
                                "type": "string",
                                "description": "Single read-only SELECT or WITH ... SELECT query."
                            }
                        },
                        "required": ["sql"]
                    }),
                },
            ]);

            if exec.guard_config().allow_dry_run {
                tools.push(McpToolDefinition {
                    name: "dry_run_migration".to_string(),
                    description: "Validate DDL or DML migration SQL inside a PostgreSQL transaction that is unconditionally rolled back (BEGIN ... ROLLBACK), leaving zero persistent state changes.".to_string(),
                    input_schema: json!({
                        "type": "object",
                        "properties": {
                            "sql": {
                                "type": "string",
                                "description": "DDL or DML SQL statement(s) to dry-run inside a rolled-back transaction."
                            }
                        },
                        "required": ["sql"]
                    }),
                });
            }
        }

        tools
    }

    /// Dispatch a tool invocation by name with JSON arguments.
    pub async fn call_tool(&self, name: &str, args: &Value) -> McpCallResult {
        match name {
            "list_instances" => self.handle_list_instances(args).await,
            "diagnose_connection" => self.handle_diagnose(args).await,
            "list_tables" => self.handle_list_tables(args).await,
            "describe_table" => self.handle_describe_table(args).await,
            "explain_query" => self.handle_explain_query(args).await,
            "query_readonly" => self.handle_query_readonly(args).await,
            "dry_run_migration" => self.handle_dry_run(args).await,
            other => McpCallResult::json_err(&json!({
                "error": format!("unknown tool '{other}'"),
                "available_tools": self.tool_definitions().into_iter().map(|t| t.name).collect::<Vec<_>>()
            })),
        }
    }

    async fn handle_list_instances(&self, args: &Value) -> McpCallResult {
        let Some(project) = args.get("project").and_then(Value::as_str) else {
            return McpCallResult::json_err(
                &json!({ "error": "missing required argument 'project'" }),
            );
        };
        match self.dialer.list_instances(project).await {
            Ok(instances) => {
                let compact: Vec<Value> = instances
                    .into_iter()
                    .map(|inst| {
                        let backup_cfg = inst
                            .settings
                            .as_ref()
                            .and_then(|s| s.backup_configuration.as_ref());
                        json!({
                            "connection_name": inst.canonical_connection_name(),
                            "region": inst.region,
                            "database_version": inst.database_version,
                            "state": inst.state,
                            "ip_types": inst.ip_addresses.iter().map(|i| &i.ip_type).collect::<Vec<_>>(),
                            "replicas": inst.replica_names,
                            "backups_enabled": backup_cfg.map(|b| b.enabled).unwrap_or(false),
                            "pitr_enabled": backup_cfg.map(|b| b.point_in_time_recovery_enabled || b.binary_log_enabled).unwrap_or(false),
                        })
                    })
                    .collect();
                McpCallResult::json_ok(&json!({ "project": project, "instances": compact }))
            }
            Err(err) => McpCallResult::json_err(&err.to_structured()),
        }
    }

    async fn handle_diagnose(&self, args: &Value) -> McpCallResult {
        let instance = args
            .get("instance")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| self.executor.as_ref().map(|e| e.instance().to_string()));

        let Some(instance) = instance else {
            return McpCallResult::json_err(
                &json!({ "error": "missing 'instance' argument and no default instance configured" }),
            );
        };

        let opts = DiagOptions {
            iam_auth: args.get("iam_auth").and_then(Value::as_bool),
            check_backup: args
                .get("check_backup")
                .and_then(Value::as_bool)
                .unwrap_or(true),
            ..Default::default()
        };

        let report = self.dialer.diagnose(&instance, &opts).await;
        if report.is_healthy() {
            McpCallResult::json_ok(&report)
        } else {
            McpCallResult::json_err(&report)
        }
    }

    async fn handle_list_tables(&self, args: &Value) -> McpCallResult {
        let Some(exec) = &self.executor else {
            return McpCallResult::json_err(
                &json!({ "error": "no PostgreSQL instance configured" }),
            );
        };
        let schema = args.get("schema").and_then(Value::as_str);
        match exec.list_tables(schema).await {
            Ok(tables) => McpCallResult::json_ok(&json!({ "tables": tables })),
            Err(err) => guard_err_to_mcp(err),
        }
    }

    async fn handle_describe_table(&self, args: &Value) -> McpCallResult {
        let Some(exec) = &self.executor else {
            return McpCallResult::json_err(
                &json!({ "error": "no PostgreSQL instance configured" }),
            );
        };
        let Some(table) = args.get("table").and_then(Value::as_str) else {
            return McpCallResult::json_err(
                &json!({ "error": "missing required argument 'table'" }),
            );
        };
        let schema = args
            .get("schema")
            .and_then(Value::as_str)
            .unwrap_or("public");
        match exec.describe_table(schema, table).await {
            Ok(desc) => McpCallResult::json_ok(&desc),
            Err(err) => guard_err_to_mcp(err),
        }
    }

    async fn handle_explain_query(&self, args: &Value) -> McpCallResult {
        let Some(exec) = &self.executor else {
            return McpCallResult::json_err(
                &json!({ "error": "no PostgreSQL instance configured" }),
            );
        };
        let Some(sql) = args.get("sql").and_then(Value::as_str) else {
            return McpCallResult::json_err(&json!({ "error": "missing required argument 'sql'" }));
        };
        match exec.explain_query(sql).await {
            Ok(verdict) => McpCallResult::json_ok(&verdict),
            Err(err) => guard_err_to_mcp(err),
        }
    }

    async fn handle_query_readonly(&self, args: &Value) -> McpCallResult {
        let Some(exec) = &self.executor else {
            return McpCallResult::json_err(
                &json!({ "error": "no PostgreSQL instance configured" }),
            );
        };
        let Some(sql) = args.get("sql").and_then(Value::as_str) else {
            return McpCallResult::json_err(&json!({ "error": "missing required argument 'sql'" }));
        };
        match exec.query_readonly(sql).await {
            Ok(result) => McpCallResult::json_ok(&result),
            Err(err) => guard_err_to_mcp(err),
        }
    }

    async fn handle_dry_run(&self, args: &Value) -> McpCallResult {
        let Some(exec) = &self.executor else {
            return McpCallResult::json_err(
                &json!({ "error": "no PostgreSQL instance configured" }),
            );
        };
        let Some(sql) = args.get("sql").and_then(Value::as_str) else {
            return McpCallResult::json_err(&json!({ "error": "missing required argument 'sql'" }));
        };
        match exec.dry_run_sql(sql).await {
            Ok(res) => {
                if res.valid {
                    McpCallResult::json_ok(&res)
                } else {
                    McpCallResult::json_err(&res)
                }
            }
            Err(err) => guard_err_to_mcp(err),
        }
    }
}

fn guard_err_to_mcp(err: GuardError) -> McpCallResult {
    match err {
        GuardError::CostBudgetExceeded { verdict } => McpCallResult::json_err(&json!({
            "error_code": "GUARD_COST_BUDGET_EXCEEDED",
            "message": verdict.rejection_reason,
            "explain_verdict": verdict,
        })),
        GuardError::ReadOnlyViolation {
            statement_kind,
            reason,
        } => McpCallResult::json_err(&json!({
            "error_code": "GUARD_READ_ONLY_VIOLATION",
            "statement_kind": statement_kind,
            "message": reason,
        })),
        GuardError::MultiStatementBlocked { count } => McpCallResult::json_err(&json!({
            "error_code": "GUARD_MULTI_STATEMENT_BLOCKED",
            "statement_count": count,
            "message": "Submit one read-only SQL statement per call.",
        })),
        GuardError::Connector(conn_err) => McpCallResult::json_err(&conn_err.to_structured()),
        GuardError::PgConnect(cloud_sql_tokio_postgres::Error::Connector(conn_err)) => {
            McpCallResult::json_err(&conn_err.to_structured())
        }
        other => McpCallResult::json_err(&json!({
            "error_code": "GUARD_EXECUTION_ERROR",
            "message": other.to_string(),
        })),
    }
}
