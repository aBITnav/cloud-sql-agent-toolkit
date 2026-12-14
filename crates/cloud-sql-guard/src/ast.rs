//! AST-level SQL statement classification and read-only enforcement powered by `sqlparser`.
//!
//! Runs locally before any query reaches Cloud SQL, blocking multi-statement smuggling,
//! DML/DDL, `SET` / `COPY` / `DO` / `CALL` escapes, and write-capable CTEs
//! (`WITH d AS (DELETE FROM ... RETURNING *) SELECT * FROM d`).

use serde::{Deserialize, Serialize};
use sqlparser::ast::{Query, SetExpr, Statement};
use sqlparser::dialect::{MySqlDialect, PostgreSqlDialect};
use sqlparser::parser::Parser;

use crate::error::{GuardError, Result};
use crate::policy::SqlDialectKind;

/// High-level safety classification of a SQL input string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SqlClassification {
    /// Safe single read-only query (`SELECT`, `WITH ... SELECT`, `VALUES`, `SHOW`).
    ReadOnly,
    /// `EXPLAIN` (without `ANALYZE` on a mutating statement).
    Explain,
    /// Data manipulation (`INSERT`, `UPDATE`, `DELETE`, `MERGE`, `TRUNCATE`, `COPY`).
    Mutation,
    /// Schema definition (`CREATE`, `ALTER`, `DROP`, `GRANT`, `REVOKE`).
    Ddl,
    /// Session/transaction control (`SET`, `RESET`, `BEGIN`, `COMMIT`, `ROLLBACK`, `DO`, `CALL`).
    SessionControl,
    /// Multiple semicolon-separated statements.
    MultiStatement,
}

/// Validate that `sql` is a **single, strictly read-only statement** safe for agent execution.
///
/// Rejects:
/// - Empty SQL
/// - Multiple statements (`SELECT 1; DROP TABLE users;`)
/// - Any DML/DDL/session control statement
/// - Data-modifying CTEs (`WITH x AS (DELETE FROM t RETURNING *) SELECT * FROM x`)
/// - `SELECT ... INTO` table creation
/// - `EXPLAIN ANALYZE` wrapping any non-read-only statement
pub fn validate_readonly_sql(sql: &str, dialect: SqlDialectKind) -> Result<SqlClassification> {
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        return Err(GuardError::EmptySql);
    }

    let statements = parse_statements(trimmed, dialect)?;
    if statements.is_empty() {
        return Err(GuardError::EmptySql);
    }
    if statements.len() > 1 {
        return Err(GuardError::MultiStatementBlocked {
            count: statements.len(),
        });
    }

    let stmt = &statements[0];
    validate_single_readonly_statement(stmt)
}

/// Classify a SQL string (without rejecting mutations/DDL—useful for `dry_run_sql` telemetry).
pub fn classify_sql(sql: &str, dialect: SqlDialectKind) -> Result<SqlClassification> {
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        return Err(GuardError::EmptySql);
    }
    let statements = parse_statements(trimmed, dialect)?;
    if statements.len() > 1 {
        return Ok(SqlClassification::MultiStatement);
    }
    Ok(classify_statement(&statements[0]))
}

fn parse_statements(sql: &str, dialect: SqlDialectKind) -> Result<Vec<Statement>> {
    let parsed = match dialect {
        SqlDialectKind::Postgres => Parser::parse_sql(&PostgreSqlDialect {}, sql),
        SqlDialectKind::Mysql => Parser::parse_sql(&MySqlDialect {}, sql),
    };
    parsed.map_err(|e| GuardError::SqlParse(e.to_string()))
}

fn validate_single_readonly_statement(stmt: &Statement) -> Result<SqlClassification> {
    match stmt {
        Statement::Query(query) => {
            ensure_query_is_readonly(query)?;
            Ok(SqlClassification::ReadOnly)
        }
        Statement::ShowVariable { .. }
        | Statement::ShowTables { .. }
        | Statement::ShowColumns { .. }
        | Statement::ShowDatabases { .. }
        | Statement::ShowSchemas { .. }
        | Statement::ShowStatus { .. }
        | Statement::ShowFunctions { .. } => Ok(SqlClassification::ReadOnly),
        Statement::Explain {
            analyze, statement, ..
        } => {
            if *analyze {
                // Only allow EXPLAIN ANALYZE on strictly read-only queries.
                validate_single_readonly_statement(statement)?;
            } else {
                // Even non-ANALYZE EXPLAIN must wrap a Query (blocks EXPLAIN DROP/etc.).
                validate_single_readonly_statement(statement)?;
            }
            Ok(SqlClassification::Explain)
        }
        other => {
            let kind = classify_statement(other);
            Err(GuardError::ReadOnlyViolation {
                statement_kind: format!("{kind:?}"),
                reason: "only single read-only SELECT / SHOW / EXPLAIN statements are permitted"
                    .to_string(),
            })
        }
    }
}

fn ensure_query_is_readonly(query: &Query) -> Result<()> {
    // Reject data-modifying CTEs (e.g., `WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d`)
    if let Some(with) = &query.with {
        for cte in &with.cte_tables {
            ensure_query_is_readonly(&cte.query)?;
        }
    }

    ensure_set_expr_is_readonly(&query.body)?;
    Ok(())
}

fn ensure_set_expr_is_readonly(body: &SetExpr) -> Result<()> {
    match body {
        SetExpr::Select(select) => {
            if select.into.is_some() {
                return Err(GuardError::ReadOnlyViolation {
                    statement_kind: "DDL_SELECT_INTO".to_string(),
                    reason: "SELECT ... INTO creates a table and is forbidden in read-only mode"
                        .to_string(),
                });
            }
            Ok(())
        }
        SetExpr::Query(sub) => ensure_query_is_readonly(sub),
        SetExpr::SetOperation { left, right, .. } => {
            ensure_set_expr_is_readonly(left)?;
            ensure_set_expr_is_readonly(right)
        }
        SetExpr::Values(_) | SetExpr::Table(_) => Ok(()),
        // Fail-closed: block Insert, Update, and any future data-modifying SetExpr variants.
        _ => Err(GuardError::ReadOnlyViolation {
            statement_kind: "DATA_MODIFYING_CTE".to_string(),
            reason: "data-modifying CTEs (INSERT/UPDATE/DELETE/MERGE inside WITH) are forbidden"
                .to_string(),
        }),
    }
}

fn classify_statement(stmt: &Statement) -> SqlClassification {
    match stmt {
        Statement::Query(_)
        | Statement::ShowVariable { .. }
        | Statement::ShowTables { .. }
        | Statement::ShowColumns { .. }
        | Statement::ShowDatabases { .. }
        | Statement::ShowSchemas { .. }
        | Statement::ShowStatus { .. }
        | Statement::ShowFunctions { .. } => SqlClassification::ReadOnly,
        Statement::Explain { .. } => SqlClassification::Explain,
        Statement::Insert(_)
        | Statement::Update { .. }
        | Statement::Delete(_)
        | Statement::Merge { .. }
        | Statement::Truncate { .. }
        | Statement::Copy { .. } => SqlClassification::Mutation,
        Statement::CreateTable(_)
        | Statement::CreateIndex(_)
        | Statement::CreateView { .. }
        | Statement::CreateSchema { .. }
        | Statement::CreateRole { .. }
        | Statement::CreateFunction { .. }
        | Statement::AlterTable { .. }
        | Statement::AlterIndex { .. }
        | Statement::AlterView { .. }
        | Statement::Drop { .. }
        | Statement::Grant { .. }
        | Statement::Revoke { .. } => SqlClassification::Ddl,
        _ => SqlClassification::SessionControl,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_safe_select_and_cte_queries() {
        assert_eq!(
            validate_readonly_sql(
                "SELECT id, name FROM orders WHERE total > 100",
                SqlDialectKind::Postgres
            )
            .unwrap(),
            SqlClassification::ReadOnly
        );
        assert_eq!(
            validate_readonly_sql(
                "WITH recent AS (SELECT id FROM orders LIMIT 10) SELECT * FROM recent",
                SqlDialectKind::Postgres
            )
            .unwrap(),
            SqlClassification::ReadOnly
        );
        assert_eq!(
            validate_readonly_sql("EXPLAIN SELECT 1", SqlDialectKind::Postgres).unwrap(),
            SqlClassification::Explain
        );
    }

    #[test]
    fn blocks_mutations_ddl_smuggling_and_write_ctes() {
        for dangerous in [
            "DELETE FROM users",
            "DROP TABLE orders",
            "UPDATE accounts SET balance = 999999",
            "INSERT INTO logs VALUES (1)",
            "SET cloudsql_session_read_only = 'off'",
            "SELECT 1; DROP TABLE users;",
            "SELECT * INTO evil_copy FROM users",
            "WITH wiped AS (DELETE FROM users RETURNING *) SELECT * FROM wiped",
        ] {
            assert!(
                validate_readonly_sql(dangerous, SqlDialectKind::Postgres).is_err(),
                "expected '{dangerous}' to be blocked"
            );
        }
    }
}
