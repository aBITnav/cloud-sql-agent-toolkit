//! Pre-flight PostgreSQL `EXPLAIN (FORMAT JSON)` plan analyzer & cost budget gate.
//!
//! Prevents AI agents from triggering runaway full-table scans or expensive Cartesian joins on
//! production Cloud SQL instances, while returning actionable optimization hints so the agent
//! can rewrite its own query before hitting disk.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{GuardError, Result};
use crate::policy::GuardConfig;

/// A sequential scan node discovered inside a PostgreSQL query plan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeqScanFinding {
    /// Table / relation scanned sequentially.
    pub relation: String,
    /// Planner's estimated row count for this sequential scan.
    pub estimated_rows: u64,
    /// Planner's estimated total cost for this node.
    pub total_cost: f64,
    /// Optional filter predicate applied during the scan.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
}

/// Structured evaluation of a PostgreSQL `EXPLAIN (FORMAT JSON)` output against [`GuardConfig`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExplainVerdict {
    /// Whether the query passed all cost, row, and sequential-scan budgets.
    pub allowed: bool,
    /// Root node type (e.g., `Index Scan`, `Hash Join`, `Seq Scan`).
    pub root_node_type: String,
    /// Root planner `Total Cost`.
    pub total_cost: f64,
    /// Maximum `Plan Rows` observed across the plan tree.
    pub max_estimated_rows: u64,
    /// All sequential scans discovered in the plan tree.
    pub seq_scans: Vec<SeqScanFinding>,
    /// Index names utilized by the query plan.
    pub indexes_used: Vec<String>,
    /// Reason the query was rejected (when `allowed == false`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rejection_reason: Option<String>,
    /// Actionable optimization hints for the AI agent to rewrite its query.
    pub optimization_hints: Vec<String>,
}

/// Parse PostgreSQL `EXPLAIN (FORMAT JSON)` JSON text and evaluate it against `config`.
pub fn evaluate_explain_json(explain_json: &str, config: &GuardConfig) -> Result<ExplainVerdict> {
    let parsed: Value = serde_json::from_str(explain_json)
        .map_err(|e| GuardError::SqlParse(format!("invalid EXPLAIN JSON payload: {e}")))?;

    let root_plan = parsed
        .as_array()
        .and_then(|arr| arr.first())
        .and_then(|item| item.get("Plan"))
        .or_else(|| parsed.get("Plan"))
        .ok_or_else(|| {
            GuardError::SqlParse("EXPLAIN JSON payload missing top-level 'Plan' object".to_string())
        })?;

    let root_node_type = root_plan
        .get("Node Type")
        .and_then(Value::as_str)
        .unwrap_or("Unknown")
        .to_string();
    let total_cost = root_plan
        .get("Total Cost")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);

    let mut max_estimated_rows = 0u64;
    let mut seq_scans = Vec::new();
    let mut indexes_used = Vec::new();

    walk_plan_node(
        root_plan,
        &mut max_estimated_rows,
        &mut seq_scans,
        &mut indexes_used,
    );

    let mut rejection_reasons = Vec::new();
    let mut hints = Vec::new();

    if total_cost > config.max_estimated_cost {
        rejection_reasons.push(format!(
            "estimated total cost ({total_cost:.1}) exceeds budget ({:.1})",
            config.max_estimated_cost
        ));
        hints.push(
            "Narrow the query with selective indexed WHERE predicates or add a LIMIT clause."
                .to_string(),
        );
    }

    if max_estimated_rows > config.max_estimated_rows {
        rejection_reasons.push(format!(
            "estimated rows ({max_estimated_rows}) exceeds budget ({})",
            config.max_estimated_rows
        ));
        hints.push(
            "Filter by a bounded time range or primary/indexed key before joining or aggregating."
                .to_string(),
        );
    }

    if let Some(seq_limit) = config.block_large_seq_scan_rows {
        for scan in &seq_scans {
            if scan.estimated_rows >= seq_limit {
                rejection_reasons.push(format!(
                    "large Seq Scan on '{}' (~{} rows >= threshold {})",
                    scan.relation, scan.estimated_rows, seq_limit
                ));
                hints.push(format!(
                    "Inspect indexes on '{}' with describe_table and filter on an indexed column to avoid a full-table Seq Scan.",
                    scan.relation
                ));
            }
        }
    }

    let allowed = rejection_reasons.is_empty();
    let rejection_reason = if allowed {
        None
    } else {
        Some(rejection_reasons.join("; "))
    };

    Ok(ExplainVerdict {
        allowed,
        root_node_type,
        total_cost,
        max_estimated_rows,
        seq_scans,
        indexes_used,
        rejection_reason,
        optimization_hints: hints,
    })
}

fn walk_plan_node(
    node: &Value,
    max_rows: &mut u64,
    seq_scans: &mut Vec<SeqScanFinding>,
    indexes_used: &mut Vec<String>,
) {
    let node_type = node
        .get("Node Type")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let rows = node
        .get("Plan Rows")
        .and_then(|v| v.as_u64().or_else(|| v.as_f64().map(|f| f.max(0.0) as u64)))
        .unwrap_or(0);
    let cost = node
        .get("Total Cost")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);

    if rows > *max_rows {
        *max_rows = rows;
    }

    if node_type == "Seq Scan" {
        let relation = node
            .get("Relation Name")
            .and_then(Value::as_str)
            .unwrap_or("<unknown>")
            .to_string();
        let filter = node
            .get("Filter")
            .and_then(Value::as_str)
            .map(str::to_string);
        seq_scans.push(SeqScanFinding {
            relation,
            estimated_rows: rows,
            total_cost: cost,
            filter,
        });
    }

    if let Some(idx) = node.get("Index Name").and_then(Value::as_str) {
        if !indexes_used.iter().any(|existing| existing == idx) {
            indexes_used.push(idx.to_string());
        }
    }

    if let Some(children) = node.get("Plans").and_then(Value::as_array) {
        for child in children {
            walk_plan_node(child, max_rows, seq_scans, indexes_used);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_cheap_index_scan_and_rejects_large_seq_scan() {
        let cfg = GuardConfig::default();

        let cheap_plan = r#"[{
            "Plan": {
                "Node Type": "Index Scan",
                "Index Name": "orders_pkey",
                "Relation Name": "orders",
                "Total Cost": 8.45,
                "Plan Rows": 1
            }
        }]"#;
        let ok = evaluate_explain_json(cheap_plan, &cfg).unwrap();
        assert!(ok.allowed);
        assert_eq!(ok.indexes_used, vec!["orders_pkey"]);

        let expensive_seq = r#"[{
            "Plan": {
                "Node Type": "Hash Join",
                "Total Cost": 250000.0,
                "Plan Rows": 400000,
                "Plans": [{
                    "Node Type": "Seq Scan",
                    "Relation Name": "events",
                    "Total Cost": 180000.0,
                    "Plan Rows": 2500000,
                    "Filter": "(payload ->> 'kind' = 'click')"
                }]
            }
        }]"#;
        let blocked = evaluate_explain_json(expensive_seq, &cfg).unwrap();
        assert!(!blocked.allowed);
        assert_eq!(blocked.seq_scans.len(), 1);
        assert_eq!(blocked.seq_scans[0].relation, "events");
        assert!(!blocked.optimization_hints.is_empty());
    }
}
