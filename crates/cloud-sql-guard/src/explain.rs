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

/// Quantitative comparison between two `EXPLAIN (FORMAT JSON)` plans (`before` vs. `after`),
/// enabling coding agents and developers to prove a query rewrite or new index improved cost and
/// eliminated sequential scans before opening a PR.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanDiffReport {
    /// Plan verdict for the original ("before") query.
    pub before: ExplainVerdict,
    /// Plan verdict for the optimized ("after") query.
    pub after: ExplainVerdict,
    /// `after.total_cost - before.total_cost` (negative means cheaper/faster).
    pub cost_delta: f64,
    /// Percentage cost change (`((after - before) / before) * 100.0`; negative means improvement).
    pub cost_change_pct: f64,
    /// `after.max_estimated_rows - before.max_estimated_rows`.
    pub rows_delta: i64,
    /// Tables that had a `Seq Scan` before and no longer have one after.
    pub seq_scans_eliminated: Vec<String>,
    /// Tables that gained a new `Seq Scan` after the rewrite.
    pub seq_scans_introduced: Vec<String>,
    /// Indexes newly utilized in the `after` plan.
    pub indexes_added: Vec<String>,
    /// Indexes no longer used in the `after` plan.
    pub indexes_removed: Vec<String>,
    /// `true` when cost decreased (or seq scans were eliminated without increasing cost) and
    /// no new seq scans were introduced.
    pub improved: bool,
    /// Concise human/agent summary of the plan change.
    pub summary: String,
}

/// Compare two [`ExplainVerdict`] snapshots (`before` vs. `after`) and produce a quantitative
/// [`PlanDiffReport`].
pub fn compare_explain_verdicts(before: ExplainVerdict, after: ExplainVerdict) -> PlanDiffReport {
    let cost_delta = after.total_cost - before.total_cost;
    let cost_change_pct = if before.total_cost > 0.0 {
        (cost_delta / before.total_cost) * 100.0
    } else {
        0.0
    };
    let rows_delta = after.max_estimated_rows as i64 - before.max_estimated_rows as i64;

    let before_scans: std::collections::BTreeSet<String> = before
        .seq_scans
        .iter()
        .map(|s| s.relation.clone())
        .collect();
    let after_scans: std::collections::BTreeSet<String> =
        after.seq_scans.iter().map(|s| s.relation.clone()).collect();
    let seq_scans_eliminated: Vec<String> =
        before_scans.difference(&after_scans).cloned().collect();
    let seq_scans_introduced: Vec<String> =
        after_scans.difference(&before_scans).cloned().collect();

    let before_idx: std::collections::BTreeSet<String> =
        before.indexes_used.iter().cloned().collect();
    let after_idx: std::collections::BTreeSet<String> =
        after.indexes_used.iter().cloned().collect();
    let indexes_added: Vec<String> = after_idx.difference(&before_idx).cloned().collect();
    let indexes_removed: Vec<String> = before_idx.difference(&after_idx).cloned().collect();

    let improved = seq_scans_introduced.is_empty()
        && (cost_delta < -0.01 || (!seq_scans_eliminated.is_empty() && cost_delta <= 0.01));

    let summary = format!(
        "Cost {:.1} -> {:.1} ({:+.1}%), max rows {} -> {} ({:+}), seq scans eliminated: {:?}, introduced: {:?}, new indexes: {:?}",
        before.total_cost,
        after.total_cost,
        cost_change_pct,
        before.max_estimated_rows,
        after.max_estimated_rows,
        rows_delta,
        seq_scans_eliminated,
        seq_scans_introduced,
        indexes_added
    );

    PlanDiffReport {
        before,
        after,
        cost_delta,
        cost_change_pct,
        rows_delta,
        seq_scans_eliminated,
        seq_scans_introduced,
        indexes_added,
        indexes_removed,
        improved,
        summary,
    }
}

/// Format a [`PlanDiffReport`] for terminal display (`cargo cloud-sql explain-diff`).
pub fn format_plan_diff_human(report: &PlanDiffReport) -> String {
    let mut out = String::new();
    let verdict_label = if report.improved {
        "IMPROVED"
    } else if report.cost_delta > 0.01 || !report.seq_scans_introduced.is_empty() {
        "REGRESSED"
    } else {
        "UNCHANGED"
    };
    out.push_str(&format!("Query Plan Diff — {verdict_label}\n"));
    out.push_str(&format!(
        "  Before: {} (cost={:.1}, max_rows={})\n",
        report.before.root_node_type, report.before.total_cost, report.before.max_estimated_rows
    ));
    out.push_str(&format!(
        "  After:  {} (cost={:.1}, max_rows={})\n",
        report.after.root_node_type, report.after.total_cost, report.after.max_estimated_rows
    ));
    out.push_str(&format!(
        "  Delta:  cost {:+.1} ({:+.1}%), rows {:+}\n",
        report.cost_delta, report.cost_change_pct, report.rows_delta
    ));
    if !report.seq_scans_eliminated.is_empty() {
        out.push_str(&format!(
            "  Seq Scans Eliminated: {}\n",
            report.seq_scans_eliminated.join(", ")
        ));
    }
    if !report.seq_scans_introduced.is_empty() {
        out.push_str(&format!(
            "  Seq Scans Introduced: {}\n",
            report.seq_scans_introduced.join(", ")
        ));
    }
    if !report.indexes_added.is_empty() {
        out.push_str(&format!(
            "  Indexes Added:        {}\n",
            report.indexes_added.join(", ")
        ));
    }
    out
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

    #[test]
    fn compares_before_and_after_explain_plans_quantitatively() {
        let cfg = GuardConfig::default();
        let before = evaluate_explain_json(
            r#"[{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders","Plan Rows":250000,"Total Cost":42000.0}}]"#,
            &cfg,
        )
        .unwrap();
        let after = evaluate_explain_json(
            r#"[{"Plan":{"Node Type":"Index Scan","Index Name":"idx_orders_tenant","Relation Name":"orders","Plan Rows":12,"Total Cost":8.5}}]"#,
            &cfg,
        )
        .unwrap();

        let diff = compare_explain_verdicts(before, after);
        assert!(diff.improved);
        assert!(diff.cost_delta < -40_000.0);
        assert!(diff.cost_change_pct < -99.0);
        assert_eq!(diff.seq_scans_eliminated, vec!["orders"]);
        assert!(diff.seq_scans_introduced.is_empty());
        assert_eq!(diff.indexes_added, vec!["idx_orders_tenant"]);
        assert!(format_plan_diff_human(&diff).contains("IMPROVED"));
    }
}
