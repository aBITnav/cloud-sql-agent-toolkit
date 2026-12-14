//! Declarative Business Semantic Layer & Deterministic Mediated NL2SQL Compiler.
//!
//! Eliminates "dashboard says X, AI says Y" hallucinations by letting enterprises declare
//! governed **Entities**, **Join Paths**, **Business Metrics** (with mandatory filters such as
//! `orders.status = 'paid'`), and **Allowed Dimensions** in a lightweight JSON catalog
//! (`--semantic-layer ./metrics.json`).
//!
//! Agents invoke `query_metric(metric, dimensions, filters)` instead of guessing raw joins;
//! [`compile_metric_query`] compiles deterministic, SQL-injection-proof SQL that still flows
//! through the full `cloud-sql-guard` AI Firewall, tenant scope, PII redactor, and audit sink.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{GuardError, Result};

/// Join path from a [`SemanticEntity`] to another related entity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SemanticJoin {
    /// Name of the target [`SemanticEntity`].
    pub target_entity: String,
    /// SQL join type (`LEFT`, `INNER`; defaults to `LEFT`).
    #[serde(default = "default_join_type")]
    pub join_type: String,
    /// Governed SQL `ON` predicate (e.g., `orders.user_id = users.id`).
    pub on_clause: String,
}

fn default_join_type() -> String {
    "LEFT".to_string()
}

/// Logical business entity mapped to a physical database table.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SemanticEntity {
    /// Logical entity name (e.g., `"orders"`, `"users"`).
    pub name: String,
    /// Physical SQL table name (e.g., `"orders"` or `"public.orders"`).
    pub table: String,
    /// Primary key column name.
    pub primary_key: String,
    /// Human/LLM description of what one row represents.
    #[serde(default)]
    pub description: String,
    /// Governed join paths to related entities.
    #[serde(default)]
    pub joins: Vec<SemanticJoin>,
}

/// Governed analytical dimension (grouping / filtering attribute).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SemanticDimension {
    /// Dimension name (e.g., `"plan_tier"`, `"order_status"`, `"tenant_id"`).
    pub name: String,
    /// Owning [`SemanticEntity`] name.
    pub entity: String,
    /// Governed SQL column or expression (e.g., `users.tier` or `orders.status`).
    pub sql_expr: String,
    /// Logical data type (`string`, `number`, `date`, `boolean`).
    #[serde(default = "default_dim_type")]
    pub data_type: String,
    /// Description shown to LLMs in `cloudsql://semantic/catalog`.
    #[serde(default)]
    pub description: String,
}

fn default_dim_type() -> String {
    "string".to_string()
}

/// Governed business metric (e.g., `net_revenue`, `paid_order_count`, `mrr`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SemanticMetric {
    /// Unique metric name (e.g., `"net_revenue_cents"`).
    pub name: String,
    /// Base [`SemanticEntity`] name.
    pub entity: String,
    /// Governed aggregate SQL expression (e.g., `SUM(orders.amount_cents)`).
    pub sql_expr: String,
    /// Human/LLM business definition.
    #[serde(default)]
    pub description: String,
    /// Mandatory SQL `WHERE` predicates automatically injected on every query for this metric
    /// (e.g., `["orders.status = 'paid'"]`).
    #[serde(default)]
    pub required_filters: Vec<String>,
    /// Allowed dimension names for grouping/filtering this metric (empty allows all dimensions on
    /// the base entity and its directly joined entities).
    #[serde(default)]
    pub allowed_dimensions: Vec<String>,
}

/// Declarative business semantic catalog loaded by `cloud-sql-mcp --semantic-layer`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SemanticLayer {
    /// Logical entities and governed joins.
    #[serde(default)]
    pub entities: Vec<SemanticEntity>,
    /// Governed dimensions.
    #[serde(default)]
    pub dimensions: Vec<SemanticDimension>,
    /// Governed business metrics.
    #[serde(default)]
    pub metrics: Vec<SemanticMetric>,
}

impl SemanticLayer {
    /// Load a [`SemanticLayer`] JSON document from disk.
    pub fn from_file(path: impl AsRef<Path>) -> std::io::Result<Self> {
        let content = std::fs::read_to_string(path)?;
        serde_json::from_str(&content)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }

    /// Parse a [`SemanticLayer`] from a JSON string.
    pub fn from_json_str(json: &str) -> std::result::Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }
}

/// Filter comparison operator for [`MetricFilter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MetricFilterOp {
    /// `=`
    Eq,
    /// `!=`
    Neq,
    /// `>`
    Gt,
    /// `>=`
    Gte,
    /// `<`
    Lt,
    /// `<=`
    Lte,
    /// `IN (...)`
    In,
}

/// Dimension filter predicate inside a [`MetricQueryRequest`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricFilter {
    /// Governed dimension name.
    pub dimension: String,
    /// Comparison operator (`eq`, `neq`, `gt`, `gte`, `lt`, `lte`, `in`).
    #[serde(default = "default_filter_op")]
    pub op: MetricFilterOp,
    /// Filter value (scalar for `eq`/`gt`/etc., or JSON array for `in`).
    pub value: Value,
}

fn default_filter_op() -> MetricFilterOp {
    MetricFilterOp::Eq
}

/// Structured mediated query request submitted by an AI agent (`query_metric` MCP tool).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricQueryRequest {
    /// Governed metric name from [`SemanticLayer::metrics`].
    pub metric: String,
    /// Optional breakdown dimensions (`GROUP BY`).
    #[serde(default)]
    pub dimensions: Vec<String>,
    /// Optional governed dimension filters (`WHERE`).
    #[serde(default)]
    pub filters: Vec<MetricFilter>,
    /// Sort descending by metric value (default: `true`).
    #[serde(default = "default_sort_desc")]
    pub order_by_metric_desc: bool,
    /// Maximum result groups returned (clamped to `1..=200`, default: `50`).
    #[serde(default = "default_metric_limit")]
    pub limit: usize,
}

fn default_sort_desc() -> bool {
    true
}

fn default_metric_limit() -> usize {
    50
}

/// Compiled SQL + metadata returned by [`compile_metric_query`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompiledMetricQuery {
    /// Target metric name.
    pub metric: String,
    /// Deterministic SQL ready for `SafePgExecutor::query_readonly`.
    pub sql: String,
    /// Entities joined into the compiled query.
    pub entities_used: Vec<String>,
    /// Mandatory business filters automatically injected.
    pub injected_required_filters: Vec<String>,
}

/// Deterministically compile a [`MetricQueryRequest`] against a [`SemanticLayer`] into safe,
/// governed SQL (eliminating hallucinated joins and SQL injection).
pub fn compile_metric_query(
    layer: &SemanticLayer,
    req: &MetricQueryRequest,
) -> Result<CompiledMetricQuery> {
    let metric = layer
        .metrics
        .iter()
        .find(|m| m.name == req.metric)
        .ok_or_else(|| GuardError::PolicyViolation {
            rule: "SEMANTIC_UNKNOWN_METRIC".to_string(),
            detail: format!(
                "metric '{}' is not defined in the semantic layer (available: {:?})",
                req.metric,
                layer
                    .metrics
                    .iter()
                    .map(|m| m.name.as_str())
                    .collect::<Vec<_>>()
            ),
        })?;

    let entities_by_name: HashMap<&str, &SemanticEntity> = layer
        .entities
        .iter()
        .map(|e| (e.name.as_str(), e))
        .collect();
    let dims_by_name: HashMap<&str, &SemanticDimension> = layer
        .dimensions
        .iter()
        .map(|d| (d.name.as_str(), d))
        .collect();

    let base_entity = entities_by_name
        .get(metric.entity.as_str())
        .ok_or_else(|| GuardError::PolicyViolation {
            rule: "SEMANTIC_INVALID_ENTITY".to_string(),
            detail: format!(
                "base entity '{}' for metric '{}' is missing from semantic layer",
                metric.entity, metric.name
            ),
        })?;

    let mut needed_entities: BTreeSet<String> = BTreeSet::new();
    let mut select_parts: Vec<String> = Vec::new();
    let mut group_by_parts: Vec<String> = Vec::new();

    for dim_name in &req.dimensions {
        let dim = resolve_allowed_dimension(metric, &dims_by_name, dim_name)?;
        if dim.entity != base_entity.name {
            needed_entities.insert(dim.entity.clone());
        }
        select_parts.push(format!("{} AS {}", dim.sql_expr, sanitize_alias(&dim.name)));
        group_by_parts.push(dim.sql_expr.clone());
    }

    select_parts.push(format!(
        "{} AS {}",
        metric.sql_expr,
        sanitize_alias(&metric.name)
    ));

    let mut where_parts: Vec<String> = metric.required_filters.clone();

    for filter in &req.filters {
        let dim = resolve_allowed_dimension(metric, &dims_by_name, &filter.dimension)?;
        if dim.entity != base_entity.name {
            needed_entities.insert(dim.entity.clone());
        }
        let predicate = render_filter_predicate(&dim.sql_expr, filter.op, &filter.value)?;
        where_parts.push(predicate);
    }

    // Resolve joins cleanly from base_entity.joins
    let mut join_clauses = Vec::new();
    let mut entities_used = vec![base_entity.name.clone()];
    for target in &needed_entities {
        let join = base_entity
            .joins
            .iter()
            .find(|j| j.target_entity == *target)
            .ok_or_else(|| GuardError::PolicyViolation {
                rule: "SEMANTIC_UNREACHABLE_JOIN".to_string(),
                detail: format!(
                    "no governed join path defined from entity '{}' to '{}'",
                    base_entity.name, target
                ),
            })?;
        let target_entity =
            entities_by_name
                .get(target.as_str())
                .ok_or_else(|| GuardError::PolicyViolation {
                    rule: "SEMANTIC_INVALID_ENTITY".to_string(),
                    detail: format!("joined entity '{target}' not found in semantic layer"),
                })?;
        let jt = match join.join_type.to_ascii_uppercase().as_str() {
            "INNER" => "INNER JOIN",
            _ => "LEFT JOIN",
        };
        join_clauses.push(format!(
            "{jt} {} ON {}",
            target_entity.table, join.on_clause
        ));
        entities_used.push(target.clone());
    }

    let mut sql = format!(
        "SELECT {} FROM {}",
        select_parts.join(", "),
        base_entity.table
    );
    for jc in &join_clauses {
        sql.push(' ');
        sql.push_str(jc);
    }
    if !where_parts.is_empty() {
        sql.push_str(" WHERE ");
        sql.push_str(&where_parts.join(" AND "));
    }
    if !group_by_parts.is_empty() {
        sql.push_str(" GROUP BY ");
        sql.push_str(&group_by_parts.join(", "));
    }
    let dir = if req.order_by_metric_desc {
        "DESC"
    } else {
        "ASC"
    };
    sql.push_str(&format!(
        " ORDER BY {} {dir} LIMIT {}",
        sanitize_alias(&metric.name),
        req.limit.clamp(1, 200)
    ));

    Ok(CompiledMetricQuery {
        metric: metric.name.clone(),
        sql,
        entities_used,
        injected_required_filters: metric.required_filters.clone(),
    })
}

fn resolve_allowed_dimension<'a>(
    metric: &SemanticMetric,
    dims: &HashMap<&'a str, &'a SemanticDimension>,
    name: &str,
) -> Result<&'a SemanticDimension> {
    let dim = dims
        .get(name)
        .copied()
        .ok_or_else(|| GuardError::PolicyViolation {
            rule: "SEMANTIC_UNKNOWN_DIMENSION".to_string(),
            detail: format!("dimension '{name}' is not defined in the semantic layer"),
        })?;
    if !metric.allowed_dimensions.is_empty() && !metric.allowed_dimensions.iter().any(|d| d == name)
    {
        return Err(GuardError::PolicyViolation {
            rule: "SEMANTIC_DIMENSION_NOT_ALLOWED".to_string(),
            detail: format!(
                "dimension '{name}' is not permitted for metric '{}' (allowed: {:?})",
                metric.name, metric.allowed_dimensions
            ),
        });
    }
    Ok(dim)
}

fn sanitize_alias(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect()
}

fn render_filter_predicate(expr: &str, op: MetricFilterOp, val: &Value) -> Result<String> {
    if op == MetricFilterOp::In {
        let arr = val.as_array().ok_or_else(|| GuardError::PolicyViolation {
            rule: "SEMANTIC_INVALID_FILTER".to_string(),
            detail: "filter operator 'in' requires a JSON array value".to_string(),
        })?;
        if arr.is_empty() {
            return Err(GuardError::PolicyViolation {
                rule: "SEMANTIC_INVALID_FILTER".to_string(),
                detail: "filter operator 'in' array cannot be empty".to_string(),
            });
        }
        let items: Vec<String> = arr
            .iter()
            .map(format_scalar_literal)
            .collect::<Result<Vec<_>>>()?;
        return Ok(format!("{expr} IN ({})", items.join(", ")));
    }

    let lit = format_scalar_literal(val)?;
    let sym = match op {
        MetricFilterOp::Eq => "=",
        MetricFilterOp::Neq => "!=",
        MetricFilterOp::Gt => ">",
        MetricFilterOp::Gte => ">=",
        MetricFilterOp::Lt => "<",
        MetricFilterOp::Lte => "<=",
        MetricFilterOp::In => unreachable!(),
    };
    Ok(format!("{expr} {sym} {lit}"))
}

fn format_scalar_literal(val: &Value) -> Result<String> {
    match val {
        Value::Null => Ok("NULL".to_string()),
        Value::Bool(b) => Ok(if *b { "TRUE" } else { "FALSE" }.to_string()),
        Value::Number(n) => Ok(n.to_string()),
        Value::String(s) => {
            if s.contains('\0') {
                return Err(GuardError::PolicyViolation {
                    rule: "SEMANTIC_INVALID_FILTER".to_string(),
                    detail: "NUL bytes are forbidden in semantic filter values".to_string(),
                });
            }
            Ok(format!("'{}'", s.replace('\'', "''")))
        }
        _ => Err(GuardError::PolicyViolation {
            rule: "SEMANTIC_INVALID_FILTER".to_string(),
            detail: "nested objects/arrays are not valid scalar filter values".to_string(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn compiles_governed_metric_with_auto_join_required_filters_and_safe_escaping() {
        let layer = SemanticLayer {
            entities: vec![
                SemanticEntity {
                    name: "orders".into(),
                    table: "orders".into(),
                    primary_key: "id".into(),
                    description: "Customer orders".into(),
                    joins: vec![SemanticJoin {
                        target_entity: "users".into(),
                        join_type: "LEFT".into(),
                        on_clause: "orders.user_id = users.id".into(),
                    }],
                },
                SemanticEntity {
                    name: "users".into(),
                    table: "users".into(),
                    primary_key: "id".into(),
                    description: "User accounts".into(),
                    joins: vec![],
                },
            ],
            dimensions: vec![
                SemanticDimension {
                    name: "plan_tier".into(),
                    entity: "users".into(),
                    sql_expr: "users.tier".into(),
                    data_type: "string".into(),
                    description: "Subscription plan tier".into(),
                },
                SemanticDimension {
                    name: "tenant_id".into(),
                    entity: "orders".into(),
                    sql_expr: "orders.tenant_id".into(),
                    data_type: "string".into(),
                    description: "Tenant identifier".into(),
                },
            ],
            metrics: vec![SemanticMetric {
                name: "net_revenue_cents".into(),
                entity: "orders".into(),
                sql_expr: "SUM(orders.amount_cents)".into(),
                description: "Sum of paid order amounts".into(),
                required_filters: vec!["orders.status = 'paid'".into()],
                allowed_dimensions: vec!["plan_tier".into(), "tenant_id".into()],
            }],
        };

        let compiled = compile_metric_query(
            &layer,
            &MetricQueryRequest {
                metric: "net_revenue_cents".into(),
                dimensions: vec!["plan_tier".into()],
                filters: vec![MetricFilter {
                    dimension: "tenant_id".into(),
                    op: MetricFilterOp::Eq,
                    value: json!("acme"),
                }],
                order_by_metric_desc: true,
                limit: 10,
            },
        )
        .unwrap();

        assert_eq!(compiled.entities_used, vec!["orders", "users"]);
        assert_eq!(
            compiled.sql,
            "SELECT users.tier AS plan_tier, SUM(orders.amount_cents) AS net_revenue_cents FROM orders LEFT JOIN users ON orders.user_id = users.id WHERE orders.status = 'paid' AND orders.tenant_id = 'acme' GROUP BY users.tier ORDER BY net_revenue_cents DESC LIMIT 10"
        );

        // Unknown metric rejected
        assert!(compile_metric_query(
            &layer,
            &MetricQueryRequest {
                metric: "bogus".into(),
                dimensions: vec![],
                filters: vec![],
                order_by_metric_desc: true,
                limit: 10,
            }
        )
        .is_err());
    }
}
