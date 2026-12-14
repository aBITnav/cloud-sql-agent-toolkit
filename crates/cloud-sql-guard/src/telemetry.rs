//! W3C `sqlcommenter` agent attribution for Google Cloud SQL Query Insights.
//!
//! Appends sorted, URL-encoded key/value comments (`/*agent='...',framework='...',model='...',tool='...'*/`)
//! to SQL statements so DBAs and SREs can filter, monitor, and attribute AI agent queries directly
//! inside Cloud SQL Query Insights separately from production web application traffic.

use serde::{Deserialize, Serialize};

/// Identity metadata describing the AI agent, model, tool, and distributed trace executing a query.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentContext {
    /// Logical agent name (e.g., `incident-triage`, `claude-code`, `antigravity`).
    pub agent: String,
    /// Framework or integration (default: `cloud-sql-rust-connector`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub framework: Option<String>,
    /// LLM model identifier (e.g., `gemini-2.5-pro`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Specific MCP tool or Rust tool name (e.g., `query_readonly`, `describe_table`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    /// Optional W3C `traceparent` header for OpenTelemetry correlation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub traceparent: Option<String>,
    /// Optional agent session or conversation ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
}

impl AgentContext {
    /// Create a minimal agent context for `agent`.
    pub fn new(agent: impl Into<String>) -> Self {
        Self {
            agent: agent.into(),
            framework: Some("cloud-sql-rust-connector".to_string()),
            ..Default::default()
        }
    }

    /// Attach the tool name.
    pub fn with_tool(mut self, tool: impl Into<String>) -> Self {
        self.tool = Some(tool.into());
        self
    }

    /// Attach the model name.
    pub fn with_model(mut self, model: impl Into<String>) -> Self {
        self.model = Some(model.into());
        self
    }

    /// Attach an OpenTelemetry `traceparent`.
    pub fn with_traceparent(mut self, traceparent: impl Into<String>) -> Self {
        self.traceparent = Some(traceparent.into());
        self
    }
}

/// Append a W3C-compliant `sqlcommenter` comment block to `sql`, safely URL-encoding all values
/// and neutralizing `/*` / `*/` sequences to prevent comment breakouts.
pub fn append_sqlcommenter(sql: &str, ctx: &AgentContext) -> String {
    let mut pairs: Vec<(&str, &str)> = Vec::new();
    if !ctx.agent.trim().is_empty() {
        pairs.push(("agent", ctx.agent.trim()));
    }
    if let Some(fw) = ctx.framework.as_deref().filter(|s| !s.trim().is_empty()) {
        pairs.push(("framework", fw.trim()));
    }
    if let Some(model) = ctx.model.as_deref().filter(|s| !s.trim().is_empty()) {
        pairs.push(("model", model.trim()));
    }
    if let Some(session) = ctx.session_id.as_deref().filter(|s| !s.trim().is_empty()) {
        pairs.push(("session_id", session.trim()));
    }
    if let Some(tool) = ctx.tool.as_deref().filter(|s| !s.trim().is_empty()) {
        pairs.push(("tool", tool.trim()));
    }
    if let Some(tp) = ctx.traceparent.as_deref().filter(|s| !s.trim().is_empty()) {
        pairs.push(("traceparent", tp.trim()));
    }

    if pairs.is_empty() {
        return sql.to_string();
    }

    // W3C sqlcommenter requires lexicographically sorted keys.
    pairs.sort_by_key(|(k, _)| *k);

    let encoded: Vec<String> = pairs
        .into_iter()
        .map(|(k, v)| format!("{k}='{}'", url_encode_sqlcommenter(v)))
        .collect();

    let trimmed = sql.trim_end();
    if let Some(without_semi) = trimmed.strip_suffix(';') {
        format!("{without_semi} /*{}*/;", encoded.join(","))
    } else {
        format!("{trimmed} /*{}*/", encoded.join(","))
    }
}

/// RFC 3986 percent-encoding (plus escaping single quotes) so values can never break out of
/// `/*key='value'*/`.
fn url_encode_sqlcommenter(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => {
                out.push_str(&format!("%{byte:02X}"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_sorted_safe_w3c_sqlcommenter_tags() {
        let ctx = AgentContext::new("code-reviewer")
            .with_model("gemini-2.5-pro")
            .with_tool("query_readonly")
            .with_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");

        let tagged = append_sqlcommenter("SELECT count(*) FROM orders;", &ctx);
        assert_eq!(
            tagged,
            "SELECT count(*) FROM orders /*agent='code-reviewer',framework='cloud-sql-rust-connector',model='gemini-2.5-pro',tool='query_readonly',traceparent='00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01'*/;"
        );
    }

    #[test]
    fn neutralizes_comment_breakout_injection() {
        let ctx = AgentContext::new("evil*/; DROP TABLE users; /*");
        let tagged = append_sqlcommenter("SELECT 1", &ctx);
        assert!(!tagged.contains("DROP TABLE"));
        assert!(tagged.starts_with("SELECT 1 /*agent='evil%2A%2F"));
    }
}
