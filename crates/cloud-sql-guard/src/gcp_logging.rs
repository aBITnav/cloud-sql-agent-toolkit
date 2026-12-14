//! Native Google Cloud Logging structured JSON formatter (`--log-format gcp-json`).
//!
//! Emits Cloud Logging native fields (`severity`, `message`, `logging.googleapis.com/trace`,
//! `logging.googleapis.com/labels`, and `cloud_sql_audit`) so `cloud-sql-mcp` firewall denials,
//! prompt-injection neutralizations, and approved write executions auto-correlate in Google Cloud
//! Logging, Cloud Trace, and Cloud Monitoring alerts.

use std::io::Write;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

use crate::firewall::{AuditDecision, AuditEvent, AuditSink};

/// Convert an [`AuditEvent`] into a Google Cloud Logging structured JSON entry.
pub fn format_gcp_cloud_logging_entry(
    event: &AuditEvent,
    gcp_project: Option<&str>,
    trace_id: Option<&str>,
) -> Value {
    let severity = match event.decision {
        AuditDecision::Allow if event.prompt_injection_hits > 0 => "WARNING",
        AuditDecision::Allow => "INFO",
        AuditDecision::Deny => "WARNING",
    };

    let message = match event.decision {
        AuditDecision::Allow => format!(
            "cloud-sql-guard ALLOW {} on {} by agent '{}' ({} rows, {}ms)",
            event.action, event.instance, event.agent, event.rows_returned, event.duration_ms
        ),
        AuditDecision::Deny => format!(
            "cloud-sql-guard DENY {} on {} by agent '{}': {}",
            event.action,
            event.instance,
            event.agent,
            event.reason.as_deref().unwrap_or("policy violation")
        ),
    };

    let mut obj = json!({
        "severity": severity,
        "timestamp": event.timestamp.to_rfc3339(),
        "message": message,
        "logging.googleapis.com/labels": {
            "agent": event.agent,
            "instance": event.instance,
            "action": event.action,
            "decision": match event.decision {
                AuditDecision::Allow => "allow",
                AuditDecision::Deny => "deny",
            },
        },
        "cloud_sql_audit": event,
    });

    if let (Some(proj), Some(tid)) = (gcp_project, trace_id) {
        obj["logging.googleapis.com/trace"] =
            Value::String(format!("projects/{proj}/traces/{tid}"));
    }

    obj
}

/// [`AuditSink`] writing Google Cloud Logging structured JSON lines to stderr (Cloud Run's
/// default structured log stream) or a custom writer.
pub struct GcpCloudLoggingAuditSink {
    gcp_project: Option<String>,
    writer: Arc<Mutex<Box<dyn Write + Send>>>,
}

impl std::fmt::Debug for GcpCloudLoggingAuditSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GcpCloudLoggingAuditSink")
            .field("gcp_project", &self.gcp_project)
            .finish()
    }
}

impl GcpCloudLoggingAuditSink {
    /// Emit structured GCP Cloud Logging JSON lines to `stderr`.
    pub fn stderr(gcp_project: Option<String>) -> Self {
        Self {
            gcp_project,
            writer: Arc::new(Mutex::new(Box::new(std::io::stderr()))),
        }
    }

    /// Emit structured GCP Cloud Logging JSON lines to any [`Write`] sink (ideal for tests).
    pub fn with_writer<W: Write + Send + 'static>(gcp_project: Option<String>, writer: W) -> Self {
        Self {
            gcp_project,
            writer: Arc::new(Mutex::new(Box::new(writer))),
        }
    }
}

impl AuditSink for GcpCloudLoggingAuditSink {
    fn record(&self, event: AuditEvent) {
        let entry = format_gcp_cloud_logging_entry(&event, self.gcp_project.as_deref(), None);
        if let Ok(line) = serde_json::to_string(&entry) {
            if let Ok(mut w) = self.writer.lock() {
                let _ = writeln!(w, "{line}");
                let _ = w.flush();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    #[test]
    fn formats_native_gcp_cloud_logging_json_with_trace_and_severity() {
        let ev = AuditEvent {
            timestamp: Utc::now(),
            agent: "billing-bot".into(),
            model: Some("gemini-2.5-pro".into()),
            instance: "my-proj:us-central1:prod-pg".into(),
            action: "query_readonly".into(),
            decision: AuditDecision::Deny,
            tables: vec!["billing_secrets".into()],
            rows_returned: 0,
            redacted_columns: vec![],
            prompt_injection_hits: 0,
            duration_ms: 4,
            reason: Some("TABLE_DENIED".into()),
        };

        let val = format_gcp_cloud_logging_entry(&ev, Some("my-proj"), Some("abc123def456"));
        assert_eq!(val["severity"], "WARNING");
        assert_eq!(
            val["logging.googleapis.com/trace"],
            "projects/my-proj/traces/abc123def456"
        );
        assert_eq!(val["logging.googleapis.com/labels"]["decision"], "deny");
        assert_eq!(val["cloud_sql_audit"]["agent"], "billing-bot");
    }
}
