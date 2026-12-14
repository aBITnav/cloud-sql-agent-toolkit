//! Native in-process **Google ADK (Agent Development Kit)** Toolset, HITL Approval Guard,
//! Semantic Layer, and Persistent Memory Service for Google Cloud SQL.
//!
//! Import `cloud-sql-adk` directly into your Rust ADK (`adk-rust`), Vertex AI Agent Engine, or
//! Gemini Tokio agent—**no CLI subprocess, no `cloud-sql-mcp` sidecar, and no `cloud-sql-proxy`**
//! required.
//!
//! # Quick Start (Zero-CLI In-Process ADK Toolset)
//!
//! ```no_run
//! use std::sync::Arc;
//! use cloud_sql_adk::{
//!     AdkSessionContext, AdkToolset, CloudSqlAdkToolset, FirewallPolicy,
//! };
//! use serde_json::json;
//!
//! # async fn example() -> cloud_sql_adk::Result<()> {
//! let toolset = CloudSqlAdkToolset::builder()
//!     .instance("my-proj:us-central1:prod-pg")
//!     .user("agent-ro@my-proj.iam.gserviceaccount.com")
//!     .database("orders")
//!     .iam_auth(true)
//!     .require_replica(true)
//!     .firewall_policy(FirewallPolicy::default().with_tenant_scope("tenant_id", "acme"))
//!     .with_approvals_enabled(true)
//!     .build()
//!     .await?;
//!
//! let ctx = Arc::new(
//!     AdkSessionContext::new("billing-agent", "session-42")
//!         .with_tenant("acme")
//!         .with_user("alice"),
//! );
//!
//! // Export Gemini API functionDeclarations or invoke tools directly in-process:
//! let declarations = toolset.gemini_function_declarations(ctx.clone()).await?;
//! let tables = toolset.call_by_name(ctx, "list_tables", json!({})).await?;
//! println!("{} tools ready; tables={tables}", declarations.len());
//! # Ok(())
//! # }
//! ```

pub mod memory;
pub mod toolset;
pub mod traits;

pub use cloud_sql_connector::{
    AlloyDbDialer, BackupSafetyReport, BranchCreateOptions, BranchInfo, BranchPruneReport,
    DiagOptions, DiagnosticsReport, Dialer, IpType, RefreshStrategy, ReplicaRouter,
    SecretManagerClient,
};
pub use cloud_sql_guard::{
    postgres_agent_memory_ddl, AgentContext, AgentMemoryEntry, ApprovalQueue, AuditDecision,
    AuditEvent, AuditSink, FirewallPolicy, GcpCloudLoggingAuditSink, GuardConfig,
    InMemoryAuditSink, MemorySearchHit, ProposalStatus, ReadWriteRouter, SemanticDimension,
    SemanticEntity, SemanticJoin, SemanticLayer, SemanticMetric, SessionPolicy,
    SqliteAgentMemoryStore, WorkflowCheckpoint, WriteProposal,
};
pub use memory::CloudSqlAdkMemoryService;
pub use toolset::{AdkEngine, CloudSqlAdkToolset, CloudSqlAdkToolsetBuilder};
pub use traits::{
    AdkError, AdkSessionContext, AdkTool, AdkToolset, ReadonlyContext, Result, ToolContext,
};
