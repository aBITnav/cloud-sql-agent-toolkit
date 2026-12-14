# `cloud-sql-adk`

Native in-process **Google ADK (Agent Development Kit)** Toolset, HITL Write Approval Guard, Semantic Layer, and Persistent Memory Service for Google Cloud SQL — **import directly in Rust with zero CLI commands, zero MCP subprocesses, and zero `cloud-sql-proxy` sidecars**.

## Why Import `cloud-sql-adk` Directly?

- **Zero CLI / Zero Sidecar:** Embeds `cloud-sql-connector` (mTLS 1.3 + IAM + Secret Manager `sm://`), `cloud-sql-guard` (AI Firewall, engine-locked read-only, HITL SHA-256 approvals, Semantic Layer, PII/injection-scrubbed memory), and `cloud-sql-mcp` tools directly in your Rust binary.
- **ADK Trait Parity (`adk-core`):** Implements `AdkTool`, `AdkToolset`, `ReadonlyContext`, and `ToolContext` with dynamic per-session tool filtering (`read_only_only`, `allowed_tools`, `state["allow_write_proposals"]`), tool prefixing, and automatic `ToolContext` tenant/agent/user isolation on memory calls.
- **Model-Ready Declarations:** Export active tools straight to Gemini API (`gemini_function_declarations`) or OpenAI/LiteLLM (`openai_tool_definitions`), or invoke directly via `toolset.call_by_name(ctx, ...)`.
- **In-Process HITL Approvals & Memory:** Call `approve_proposal`, `reject_proposal`, `execute_approved_proposal`, and `CloudSqlAdkMemoryService` directly from your Rust agent host without exposing an HTTP server.

## Quick Start

```rust
use std::sync::Arc;
use cloud_sql_adk::{
    AdkSessionContext, CloudSqlAdkMemoryService, CloudSqlAdkToolset, FirewallPolicy,
};
use serde_json::json;

#[tokio::main]
async fn main() -> cloud_sql_adk::Result<()> {
    let memory = CloudSqlAdkMemoryService::in_memory().await?;
    let toolset = CloudSqlAdkToolset::builder()
        .instance("my-proj:us-central1:prod-pg")
        .user("agent-ro@my-proj.iam.gserviceaccount.com")
        .database("orders")
        .iam_auth(true)
        .require_replica(true)
        .firewall_policy(FirewallPolicy::default().with_tenant_scope("tenant_id", "acme"))
        .with_approvals_enabled(true)
        .with_memory_store(memory.inner_store().clone())
        .build()
        .await?;

    let ctx = Arc::new(
        AdkSessionContext::new("ops-agent", "thread-99")
            .with_tenant("acme")
            .with_user("alice"),
    );

    let declarations = toolset.gemini_function_declarations(ctx.clone()).await?;
    let res = toolset.call_by_name(ctx, "list_tables", json!({})).await?;
    println!("Ready with {} Gemini tools: {res}", declarations.len());
    Ok(())
}
```
