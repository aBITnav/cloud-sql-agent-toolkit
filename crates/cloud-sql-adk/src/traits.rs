//! Idiomatic ADK-compatible traits (`ReadonlyContext`, `ToolContext`, `AdkTool`, `AdkToolset`)
//! mirroring `adk-core` so Rust agents can import and invoke Cloud SQL tools directly in-process
//! with zero CLI subprocesses or MCP network hops.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use serde_json::Value;
use thiserror::Error;

/// Errors returned by [`AdkTool`], [`AdkToolset`], and [`crate::CloudSqlAdkToolsetBuilder`].
#[derive(Debug, Error)]
pub enum AdkError {
    /// Underlying Cloud SQL connector or Secret Manager failure.
    #[error("cloud sql connector error: {0}")]
    Connector(#[from] cloud_sql_connector::Error),

    /// Guardrail, firewall, semantic layer, approval, or memory error.
    #[error("cloud sql guard error: {0}")]
    Guard(#[from] cloud_sql_guard::GuardError),

    /// Invalid configuration or missing required builder field.
    #[error("invalid ADK toolset configuration: {0}")]
    Configuration(String),

    /// Requested tool does not exist or is filtered out for the current session context.
    #[error("tool '{0}' is not available in this session context")]
    ToolNotFound(String),

    /// Tool execution returned a structured error payload.
    #[error("tool '{tool}' failed: {detail}")]
    ToolExecution {
        /// Tool name.
        tool: String,
        /// Structured error detail (JSON or text).
        detail: String,
    },
}

/// Convenience result alias for `cloud-sql-adk`.
pub type Result<T> = std::result::Result<T, AdkError>;

/// Read-only view of an ADK invocation context (mirrors `adk_core::ReadonlyContext` / Python ADK
/// `ReadonlyContext`). Passed to [`AdkToolset::tools`] for dynamic per-session tool filtering.
pub trait ReadonlyContext: Send + Sync {
    /// Unique invocation identifier (e.g., trace / turn ID).
    fn invocation_id(&self) -> &str;
    /// Active ADK agent name.
    fn agent_name(&self) -> &str;
    /// End-user identifier (or `"anonymous"`).
    fn user_id(&self) -> &str;
    /// Conversation / workflow session identifier.
    fn session_id(&self) -> &str;
    /// Optional tenant isolation identifier enforced across memory & query scopes.
    fn tenant_id(&self) -> Option<&str> {
        None
    }
    /// Snapshot of session state key-value attributes.
    fn state(&self) -> HashMap<String, Value>;
}

/// Mutable tool execution context (mirrors `adk_core::ToolContext` / Python ADK `ToolContext`).
pub trait ToolContext: ReadonlyContext {
    /// Function call ID assigned by the model for this tool invocation.
    fn function_call_id(&self) -> &str;
    /// Persist a key-value entry into session state (e.g., last staged `proposal_id`).
    fn set_state(&self, key: String, value: Value);
}

/// Concrete, thread-safe ADK session/tool context usable in Tokio agents, Vertex AI Agent Engine
/// workers, custom Gemini loops, and unit tests.
#[derive(Debug, Clone)]
pub struct AdkSessionContext {
    invocation_id: String,
    agent_name: String,
    user_id: String,
    session_id: String,
    tenant_id: Option<String>,
    function_call_id: String,
    state: Arc<RwLock<HashMap<String, Value>>>,
}

impl Default for AdkSessionContext {
    fn default() -> Self {
        Self::new("cloudsql-agent", "session-default")
    }
}

impl AdkSessionContext {
    /// Create a new ADK session context for `agent_name` and `session_id`.
    pub fn new(agent_name: impl Into<String>, session_id: impl Into<String>) -> Self {
        Self {
            invocation_id: "inv-1".to_string(),
            agent_name: agent_name.into(),
            user_id: "global".to_string(),
            session_id: session_id.into(),
            tenant_id: None,
            function_call_id: "call-1".to_string(),
            state: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Attach a tenant isolation identifier (automatically enforced on memory recall/storage).
    pub fn with_tenant(mut self, tenant_id: impl Into<String>) -> Self {
        self.tenant_id = Some(tenant_id.into());
        self
    }

    /// Attach an end-user identifier.
    pub fn with_user(mut self, user_id: impl Into<String>) -> Self {
        self.user_id = user_id.into();
        self
    }

    /// Attach an invocation / trace ID.
    pub fn with_invocation_id(mut self, invocation_id: impl Into<String>) -> Self {
        self.invocation_id = invocation_id.into();
        self
    }

    /// Attach a function call ID.
    pub fn with_function_call_id(mut self, call_id: impl Into<String>) -> Self {
        self.function_call_id = call_id.into();
        self
    }

    /// Pre-populate a session state attribute (e.g., `"allow_write_proposals": true`).
    pub fn with_state(self, key: impl Into<String>, value: Value) -> Self {
        if let Ok(mut guard) = self.state.write() {
            guard.insert(key.into(), value);
        }
        self
    }

    /// Read a single state key from this session context.
    pub fn get_state(&self, key: &str) -> Option<Value> {
        self.state.read().ok().and_then(|m| m.get(key).cloned())
    }
}

impl ReadonlyContext for AdkSessionContext {
    fn invocation_id(&self) -> &str {
        &self.invocation_id
    }

    fn agent_name(&self) -> &str {
        &self.agent_name
    }

    fn user_id(&self) -> &str {
        &self.user_id
    }

    fn session_id(&self) -> &str {
        &self.session_id
    }

    fn tenant_id(&self) -> Option<&str> {
        self.tenant_id.as_deref()
    }

    fn state(&self) -> HashMap<String, Value> {
        self.state.read().map(|m| m.clone()).unwrap_or_default()
    }
}

impl ToolContext for AdkSessionContext {
    fn function_call_id(&self) -> &str {
        &self.function_call_id
    }

    fn set_state(&self, key: String, value: Value) {
        if let Ok(mut guard) = self.state.write() {
            guard.insert(key, value);
        }
    }
}

/// Executable ADK tool trait mirroring `adk_core::Tool`.
#[async_trait]
pub trait AdkTool: Send + Sync {
    /// Tool name exposed to the model (may include toolset prefix).
    fn name(&self) -> &str;

    /// Natural-language description guiding LLM tool selection.
    fn description(&self) -> &str;

    /// JSON Schema (`type: "object"`) describing accepted arguments.
    fn parameters_schema(&self) -> Option<Value>;

    /// Returns `true` if this tool only reads data or metadata (safe for parallel model calls).
    fn is_read_only(&self) -> bool {
        true
    }

    /// Returns `true` if concurrent invocations of this tool are safe.
    fn is_concurrency_safe(&self) -> bool {
        true
    }

    /// Returns `true` if the tool represents a long-running / asynchronous workflow step.
    fn is_long_running(&self) -> bool {
        false
    }

    /// Returns `true` if ADK runtimes should request human confirmation before invoking this tool.
    fn requires_confirmation(&self) -> bool {
        false
    }

    /// Execute the tool asynchronously in-process with the given [`ToolContext`] and JSON args.
    async fn execute(&self, ctx: Arc<dyn ToolContext>, args: Value) -> Result<Value>;
}

/// Dynamic ADK toolset trait mirroring `adk_core::Toolset`.
#[async_trait]
pub trait AdkToolset: Send + Sync {
    /// Logical toolset name (e.g., `"cloud_sql"`).
    fn name(&self) -> &str;

    /// Dynamically resolve the tools available for `ctx` (applying session permissions,
    /// read-only filters, and prefixes).
    async fn tools(&self, ctx: Arc<dyn ReadonlyContext>) -> Result<Vec<Arc<dyn AdkTool>>>;
}
