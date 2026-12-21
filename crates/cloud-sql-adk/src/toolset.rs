//! Native in-process [`CloudSqlAdkToolset`] & [`CloudSqlAdkToolsetBuilder`].
//!
//! Import directly into Rust ADK (`adk-rust`), Tokio, or Gemini API agents without spawning
//! `cloud-sql-mcp`, `cargo-cloud-sql`, or `cloud-sql-proxy` subprocesses.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use cloud_sql_guard::secrets::{SecretManagerClient, SECRET_MANAGER_SCHEME};
use cloud_sql_guard::{
    AgentContext, ApprovalQueue, AuditSink, FirewallPolicy, GcpCloudLoggingAuditSink, GuardConfig,
    ProposalStatus, SafeMySqlExecutor, SafePgExecutor, SemanticLayer, SessionPolicy,
    SqliteAgentMemoryStore, WriteProposal,
};
use cloud_sql_mcp::{CloudSqlToolbox, McpContent, McpToolDefinition};
use cloudsql_dialer::{AlloyDbDialer, Dialer, IpType, RefreshStrategy, ReplicaRouter};
use serde_json::{json, Value};

use crate::memory::CloudSqlAdkMemoryService;
use crate::traits::{AdkError, AdkTool, AdkToolset, ReadonlyContext, Result, ToolContext};

/// Target database engine for [`CloudSqlAdkToolsetBuilder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AdkEngine {
    /// Cloud SQL for PostgreSQL (default).
    #[default]
    Postgres,
    /// Cloud SQL for MySQL.
    Mysql,
}

/// Native in-process ADK Toolset for Google Cloud SQL.
///
/// Wraps [`CloudSqlToolbox`] with ADK-native dynamic session scoping (`ReadonlyContext`),
/// tenant-enforced memory calls (`ToolContext`), tool prefixing/filtering, Gemini/OpenAI schema
/// export, and programmatic HITL write approval helpers.
#[derive(Clone, Debug)]
pub struct CloudSqlAdkToolset {
    name: String,
    toolbox: CloudSqlToolbox,
    tool_prefix: Option<String>,
    read_only_only: bool,
    allowed_tools: Option<HashSet<String>>,
}

impl CloudSqlAdkToolset {
    /// Start building a [`CloudSqlAdkToolset`] directly in-process (zero CLI or sidecar).
    pub fn builder() -> CloudSqlAdkToolsetBuilder {
        CloudSqlAdkToolsetBuilder::default()
    }

    /// Wrap an already-configured [`CloudSqlToolbox`] as an ADK [`AdkToolset`].
    pub fn from_toolbox(toolbox: CloudSqlToolbox) -> Self {
        Self {
            name: "cloud_sql".to_string(),
            toolbox,
            tool_prefix: None,
            read_only_only: false,
            allowed_tools: None,
        }
    }

    /// Customize the logical toolset name (default: `"cloud_sql"`).
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Namespace every exported tool name with `prefix` (e.g., `"prod_db_"` ->
    /// `"prod_db_query_readonly"`), equivalent to ADK's `PrefixedToolset`.
    pub fn with_tool_prefix(mut self, prefix: impl Into<String>) -> Self {
        let p = prefix.into();
        self.tool_prefix = if p.is_empty() { None } else { Some(p) };
        self
    }

    /// Restrict this toolset strictly to read-only tools (hiding `propose_write`,
    /// `dry_run_migration`, and `remember_fact`).
    pub fn with_read_only_only(mut self, read_only_only: bool) -> Self {
        self.read_only_only = read_only_only;
        self
    }

    /// Restrict this toolset to an explicit allowlist of canonical tool names (equivalent to ADK's
    /// `FilteredToolset`).
    pub fn with_allowed_tools<I, S>(mut self, names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_tools = Some(names.into_iter().map(Into::into).collect());
        self
    }

    /// Borrow the underlying [`CloudSqlToolbox`].
    pub fn toolbox(&self) -> &CloudSqlToolbox {
        &self.toolbox
    }

    /// Access the configured [`CloudSqlAdkMemoryService`], if persistent agent memory was enabled.
    pub fn memory_service(&self) -> Option<CloudSqlAdkMemoryService> {
        self.toolbox
            .memory_store()
            .cloned()
            .map(CloudSqlAdkMemoryService::from_store)
    }

    /// Return the declarative Semantic Layer catalog as JSON (mirrors `cloudsql://semantic/catalog`),
    /// ready to inject into an agent's system instruction.
    pub fn semantic_catalog_json(&self) -> Option<Value> {
        self.toolbox
            .semantic_layer()
            .and_then(|layer| serde_json::to_value(layer).ok())
    }

    /// List staged HITL write proposals directly in-process (no HTTP server required).
    pub fn list_proposals(&self, filter: Option<ProposalStatus>) -> Result<Vec<WriteProposal>> {
        let Some(queue) = self.toolbox.approval_queue() else {
            return Err(AdkError::Configuration(
                "HITL approval queue is not enabled on this toolset".to_string(),
            ));
        };
        Ok(queue.list(filter))
    }

    /// Human sign-off on a staged proposal directly in-process (verifying optional SHA-256 hash).
    pub fn approve_proposal(
        &self,
        id: &str,
        approver: impl Into<String>,
        expected_sha256: Option<&str>,
    ) -> Result<WriteProposal> {
        let Some(queue) = self.toolbox.approval_queue() else {
            return Err(AdkError::Configuration(
                "HITL approval queue is not enabled on this toolset".to_string(),
            ));
        };
        Ok(queue.approve(id, approver, expected_sha256)?)
    }

    /// Human rejection of a staged proposal directly in-process.
    pub fn reject_proposal(
        &self,
        id: &str,
        reviewer: impl Into<String>,
        reason: impl Into<String>,
    ) -> Result<WriteProposal> {
        let Some(queue) = self.toolbox.approval_queue() else {
            return Err(AdkError::Configuration(
                "HITL approval queue is not enabled on this toolset".to_string(),
            ));
        };
        Ok(queue.reject(id, reviewer, reason)?)
    }

    /// Execute a human-approved write proposal once after verifying its SHA-256 digest in-process.
    pub async fn execute_approved_proposal(
        &self,
        id: &str,
        expected_sha256: &str,
    ) -> Result<(WriteProposal, Option<u64>)> {
        Ok(self
            .toolbox
            .execute_approved_proposal(id, expected_sha256)
            .await?)
    }

    /// Export active tools for `ctx` as Google Gemini API `functionDeclarations` JSON.
    pub async fn gemini_function_declarations(
        &self,
        ctx: Arc<dyn ReadonlyContext>,
    ) -> Result<Vec<Value>> {
        let tools = self.tools(ctx).await?;
        Ok(tools
            .into_iter()
            .map(|t| {
                json!({
                    "name": t.name(),
                    "description": t.description(),
                    "parameters": t.parameters_schema().unwrap_or_else(|| json!({ "type": "object", "properties": {} })),
                })
            })
            .collect())
    }

    /// Export active tools for `ctx` as OpenAI / LiteLLM `tools` JSON (`{"type":"function",...}`).
    pub async fn openai_tool_definitions(
        &self,
        ctx: Arc<dyn ReadonlyContext>,
    ) -> Result<Vec<Value>> {
        let tools = self.tools(ctx).await?;
        Ok(tools
            .into_iter()
            .map(|t| {
                json!({
                    "type": "function",
                    "function": {
                        "name": t.name(),
                        "description": t.description(),
                        "parameters": t.parameters_schema().unwrap_or_else(|| json!({ "type": "object", "properties": {} })),
                    }
                })
            })
            .collect())
    }

    /// Convenience helper for custom agent loops: find and execute a tool by its exposed name
    /// (with prefix if configured) using `ctx`.
    pub async fn call_by_name(
        &self,
        ctx: Arc<dyn ToolContext>,
        tool_name: &str,
        args: Value,
    ) -> Result<Value> {
        let readonly: Arc<dyn ReadonlyContext> = Arc::new(ContextBridge(Arc::clone(&ctx)));
        let tools = self.tools(readonly).await?;
        let Some(tool) = tools.into_iter().find(|t| t.name() == tool_name) else {
            return Err(AdkError::ToolNotFound(tool_name.to_string()));
        };
        tool.execute(ctx, args).await
    }

    fn is_tool_allowed_for_context(
        &self,
        canonical_name: &str,
        state: &std::collections::HashMap<String, Value>,
    ) -> bool {
        if self.read_only_only && !is_canonical_read_only(canonical_name) {
            return false;
        }
        if let Some(allow) = &self.allowed_tools {
            if !allow.contains(canonical_name) {
                return false;
            }
        }
        // Dynamic ADK session state gating: allow_write_proposals=false hides propose_write
        if canonical_name == "propose_write"
            && state.get("allow_write_proposals").and_then(Value::as_bool) == Some(false)
        {
            return false;
        }
        // Dynamic ADK session state allowlist: state["allowed_tools"] = [...]
        if let Some(arr) = state.get("allowed_tools").and_then(Value::as_array) {
            let allowed_in_session = arr
                .iter()
                .filter_map(Value::as_str)
                .any(|n| n == canonical_name);
            if !allowed_in_session {
                return false;
            }
        }
        true
    }
}

#[async_trait]
impl AdkToolset for CloudSqlAdkToolset {
    fn name(&self) -> &str {
        &self.name
    }

    async fn tools(&self, ctx: Arc<dyn ReadonlyContext>) -> Result<Vec<Arc<dyn AdkTool>>> {
        let state = ctx.state();
        let defs = self.toolbox.tool_definitions();
        let mut out: Vec<Arc<dyn AdkTool>> = Vec::with_capacity(defs.len());

        for def in defs {
            if !self.is_tool_allowed_for_context(&def.name, &state) {
                continue;
            }
            let exposed_name = match &self.tool_prefix {
                Some(prefix) => format!("{prefix}{}", def.name),
                None => def.name.clone(),
            };
            out.push(Arc::new(BoundCloudSqlAdkTool {
                exposed_name,
                canonical_name: def.name.clone(),
                def,
                toolbox: self.toolbox.clone(),
            }));
        }

        Ok(out)
    }
}

/// Helper bridging `Arc<dyn ToolContext>` to `ReadonlyContext` without unstable trait upcasting
/// (maintaining Rust MSRV 1.80 compatibility).
struct ContextBridge(Arc<dyn ToolContext>);

impl ReadonlyContext for ContextBridge {
    fn invocation_id(&self) -> &str {
        self.0.invocation_id()
    }
    fn agent_name(&self) -> &str {
        self.0.agent_name()
    }
    fn user_id(&self) -> &str {
        self.0.user_id()
    }
    fn session_id(&self) -> &str {
        self.0.session_id()
    }
    fn tenant_id(&self) -> Option<&str> {
        self.0.tenant_id()
    }
    fn state(&self) -> std::collections::HashMap<String, Value> {
        self.0.state()
    }
}

struct BoundCloudSqlAdkTool {
    exposed_name: String,
    canonical_name: String,
    def: McpToolDefinition,
    toolbox: CloudSqlToolbox,
}

#[async_trait]
impl AdkTool for BoundCloudSqlAdkTool {
    fn name(&self) -> &str {
        &self.exposed_name
    }

    fn description(&self) -> &str {
        &self.def.description
    }

    fn parameters_schema(&self) -> Option<Value> {
        Some(self.def.input_schema.clone())
    }

    fn is_read_only(&self) -> bool {
        is_canonical_read_only(&self.canonical_name)
    }

    fn is_concurrency_safe(&self) -> bool {
        self.canonical_name != "propose_write"
    }

    fn requires_confirmation(&self) -> bool {
        matches!(
            self.canonical_name.as_str(),
            "propose_write" | "dry_run_migration"
        )
    }

    async fn execute(&self, ctx: Arc<dyn ToolContext>, mut args: Value) -> Result<Value> {
        // Enforce ADK session context isolation on memory & write-proposal tools so the LLM
        // cannot spoof another tenant or agent identity.
        if let Some(obj) = args.as_object_mut() {
            match self.canonical_name.as_str() {
                "remember_fact" | "recall_memories" => {
                    if let Some(tenant) = ctx.tenant_id() {
                        obj.insert("tenant_id".to_string(), json!(tenant));
                    }
                    obj.insert("agent_id".to_string(), json!(ctx.agent_name()));
                    if self.canonical_name == "remember_fact" {
                        obj.insert("user_id".to_string(), json!(ctx.user_id()));
                    }
                }
                "propose_write" => {
                    obj.entry("proposed_by".to_string())
                        .or_insert_with(|| json!(ctx.agent_name()));
                }
                _ => {}
            }
        }

        let res = self.toolbox.call_tool(&self.canonical_name, &args).await;
        let text = match res.content.first() {
            Some(McpContent::Text { text }) => text.clone(),
            None => String::new(),
        };
        let parsed: Value = serde_json::from_str(&text).unwrap_or_else(|_| json!({ "text": text }));

        if res.is_error {
            return Err(AdkError::ToolExecution {
                tool: self.exposed_name.clone(),
                detail: text,
            });
        }

        // Record staged proposal coordinates into ADK session state for downstream review hooks.
        if self.canonical_name == "propose_write" {
            if let Some(pid) = parsed.pointer("/proposal/id").and_then(Value::as_str) {
                ctx.set_state("last_proposal_id".to_string(), json!(pid));
            }
            if let Some(sha) = parsed
                .pointer("/proposal/sql_sha256")
                .and_then(Value::as_str)
            {
                ctx.set_state("last_proposal_sha256".to_string(), json!(sha));
            }
        }

        Ok(parsed)
    }
}

fn is_canonical_read_only(name: &str) -> bool {
    !matches!(
        name,
        "propose_write" | "dry_run_migration" | "remember_fact"
    )
}

/// Ergonomic builder for constructing a [`CloudSqlAdkToolset`] directly in-process in Rust code.
#[derive(Default)]
pub struct CloudSqlAdkToolsetBuilder {
    name: Option<String>,
    dialer: Option<Dialer>,
    alloydb_dialer: Option<AlloyDbDialer>,
    instance: Option<String>,
    readonly_pool_size: u32,
    engine: AdkEngine,
    user: Option<String>,
    password: Option<String>,
    database: Option<String>,
    iam_auth: bool,
    ip_type: Option<IpType>,
    impersonate_sa: Option<String>,
    replicas: Vec<String>,
    discover_replicas: bool,
    require_replica: bool,
    guard_config: Option<GuardConfig>,
    firewall_policy: Option<FirewallPolicy>,
    audit_sink: Option<Arc<dyn AuditSink>>,
    gcp_cloud_logging_project: Option<Option<String>>,
    approval_queue: Option<ApprovalQueue>,
    semantic_layer: Option<SemanticLayer>,
    memory_store: Option<SqliteAgentMemoryStore>,
    tool_prefix: Option<String>,
    read_only_only: bool,
    allowed_tools: Option<Vec<String>>,
    agent_name: Option<String>,
    agent_model: Option<String>,
}

impl CloudSqlAdkToolsetBuilder {
    /// Set logical toolset name (default: `"cloud_sql"`).
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// Supply a pre-configured [`Dialer`] (ideal for sharing pools or using offline emulators).
    pub fn dialer(mut self, dialer: Dialer) -> Self {
        self.dialer = Some(dialer);
        self
    }

    /// Route mTLS 1.3 PostgreSQL queries through an [`AlloyDbDialer`] (supports port `5433` and
    /// AlloyDB Managed Connection Pooling port `6432`).
    pub fn alloydb_dialer(mut self, dialer: AlloyDbDialer) -> Self {
        self.alloydb_dialer = Some(dialer);
        self
    }

    /// Enable a lazy `bb8` pool (`min_idle(0)`) of already-locked read-only PostgreSQL sessions
    /// so repeated ADK tool calls reuse warm mTLS connections.
    pub fn readonly_pool_size(mut self, max_size: u32) -> Self {
        self.readonly_pool_size = max_size;
        self
    }

    /// Target Cloud SQL instance connection name (`project:region:instance`) or DNS TXT alias.
    pub fn instance(mut self, instance: impl Into<String>) -> Self {
        self.instance = Some(instance.into());
        self
    }

    /// Target database engine (`AdkEngine::Postgres` or `AdkEngine::Mysql`).
    pub fn engine(mut self, engine: AdkEngine) -> Self {
        self.engine = engine;
        self
    }

    /// Database user or IAM service account email (auto-normalized).
    pub fn user(mut self, user: impl Into<String>) -> Self {
        self.user = Some(user.into());
        self
    }

    /// Optional password or Google Secret Manager URI (`sm://projects/.../secrets/.../versions/latest`).
    pub fn password(mut self, password: impl Into<String>) -> Self {
        self.password = Some(password.into());
        self
    }

    /// Target database name (default: `"postgres"`).
    pub fn database(mut self, db: impl Into<String>) -> Self {
        self.database = Some(db.into());
        self
    }

    /// Enable automatic Cloud SQL IAM database authentication (default: `false` unless set).
    pub fn iam_auth(mut self, enabled: bool) -> Self {
        self.iam_auth = enabled;
        self
    }

    /// Network IP preference (`Public`, `Private`, or `Psc`).
    pub fn ip_type(mut self, ip: IpType) -> Self {
        self.ip_type = Some(ip);
        self
    }

    /// Impersonate a GCP service account without static JSON keys.
    pub fn impersonate_service_account(mut self, sa: impl Into<String>) -> Self {
        self.impersonate_sa = Some(sa.into());
        self
    }

    /// Route agent read-only queries to these read replicas.
    pub fn replicas<I, S>(mut self, replicas: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.replicas = replicas.into_iter().map(Into::into).collect();
        self
    }

    /// Automatically discover attached Cloud SQL read replicas via Admin API.
    pub fn discover_replicas(mut self, enabled: bool) -> Self {
        self.discover_replicas = enabled;
        self
    }

    /// Fail closed if no healthy read replica is available (never touch the write primary).
    pub fn require_replica(mut self, enabled: bool) -> Self {
        self.require_replica = enabled;
        self
    }

    /// Supply a custom [`GuardConfig`].
    pub fn guard_config(mut self, cfg: GuardConfig) -> Self {
        self.guard_config = Some(cfg);
        self
    }

    /// Supply a declarative [`FirewallPolicy`] (merged into [`GuardConfig`]).
    pub fn firewall_policy(mut self, policy: FirewallPolicy) -> Self {
        self.firewall_policy = Some(policy);
        self
    }

    /// Attach a custom [`AuditSink`].
    pub fn audit_sink(mut self, sink: Arc<dyn AuditSink>) -> Self {
        self.audit_sink = Some(sink);
        self
    }

    /// Enable native GCP Cloud Logging structured JSON audit emission on stderr.
    pub fn with_gcp_cloud_logging(mut self, gcp_project: Option<String>) -> Self {
        self.gcp_cloud_logging_project = Some(gcp_project);
        self
    }

    /// Enable the Human-in-the-Loop (HITL) write approval queue (`propose_write`, `list_proposals`).
    pub fn with_approvals_enabled(mut self, enabled: bool) -> Self {
        self.approval_queue = if enabled {
            Some(ApprovalQueue::new())
        } else {
            None
        };
        self
    }

    /// Attach a custom shared [`ApprovalQueue`].
    pub fn with_approval_queue(mut self, queue: ApprovalQueue) -> Self {
        self.approval_queue = Some(queue);
        self
    }

    /// Attach a declarative [`SemanticLayer`] (`query_metric` tool + catalog).
    pub fn with_semantic_layer(mut self, layer: SemanticLayer) -> Self {
        self.semantic_layer = Some(layer);
        self
    }

    /// Attach a persistent [`SqliteAgentMemoryStore`] (`remember_fact`, `recall_memories`).
    pub fn with_memory_store(mut self, store: SqliteAgentMemoryStore) -> Self {
        self.memory_store = Some(store);
        self
    }

    /// Namespace exported tool names with `prefix`.
    pub fn tool_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.tool_prefix = Some(prefix.into());
        self
    }

    /// Expose strictly read-only tools.
    pub fn read_only_only(mut self, enabled: bool) -> Self {
        self.read_only_only = enabled;
        self
    }

    /// Restrict exported tools to an explicit allowlist of canonical tool names.
    pub fn allowed_tools<I, S>(mut self, names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_tools = Some(names.into_iter().map(Into::into).collect());
        self
    }

    /// Set agent name and optional LLM model recorded in W3C `sqlcommenter` tags.
    pub fn agent_identity(mut self, agent_name: impl Into<String>, model: Option<String>) -> Self {
        self.agent_name = Some(agent_name.into());
        self.agent_model = model;
        self
    }

    /// Construct the in-process [`CloudSqlAdkToolset`].
    pub async fn build(self) -> Result<CloudSqlAdkToolset> {
        let ip = self.ip_type.unwrap_or(IpType::Public);
        let dialer = match self.dialer {
            Some(d) => d,
            None => {
                let mut db = Dialer::builder()
                    .with_iam_auth(self.iam_auth)
                    .with_ip_type(ip)
                    .with_refresh_strategy(RefreshStrategy::Lazy)
                    .with_user_agent_suffix("cloud-sql-adk");
                if let Some(sa) = &self.impersonate_sa {
                    db = db.with_impersonate_service_account(sa);
                }
                db.build().await?
            }
        };

        // Resolve optional sm:// Secret Manager password URI automatically.
        let resolved_password = match &self.password {
            Some(raw) if raw.trim().starts_with(SECRET_MANAGER_SCHEME) => {
                let sm = SecretManagerClient::new(dialer.token_provider())?;
                Some(sm.resolve_maybe_secret(raw).await?)
            }
            other => other.clone(),
        };

        let audit_sink: Option<Arc<dyn AuditSink>> =
            match (self.audit_sink, self.gcp_cloud_logging_project) {
                (Some(s), _) => Some(s),
                (None, Some(proj)) => Some(Arc::new(GcpCloudLoggingAuditSink::stderr(proj))),
                (None, None) => None,
            };

        let mut toolbox = match self.instance {
            Some(instance) => {
                let user = self.user.ok_or_else(|| {
                    AdkError::Configuration(
                        "`.user(...)` is required when `.instance(...)` is specified".to_string(),
                    )
                })?;
                let db_name = self.database.unwrap_or_else(|| "postgres".to_string());

                let mut guard_cfg = self.guard_config.unwrap_or_else(|| GuardConfig {
                    session_policy: SessionPolicy::read_only_locked()
                        .with_statement_timeout(Duration::from_secs(15)),
                    ..Default::default()
                });
                if let Some(policy) = self.firewall_policy {
                    guard_cfg.firewall = policy;
                }
                if guard_cfg.agent_context.is_none() {
                    let mut ctx =
                        AgentContext::new(self.agent_name.as_deref().unwrap_or("cloud-sql-adk"));
                    ctx.framework = Some("google-adk-rust".to_string());
                    if let Some(m) = self.agent_model {
                        ctx = ctx.with_model(m);
                    }
                    guard_cfg.agent_context = Some(ctx);
                }

                let replica_router = if !self.replicas.is_empty()
                    || self.discover_replicas
                    || self.require_replica
                {
                    let router = ReplicaRouter::new(dialer.clone(), &instance)
                        .with_replicas(self.replicas)
                        .with_require_replica(self.require_replica);
                    if self.discover_replicas {
                        let _ = router.discover_replicas().await;
                    }
                    Some(router)
                } else {
                    None
                };

                match self.engine {
                    AdkEngine::Postgres => {
                        let mut exec = SafePgExecutor::new(dialer, instance, user, db_name)
                            .with_guard_config(guard_cfg);
                        if let Some(alloy) = self.alloydb_dialer {
                            exec = exec.with_alloydb_dialer(alloy);
                        }
                        if let Some(pw) = resolved_password {
                            exec = exec.with_password(pw);
                        }
                        if let Some(router) = replica_router {
                            exec = exec.with_replica_router(router);
                        }
                        if let Some(sink) = audit_sink {
                            exec = exec.with_audit_sink(sink);
                        }
                        if self.readonly_pool_size > 0 {
                            exec = exec.with_readonly_pool(self.readonly_pool_size);
                        }
                        CloudSqlToolbox::with_executor(exec)
                    }
                    AdkEngine::Mysql => {
                        let mut exec = SafeMySqlExecutor::new(dialer, instance, user, db_name)
                            .with_iam_auth(self.iam_auth)
                            .with_ip_type(ip)
                            .with_guard_config(guard_cfg);
                        if let Some(pw) = resolved_password {
                            exec = exec.with_password(pw);
                        }
                        if let Some(router) = replica_router {
                            exec = exec.with_replica_router(router);
                        }
                        if let Some(sink) = audit_sink {
                            exec = exec.with_audit_sink(sink);
                        }
                        CloudSqlToolbox::with_mysql_executor(exec)
                    }
                }
            }
            None => CloudSqlToolbox::dialer_only(dialer),
        };

        if let Some(q) = self.approval_queue {
            toolbox = toolbox.with_approval_queue(q);
        }
        if let Some(layer) = self.semantic_layer {
            toolbox = toolbox.with_semantic_layer(layer);
        }
        if let Some(store) = self.memory_store {
            toolbox = toolbox.with_memory_store(store);
        }

        let mut ts = CloudSqlAdkToolset::from_toolbox(toolbox);
        if let Some(name) = self.name {
            ts = ts.with_name(name);
        }
        if let Some(prefix) = self.tool_prefix {
            ts = ts.with_tool_prefix(prefix);
        }
        if self.read_only_only {
            ts = ts.with_read_only_only(true);
        }
        if let Some(allow) = self.allowed_tools {
            ts = ts.with_allowed_tools(allow);
        }
        Ok(ts)
    }
}
