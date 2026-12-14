//! Native in-process ADK Memory Service & Workflow Checkpointer backed by
//! [`cloud_sql_guard::SqliteAgentMemoryStore`] (with 1-line PostgreSQL + `pgvector` production DDL
//! parity via [`cloud_sql_guard::postgres_agent_memory_ddl`]).

use std::path::Path;

use cloud_sql_guard::{
    postgres_agent_memory_ddl, AgentMemoryEntry, MemorySearchHit, PutMemoryInput,
    SqliteAgentMemoryStore, WorkflowCheckpoint,
};
use serde_json::Value;

use crate::traits::{ReadonlyContext, Result};

/// Importable ADK Memory Service & Workflow Checkpointer (`BaseMemoryService` + checkpointer
/// equivalent in pure Rust).
///
/// Automatically scrubs PII and neutralizes prompt-injection payloads BEFORE persisting any
/// memory, and strictly scopes all reads/writes to `(tenant_id, agent_id, user_id)` derived from
/// [`ReadonlyContext`].
#[derive(Clone, Debug)]
pub struct CloudSqlAdkMemoryService {
    store: SqliteAgentMemoryStore,
}

impl CloudSqlAdkMemoryService {
    /// Create an in-memory SQLite ADK memory service (ideal for tests and ephemeral agents).
    pub async fn in_memory() -> Result<Self> {
        Ok(Self {
            store: SqliteAgentMemoryStore::in_memory().await?,
        })
    }

    /// Open (or initialize) a file-backed SQLite ADK memory service at `path`.
    pub async fn open_file(path: impl AsRef<Path>) -> Result<Self> {
        Ok(Self {
            store: SqliteAgentMemoryStore::open_file(path).await?,
        })
    }

    /// Wrap an existing [`SqliteAgentMemoryStore`].
    pub fn from_store(store: SqliteAgentMemoryStore) -> Self {
        Self { store }
    }

    /// Borrow the underlying [`SqliteAgentMemoryStore`].
    pub fn inner_store(&self) -> &SqliteAgentMemoryStore {
        &self.store
    }

    /// Emit production Cloud SQL / AlloyDB PostgreSQL + `pgvector` DDL matching this memory service.
    pub fn production_postgres_ddl(embedding_dim: usize) -> String {
        postgres_agent_memory_ddl(embedding_dim)
    }

    /// Store a session memory automatically scoped to `ctx` (`tenant_id`, `agent_name`, `user_id`),
    /// running PII redaction and prompt-injection neutralization before persistence.
    pub async fn add_session_memory(
        &self,
        ctx: &dyn ReadonlyContext,
        namespace: impl Into<String>,
        content: impl Into<String>,
        tags: Vec<String>,
        embedding: Option<Vec<f32>>,
    ) -> Result<AgentMemoryEntry> {
        let entry = self
            .store
            .put_memory(PutMemoryInput {
                tenant_id: ctx.tenant_id().unwrap_or("default").to_string(),
                agent_id: ctx.agent_name().to_string(),
                user_id: ctx.user_id().to_string(),
                namespace: namespace.into(),
                content: content.into(),
                tags,
                embedding,
            })
            .await?;
        Ok(entry)
    }

    /// Hybrid Reciprocal Rank Fusion (keyword + optional cosine vector) search strictly scoped to
    /// `ctx`'s `(tenant_id, agent_name)`.
    pub async fn search_memory(
        &self,
        ctx: &dyn ReadonlyContext,
        query: &str,
        query_embedding: Option<&[f32]>,
        limit: usize,
        scope_to_user: bool,
    ) -> Result<Vec<MemorySearchHit>> {
        let tenant = ctx.tenant_id().unwrap_or("default");
        let user = if scope_to_user {
            Some(ctx.user_id())
        } else {
            None
        };
        let hits = self
            .store
            .search_memories(
                tenant,
                ctx.agent_name(),
                user,
                query,
                query_embedding,
                limit,
            )
            .await?;
        Ok(hits)
    }

    /// Idempotently checkpoint the active workflow step for `ctx.session_id()`.
    pub async fn save_checkpoint(
        &self,
        ctx: &dyn ReadonlyContext,
        node_name: &str,
        idempotency_key: &str,
        state: Value,
        token_usage: i64,
    ) -> Result<WorkflowCheckpoint> {
        let cp = self
            .store
            .save_checkpoint(
                ctx.session_id(),
                node_name,
                idempotency_key,
                state,
                token_usage,
            )
            .await?;
        Ok(cp)
    }

    /// Load the latest workflow checkpoint for `ctx.session_id()`.
    pub async fn load_latest_checkpoint(
        &self,
        ctx: &dyn ReadonlyContext,
    ) -> Result<Option<WorkflowCheckpoint>> {
        Ok(self.store.load_latest_checkpoint(ctx.session_id()).await?)
    }

    /// Time-travel rewind: load a specific historical `step_index` checkpoint for `ctx.session_id()`.
    pub async fn resume_from_step(
        &self,
        ctx: &dyn ReadonlyContext,
        step_index: i64,
    ) -> Result<Option<WorkflowCheckpoint>> {
        Ok(self
            .store
            .resume_from_step(ctx.session_id(), step_index)
            .await?)
    }
}
