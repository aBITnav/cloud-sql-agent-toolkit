"""ADK BaseMemoryService-compatible client backed by cloud-sql-mcp remember_fact / recall_memories."""

from __future__ import annotations

from typing import Any

from .client import CloudSqlMcpClient, TokenSource


class CloudSqlMemoryService:
    """Async ADK-compatible Memory Service backed by PII/injection-scrubbed Cloud SQL memory."""

    def __init__(
        self,
        endpoint: str,
        auth_token: TokenSource = None,
        timeout_secs: float = 30.0,
    ) -> None:
        self._client = CloudSqlMcpClient(
            endpoint=endpoint, auth_token=auth_token, timeout_secs=timeout_secs
        )

    async def add_session_memory(
        self,
        *,
        tenant_id: str,
        agent_id: str,
        user_id: str,
        content: str,
        namespace: str = "session",
        tags: list[str] | None = None,
        embedding: list[float] | None = None,
    ) -> dict[str, Any]:
        """Store a session fact with automatic PII redaction and prompt-injection quarantine."""
        args: dict[str, Any] = {
            "tenant_id": tenant_id,
            "agent_id": agent_id,
            "user_id": user_id,
            "namespace": namespace,
            "content": content,
            "tags": tags or [],
        }
        if embedding is not None:
            args["embedding"] = embedding
        return await self._client.call_tool("remember_fact", args)

    async def search_memory(
        self,
        *,
        tenant_id: str,
        agent_id: str,
        query: str,
        user_id: str | None = None,
        query_embedding: list[float] | None = None,
        limit: int = 5,
    ) -> list[dict[str, Any]]:
        """Recall tenant-scoped memories via hybrid Reciprocal Rank Fusion search."""
        args: dict[str, Any] = {
            "tenant_id": tenant_id,
            "agent_id": agent_id,
            "query": query,
            "limit": limit,
        }
        if user_id is not None:
            args["user_id"] = user_id
        if query_embedding is not None:
            args["query_embedding"] = query_embedding
        res = await self._client.call_tool("recall_memories", args)
        return list(res.get("hits", [])) if isinstance(res, dict) else []
