"""Google ADK BaseToolset implementation for Google Cloud SQL (zero CLI required)."""

from __future__ import annotations

from typing import Any, Callable

from .client import CloudSqlMcpClient, TokenSource

try:
    from google.adk.tools.base_tool import BaseTool  # type: ignore
    from google.adk.tools.base_toolset import BaseToolset  # type: ignore
    from google.adk.tools.function_tool import FunctionTool  # type: ignore

    _HAS_GOOGLE_ADK = True
except ImportError:  # pragma: no cover - standalone fallback when google-adk is not installed
    _HAS_GOOGLE_ADK = False

    class BaseTool:  # type: ignore[no-redef]
        """Minimal standalone BaseTool fallback when google-adk is not installed."""

        def __init__(self, name: str, description: str, func: Callable[..., Any]):
            self.name = name
            self.description = description
            self.func = func

        async def __call__(self, *args: Any, **kwargs: Any) -> Any:
            return await self.func(*args, **kwargs)

    class FunctionTool(BaseTool):  # type: ignore[no-redef]
        """Minimal standalone FunctionTool fallback wrapping an async Python callable."""

        def __init__(self, func: Callable[..., Any], **kwargs: Any):
            super().__init__(
                name=getattr(func, "__name__", "tool"),
                description=(func.__doc__ or "").strip(),
                func=func,
            )
            self.require_confirmation = bool(kwargs.get("require_confirmation", False))

    class BaseToolset:  # type: ignore[no-redef]
        """Minimal standalone BaseToolset fallback when google-adk is not installed."""

        def __init__(self, **kwargs: Any):
            self._kwargs = kwargs

        async def get_tools(self, readonly_context: Any = None) -> list[BaseTool]:
            raise NotImplementedError

        async def close(self) -> None:
            return None


_WRITE_OR_MUTATING_TOOLS = {"propose_write", "dry_run_migration", "remember_fact"}


def _extract_context_scope(readonly_context: Any) -> tuple[str | None, str, str, dict[str, Any]]:
    if readonly_context is None:
        return None, "cloud-sql-adk", "global", {}
    state = getattr(readonly_context, "state", None)
    state_dict = dict(state) if isinstance(state, dict) else {}
    tenant_id = state_dict.get("tenant_id") or getattr(readonly_context, "tenant_id", None)
    agent_name = str(
        getattr(readonly_context, "agent_name", None)
        or state_dict.get("agent_name")
        or "cloud-sql-adk"
    )
    user_id = str(
        getattr(readonly_context, "user_id", None)
        or state_dict.get("user_id")
        or "global"
    )
    return (str(tenant_id) if tenant_id is not None else None), agent_name, user_id, state_dict


def _wrap_function_tool(fn: Callable[..., Any], require_confirmation: bool = False) -> BaseTool:
    if _HAS_GOOGLE_ADK:
        try:
            return FunctionTool(func=fn, require_confirmation=require_confirmation)
        except TypeError:
            return FunctionTool(func=fn)
    return FunctionTool(func=fn, require_confirmation=require_confirmation)


class CloudSqlToolset(BaseToolset):
    """Google ADK BaseToolset exposing guardrailed Google Cloud SQL tools via direct import.

    Pass an instance of ``CloudSqlToolset`` directly into ``google.adk.agents.Agent(tools=[...])``
    with zero CLI subprocesses or manual ``cloud-sql-proxy`` configuration.
    """

    def __init__(
        self,
        endpoint: str,
        auth_token: TokenSource = None,
        tool_prefix: str = "",
        read_only_only: bool = False,
        allowed_tools: list[str] | None = None,
        timeout_secs: float = 30.0,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self.client = CloudSqlMcpClient(
            endpoint=endpoint, auth_token=auth_token, timeout_secs=timeout_secs
        )
        self.tool_prefix = tool_prefix
        self.read_only_only = read_only_only
        self.allowed_tools = set(allowed_tools) if allowed_tools is not None else None

    async def get_semantic_catalog(self) -> dict[str, Any]:
        """Fetch the governed Business Semantic Layer catalog (cloudsql://semantic/catalog)."""
        res = await self.client.read_resource("cloudsql://semantic/catalog")
        return res if isinstance(res, dict) else {"catalog": res}

    async def get_tools(self, readonly_context: Any = None) -> list[BaseTool]:
        """Dynamically resolve Cloud SQL tools scoped to the active ADK ReadonlyContext."""
        tenant_id, agent_name, user_id, state = _extract_context_scope(readonly_context)
        server_tools = await self.client.list_tools()
        available_names = {t["name"] for t in server_tools if "name" in t}

        session_allow = state.get("allowed_tools")
        session_allow_set = (
            {str(x) for x in session_allow} if isinstance(session_allow, list) else None
        )
        allow_write_proposals = state.get("allow_write_proposals", True)

        def is_enabled(canonical_name: str) -> bool:
            if canonical_name not in available_names:
                return False
            if self.read_only_only and canonical_name in _WRITE_OR_MUTATING_TOOLS:
                return False
            if self.allowed_tools is not None and canonical_name not in self.allowed_tools:
                return False
            if session_allow_set is not None and canonical_name not in session_allow_set:
                return False
            if canonical_name == "propose_write" and allow_write_proposals is False:
                return False
            return True

        registry = self._build_typed_handlers(tenant_id, agent_name, user_id)
        tools: list[BaseTool] = []
        for canonical_name, (fn, needs_confirm) in registry.items():
            if not is_enabled(canonical_name):
                continue
            fn.__name__ = f"{self.tool_prefix}{canonical_name}"
            tools.append(_wrap_function_tool(fn, require_confirmation=needs_confirm))
        return tools

    async def close(self) -> None:
        """Clean up toolset resources when ADK shuts down the agent."""
        return None

    def _build_typed_handlers(
        self,
        tenant_id: str | None,
        agent_name: str,
        user_id: str,
    ) -> dict[str, tuple[Callable[..., Any], bool]]:
        client = self.client

        async def list_instances(project: str) -> dict[str, Any]:
            """List Google Cloud SQL instances in a GCP project with IP modes and backup/PITR status."""
            return await client.call_tool("list_instances", {"project": project})

        async def diagnose_connection(
            instance: str | None = None,
            iam_auth: bool = True,
            check_backup: bool = True,
        ) -> dict[str, Any]:
            """Run structured Cloud SQL connectivity, IAM flag, backup/PITR, and mTLS 1.3 diagnostics."""
            args: dict[str, Any] = {"iam_auth": iam_auth, "check_backup": check_backup}
            if instance is not None:
                args["instance"] = instance
            return await client.call_tool("diagnose_connection", args)

        async def list_tables(schema: str | None = None) -> dict[str, Any]:
            """Progressive schema discovery: list tables with approximate row counts and sizes."""
            args = {"schema": schema} if schema is not None else {}
            return await client.call_tool("list_tables", args)

        async def describe_table(table: str, schema: str | None = None) -> dict[str, Any]:
            """Inspect columns, data types, nullability, defaults, and indexes for a single table."""
            args: dict[str, Any] = {"table": table}
            if schema is not None:
                args["schema"] = schema
            return await client.call_tool("describe_table", args)

        async def explain_query(sql: str) -> dict[str, Any]:
            """Run EXPLAIN (FORMAT JSON) to check query cost and full-table scans before execution."""
            return await client.call_tool("explain_query", {"sql": sql})

        async def compare_plans(sql_before: str, sql_after: str) -> dict[str, Any]:
            """Quantitatively compare EXPLAIN (FORMAT JSON) plans (before vs. after rewrite/index)."""
            return await client.call_tool(
                "compare_plans", {"sql_before": sql_before, "sql_after": sql_after}
            )

        async def query_readonly(sql: str) -> dict[str, Any]:
            """Execute a single firewalled, PII-redacted read-only SQL query over mTLS 1.3."""
            return await client.call_tool("query_readonly", {"sql": sql})

        async def lint_migration(sql: str, fail_on_warning: bool = False) -> dict[str, Any]:
            """Lint DDL/DML migration SQL for zero-downtime lock hazards enriched with live row counts."""
            return await client.call_tool(
                "lint_migration", {"sql": sql, "fail_on_warning": fail_on_warning}
            )

        async def diagnose_performance(
            top_queries: int = 10,
            min_seq_scans: int = 50,
            min_live_rows: int = 1000,
        ) -> dict[str, Any]:
            """Inspect slow queries, missing-index seq scans, unused indexes, bloat, and locks."""
            return await client.call_tool(
                "diagnose_performance",
                {
                    "top_queries": top_queries,
                    "min_seq_scans": min_seq_scans,
                    "min_live_rows": min_live_rows,
                },
            )

        async def vector_search(
            table: str,
            vector_column: str,
            query_vector: list[float],
            select_columns: list[str] | None = None,
            metric: str = "cosine",
            where_clause: str | None = None,
            limit: int = 10,
        ) -> dict[str, Any]:
            """Run safe pgvector / AlloyDB ScaNN nearest-neighbor similarity search."""
            args: dict[str, Any] = {
                "table": table,
                "vector_column": vector_column,
                "query_vector": query_vector,
                "metric": metric,
                "limit": limit,
            }
            if select_columns is not None:
                args["select_columns"] = select_columns
            if where_clause is not None:
                args["where_clause"] = where_clause
            return await client.call_tool("vector_search", args)

        async def dry_run_migration(sql: str) -> dict[str, Any]:
            """Validate DDL/DML inside an unconditionally rolled-back transaction (BEGIN...ROLLBACK)."""
            return await client.call_tool("dry_run_migration", {"sql": sql})

        async def propose_write(
            sql: str,
            reason: str,
            idempotency_key: str,
            ttl_secs: int = 3600,
        ) -> dict[str, Any]:
            """Stage a SHA-256 hash-bound write proposal for Human-in-the-Loop approval (never mutates directly)."""
            return await client.call_tool(
                "propose_write",
                {
                    "sql": sql,
                    "reason": reason,
                    "idempotency_key": idempotency_key,
                    "proposed_by": agent_name,
                    "ttl_secs": ttl_secs,
                },
            )

        async def list_proposals(status: str | None = None) -> dict[str, Any]:
            """List staged Human-in-the-Loop write proposals and their approval status."""
            args = {"status": status} if status is not None else {}
            return await client.call_tool("list_proposals", args)

        async def query_metric(
            metric: str,
            dimensions: list[str] | None = None,
            filters: list[dict[str, Any]] | None = None,
            limit: int = 50,
        ) -> dict[str, Any]:
            """Deterministically compile and run a governed Semantic Layer business metric."""
            args: dict[str, Any] = {"metric": metric, "limit": limit}
            if dimensions is not None:
                args["dimensions"] = dimensions
            if filters is not None:
                args["filters"] = filters
            return await client.call_tool("query_metric", args)

        async def remember_fact(
            content: str,
            namespace: str = "general",
            tags: list[str] | None = None,
            embedding: list[float] | None = None,
        ) -> dict[str, Any]:
            """Persist a tenant-scoped long-term memory entry after automatic PII & injection scrubbing."""
            args: dict[str, Any] = {
                "tenant_id": tenant_id or "default",
                "agent_id": agent_name,
                "user_id": user_id,
                "namespace": namespace,
                "content": content,
                "tags": tags or [],
            }
            if embedding is not None:
                args["embedding"] = embedding
            return await client.call_tool("remember_fact", args)

        async def recall_memories(
            query: str,
            query_embedding: list[float] | None = None,
            limit: int = 5,
        ) -> dict[str, Any]:
            """Recall tenant-scoped agent memories using hybrid Reciprocal Rank Fusion search."""
            args: dict[str, Any] = {
                "tenant_id": tenant_id or "default",
                "agent_id": agent_name,
                "query": query,
                "limit": limit,
            }
            if query_embedding is not None:
                args["query_embedding"] = query_embedding
            return await client.call_tool("recall_memories", args)

        return {
            "list_instances": (list_instances, False),
            "diagnose_connection": (diagnose_connection, False),
            "list_tables": (list_tables, False),
            "describe_table": (describe_table, False),
            "explain_query": (explain_query, False),
            "compare_plans": (compare_plans, False),
            "query_readonly": (query_readonly, False),
            "lint_migration": (lint_migration, False),
            "diagnose_performance": (diagnose_performance, False),
            "vector_search": (vector_search, False),
            "dry_run_migration": (dry_run_migration, True),
            "propose_write": (propose_write, True),
            "list_proposals": (list_proposals, False),
            "query_metric": (query_metric, False),
            "remember_fact": (remember_fact, False),
            "recall_memories": (recall_memories, False),
        }
