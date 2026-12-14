"""Zero-server, 100% in-process Python ADK BaseToolset backed by local SQLite (ideal for local dev,
sandboxed agent evals, and offline CI with PII redaction + HITL write proposals)."""

from __future__ import annotations

import hashlib
import re
import sqlite3
from typing import Any

from .toolset import BaseTool, BaseToolset, _extract_context_scope, _wrap_function_tool

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PII_COL_MARKERS = ("email", "ssn", "password", "secret", "token", "phone", "credit_card")
_WRITE_PREFIXES = ("INSERT", "UPDATE", "DELETE", "DROP", "ALTER", "CREATE", "TRUNCATE", "REPLACE")


class InProcessSqliteToolset(BaseToolset):
    """Zero-server, zero-CLI in-process Python ADK BaseToolset backed directly by ``sqlite3``.

    Great for running Google ADK agents offline or against PII-scrubbed ``cargo cloud-sql sandbox``
    / ``pull-sample`` SQLite databases with local read-only enforcement, PII masking, and SHA-256
    hash-bound HITL write approvals.
    """

    def __init__(
        self,
        sqlite_path: str = ":memory:",
        *,
        init_sql: str | None = None,
        tool_prefix: str = "",
        redact_pii: bool = True,
        max_rows: int = 50,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self.conn = sqlite3.connect(sqlite_path, check_same_thread=False)
        if init_sql:
            self.conn.executescript(init_sql)
            self.conn.commit()
        self.tool_prefix = tool_prefix
        self.redact_pii = redact_pii
        self.max_rows = max_rows
        self._proposals: dict[str, dict[str, Any]] = {}
        self._next_prop = 1

    def _mask(self, col: str, val: Any) -> Any:
        if not self.redact_pii or val is None:
            return val
        lower = col.lower()
        if any(m in lower for m in _PII_COL_MARKERS):
            return "[REDACTED]"
        if isinstance(val, str):
            return _EMAIL_RE.sub("[REDACTED_EMAIL]", val)
        return val

    def approve_proposal(self, proposal_id: str, approver: str, sql_sha256: str) -> dict[str, Any]:
        prop = self._proposals.get(proposal_id)
        if prop is None:
            raise KeyError(f"proposal '{proposal_id}' not found")
        if prop["sql_sha256"] != sql_sha256:
            raise ValueError("SHA-256 mismatch")
        prop["status"] = "approved"
        prop["approved_by"] = approver
        return dict(prop)

    def execute_approved_proposal(self, proposal_id: str, sql_sha256: str) -> dict[str, Any]:
        prop = self._proposals.get(proposal_id)
        if prop is None:
            raise KeyError(f"proposal '{proposal_id}' not found")
        if prop["status"] != "approved":
            raise PermissionError(f"proposal '{proposal_id}' is not approved ({prop['status']})")
        if prop["sql_sha256"] != sql_sha256:
            raise ValueError("SHA-256 mismatch")
        cur = self.conn.execute(prop["sql"])
        self.conn.commit()
        prop["status"] = "executed"
        prop["rows_affected"] = cur.rowcount
        return dict(prop)

    async def get_tools(self, readonly_context: Any = None) -> list[BaseTool]:
        _tenant, agent_name, _user, state = _extract_context_scope(readonly_context)
        allow_writes = state.get("allow_write_proposals", True)

        async def list_tables() -> dict[str, Any]:
            """List tables in the in-process SQLite sandbox database."""
            rows = self.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
            return {"tables": [r[0] for r in rows]}

        async def query_readonly(sql: str) -> dict[str, Any]:
            """Execute a single read-only SELECT query with automatic PII redaction."""
            clean = sql.strip()
            upper = clean.upper()
            if ";" in clean.rstrip(";"):
                raise PermissionError("multi-statement SQL is blocked")
            if any(upper.startswith(p) for p in _WRITE_PREFIXES) or not (
                upper.startswith("SELECT") or upper.startswith("WITH")
            ):
                raise PermissionError("read-only violation: only SELECT/WITH queries are allowed")
            cur = self.conn.execute(clean)
            cols = [d[0] for d in (cur.description or [])]
            raw_rows = cur.fetchmany(self.max_rows)
            masked = [
                [self._mask(col, val) for col, val in zip(cols, row)] for row in raw_rows
            ]
            return {"columns": cols, "rows": masked, "rows_returned": len(masked)}

        async def propose_write(sql: str, reason: str, idempotency_key: str) -> dict[str, Any]:
            """Stage a SHA-256 hash-bound write proposal for human approval (never mutates directly)."""
            trimmed = sql.strip()
            sha = hashlib.sha256(trimmed.encode("utf-8")).hexdigest()
            for existing in self._proposals.values():
                if existing["idempotency_key"] == idempotency_key:
                    if existing["sql_sha256"] == sha:
                        return {"proposal": dict(existing)}
                    raise ValueError("idempotency_key already bound to different SQL")
            pid = f"prop-{self._next_prop}"
            self._next_prop += 1
            prop = {
                "id": pid,
                "idempotency_key": idempotency_key,
                "sql": trimmed,
                "sql_sha256": sha,
                "reason": reason,
                "proposed_by": agent_name,
                "status": "pending_approval",
            }
            self._proposals[pid] = prop
            return {"proposal": dict(prop)}

        handlers: list[tuple[str, Any, bool]] = [
            ("list_tables", list_tables, False),
            ("query_readonly", query_readonly, False),
        ]
        if allow_writes is not False:
            handlers.append(("propose_write", propose_write, True))

        out: list[BaseTool] = []
        for canonical, fn, confirm in handlers:
            fn.__name__ = f"{self.tool_prefix}{canonical}"
            out.append(_wrap_function_tool(fn, require_confirmation=confirm))
        return out

    async def close(self) -> None:
        self.conn.close()
