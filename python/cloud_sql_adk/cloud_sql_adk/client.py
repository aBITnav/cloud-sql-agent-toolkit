"""Zero-dependency async HTTP JSON-RPC 2.0 & REST client for cloud-sql-mcp."""

from __future__ import annotations

import asyncio
import json
import urllib.error
import urllib.request
from typing import Any, Callable, Optional, Union


class CloudSqlMcpError(RuntimeError):
    """Structured error returned by cloud-sql-mcp HTTP/MCP endpoints."""

    def __init__(self, message: str, status_code: int | None = None, payload: Any = None):
        super().__init__(message)
        self.status_code = status_code
        self.payload = payload


TokenSource = Optional[Union[str, Callable[[], str]]]


class CloudSqlMcpClient:
    """Async client communicating directly with a hosted cloud-sql-mcp HTTP endpoint."""

    def __init__(
        self,
        endpoint: str,
        auth_token: TokenSource = None,
        timeout_secs: float = 30.0,
    ) -> None:
        self.endpoint = endpoint.rstrip("/")
        self._auth_token = auth_token
        self.timeout_secs = timeout_secs
        self._rpc_id = 0

    def _headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        token = self._auth_token() if callable(self._auth_token) else self._auth_token
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return headers

    def _request_sync(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
    ) -> Any:
        url = f"{self.endpoint}{path}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(
            url,
            data=data,
            headers=self._headers(),
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_secs) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                parsed = {"raw": raw}
            raise CloudSqlMcpError(
                f"HTTP {exc.code} calling {method} {path}: {parsed}",
                status_code=exc.code,
                payload=parsed,
            ) from exc
        except urllib.error.URLError as exc:
            raise CloudSqlMcpError(
                f"network error calling {method} {path}: {exc.reason}"
            ) from exc

    async def request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
    ) -> Any:
        return await asyncio.to_thread(self._request_sync, method, path, body)

    async def rpc(self, method: str, params: dict[str, Any] | None = None) -> Any:
        self._rpc_id += 1
        frame: dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": self._rpc_id,
            "method": method,
        }
        if params is not None:
            frame["params"] = params
        resp = await self.request("POST", "/mcp", frame)
        if "error" in resp and resp["error"] is not None:
            raise CloudSqlMcpError(
                f"MCP RPC error ({method}): {resp['error']}",
                payload=resp["error"],
            )
        return resp.get("result")

    async def list_tools(self) -> list[dict[str, Any]]:
        result = await self.rpc("tools/list")
        return list(result.get("tools", [])) if isinstance(result, dict) else []

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
        result = await self.rpc("tools/call", {"name": name, "arguments": arguments})
        if not isinstance(result, dict):
            return result
        content = result.get("content") or []
        text = ""
        if content and isinstance(content[0], dict):
            text = str(content[0].get("text", ""))
        try:
            parsed = json.loads(text) if text else {}
        except json.JSONDecodeError:
            parsed = {"text": text}
        if result.get("isError"):
            raise CloudSqlMcpError(f"tool '{name}' failed: {parsed}", payload=parsed)
        return parsed

    async def read_resource(self, uri: str) -> Any:
        result = await self.rpc("resources/read", {"uri": uri})
        contents = result.get("contents", []) if isinstance(result, dict) else []
        if not contents:
            return {}
        text = contents[0].get("text", "")
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return {"text": text}

    async def healthz(self) -> dict[str, Any]:
        return await self.request("GET", "/healthz")

    async def get_audit_events(self) -> list[dict[str, Any]]:
        resp = await self.request("GET", "/v1/audit")
        return list(resp.get("events", [])) if isinstance(resp, dict) else []

    async def data_api_query(
        self, sql: str, params: list[Any] | None = None
    ) -> dict[str, Any]:
        return await self.request(
            "POST", "/v1/query", {"sql": sql, "params": params or []}
        )


class CloudSqlApprovalClient:
    """Programmatic Python client for Human-in-the-Loop (HITL) /v1/approvals/* endpoints."""

    def __init__(
        self,
        endpoint: str,
        auth_token: TokenSource = None,
        timeout_secs: float = 30.0,
    ) -> None:
        self._client = CloudSqlMcpClient(
            endpoint=endpoint, auth_token=auth_token, timeout_secs=timeout_secs
        )

    async def list_proposals(self) -> list[dict[str, Any]]:
        resp = await self._client.request("GET", "/v1/approvals")
        return list(resp.get("proposals", []))

    async def get_proposal(self, proposal_id: str) -> dict[str, Any]:
        return await self._client.request("GET", f"/v1/approvals/{proposal_id}")

    async def approve(
        self,
        proposal_id: str,
        approver: str,
        sql_sha256: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"approver": approver}
        if sql_sha256 is not None:
            body["sql_sha256"] = sql_sha256
        return await self._client.request(
            "POST", f"/v1/approvals/{proposal_id}/approve", body
        )

    async def reject(
        self,
        proposal_id: str,
        reviewer: str,
        reason: str = "rejected by reviewer",
    ) -> dict[str, Any]:
        return await self._client.request(
            "POST",
            f"/v1/approvals/{proposal_id}/reject",
            {"reviewer": reviewer, "reason": reason},
        )

    async def execute(self, proposal_id: str, sql_sha256: str) -> dict[str, Any]:
        return await self._client.request(
            "POST",
            f"/v1/approvals/{proposal_id}/execute",
            {"sql_sha256": sql_sha256},
        )
