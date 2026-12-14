"""End-to-end tests for the importable Python Google ADK CloudSqlToolset package."""

from __future__ import annotations

import json
import sys
import threading
import unittest
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

# Allow running tests directly from repo root without pip install
PKG_ROOT = Path(__file__).resolve().parents[1]
if str(PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(PKG_ROOT))

from cloud_sql_adk import (  # noqa: E402
    CloudSqlApprovalClient,
    CloudSqlMcpError,
    CloudSqlMemoryService,
    CloudSqlToolset,
    InProcessSqliteToolset,
    google_oidc_token_provider,
)


@dataclass
class FakeReadonlyContext:
    agent_name: str = "py-adk-analyst"
    user_id: str = "alice"
    state: dict[str, Any] = field(default_factory=dict)


class _MockMcpServer:
    def __init__(self, expected_token: str = "py-adk-secret") -> None:
        self.expected_token = expected_token
        self.proposals: dict[str, dict[str, Any]] = {}
        self.memories: list[dict[str, Any]] = []
        self._next_prop = 1

        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send(self, status: int, payload: Any) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _check_auth(self) -> bool:
                if self.headers.get("Authorization") != f"Bearer {outer.expected_token}":
                    self._send(401, {"error": "unauthorized"})
                    return False
                return True

            def _read_json(self) -> dict[str, Any]:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length > 0 else b"{}"
                return json.loads(raw.decode("utf-8"))

            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/healthz":
                    self._send(200, {"status": "ok", "approvals_enabled": True})
                    return
                if not self._check_auth():
                    return
                if self.path == "/v1/approvals":
                    self._send(200, {"proposals": list(outer.proposals.values())})
                    return
                if self.path.startswith("/v1/approvals/"):
                    pid = self.path.split("/")[-1]
                    prop = outer.proposals.get(pid)
                    if prop is None:
                        self._send(404, {"error": "not found"})
                    else:
                        self._send(200, prop)
                    return
                self._send(404, {"error": "not found"})

            def do_POST(self) -> None:  # noqa: N802
                if not self._check_auth():
                    return
                body = self._read_json()

                if self.path.startswith("/v1/approvals/"):
                    rest = self.path[len("/v1/approvals/") :]
                    pid, action = rest.split("/", 1)
                    prop = outer.proposals.get(pid)
                    if prop is None:
                        self._send(404, {"error": "not found"})
                        return
                    if action == "approve":
                        prop["status"] = "approved"
                        prop["approved_by"] = body.get("approver")
                        self._send(200, prop)
                        return
                    if action == "reject":
                        prop["status"] = "rejected"
                        prop["rejection_reason"] = body.get("reason")
                        self._send(200, prop)
                        return
                    if action == "execute":
                        if prop["status"] != "approved":
                            self._send(403, {"error": "not approved"})
                            return
                        if body.get("sql_sha256") != prop["sql_sha256"]:
                            self._send(403, {"error": "hash mismatch"})
                            return
                        prop["status"] = "executed"
                        self._send(200, {"proposal": prop, "rows_affected": 1})
                        return

                if self.path == "/mcp":
                    req_id = body.get("id")
                    method = body.get("method")
                    params = body.get("params") or {}

                    if method == "tools/list":
                        tools = [
                            {"name": name}
                            for name in [
                                "list_tables",
                                "query_readonly",
                                "query_metric",
                                "propose_write",
                                "list_proposals",
                                "remember_fact",
                                "recall_memories",
                            ]
                        ]
                        self._send(
                            200, {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools}}
                        )
                        return

                    if method == "resources/read" and params.get("uri") == "cloudsql://semantic/catalog":
                        catalog = {"metrics": [{"name": "net_revenue_cents"}]}
                        self._send(
                            200,
                            {
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "result": {"contents": [{"text": json.dumps(catalog)}]},
                            },
                        )
                        return

                    if method == "tools/call":
                        name = params.get("name")
                        args = params.get("arguments") or {}
                        if name == "query_metric":
                            payload = {
                                "compiled": {"metric": args["metric"]},
                                "result": {"data": {"rows": [["enterprise", "25000"]]}},
                            }
                        elif name == "propose_write":
                            pid = f"prop-{outer._next_prop}"
                            outer._next_prop += 1
                            prop = {
                                "id": pid,
                                "sql": args["sql"],
                                "sql_sha256": "abc123def456",
                                "proposed_by": args.get("proposed_by"),
                                "status": "pending_approval",
                            }
                            outer.proposals[pid] = prop
                            payload = {"proposal": prop}
                        elif name == "remember_fact":
                            entry = {
                                "tenant_id": args["tenant_id"],
                                "agent_id": args["agent_id"],
                                "user_id": args["user_id"],
                                "content": args["content"].replace("alice@acme.com", "[REDACTED]"),
                            }
                            outer.memories.append(entry)
                            payload = entry
                        elif name == "recall_memories":
                            hits = [
                                {"entry": m, "score": 0.99}
                                for m in outer.memories
                                if m["tenant_id"] == args["tenant_id"]
                                and m["agent_id"] == args["agent_id"]
                            ]
                            payload = {"hits": hits}
                        else:
                            payload = {"ok": True, "tool": name, "args": args}

                        self._send(
                            200,
                            {
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "result": {
                                    "content": [{"type": "text", "text": json.dumps(payload)}],
                                    "isError": False,
                                },
                            },
                        )
                        return

                self._send(404, {"error": "unknown route"})

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._httpd.server_port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


class TestPythonCloudSqlAdkToolset(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.srv = _MockMcpServer()

    def tearDown(self) -> None:
        self.srv.close()

    async def test_dynamic_context_filtering_prefixing_hitl_and_memory(self) -> None:
        toolset = CloudSqlToolset(
            endpoint=self.srv.url,
            auth_token=lambda: "py-adk-secret",
            tool_prefix="prod_",
        )

        # 1. ReadonlyContext with allow_write_proposals=False hides prod_propose_write
        ro_ctx = FakeReadonlyContext(
            state={"tenant_id": "acme", "allow_write_proposals": False}
        )
        ro_tools = await toolset.get_tools(ro_ctx)
        ro_names = [t.name for t in ro_tools]
        self.assertIn("prod_query_metric", ro_names)
        self.assertNotIn("prod_propose_write", ro_names)

        # 2. Session with allow_write_proposals=True exposes prod_propose_write
        rw_ctx = FakeReadonlyContext(
            state={"tenant_id": "acme", "allow_write_proposals": True}
        )
        rw_tools = await toolset.get_tools(rw_ctx)
        by_name = {t.name: t for t in rw_tools}
        self.assertIn("prod_propose_write", by_name)

        # 3. Semantic catalog & query_metric
        catalog = await toolset.get_semantic_catalog()
        self.assertEqual(catalog["metrics"][0]["name"], "net_revenue_cents")
        metric_res = await by_name["prod_query_metric"].func(
            metric="net_revenue_cents", dimensions=["plan_tier"]
        )
        self.assertEqual(metric_res["result"]["data"]["rows"][0], ["enterprise", "25000"])

        # 4. HITL propose_write -> CloudSqlApprovalClient approve & execute
        staged = await by_name["prod_propose_write"].func(
            sql="UPDATE orders SET status = 'refunded' WHERE id = 2",
            reason="Customer refund",
            idempotency_key="py-refund-2",
        )
        pid = staged["proposal"]["id"]
        sha = staged["proposal"]["sql_sha256"]
        self.assertEqual(staged["proposal"]["proposed_by"], "py-adk-analyst")

        approvals = CloudSqlApprovalClient(self.srv.url, auth_token="py-adk-secret")
        with self.assertRaises(CloudSqlMcpError):
            await approvals.execute(pid, sql_sha256=sha)  # not approved yet

        approved = await approvals.approve(pid, approver="oncall@acme.com", sql_sha256=sha)
        self.assertEqual(approved["status"], "approved")

        executed = await approvals.execute(pid, sql_sha256=sha)
        self.assertEqual(executed["rows_affected"], 1)
        self.assertEqual(executed["proposal"]["status"], "executed")

        # 5. Context-enforced memory isolation via toolset & CloudSqlMemoryService
        saved = await by_name["prod_remember_fact"].func(
            content="Contact alice@acme.com about billing."
        )
        self.assertEqual(saved["tenant_id"], "acme")
        self.assertEqual(saved["agent_id"], "py-adk-analyst")
        self.assertNotIn("alice@acme.com", saved["content"])

        recalled = await by_name["prod_recall_memories"].func(query="billing")
        self.assertEqual(len(recalled["hits"]), 1)

        mem_svc = CloudSqlMemoryService(self.srv.url, auth_token="py-adk-secret")
        other_hits = await mem_svc.search_memory(
            tenant_id="other-tenant", agent_id="py-adk-analyst", query="billing"
        )
        self.assertEqual(other_hits, [])

        await toolset.close()

    async def test_google_oidc_token_provider_fetches_and_caches(self) -> None:
        calls = {"count": 0}

        class MetadataHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                if self.headers.get("Metadata-Flavor") != "Google":
                    self.send_response(403)
                    self.end_headers()
                    return
                calls["count"] += 1
                body = b"gcp-oidc-id-token-demo"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        meta = ThreadingHTTPServer(("127.0.0.1", 0), MetadataHandler)
        t = threading.Thread(target=meta.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{meta.server_port}/identity"
            provider = google_oidc_token_provider(
                "https://cloud-sql-mcp.run.app", metadata_url=url, cache_ttl_secs=60.0
            )
            tok1 = provider()
            tok2 = provider()
            self.assertEqual(tok1, "gcp-oidc-id-token-demo")
            self.assertEqual(tok2, "gcp-oidc-id-token-demo")
            self.assertEqual(calls["count"], 1)  # served from cache on second call
        finally:
            meta.shutdown()
            meta.server_close()

    async def test_in_process_sqlite_toolset_zero_server(self) -> None:
        local_ts = InProcessSqliteToolset(
            ":memory:",
            init_sql=(
                "CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, tier TEXT);"
                "INSERT INTO users VALUES (1, 'ceo@acme.com', 'enterprise');"
            ),
            tool_prefix="local_",
        )
        ctx = FakeReadonlyContext(state={"allow_write_proposals": True})
        tools = {t.name: t for t in await local_ts.get_tools(ctx)}
        self.assertIn("local_list_tables", tools)
        self.assertIn("local_query_readonly", tools)
        self.assertIn("local_propose_write", tools)

        # Read-only query redacts PII email column automatically
        res = await tools["local_query_readonly"].func(sql="SELECT id, email, tier FROM users")
        self.assertEqual(res["rows"][0][1], "[REDACTED]")
        self.assertEqual(res["rows"][0][2], "enterprise")

        # Direct mutation is blocked
        with self.assertRaises(PermissionError):
            await tools["local_query_readonly"].func(sql="DELETE FROM users")

        # SHA-256 hash-bound HITL approval commits real SQLite mutation
        staged = await tools["local_propose_write"].func(
            sql="UPDATE users SET tier = 'vip' WHERE id = 1",
            reason="Upgrade enterprise account",
            idempotency_key="local-vip-1",
        )
        pid = staged["proposal"]["id"]
        sha = staged["proposal"]["sql_sha256"]
        local_ts.approve_proposal(pid, "sre@acme.com", sha)
        done = local_ts.execute_approved_proposal(pid, sha)
        self.assertEqual(done["status"], "executed")

        after = await tools["local_query_readonly"].func(sql="SELECT tier FROM users WHERE id = 1")
        self.assertEqual(after["rows"][0][0], "vip")
        await local_ts.close()


if __name__ == "__main__":
    unittest.main()
