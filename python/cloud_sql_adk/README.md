# `cloud-sql-adk` (Python Google ADK Toolset)

Importable **Google ADK (`google-adk`)** `BaseToolset`, HITL Write Approval Client, and Memory Service for Google Cloud SQL powered by `cloud-sql-rust-connector` — **no CLI commands or manual proxy setup required**.

## Installation

```bash
pip install -e ./python/cloud_sql_adk
# Optional: with Google ADK runtime
pip install "google-adk>=1.0.0"
```

## Quick Start with Google ADK (`google.adk.agents.Agent`)

```python
from google.adk.agents import Agent
from cloud_sql_adk import CloudSqlToolset, CloudSqlApprovalClient

# Import and pass directly into ADK Agent(tools=[...]) — zero CLI subprocesses!
cloud_sql = CloudSqlToolset(
    endpoint="https://cloud-sql-mcp-xxx.run.app",  # Cloud Run / GKE HTTPS endpoint
    auth_token="...",                               # Bearer token or callable returning OIDC ID token
    tool_prefix="prod_",                            # Optional ADK namespace prefix
    read_only_only=False,                           # Dynamically gated via ReadonlyContext.state
)

agent = Agent(
    name="cloudsql_ops_agent",
    model="gemini-2.5-flash",
    instruction=(
        "Use prod_list_tables, prod_describe_table, prod_query_metric, and "
        "prod_query_readonly for safe analytics. Stage writes with prod_propose_write."
    ),
    tools=[cloud_sql],
)

# Human-in-the-Loop approval from your Python backend / Slack / UI webhook:
approvals = CloudSqlApprovalClient(
    endpoint="https://cloud-sql-mcp-xxx.run.app",
    auth_token="...",
)
# await approvals.approve(proposal_id, approver="sre@acme.com", sql_sha256=sha)
# await approvals.execute(proposal_id, sql_sha256=sha)
```

## Features

- **Native `BaseToolset` Subclass:** Implements `async def get_tools(readonly_context)` with dynamic per-session tool filtering (`readonly_context.state["allow_write_proposals"]`, `readonly_context.state["allowed_tools"]`).
- **Context-Enforced Tenant Memory Isolation:** Automatically overrides `tenant_id`, `agent_id`, and `user_id` from `readonly_context` on `remember_fact` / `recall_memories`.
- **Full 15-Tool Parity:** `list_instances`, `diagnose_connection`, `list_tables`, `describe_table`, `explain_query`, `query_readonly`, `lint_migration`, `diagnose_performance`, `vector_search`, `dry_run_migration`, `propose_write`, `list_proposals`, `query_metric`, `remember_fact`, and `recall_memories`.
- **Zero Mandatory Third-Party Dependencies:** Uses Python standard library HTTP/JSON transport with automatic `google-adk` integration when installed.
