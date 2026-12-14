# MCP Client, AI Firewall & Serverless HTTP Data API Configs (`cloud-sql-mcp`)

## 1. Local `stdio` Config (Antigravity / Claude Code / Cursor / Zed / Gemini CLI)

Install the binary once:
```bash
cargo install --path crates/cloud-sql-mcp
```

Add to your MCP client JSON configuration (`mcp.json` / `claude_desktop_config.json` / Cursor MCP settings):

```json
{
  "mcpServers": {
    "cloud-sql": {
      "command": "cloud-sql-mcp",
      "args": [
        "--instance", "my-project:us-central1:prod-pg",
        "--discover-replicas",
        "--require-replica",
        "--user", "agent-reader@my-project.iam.gserviceaccount.com",
        "--db", "orders",
        "--iam",
        "--impersonate-service-account", "agent-reader@my-project.iam.gserviceaccount.com",
        "--policy-file", "./docs/mcp-configs/firewall-policy.example.json",
        "--audit-log", "/tmp/cloud-sql-mcp-audit.jsonl",
        "--agent-name", "coding-agent"
      ]
    }
  }
}
```

Example policy and named endpoint files:
- [firewall-policy.example.json](firewall-policy.example.json) — Table allow/deny lists, mandatory tenant scoping, prompt-injection defense, and per-agent QPM/row quotas.
- [endpoints.example.json](endpoints.example.json) — Declarative parameterized HTTP Data API endpoints with in-memory TTL caching.

### Claude Code CLI Registration
```bash
claude mcp add cloud-sql -- cloud-sql-mcp \
  --instance my-project:us-central1:prod-pg \
  --discover-replicas --require-replica \
  --user agent-reader@my-project.iam.gserviceaccount.com \
  --db orders \
  --iam
```

---

## 2. Hosted Streamable HTTP MCP + Stateless Serverless Data API on Google Cloud Run

Build & deploy the distroless `Dockerfile` (~15 MB image, zero `cloud-sql-proxy` sidecar, honors Cloud Run's `PORT` env var and graceful `SIGTERM` draining):

```bash
export PROJECT_ID="my-project"
export REGION="us-central1"

gcloud builds submit --tag "gcr.io/${PROJECT_ID}/cloud-sql-mcp:latest"

gcloud run deploy cloud-sql-mcp \
  --image "gcr.io/${PROJECT_ID}/cloud-sql-mcp:latest" \
  --region "${REGION}" \
  --service-account "agent-reader@${PROJECT_ID}.iam.gserviceaccount.com" \
  --network default \
  --subnet default \
  --vpc-egress private-ranges-only \
  --set-env-vars "CLOUDSQL_INSTANCE=${PROJECT_ID}:${REGION}:prod-pg,CLOUDSQL_USER=agent-reader@${PROJECT_ID}.iam,CLOUDSQL_DB=orders,CLOUDSQL_IAM=true,CLOUDSQL_IP_TYPE=private,CLOUDSQL_DISCOVER_REPLICAS=true,CLOUDSQL_REQUIRE_REPLICA=true,CLOUDSQL_ENABLE_DATA_API=true,CLOUDSQL_MAX_QPM=60,MCP_TRANSPORT=http" \
  --set-secrets "MCP_AUTH_TOKEN=cloud-sql-mcp-token:latest"
```

Register the remote HTTP MCP endpoint in Claude Code or MCP Inspector:
```bash
claude mcp add --transport http cloud-sql-prod https://cloud-sql-mcp-xxxxx-uc.a.run.app/mcp \
  --header "Authorization: Bearer $MCP_AUTH_TOKEN"
```

Query from Cloudflare Workers, Vercel Edge, Deno, Bun, or `curl` using the Stateless HTTP Data API:
```bash
# Parameterized query ($1, $2 safely bound; full AI firewall + PII redaction enforced):
curl -sS -X POST https://cloud-sql-mcp-xxxxx-uc.a.run.app/v1/query \
  -H "Authorization: Bearer $MCP_AUTH_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"sql":"SELECT id, status, amount_cents FROM orders WHERE status = $1 LIMIT 10","params":["paid"]}'

# Batch queries in one HTTP roundtrip:
curl -sS -X POST https://cloud-sql-mcp-xxxxx-uc.a.run.app/v1/batch \
  -H "Authorization: Bearer $MCP_AUTH_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"queries":[{"sql":"SELECT COUNT(*) FROM orders"},{"sql":"SELECT status, COUNT(*) FROM orders GROUP BY status"}]}'
```
