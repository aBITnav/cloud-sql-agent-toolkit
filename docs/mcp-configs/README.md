# MCP Client & Cloud Run Deployment Configurations for `cloud-sql-mcp`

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
        "--agent-name", "coding-agent"
      ]
    }
  }
}
```

### Claude Code CLI Registration
```bash
claude mcp add cloud-sql -- cloud-sql-mcp \
  --instance my-project:us-central1:prod-pg \
  --user agent-reader@my-project.iam.gserviceaccount.com \
  --db orders \
  --iam
```

---

## 2. Hosted Streamable HTTP MCP Server on Google Cloud Run

Build & deploy the distroless `Dockerfile` (~15 MB image, zero `cloud-sql-proxy` sidecar):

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
  --set-env-vars "CLOUDSQL_INSTANCE=${PROJECT_ID}:${REGION}:prod-pg,CLOUDSQL_USER=agent-reader@${PROJECT_ID}.iam,CLOUDSQL_DB=orders,CLOUDSQL_IAM=true,CLOUDSQL_IP_TYPE=private,CLOUDSQL_DISCOVER_REPLICAS=true,CLOUDSQL_REQUIRE_REPLICA=true,MCP_TRANSPORT=http,MCP_BIND=0.0.0.0:8080" \
  --set-secrets "MCP_AUTH_TOKEN=cloud-sql-mcp-token:latest"
```

Register the remote HTTP endpoint in Claude Code or MCP Inspector:
```bash
claude mcp add --transport http cloud-sql-prod https://cloud-sql-mcp-xxxxx-uc.a.run.app/mcp \
  --header "Authorization: Bearer $MCP_AUTH_TOKEN"
```
