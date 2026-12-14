//! MCP JSON-RPC 2.0 server dispatcher with `stdio` (`serve_io`) and Streamable HTTP
//! (optional Bearer token auth + `/healthz`) transports.

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::time::timeout;
use tracing::{debug, info, warn};

/// Maximum HTTP request body accepted by [`McpServer`] (2 MiB) to protect Cloud Run instances
/// against unbounded memory allocation.
pub const MAX_HTTP_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Maximum time allowed to read HTTP request headers + body from a single connection (30s).
const HTTP_READ_TIMEOUT: Duration = Duration::from_secs(30);

use crate::data_api::{
    bind_named_params, bind_positional_params, endpoints_catalog_json, DataApiBatchRequest,
    DataApiConfig, DataApiQueryRequest, EndpointCache,
};
use crate::metrics::McpMetrics;
use crate::oidc::{AuthenticatedPrincipal, OidcJwtVerifier};
use crate::protocol::{
    JsonRpcRequest, JsonRpcResponse, OAuthProtectedResourceMetadata, MCP_PROTOCOL_VERSION,
};
use crate::tools::CloudSqlToolbox;
use crate::ui::render_console_html;
use cloud_sql_guard::InMemoryAuditSink;

/// Model Context Protocol server exposing [`CloudSqlToolbox`] over `stdio` or Streamable HTTP.
#[derive(Clone, Debug)]
pub struct McpServer {
    name: String,
    version: String,
    toolbox: Arc<CloudSqlToolbox>,
    http_auth_token: Option<Arc<String>>,
    oidc_verifier: Option<OidcJwtVerifier>,
    data_api: Arc<DataApiConfig>,
    endpoint_cache: EndpointCache,
    oauth_metadata: Option<Arc<OAuthProtectedResourceMetadata>>,
    metrics: McpMetrics,
    ui_enabled: bool,
    audit_viewer: Option<Arc<InMemoryAuditSink>>,
}

impl McpServer {
    /// Create a new [`McpServer`] wrapping a [`CloudSqlToolbox`].
    pub fn new(toolbox: CloudSqlToolbox) -> Self {
        Self {
            name: "cloud-sql-mcp".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            toolbox: Arc::new(toolbox),
            http_auth_token: None,
            oidc_verifier: None,
            data_api: Arc::new(DataApiConfig::default()),
            endpoint_cache: EndpointCache::new(),
            oauth_metadata: None,
            metrics: McpMetrics::new(),
            ui_enabled: false,
            audit_viewer: None,
        }
    }

    /// Enable cryptographic OIDC / JWT Bearer verification (`RS256` JWKS or `HS256`) with
    /// per-request dynamic tenant scoping and HITL Separation of Duties RBAC.
    pub fn with_oidc_verifier(mut self, verifier: OidcJwtVerifier) -> Self {
        self.oidc_verifier = Some(verifier);
        self
    }

    /// Enable the embedded zero-dependency HITL Approval & Firewall Audit Console at `GET /ui`.
    pub fn with_ui_enabled(mut self, enabled: bool) -> Self {
        self.ui_enabled = enabled;
        self
    }

    /// Expose recorded AI Database Firewall audit events on `GET /v1/audit` (and in `GET /ui`).
    pub fn with_audit_viewer(mut self, sink: Arc<InMemoryAuditSink>) -> Self {
        self.audit_viewer = Some(sink);
        self
    }

    /// Enable the Stateless Serverless HTTP Data API (`POST /v1/query`, `POST /v1/batch`,
    /// `GET /v1/endpoints`, `POST /v1/endpoints/<name>`) alongside `/mcp`.
    pub fn with_data_api(mut self, config: DataApiConfig) -> Self {
        self.data_api = Arc::new(config);
        self
    }

    /// Advertise RFC 9728 OAuth 2.1 Protected Resource Metadata on
    /// `GET /.well-known/oauth-protected-resource`.
    pub fn with_oauth_metadata(mut self, metadata: OAuthProtectedResourceMetadata) -> Self {
        self.oauth_metadata = Some(Arc::new(metadata));
        self
    }

    /// Access the live [`McpMetrics`] Prometheus counter registry.
    pub fn metrics(&self) -> &McpMetrics {
        &self.metrics
    }

    /// Require `Authorization: Bearer <token>` on `POST /mcp` when serving Streamable HTTP
    /// (`GET /healthz` remains open for Cloud Run startup/liveness probes).
    pub fn with_http_auth_token(mut self, token: impl Into<String>) -> Self {
        let trimmed = token.into();
        if !trimmed.is_empty() {
            self.http_auth_token = Some(Arc::new(trimmed));
        }
        self
    }

    /// Borrow the underlying [`CloudSqlToolbox`].
    pub fn toolbox(&self) -> &CloudSqlToolbox {
        &self.toolbox
    }

    /// Process a single JSON-RPC 2.0 request frame.
    /// Returns `None` for JSON-RPC notifications (frames without an `id`).
    pub async fn handle_request(&self, req: JsonRpcRequest) -> Option<JsonRpcResponse> {
        self.handle_request_with_toolbox(req, &self.toolbox).await
    }

    /// Process a single JSON-RPC 2.0 request frame against a request-scoped [`CloudSqlToolbox`]
    /// (e.g., dynamically narrowed to a verified OIDC JWT caller's `tenant_id`).
    pub async fn handle_request_with_toolbox(
        &self,
        req: JsonRpcRequest,
        toolbox: &CloudSqlToolbox,
    ) -> Option<JsonRpcResponse> {
        let id = req.id?;
        self.metrics.inc_mcp_request();

        if req.jsonrpc != "2.0" {
            return Some(JsonRpcResponse::err(
                id,
                -32600,
                "invalid jsonrpc version; expected '2.0'",
                None,
            ));
        }

        match req.method.as_str() {
            "initialize" => Some(JsonRpcResponse::ok(
                id,
                json!({
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": { "listChanged": false },
                        "resources": { "subscribe": false, "listChanged": false },
                        "prompts": { "listChanged": false }
                    },
                    "serverInfo": {
                        "name": self.name,
                        "version": self.version
                    },
                    "instructions": "Use MCP resources (cloudsql://schema, cloudsql://table/{schema}/{table}, cloudsql://semantic/catalog) or list_tables/describe_table for progressive schema discovery. Use explain_query, compare_plans, query_readonly, query_metric, vector_search, lint_migration, or diagnose_performance for safe, firewalled Google Cloud SQL access."
                }),
            )),
            "ping" => Some(JsonRpcResponse::ok(id, json!({}))),
            "tools/list" => {
                let tools = toolbox.tool_definitions();
                Some(JsonRpcResponse::ok(id, json!({ "tools": tools })))
            }
            "tools/call" => {
                let started = Instant::now();
                let params = req.params.unwrap_or_else(|| json!({}));
                let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
                    return Some(JsonRpcResponse::err(
                        id,
                        -32602,
                        "tools/call missing required params.name",
                        None,
                    ));
                };
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let call_result = toolbox.call_tool(tool_name, &args).await;
                self.metrics
                    .record_tool_call(call_result.is_error, started.elapsed().as_millis() as u64);
                if let Some(crate::protocol::McpContent::Text { text }) =
                    call_result.content.first()
                {
                    if call_result.is_error
                        && (text.contains("GUARD_POLICY_VIOLATION")
                            || text.contains("GUARD_TENANT_SCOPE_VIOLATION")
                            || text.contains("GUARD_QUOTA_EXCEEDED"))
                    {
                        self.metrics.inc_firewall_denial();
                    }
                    if let Ok(parsed) = serde_json::from_str::<Value>(text) {
                        if let Some(hits) = parsed
                            .pointer("/data/prompt_injection_findings")
                            .and_then(Value::as_array)
                        {
                            self.metrics.add_prompt_injections(hits.len() as u64);
                        }
                    }
                }
                let value = serde_json::to_value(call_result).unwrap_or_else(|e| {
                    json!({
                        "content": [{ "type": "text", "text": format!("serialization error: {e}") }],
                        "isError": true
                    })
                });
                Some(JsonRpcResponse::ok(id, value))
            }
            "resources/list" => {
                let resources = toolbox.list_resources();
                Some(JsonRpcResponse::ok(id, json!({ "resources": resources })))
            }
            "resources/templates/list" => {
                let templates = toolbox.list_resource_templates();
                Some(JsonRpcResponse::ok(
                    id,
                    json!({ "resourceTemplates": templates }),
                ))
            }
            "resources/read" => {
                self.metrics.inc_resource_read();
                let params = req.params.unwrap_or_else(|| json!({}));
                let Some(uri) = params.get("uri").and_then(Value::as_str) else {
                    return Some(JsonRpcResponse::err(
                        id,
                        -32602,
                        "resources/read missing required params.uri",
                        None,
                    ));
                };
                match toolbox.read_resource(uri).await {
                    Ok(content) => Some(JsonRpcResponse::ok(id, json!({ "contents": [content] }))),
                    Err(err) => Some(JsonRpcResponse::err(id, -32602, err, None)),
                }
            }
            "prompts/list" => {
                let prompts = toolbox.list_prompts();
                Some(JsonRpcResponse::ok(id, json!({ "prompts": prompts })))
            }
            "prompts/get" => {
                self.metrics.inc_prompt_get();
                let params = req.params.unwrap_or_else(|| json!({}));
                let Some(name) = params.get("name").and_then(Value::as_str) else {
                    return Some(JsonRpcResponse::err(
                        id,
                        -32602,
                        "prompts/get missing required params.name",
                        None,
                    ));
                };
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                match toolbox.get_prompt(name, &args) {
                    Ok((description, messages)) => Some(JsonRpcResponse::ok(
                        id,
                        json!({
                            "description": description,
                            "messages": messages
                        }),
                    )),
                    Err(err) => Some(JsonRpcResponse::err(id, -32602, err, None)),
                }
            }
            other => Some(JsonRpcResponse::err(
                id,
                -32601,
                format!("method not found: '{other}'"),
                None,
            )),
        }
    }

    /// Serve line-delimited JSON-RPC 2.0 MCP frames over `stdin` / `stdout`.
    pub async fn serve_stdio(&self) -> std::io::Result<()> {
        info!("cloud-sql-mcp listening on stdio");
        self.serve_io(tokio::io::stdin(), tokio::io::stdout()).await
    }

    /// Serve line-delimited JSON-RPC 2.0 MCP frames over any async reader/writer pair (powers
    /// [`McpServer::serve_stdio`] and deterministic in-memory `tokio::io::duplex` tests).
    pub async fn serve_io<R, W>(&self, reader: R, mut writer: W) -> std::io::Result<()>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut lines = BufReader::new(reader).lines();

        while let Some(line) = lines.next_line().await? {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let response = match serde_json::from_str::<JsonRpcRequest>(trimmed) {
                Ok(req) => self.handle_request(req).await,
                Err(err) => Some(JsonRpcResponse::err(
                    Value::Null,
                    -32700,
                    format!("JSON parse error: {err}"),
                    None,
                )),
            };
            if let Some(resp) = response {
                let serialized = serde_json::to_string(&resp)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                writer.write_all(serialized.as_bytes()).await?;
                writer.write_all(b"\n").await?;
                writer.flush().await?;
            }
        }
        Ok(())
    }

    /// Serve Streamable HTTP MCP requests (`POST /mcp`) and health checks (`GET /healthz`) on
    /// `bind_addr` (ideal for Cloud Run / GKE hosted MCP servers).
    pub async fn serve_http(&self, bind_addr: SocketAddr) -> std::io::Result<()> {
        let listener = TcpListener::bind(bind_addr).await?;
        self.serve_http_listener(listener).await
    }

    /// Serve Streamable HTTP MCP requests on an already-bound [`TcpListener`].
    pub async fn serve_http_listener(&self, listener: TcpListener) -> std::io::Result<()> {
        self.serve_http_with_shutdown(listener, std::future::pending::<()>())
            .await
    }

    /// Serve Streamable HTTP MCP + Data API requests until `shutdown` resolves (enables graceful
    /// `SIGTERM` draining on Google Cloud Run and GKE).
    pub async fn serve_http_with_shutdown<F>(
        &self,
        listener: TcpListener,
        shutdown: F,
    ) -> std::io::Result<()>
    where
        F: Future<Output = ()>,
    {
        let addr = listener.local_addr()?;
        info!(
            addr = %addr,
            auth_enabled = self.http_auth_token.is_some(),
            data_api_enabled = self.data_api.enabled,
            "cloud-sql-mcp Streamable HTTP listening on /mcp"
        );

        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    info!("received shutdown signal; stopping cloud-sql-mcp HTTP listener");
                    return Ok(());
                }
                accept_res = listener.accept() => {
                    let (mut stream, peer) = accept_res?;
                    let server = self.clone();
                    tokio::spawn(async move {
                        if let Err(err) = handle_http_conn(&mut stream, &server).await {
                            debug!(peer = %peer, error = %err, "HTTP MCP connection ended");
                        }
                    });
                }
            }
        }
    }

    fn authenticate(
        &self,
        auth_header: Option<&str>,
    ) -> std::result::Result<Option<AuthenticatedPrincipal>, String> {
        if let Some(verifier) = &self.oidc_verifier {
            let Some(header) = auth_header else {
                return Err("unauthorized: missing Authorization Bearer JWT".to_string());
            };
            let Some(token) = header.strip_prefix("Bearer ") else {
                return Err("unauthorized: expected Bearer JWT token".to_string());
            };
            let principal = verifier.verify_token(token)?;
            return Ok(Some(principal));
        }

        if let Some(expected) = &self.http_auth_token {
            let Some(header) = auth_header else {
                return Err("unauthorized: invalid or missing Bearer token".to_string());
            };
            let Some(provided) = header.strip_prefix("Bearer ") else {
                return Err("unauthorized: invalid or missing Bearer token".to_string());
            };
            if !constant_time_eq(provided.as_bytes(), expected.as_bytes()) {
                return Err("unauthorized: invalid or missing Bearer token".to_string());
            }
        }
        Ok(None)
    }

    fn toolbox_for_principal(&self, principal: Option<&AuthenticatedPrincipal>) -> CloudSqlToolbox {
        if let (Some(p), Some(verifier)) = (principal, &self.oidc_verifier) {
            if let (Some(col), Some(tenant_val)) =
                (verifier.tenant_column(), p.tenant_id.as_deref())
            {
                return self.toolbox.scoped_to_tenant(
                    col,
                    tenant_val,
                    Some(p.identity_label().to_string()),
                );
            }
        }
        (*self.toolbox).clone()
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn handle_http_conn(
    stream: &mut tokio::net::TcpStream,
    server: &McpServer,
) -> std::io::Result<()> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = match timeout(HTTP_READ_TIMEOUT, stream.read(&mut tmp)).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return write_http(stream, 408, br#"{"error":"request read timeout"}"#).await;
            }
        };
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            return write_http(stream, 431, br#"{"error":"headers too large"}"#).await;
        }
    };

    let head = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = head.lines();
    let req_line = lines.next().unwrap_or_default();
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let raw_path = parts.next().unwrap_or_default();
    let path = raw_path.split('?').next().unwrap_or(raw_path);

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    if content_len > MAX_HTTP_BODY_BYTES {
        return write_http(
            stream,
            413,
            br#"{"error":"payload too large; maximum body size is 2 MiB"}"#,
        )
        .await;
    }

    let mut body = buf[header_end..].to_vec();
    while body.len() < content_len {
        let n = match timeout(HTTP_READ_TIMEOUT, stream.read(&mut tmp)).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return write_http(stream, 408, br#"{"error":"request body timeout"}"#).await;
            }
        };
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);

    if method == "GET" && path == "/healthz" {
        return write_http(
            stream,
            200,
            serde_json::to_vec(&json!({
                "status": "ok",
                "server": "cloud-sql-mcp",
                "data_api_enabled": server.data_api.enabled,
                "approvals_enabled": server.toolbox.approval_queue().is_some(),
                "semantic_layer_enabled": server.toolbox.semantic_layer().is_some(),
                "memory_enabled": server.toolbox.memory_store().is_some(),
                "oidc_enabled": server.oidc_verifier.is_some(),
                "ui_enabled": server.ui_enabled,
            }))
            .unwrap_or_default()
            .as_slice(),
        )
        .await;
    }

    if method == "GET" && (path == "/ui" || path == "/ui/") && server.ui_enabled {
        return write_http_with_content_type(
            stream,
            200,
            "text/html; charset=utf-8",
            render_console_html().as_bytes(),
        )
        .await;
    }

    if method == "GET" && path == "/metrics" {
        let body_text = server.metrics.render_prometheus();
        return write_http_with_content_type(
            stream,
            200,
            "text/plain; version=0.0.4; charset=utf-8",
            body_text.as_bytes(),
        )
        .await;
    }

    if method == "GET" && path == "/.well-known/oauth-protected-resource" {
        if let Some(meta) = &server.oauth_metadata {
            let bytes = serde_json::to_vec(meta.as_ref()).unwrap_or_default();
            return write_http(stream, 200, &bytes).await;
        }
        return write_http(
            stream,
            404,
            br#"{"error":"OAuth 2.1 protected resource metadata not configured"}"#,
        )
        .await;
    }

    // Live AI Firewall Audit stream endpoint (`GET /v1/audit`)
    if method == "GET" && path == "/v1/audit" {
        if let Err(msg) = server.authenticate(headers.get("authorization").map(String::as_str)) {
            server.metrics.inc_auth_failure();
            let bytes = serde_json::to_vec(&json!({ "error": msg })).unwrap_or_default();
            return write_http(stream, 401, &bytes).await;
        }
        let events = server
            .audit_viewer
            .as_ref()
            .map(|s| s.events())
            .unwrap_or_default();
        let bytes = serde_json::to_vec(&json!({ "events": events })).unwrap_or_default();
        return write_http(stream, 200, &bytes).await;
    }

    // Human-in-the-Loop (HITL) Write Approval Queue routes (Bearer or OIDC RBAC Separation of Duties)
    if server.toolbox.approval_queue().is_some()
        && (path == "/v1/approvals" || path.starts_with("/v1/approvals/"))
    {
        let principal = match server.authenticate(headers.get("authorization").map(String::as_str))
        {
            Ok(p) => p,
            Err(msg) => {
                server.metrics.inc_auth_failure();
                let bytes = serde_json::to_vec(&json!({ "error": msg })).unwrap_or_default();
                return write_http(stream, 401, &bytes).await;
            }
        };
        return handle_approvals_route(stream, server, principal.as_ref(), method, path, &body)
            .await;
    }

    // Stateless Serverless HTTP Data API routes (same Bearer / OIDC JWT auth + dynamic tenant scope)
    if server.data_api.enabled && path.starts_with("/v1/") {
        let principal = match server.authenticate(headers.get("authorization").map(String::as_str))
        {
            Ok(p) => p,
            Err(msg) => {
                server.metrics.inc_auth_failure();
                let bytes = serde_json::to_vec(&json!({ "error": msg })).unwrap_or_default();
                return write_http(stream, 401, &bytes).await;
            }
        };
        let scoped_tb = server.toolbox_for_principal(principal.as_ref());
        return handle_data_api_route(stream, server, &scoped_tb, method, path, &body).await;
    }

    if method == "POST" && (path == "/mcp" || path == "/") {
        let principal = match server.authenticate(headers.get("authorization").map(String::as_str))
        {
            Ok(p) => p,
            Err(msg) => {
                server.metrics.inc_auth_failure();
                let bytes = serde_json::to_vec(&json!({ "error": msg })).unwrap_or_default();
                return write_http(stream, 401, &bytes).await;
            }
        };
        let scoped_tb = server.toolbox_for_principal(principal.as_ref());

        match serde_json::from_slice::<JsonRpcRequest>(&body) {
            Ok(req) => match server.handle_request_with_toolbox(req, &scoped_tb).await {
                Some(resp) => {
                    let bytes = serde_json::to_vec(&resp).unwrap_or_default();
                    return write_http(stream, 200, &bytes).await;
                }
                None => {
                    return write_http(stream, 202, b"").await;
                }
            },
            Err(err) => {
                warn!(error = %err, "invalid JSON-RPC body on /mcp");
                let err_resp = JsonRpcResponse::err(
                    Value::Null,
                    -32700,
                    format!("JSON parse error: {err}"),
                    None,
                );
                let bytes = serde_json::to_vec(&err_resp).unwrap_or_default();
                return write_http(stream, 400, &bytes).await;
            }
        }
    }

    write_http(
        stream,
        404,
        br#"{"error":"not found; use POST /mcp or GET /healthz"}"#,
    )
    .await
}

async fn handle_data_api_route(
    stream: &mut tokio::net::TcpStream,
    server: &McpServer,
    toolbox: &CloudSqlToolbox,
    method: &str,
    path: &str,
    body: &[u8],
) -> std::io::Result<()> {
    if method == "GET" && path == "/v1/endpoints" {
        let payload = endpoints_catalog_json(&server.data_api);
        let bytes = serde_json::to_vec(&payload).unwrap_or_default();
        return write_http(stream, 200, &bytes).await;
    }

    if method == "POST" && path == "/v1/query" {
        let started = Instant::now();
        let req: DataApiQueryRequest = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(err) => {
                server
                    .metrics
                    .record_data_api(true, started.elapsed().as_millis() as u64);
                let bytes = serde_json::to_vec(&json!({
                    "error": format!("invalid /v1/query JSON payload: {err}")
                }))
                .unwrap_or_default();
                return write_http(stream, 400, &bytes).await;
            }
        };
        let bound_sql = match bind_positional_params(&req.sql, &req.params) {
            Ok(s) => s,
            Err(err) => {
                server
                    .metrics
                    .record_data_api(true, started.elapsed().as_millis() as u64);
                let bytes = serde_json::to_vec(&json!({ "error": err })).unwrap_or_default();
                return write_http(stream, 400, &bytes).await;
            }
        };
        return match toolbox.execute_readonly_sql(&bound_sql).await {
            Ok(res) => {
                server
                    .metrics
                    .record_data_api(false, started.elapsed().as_millis() as u64);
                server
                    .metrics
                    .add_prompt_injections(res.data.prompt_injection_findings.len() as u64);
                let bytes = serde_json::to_vec(&res).unwrap_or_default();
                write_http(stream, 200, &bytes).await
            }
            Err(err) => {
                server
                    .metrics
                    .record_data_api(true, started.elapsed().as_millis() as u64);
                let (status, payload) = guard_err_http(err);
                if status == 403 || status == 429 {
                    server.metrics.inc_firewall_denial();
                }
                let bytes = serde_json::to_vec(&payload).unwrap_or_default();
                write_http(stream, status, &bytes).await
            }
        };
    }

    if method == "POST" && path == "/v1/batch" {
        let req: DataApiBatchRequest = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(err) => {
                let bytes = serde_json::to_vec(&json!({
                    "error": format!("invalid /v1/batch JSON payload: {err}")
                }))
                .unwrap_or_default();
                return write_http(stream, 400, &bytes).await;
            }
        };

        let mut results = Vec::with_capacity(req.queries.len());
        for q in &req.queries {
            let bound_sql = match bind_positional_params(&q.sql, &q.params) {
                Ok(s) => s,
                Err(err) => {
                    results.push(json!({ "ok": false, "error": err }));
                    continue;
                }
            };
            match toolbox.execute_readonly_sql(&bound_sql).await {
                Ok(res) => results.push(json!({ "ok": true, "result": res })),
                Err(err) => {
                    let (_, payload) = guard_err_http(err);
                    results.push(json!({ "ok": false, "error": payload }));
                }
            }
        }
        let bytes = serde_json::to_vec(&json!({ "results": results })).unwrap_or_default();
        return write_http(stream, 200, &bytes).await;
    }

    if method == "POST" {
        if let Some(ep_name) = path.strip_prefix("/v1/endpoints/") {
            let Some(ep) = server.data_api.endpoints.iter().find(|e| e.name == ep_name) else {
                let bytes = serde_json::to_vec(&json!({
                    "error": format!("named endpoint '{ep_name}' not found")
                }))
                .unwrap_or_default();
                return write_http(stream, 404, &bytes).await;
            };

            let args_val: Value = if body.is_empty() {
                json!({})
            } else {
                match serde_json::from_slice(body) {
                    Ok(v) => v,
                    Err(err) => {
                        let bytes = serde_json::to_vec(&json!({
                            "error": format!("invalid JSON body: {err}")
                        }))
                        .unwrap_or_default();
                        return write_http(stream, 400, &bytes).await;
                    }
                }
            };
            let args_map = args_val.as_object().cloned().unwrap_or_default();
            let bound_sql = match bind_named_params(ep, &args_map) {
                Ok(s) => s,
                Err(err) => {
                    let bytes = serde_json::to_vec(&json!({ "error": err })).unwrap_or_default();
                    return write_http(stream, 400, &bytes).await;
                }
            };

            let cache_key = format!("{}::{}", ep.name, bound_sql);
            if ep.cache_ttl_secs > 0 {
                if let Some(cached) = server.endpoint_cache.get(&cache_key) {
                    server.metrics.record_endpoint_cache(true);
                    let bytes = serde_json::to_vec(&json!({
                        "endpoint": ep.name,
                        "cached": true,
                        "result": cached,
                    }))
                    .unwrap_or_default();
                    return write_http(stream, 200, &bytes).await;
                }
            }
            server.metrics.record_endpoint_cache(false);

            return match toolbox.execute_readonly_sql(&bound_sql).await {
                Ok(res) => {
                    let res_val = serde_json::to_value(&res).unwrap_or(Value::Null);
                    server
                        .endpoint_cache
                        .insert(cache_key, res_val.clone(), ep.cache_ttl_secs);
                    let bytes = serde_json::to_vec(&json!({
                        "endpoint": ep.name,
                        "cached": false,
                        "result": res_val,
                    }))
                    .unwrap_or_default();
                    write_http(stream, 200, &bytes).await
                }
                Err(err) => {
                    let (status, payload) = guard_err_http(err);
                    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
                    write_http(stream, status, &bytes).await
                }
            };
        }
    }

    write_http(
        stream,
        404,
        br#"{"error":"unknown Data API route; use POST /v1/query, POST /v1/batch, GET /v1/endpoints, or POST /v1/endpoints/<name>"}"#,
    )
    .await
}

async fn handle_approvals_route(
    stream: &mut tokio::net::TcpStream,
    server: &McpServer,
    principal: Option<&AuthenticatedPrincipal>,
    method: &str,
    path: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let Some(queue) = server.toolbox.approval_queue() else {
        return write_http(
            stream,
            404,
            br#"{"error":"HITL write approval queue is not enabled"}"#,
        )
        .await;
    };

    if method == "GET" && path == "/v1/approvals" {
        let proposals = queue.list(None);
        let bytes = serde_json::to_vec(&json!({ "proposals": proposals })).unwrap_or_default();
        return write_http(stream, 200, &bytes).await;
    }

    if let Some(rest) = path.strip_prefix("/v1/approvals/") {
        if method == "GET" && !rest.contains('/') {
            return match queue.get(rest) {
                Some(prop) => {
                    let bytes = serde_json::to_vec(&prop).unwrap_or_default();
                    write_http(stream, 200, &bytes).await
                }
                None => write_http(stream, 404, br#"{"error":"proposal not found"}"#).await,
            };
        }

        if method == "POST" {
            // Separation of Duties: when OIDC RBAC is configured, only verified human approvers
            // may approve, reject, or execute write proposals (agents cannot self-approve!).
            if let Some(p) = principal {
                if !p.is_approver {
                    server.metrics.inc_firewall_denial();
                    let bytes = serde_json::to_vec(&json!({
                        "error_code": "SEPARATION_OF_DUTIES_VIOLATION",
                        "message": format!(
                            "principal '{}' is not authorized to approve, reject, or execute HITL write proposals",
                            p.identity_label()
                        )
                    }))
                    .unwrap_or_default();
                    return write_http(stream, 403, &bytes).await;
                }
            }

            let payload: Value = if body.is_empty() {
                json!({})
            } else {
                match serde_json::from_slice(body) {
                    Ok(v) => v,
                    Err(err) => {
                        let bytes = serde_json::to_vec(&json!({
                            "error": format!("invalid JSON body: {err}")
                        }))
                        .unwrap_or_default();
                        return write_http(stream, 400, &bytes).await;
                    }
                }
            };

            if let Some((id, action)) = rest.split_once('/') {
                match action {
                    "approve" => {
                        let approver = principal
                            .map(|p| p.identity_label())
                            .or_else(|| payload.get("approver").and_then(Value::as_str))
                            .unwrap_or("");
                        let expected_sha = payload.get("sql_sha256").and_then(Value::as_str);
                        return match queue.approve(id, approver, expected_sha) {
                            Ok(prop) => {
                                let bytes = serde_json::to_vec(&prop).unwrap_or_default();
                                write_http(stream, 200, &bytes).await
                            }
                            Err(err) => {
                                let (status, body) = guard_err_http(err);
                                let bytes = serde_json::to_vec(&body).unwrap_or_default();
                                write_http(stream, status, &bytes).await
                            }
                        };
                    }
                    "reject" => {
                        let reviewer = principal
                            .map(|p| p.identity_label())
                            .or_else(|| {
                                payload
                                    .get("reviewer")
                                    .or_else(|| payload.get("approver"))
                                    .and_then(Value::as_str)
                            })
                            .unwrap_or("reviewer");
                        let reason = payload
                            .get("reason")
                            .and_then(Value::as_str)
                            .unwrap_or("rejected by human reviewer");
                        return match queue.reject(id, reviewer, reason) {
                            Ok(prop) => {
                                let bytes = serde_json::to_vec(&prop).unwrap_or_default();
                                write_http(stream, 200, &bytes).await
                            }
                            Err(err) => {
                                let (status, body) = guard_err_http(err);
                                let bytes = serde_json::to_vec(&body).unwrap_or_default();
                                write_http(stream, status, &bytes).await
                            }
                        };
                    }
                    "execute" => {
                        let Some(expected_sha) = payload.get("sql_sha256").and_then(Value::as_str)
                        else {
                            return write_http(
                                stream,
                                400,
                                br#"{"error":"missing required 'sql_sha256' in execute request body"}"#,
                            )
                            .await;
                        };
                        return match server
                            .toolbox
                            .execute_approved_proposal(id, expected_sha)
                            .await
                        {
                            Ok((proposal, rows_affected)) => {
                                let bytes = serde_json::to_vec(&json!({
                                    "proposal": proposal,
                                    "rows_affected": rows_affected,
                                }))
                                .unwrap_or_default();
                                write_http(stream, 200, &bytes).await
                            }
                            Err(err) => {
                                let (status, body) = guard_err_http(err);
                                let bytes = serde_json::to_vec(&body).unwrap_or_default();
                                write_http(stream, status, &bytes).await
                            }
                        };
                    }
                    _ => {}
                }
            }
        }
    }

    write_http(
        stream,
        404,
        br#"{"error":"unknown approvals route; use GET /v1/approvals, GET /v1/approvals/<id>, or POST /v1/approvals/<id>/{approve,reject,execute}"}"#,
    )
    .await
}

fn guard_err_http(err: cloud_sql_guard::GuardError) -> (u16, Value) {
    use cloud_sql_guard::GuardError;
    match err {
        GuardError::ReadOnlyViolation {
            statement_kind,
            reason,
        } => (
            403,
            json!({
                "error_code": "GUARD_READ_ONLY_VIOLATION",
                "statement_kind": statement_kind,
                "message": reason,
            }),
        ),
        GuardError::PolicyViolation { rule, detail } => (
            403,
            json!({
                "error_code": "GUARD_POLICY_VIOLATION",
                "rule": rule,
                "message": detail,
            }),
        ),
        GuardError::TenantScopeViolation { column, detail } => (
            403,
            json!({
                "error_code": "GUARD_TENANT_SCOPE_VIOLATION",
                "column": column,
                "message": detail,
            }),
        ),
        GuardError::QuotaExceeded {
            agent,
            limit_kind,
            limit,
            retry_after_secs,
        } => (
            429,
            json!({
                "error_code": "GUARD_QUOTA_EXCEEDED",
                "agent": agent,
                "limit_kind": limit_kind,
                "limit": limit,
                "retry_after_secs": retry_after_secs,
            }),
        ),
        GuardError::CostBudgetExceeded { verdict } => (
            403,
            json!({
                "error_code": "GUARD_COST_BUDGET_EXCEEDED",
                "verdict": verdict,
            }),
        ),
        other => (
            400,
            json!({
                "error_code": "GUARD_EXECUTION_ERROR",
                "message": other.to_string(),
            }),
        ),
    }
}

async fn write_http(
    stream: &mut tokio::net::TcpStream,
    status: u16,
    body: &[u8],
) -> std::io::Result<()> {
    write_http_with_content_type(stream, status, "application/json", body).await
}

async fn write_http_with_content_type(
    stream: &mut tokio::net::TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}
