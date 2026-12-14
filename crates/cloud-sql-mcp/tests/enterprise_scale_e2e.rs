//! End-to-end integration tests for:
//! 1. Durable file-backed HITL ApprovalQueue + HMAC-SHA256 signed notification webhooks
//! 2. Cryptographic OIDC/JWT verification + per-request dynamic tenant scoping + Separation of Duties RBAC
//! 3. Embedded zero-dependency HITL & Audit Console (`GET /ui`) + Live Audit Stream (`GET /v1/audit`)
//! 4. `bb8`-pooled engine-locked read-only sessions (`with_readonly_pool`) + quantitative `compare_plans` MCP tool

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use cargo_cloud_sql::{CloudSqlEmulator, EmulatorConfig};
use chrono::Utc;
use cloud_sql_connector::{Dialer, IpType, RefreshStrategy, StaticTokenProvider};
use cloud_sql_guard::{
    compute_webhook_signature_hex, ApprovalQueue, ApprovalWebhookConfig, GuardConfig,
    InMemoryAuditSink, SafePgExecutor,
};
use cloud_sql_mcp::{
    sign_hs256_jwt, CloudSqlToolbox, JwksDocument, McpServer, OidcJwtVerifier, OidcVerifierConfig,
};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type CapturedWebhooks = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

async fn start_mock_webhook_receiver() -> (String, CapturedWebhooks) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured: CapturedWebhooks = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = Arc::clone(&captured);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let cap = Arc::clone(&cap_clone);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    let n = stream.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let content_len: usize = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                let sig = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("x-cloudsql-signature-256")
                            .then(|| v.trim().to_string())
                    })
                    .unwrap_or_default();
                let mut body = buf[header_end..].to_vec();
                while body.len() < content_len {
                    let n = stream.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    body.extend_from_slice(&tmp[..n]);
                }
                body.truncate(content_len);
                cap.lock().unwrap().push((sig, body));
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });

    (format!("http://{addr}/webhook"), captured)
}

#[tokio::test]
async fn oidc_rbac_durable_approvals_signed_webhooks_ui_audit_pooling_and_plan_diff_e2e() {
    let emulator = CloudSqlEmulator::start(EmulatorConfig {
        instance: "scale-proj:us-central1:prod-pg".to_string(),
        sqlite_path: None,
        init_sql: Some(
            "CREATE TABLE orders (id INTEGER PRIMARY KEY, tenant_id TEXT NOT NULL, status TEXT NOT NULL, amount INTEGER NOT NULL);
             INSERT INTO orders (id, tenant_id, status, amount) VALUES
               (1, 'acme', 'paid', 100),
               (2, 'acme', 'paid', 250),
               (3, 'globex', 'paid', 999);"
                .to_string(),
        ),
        admin_port: 0,
        proxy_port: 0,
        managed_pooling_enabled: false,
    })
    .await
    .unwrap();
    let ep = emulator.endpoints().clone();

    let dialer = Dialer::builder()
        .with_token_provider(Arc::new(StaticTokenProvider::new("scale-token")))
        .with_admin_api_base_url(&ep.admin_api_url)
        .with_server_port(ep.server_port)
        .with_iam_auth(true)
        .with_ip_type(IpType::Public)
        .with_refresh_strategy(RefreshStrategy::Lazy)
        .build()
        .await
        .unwrap();

    // Pooled read-only sessions + shared in-memory audit sink exposed on GET /v1/audit
    let audit_ring = Arc::new(InMemoryAuditSink::new());
    let exec = SafePgExecutor::new(
        dialer.clone(),
        &ep.instance,
        "mcp@scale-proj.iam.gserviceaccount.com",
        "orders",
    )
    .with_guard_config(GuardConfig {
        allow_dry_run: true,
        ..Default::default()
    })
    .with_audit_sink(Arc::clone(&audit_ring) as Arc<dyn cloud_sql_guard::AuditSink>)
    .with_readonly_pool(4);
    assert!(exec.has_readonly_pool());

    // Durable file-backed ApprovalQueue + HMAC-SHA256 signed webhook receiver
    let approvals_path =
        std::env::temp_dir().join(format!("csql_scale_approvals_{}.json", std::process::id()));
    let _ = std::fs::remove_file(&approvals_path);
    let (webhook_url, captured_webhooks) = start_mock_webhook_receiver().await;
    let webhook_secret = "test-hmac-signing-key";

    let queue = ApprovalQueue::open_file(&approvals_path)
        .unwrap()
        .with_webhook(ApprovalWebhookConfig {
            url: webhook_url,
            secret: Some(webhook_secret.to_string()),
            timeout_secs: 5,
        });

    let toolbox = CloudSqlToolbox::with_executor(exec).with_approval_queue(queue);

    // OIDC verifier with dynamic tenant scoping + Separation of Duties RBAC
    let jwt_secret = "oidc_hs256_test_signing_key";
    let mut approvers = HashSet::new();
    approvers.insert("sre@acme.com".to_string());
    let oidc = OidcJwtVerifier::new(OidcVerifierConfig {
        allowed_issuers: vec!["https://accounts.google.com".into()],
        expected_audience: Some("https://cloud-sql-mcp.run.app".into()),
        jwks: JwksDocument::default(),
        hs256_secret: Some(jwt_secret.to_string()),
        tenant_claim: "tenant_id".into(),
        tenant_column: Some("tenant_id".into()),
        approver_emails: approvers,
        approver_roles: HashSet::new(),
        clock_skew_secs: 60,
    });

    let server = McpServer::new(toolbox)
        .with_oidc_verifier(oidc)
        .with_ui_enabled(true)
        .with_audit_viewer(Arc::clone(&audit_ring));

    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_clone = server.clone();
    let handle = tokio::spawn(async move {
        let _ = srv_clone.serve_http_listener(listener).await;
    });

    let http = reqwest::Client::new();
    let base = format!("http://{addr}");
    let exp = Utc::now().timestamp() + 300;

    let agent_jwt = sign_hs256_jwt(
        jwt_secret,
        &json!({
            "iss": "https://accounts.google.com",
            "aud": "https://cloud-sql-mcp.run.app",
            "sub": "agent-worker-1",
            "email": "billing-agent@acme.com",
            "tenant_id": "acme",
            "exp": exp
        }),
    );
    let sre_jwt = sign_hs256_jwt(
        jwt_secret,
        &json!({
            "iss": "https://accounts.google.com",
            "aud": "https://cloud-sql-mcp.run.app",
            "sub": "human-sre-1",
            "email": "sre@acme.com",
            "tenant_id": "acme",
            "role": "sre",
            "exp": exp
        }),
    );

    // 1. Embedded HITL & Firewall Console at GET /ui
    let ui_resp = http.get(format!("{base}/ui")).send().await.unwrap();
    assert_eq!(ui_resp.status().as_u16(), 200);
    let ui_html = ui_resp.text().await.unwrap();
    assert!(ui_html.contains("Cloud SQL Guard — HITL Approval"));

    // 2. Dynamic per-request OIDC tenant scoping: acme succeeds, globex is blocked!
    let ok_query: Value = http
        .post(format!("{base}/mcp"))
        .bearer_auth(&agent_jwt)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "query_readonly",
                "arguments": { "sql": "SELECT id, amount FROM orders WHERE tenant_id = 'acme' ORDER BY id" }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_ne!(ok_query["result"]["isError"], json!(true));
    let ok_payload: Value =
        serde_json::from_str(ok_query["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(ok_payload["data"]["rows_returned"], json!(2));

    let cross_tenant: Value = http
        .post(format!("{base}/mcp"))
        .bearer_auth(&agent_jwt)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "query_readonly",
                "arguments": { "sql": "SELECT id, amount FROM orders WHERE tenant_id = 'globex'" }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cross_tenant["result"]["isError"], json!(true));
    assert!(cross_tenant["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("GUARD_TENANT_SCOPE_VIOLATION"));

    // 3. Quantitative compare_plans MCP tool over pooled read-only sessions
    let cmp_resp: Value = http
        .post(format!("{base}/mcp"))
        .bearer_auth(&agent_jwt)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "compare_plans",
                "arguments": {
                    "sql_before": "SELECT id FROM orders WHERE tenant_id = 'acme'",
                    "sql_after": "SELECT id FROM orders WHERE tenant_id = 'acme' AND id = 1"
                }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_ne!(cmp_resp["result"]["isError"], json!(true));
    let cmp_payload: Value =
        serde_json::from_str(cmp_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert!(cmp_payload.get("cost_delta").is_some());

    // 4. Agent stages proposal -> HMAC-SHA256 webhook delivered + persisted to disk!
    let stage_resp: Value = http
        .post(format!("{base}/mcp"))
        .bearer_auth(&agent_jwt)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "propose_write",
                "arguments": {
                    "sql": "UPDATE orders SET status = 'refunded' WHERE id = 2",
                    "reason": "Duplicate invoice refund",
                    "idempotency_key": "scale-refund-2"
                }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let stage_payload: Value =
        serde_json::from_str(stage_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let pid = stage_payload["proposal"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let sha = stage_payload["proposal"]["sql_sha256"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(stage_payload["webhook"]["delivered"], json!(true));

    // Verify cryptographic HMAC-SHA256 webhook signature on captured delivery
    {
        let deliveries = captured_webhooks.lock().unwrap();
        assert_eq!(deliveries.len(), 1);
        let (sig_header, body_bytes) = &deliveries[0];
        let expected_sig = format!(
            "sha256={}",
            compute_webhook_signature_hex(webhook_secret, body_bytes)
        );
        assert_eq!(sig_header, &expected_sig);
    }

    // Verify durable persistence on disk survives cold reload
    let reloaded_q = ApprovalQueue::open_file(&approvals_path).unwrap();
    assert!(reloaded_q.get(&pid).is_some());

    // 5. Separation of Duties: agent JWT CANNOT approve its own write (403 Forbidden!)
    let self_approve = http
        .post(format!("{base}/v1/approvals/{pid}/approve"))
        .bearer_auth(&agent_jwt)
        .json(&json!({ "approver": "sre@acme.com", "sql_sha256": sha }))
        .send()
        .await
        .unwrap();
    assert_eq!(self_approve.status().as_u16(), 403);

    // Verified human SRE JWT approves and executes!
    let sre_approve = http
        .post(format!("{base}/v1/approvals/{pid}/approve"))
        .bearer_auth(&sre_jwt)
        .json(&json!({ "sql_sha256": sha }))
        .send()
        .await
        .unwrap();
    assert_eq!(sre_approve.status().as_u16(), 200);
    let approved_json: Value = sre_approve.json().await.unwrap();
    assert_eq!(approved_json["approved_by"], json!("sre@acme.com"));

    let sre_exec = http
        .post(format!("{base}/v1/approvals/{pid}/execute"))
        .bearer_auth(&sre_jwt)
        .json(&json!({ "sql_sha256": sha }))
        .send()
        .await
        .unwrap();
    assert_eq!(sre_exec.status().as_u16(), 200);

    // 6. Live Audit Stream endpoint returns recorded Allow & Deny events
    let audit_resp: Value = http
        .get(format!("{base}/v1/audit"))
        .bearer_auth(&sre_jwt)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let events = audit_resp["events"].as_array().unwrap();
    assert!(events.len() >= 2);
    assert!(events.iter().any(|e| e["decision"] == json!("deny")));
    assert!(events.iter().any(|e| e["decision"] == json!("allow")));

    let _ = std::fs::remove_file(&approvals_path);
    handle.abort();
    dialer.close().await;
    emulator.shutdown().await;
}
