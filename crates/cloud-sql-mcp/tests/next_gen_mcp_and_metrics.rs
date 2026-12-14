//! End-to-end integration test for Rank 1 & Rank 5b:
//! - MCP Resources (`resources/list`, `resources/templates/list`, `resources/read`)
//! - MCP Prompts (`prompts/list`, `prompts/get`)
//! - RFC 9728 OAuth 2.1 Protected Resource Metadata (`/.well-known/oauth-protected-resource`)
//! - Prometheus `/metrics` text exposition counters
//! - `pgvector` embedding token compaction (`<vector(16)>`) & Vector Index Advisor

use std::sync::Arc;

use cloud_sql_connector::{Dialer, RefreshStrategy, StaticTokenProvider};
use cloud_sql_guard::{
    analyze_insights, attach_vector_index_advice, format_columnar_result, ActivitySummary,
    GuardConfig, InsightsConfig, PiiRedactor, VectorColumnStat,
};
use cloud_sql_mcp::{CloudSqlToolbox, JsonRpcRequest, McpServer, OAuthProtectedResourceMetadata};
use serde_json::{json, Value};
use tokio::net::TcpListener;

#[tokio::test]
async fn mcp_resources_prompts_oauth_metadata_prometheus_metrics_and_vector_advisor() {
    let dialer = Dialer::builder()
        .with_token_provider(Arc::new(StaticTokenProvider::new("tok")))
        .with_refresh_strategy(RefreshStrategy::Lazy)
        .build()
        .await
        .unwrap();

    let server = McpServer::new(CloudSqlToolbox::dialer_only(dialer.clone()))
        .with_http_auth_token("metrics-test-token")
        .with_oauth_metadata(OAuthProtectedResourceMetadata {
            resource: "https://cloud-sql-mcp.example.run.app".to_string(),
            authorization_servers: vec!["https://accounts.google.com".to_string()],
            bearer_methods_supported: vec!["header".to_string()],
            scopes_supported: vec![
                "openid".to_string(),
                "https://www.googleapis.com/auth/sqlservice.login".to_string(),
            ],
        });

    // 1. initialize advertises tools, resources, and prompts capabilities
    let init = server
        .handle_request(JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(1)),
            method: "initialize".into(),
            params: Some(json!({})),
        })
        .await
        .unwrap();
    let caps = &init.result.unwrap()["capabilities"];
    assert!(caps.get("tools").is_some());
    assert!(caps.get("resources").is_some());
    assert!(caps.get("prompts").is_some());

    // 2. prompts/list + prompts/get
    let plist = server
        .handle_request(JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(2)),
            method: "prompts/list".into(),
            params: None,
        })
        .await
        .unwrap();
    let prompts = plist.result.unwrap()["prompts"].as_array().unwrap().clone();
    assert_eq!(prompts.len(), 4);

    let pget = server
        .handle_request(JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(3)),
            method: "prompts/get".into(),
            params: Some(json!({
                "name": "generate_sqlx_query",
                "arguments": { "table": "orders", "goal": "find paid orders for tenant" }
            })),
        })
        .await
        .unwrap();
    let msg_text = pget.result.unwrap()["messages"][0]["content"]["text"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(msg_text.contains("sqlx::query!"));
    assert!(msg_text.contains("orders"));

    // 3. HTTP endpoints: /.well-known/oauth-protected-resource + /metrics + 401 tracking
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_clone = server.clone();
    tokio::spawn(async move {
        let _ = srv_clone.serve_http_listener(listener).await;
    });

    let client = reqwest::Client::new();
    let base = format!("http://{addr}");

    let oauth: Value = client
        .get(format!("{base}/.well-known/oauth-protected-resource"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(oauth["resource"], "https://cloud-sql-mcp.example.run.app");
    assert_eq!(
        oauth["authorization_servers"][0],
        "https://accounts.google.com"
    );

    // Trigger one 401 auth failure so Prometheus counter increments
    let unauth = client
        .post(format!("{base}/mcp"))
        .json(&json!({"jsonrpc":"2.0","id":9,"method":"ping"}))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status().as_u16(), 401);

    let metrics_resp = client.get(format!("{base}/metrics")).send().await.unwrap();
    assert_eq!(metrics_resp.status().as_u16(), 200);
    let metrics_body = metrics_resp.text().await.unwrap();
    assert!(metrics_body.contains("cloud_sql_mcp_requests_total 3"));
    assert!(metrics_body.contains("cloud_sql_mcp_prompt_gets_total 1"));
    assert!(metrics_body.contains("cloud_sql_mcp_auth_failures_total 1"));

    // 4. pgvector token compaction & Vector Index Advisor
    let vec16 = "[0.1,0.2,0.3,0.4,0.5,0.6,0.7,0.8,0.9,1.0,1.1,1.2,1.3,1.4,1.5,1.6]";
    let compacted = format_columnar_result(
        vec!["id".into(), "embedding".into()],
        vec![vec![json!(1), json!(vec16)]],
        &GuardConfig::default(),
        &PiiRedactor::new(),
    );
    assert_eq!(compacted.compacted_vector_columns, vec!["embedding"]);
    assert_eq!(compacted.rows[0][1], json!("<vector(16)>"));

    let mut report = analyze_insights(
        "proj:us-central1:vec-pg",
        vec![],
        &[],
        &[],
        ActivitySummary::default(),
        vec![],
        &InsightsConfig::default(),
    );
    attach_vector_index_advice(
        &mut report,
        &[VectorColumnStat {
            schema: "public".into(),
            table: "documents".into(),
            column: "embedding".into(),
            dimensions: Some(1536),
            live_rows: 25_000,
            has_vector_index: false,
            index_method: None,
        }],
    );
    assert_eq!(report.unindexed_vector_columns.len(), 1);
    assert!(report.unindexed_vector_columns[0]
        .suggested_sql
        .contains("USING hnsw"));

    dialer.close().await;
}
