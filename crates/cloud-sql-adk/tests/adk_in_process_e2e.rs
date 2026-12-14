//! End-to-end in-process test for `cloud-sql-adk` (ZERO CLI commands, ZERO HTTP server, ZERO
//! proxy sidecar): tests dynamic ADK session tool filtering, Gemini/OpenAI schema export,
//! Semantic Layer `query_metric`, tenant-enforced `ToolContext` memory isolation, workflow
//! checkpoint time-travel, and in-process HITL SHA-256 write approvals against real SQLite over
//! mTLS 1.3.

use std::sync::Arc;

use cargo_cloud_sql::{CloudSqlEmulator, EmulatorConfig};
use cloud_sql_adk::{
    AdkSessionContext, AdkToolset, CloudSqlAdkMemoryService, CloudSqlAdkToolset, Dialer,
    GuardConfig, InMemoryAuditSink, IpType, ProposalStatus, RefreshStrategy, SemanticDimension,
    SemanticEntity, SemanticJoin, SemanticLayer, SemanticMetric,
};
use cloud_sql_connector::StaticTokenProvider;
use serde_json::{json, Value};

fn demo_semantic_layer() -> SemanticLayer {
    SemanticLayer {
        entities: vec![
            SemanticEntity {
                name: "orders".into(),
                table: "orders".into(),
                primary_key: "id".into(),
                description: "Orders".into(),
                joins: vec![SemanticJoin {
                    target_entity: "users".into(),
                    join_type: "LEFT".into(),
                    on_clause: "orders.user_id = users.id".into(),
                }],
            },
            SemanticEntity {
                name: "users".into(),
                table: "users".into(),
                primary_key: "id".into(),
                description: "Users".into(),
                joins: vec![],
            },
        ],
        dimensions: vec![SemanticDimension {
            name: "plan_tier".into(),
            entity: "users".into(),
            sql_expr: "users.tier".into(),
            data_type: "string".into(),
            description: "Plan tier".into(),
        }],
        metrics: vec![SemanticMetric {
            name: "net_revenue_cents".into(),
            entity: "orders".into(),
            sql_expr: "SUM(orders.amount_cents)".into(),
            description: "Paid revenue in cents".into(),
            required_filters: vec!["orders.status = 'paid'".into()],
            allowed_dimensions: vec!["plan_tier".into()],
        }],
    }
}

#[tokio::test]
async fn in_process_rust_adk_toolset_e2e_zero_cli() {
    let emulator = CloudSqlEmulator::start(EmulatorConfig {
        instance: "adk-proj:us-central1:prod-pg".to_string(),
        sqlite_path: None,
        init_sql: Some(
            "CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL, tier TEXT NOT NULL);
             CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, status TEXT NOT NULL, amount_cents INTEGER NOT NULL);
             INSERT INTO users (id, email, tier) VALUES (1, 'ceo@acme.com', 'enterprise');
             INSERT INTO orders (id, user_id, status, amount_cents) VALUES
               (1, 1, 'paid', 25000),
               (2, 1, 'paid', 10000);"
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
        .with_token_provider(Arc::new(StaticTokenProvider::new("adk-token")))
        .with_admin_api_base_url(&ep.admin_api_url)
        .with_server_port(ep.server_port)
        .with_iam_auth(true)
        .with_ip_type(IpType::Public)
        .with_refresh_strategy(RefreshStrategy::Lazy)
        .build()
        .await
        .unwrap();

    let memory_svc = CloudSqlAdkMemoryService::in_memory().await.unwrap();
    let audit_sink = Arc::new(InMemoryAuditSink::new());

    // Build toolset 100% in-process — no CLI, no HTTP server, no sidecar!
    let toolset = CloudSqlAdkToolset::builder()
        .name("prod_cloud_sql")
        .dialer(dialer.clone())
        .instance(&ep.instance)
        .user("adk-agent@adk-proj.iam.gserviceaccount.com")
        .database("appdb")
        .iam_auth(true)
        .guard_config(GuardConfig {
            allow_dry_run: true,
            redact_pii: true,
            ..Default::default()
        })
        .audit_sink(audit_sink.clone())
        .with_approvals_enabled(true)
        .with_semantic_layer(demo_semantic_layer())
        .with_memory_store(memory_svc.inner_store().clone())
        .tool_prefix("prod_")
        .agent_identity("billing-adk-agent", Some("gemini-2.5-flash".into()))
        .build()
        .await
        .unwrap();

    // 1. Dynamic ReadonlyContext gating: allow_write_proposals=false hides prod_propose_write
    let ro_ctx = Arc::new(
        AdkSessionContext::new("billing-adk-agent", "session-1")
            .with_tenant("acme")
            .with_user("alice")
            .with_state("allow_write_proposals", json!(false)),
    );
    let ro_tools = toolset.tools(ro_ctx.clone()).await.unwrap();
    let ro_names: Vec<&str> = ro_tools.iter().map(|t| t.name()).collect();
    assert!(ro_names.contains(&"prod_query_readonly"));
    assert!(ro_names.contains(&"prod_query_metric"));
    assert!(!ro_names.contains(&"prod_propose_write"));

    // 2. Session with allow_write_proposals=true exposes prod_propose_write (marked requires_confirmation=true)
    let rw_ctx = Arc::new(
        AdkSessionContext::new("billing-adk-agent", "session-2")
            .with_tenant("acme")
            .with_user("alice")
            .with_state("allow_write_proposals", json!(true)),
    );
    let rw_tools = toolset.tools(rw_ctx.clone()).await.unwrap();
    let propose_tool = rw_tools
        .iter()
        .find(|t| t.name() == "prod_propose_write")
        .expect("prod_propose_write must be visible");
    assert!(propose_tool.requires_confirmation());
    assert!(!propose_tool.is_read_only());

    // 3. Export Gemini & OpenAI tool declarations directly from the toolset
    let gemini_decls = toolset
        .gemini_function_declarations(rw_ctx.clone())
        .await
        .unwrap();
    let openai_decls = toolset
        .openai_tool_definitions(rw_ctx.clone())
        .await
        .unwrap();
    assert_eq!(gemini_decls.len(), rw_tools.len());
    assert_eq!(openai_decls[0]["type"], json!("function"));
    assert!(toolset.semantic_catalog_json().is_some());

    // 4. Direct in-process Semantic Layer metric query
    let metric_res = toolset
        .call_by_name(
            rw_ctx.clone(),
            "prod_query_metric",
            json!({ "metric": "net_revenue_cents", "dimensions": ["plan_tier"] }),
        )
        .await
        .unwrap();
    assert_eq!(
        metric_res["result"]["data"]["rows"][0],
        json!(["enterprise", "35000"])
    );

    // 5. Direct in-process HITL proposal -> session state capture -> approve -> execute -> DB updated
    let staged = toolset
        .call_by_name(
            rw_ctx.clone(),
            "prod_propose_write",
            json!({
                "sql": "UPDATE orders SET status = 'refunded' WHERE id = 2",
                "reason": "Refund duplicate invoice #2",
                "idempotency_key": "adk-refund-2"
            }),
        )
        .await
        .unwrap();
    let pid = rw_ctx
        .get_state("last_proposal_id")
        .and_then(|v| v.as_str().map(str::to_string))
        .expect("last_proposal_id should be written into ADK ToolContext state");
    let sha = rw_ctx
        .get_state("last_proposal_sha256")
        .and_then(|v| v.as_str().map(str::to_string))
        .expect("last_proposal_sha256 should be written into ADK ToolContext state");
    assert_eq!(staged["proposal"]["id"], json!(pid));

    assert_eq!(
        toolset
            .list_proposals(Some(ProposalStatus::PendingApproval))
            .unwrap()
            .len(),
        1
    );
    toolset
        .approve_proposal(&pid, "lead-sre@acme.com", Some(&sha))
        .unwrap();
    let (executed, rows) = toolset.execute_approved_proposal(&pid, &sha).await.unwrap();
    assert_eq!(executed.status, ProposalStatus::Executed);
    assert_eq!(rows, Some(1));

    // Confirm real SQLite row changed and net_revenue_cents dropped from 35000 to 25000!
    let metric_after = toolset
        .call_by_name(
            rw_ctx.clone(),
            "prod_query_metric",
            json!({ "metric": "net_revenue_cents", "dimensions": ["plan_tier"] }),
        )
        .await
        .unwrap();
    assert_eq!(
        metric_after["result"]["data"]["rows"][0],
        json!(["enterprise", "25000"])
    );

    // Replay fails in-process
    assert!(toolset.execute_approved_proposal(&pid, &sha).await.is_err());

    // 6. Context-enforced tenant memory isolation: LLM attempts to spoof tenant_id="other-corp",
    //    but ToolContext forcibly scopes it to "acme"!
    let saved = toolset
        .call_by_name(
            rw_ctx.clone(),
            "prod_remember_fact",
            json!({
                "tenant_id": "other-corp",
                "agent_id": "spoofed-agent",
                "content": "Contact ceo@acme.com for enterprise billing adjustments.",
                "tags": ["billing"],
                "embedding": [1.0, 0.0]
            }),
        )
        .await
        .unwrap();
    assert_eq!(saved["tenant_id"], json!("acme"));
    assert_eq!(saved["agent_id"], json!("billing-adk-agent"));
    assert!(!saved["content"].as_str().unwrap().contains("ceo@acme.com"));

    let recalled = toolset
        .call_by_name(
            rw_ctx.clone(),
            "prod_recall_memories",
            json!({
                "tenant_id": "other-corp",
                "query": "enterprise billing",
                "query_embedding": [0.99, 0.01]
            }),
        )
        .await
        .unwrap();
    assert_eq!(recalled["hits"].as_array().unwrap().len(), 1);

    // 7. ADK Workflow Checkpointer idempotency + time travel
    let cp0 = memory_svc
        .save_checkpoint(
            rw_ctx.as_ref(),
            "discover_schema",
            "step-0-key",
            json!({ "tables": ["users", "orders"] }),
            120,
        )
        .await
        .unwrap();
    let cp0_retry = memory_svc
        .save_checkpoint(
            rw_ctx.as_ref(),
            "discover_schema",
            "step-0-key",
            json!({ "tables": ["users", "orders"] }),
            120,
        )
        .await
        .unwrap();
    assert_eq!(cp0.step_index, cp0_retry.step_index);

    let cp1 = memory_svc
        .save_checkpoint(
            rw_ctx.as_ref(),
            "execute_refund",
            "step-1-key",
            json!({ "proposal_id": pid }),
            340,
        )
        .await
        .unwrap();
    assert_eq!(cp1.step_index, 1);
    assert_eq!(
        memory_svc
            .load_latest_checkpoint(rw_ctx.as_ref())
            .await
            .unwrap()
            .unwrap()
            .node_name,
        "execute_refund"
    );
    assert_eq!(
        memory_svc
            .resume_from_step(rw_ctx.as_ref(), 0)
            .await
            .unwrap()
            .unwrap()
            .node_name,
        "discover_schema"
    );
    assert!(CloudSqlAdkMemoryService::production_postgres_ddl(768).contains("vector(768)"));
    assert!(!audit_sink.events().is_empty());

    // Confirm JSON serialization of Value stays clean
    let _: Value = json!({ "ok": true });

    dialer.close().await;
    emulator.shutdown().await;
}
