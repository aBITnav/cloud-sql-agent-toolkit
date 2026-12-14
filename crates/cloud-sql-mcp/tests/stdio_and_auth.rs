use std::sync::Arc;

use cloud_sql_connector::{Dialer, RefreshStrategy, StaticTokenProvider};
use cloud_sql_mcp::{CloudSqlToolbox, McpServer, MCP_PROTOCOL_VERSION};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

#[tokio::test]
async fn stdio_framing_and_http_bearer_auth() {
    let dialer = Dialer::builder()
        .with_token_provider(Arc::new(StaticTokenProvider::new("mock-token")))
        .with_refresh_strategy(RefreshStrategy::Lazy)
        .build()
        .await
        .unwrap();

    let server = McpServer::new(CloudSqlToolbox::dialer_only(dialer.clone()))
        .with_http_auth_token("super-secret-mcp-token");

    // 1. Test real newline-delimited stdio JSON-RPC framing via tokio::io::duplex
    let (mut client_write, server_read) = tokio::io::duplex(4096);
    let (server_write, client_read) = tokio::io::duplex(4096);

    let srv_io = server.clone();
    let io_task = tokio::spawn(async move {
        srv_io.serve_io(server_read, server_write).await.unwrap();
    });

    // Send initialize, notification (expects NO response), ping, and malformed JSON (-32700)
    let frames = concat!(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n",
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n",
        "not-valid-json\n"
    );
    client_write.write_all(frames.as_bytes()).await.unwrap();
    drop(client_write); // EOF closes serve_io cleanly

    let mut reader = BufReader::new(client_read).lines();
    let line1: Value = serde_json::from_str(&reader.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(line1["id"], json!(1));
    assert_eq!(line1["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);

    let line2: Value = serde_json::from_str(&reader.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(line2["id"], json!(2));
    assert_eq!(line2["result"], json!({}));

    let line3: Value = serde_json::from_str(&reader.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(line3["error"]["code"], json!(-32700));

    assert!(reader.next_line().await.unwrap().is_none());
    io_task.await.unwrap();

    // 2. Test Streamable HTTP Bearer auth, query-string path handling, 413 cap, and graceful shutdown
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let srv_http = server.clone();
    let http_task = tokio::spawn(async move {
        srv_http
            .serve_http_with_shutdown(listener, async move {
                let _ = shutdown_rx.await;
            })
            .await
            .unwrap();
    });

    // /healthz?probe=1 succeeds without Bearer token (Cloud Run startup probe + query string)
    let health = send_raw_http(
        addr,
        "GET /healthz?probe=1 HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert!(health.starts_with("HTTP/1.1 200 OK"));

    // Oversized Content-Length (> 2 MiB) -> 413 Payload Too Large (prevents OOM DoS)
    let too_big = send_raw_http(
        addr,
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5000000\r\n\r\n",
    )
    .await;
    assert!(too_big.starts_with("HTTP/1.1 413 Payload Too Large"));

    // /mcp without Authorization header -> 401 Unauthorized
    let body = r#"{"jsonrpc":"2.0","id":10,"method":"ping"}"#;
    let unauth = send_raw_http(
        addr,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        ),
    )
    .await;
    assert!(unauth.starts_with("HTTP/1.1 401 Unauthorized"));

    // /mcp?session=s1 with valid Bearer token -> 200 OK
    let authed = send_raw_http(
        addr,
        &format!(
            "POST /mcp?session=s1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer super-secret-mcp-token\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        ),
    )
    .await;
    assert!(authed.starts_with("HTTP/1.1 200 OK"));
    assert!(authed.contains("\"id\":10"));

    // Graceful shutdown resolves serve_http_with_shutdown cleanly
    let _ = shutdown_tx.send(());
    http_task.await.unwrap();

    dialer.close().await;
}

async fn send_raw_http(addr: std::net::SocketAddr, raw: &str) -> String {
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_all(raw.as_bytes()).await.unwrap();
    let mut out = String::new();
    tcp.read_to_string(&mut out).await.unwrap();
    out
}
