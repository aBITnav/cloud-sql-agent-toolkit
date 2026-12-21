//! End-to-end integration test for Google Cloud Secret Manager `sm://` URI resolution.

use std::sync::Arc;

use base64::Engine;
use cloud_sql_guard::secrets::{SecretManagerClient, SecretVersionRef};
use cloudsql_dialer::StaticTokenProvider;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn start_mock_secret_manager(secret_value: &'static str) -> String {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or_default();
                let has_bearer = req.contains("authorization: Bearer test-sm-token")
                    || req.contains("Authorization: Bearer test-sm-token");

                let (status, body) = if !has_bearer {
                    (401, json!({ "error": { "message": "missing bearer" } }))
                } else if first_line
                    .contains("/v1/projects/my-proj/secrets/mcp-auth/versions/latest:access")
                {
                    let b64 = base64::engine::general_purpose::STANDARD
                        .encode(format!("{secret_value}\n"));
                    (200, json!({ "payload": { "data": b64 } }))
                } else {
                    (404, json!({ "error": { "message": "secret not found" } }))
                };

                let bytes = serde_json::to_vec(&body).unwrap();
                let resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    bytes.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(&bytes).await;
            });
        }
    });

    format!("http://{addr}")
}

#[tokio::test]
async fn resolves_secret_manager_uris_and_passes_literals_through() {
    let base_url = start_mock_secret_manager("super-secret-bearer-value").await;
    let client = SecretManagerClient::with_base_url(
        Arc::new(StaticTokenProvider::new("test-sm-token")),
        base_url,
    )
    .unwrap();

    // 1. Literal values bypass Secret Manager completely.
    let literal = client
        .resolve_maybe_secret("plain-literal-password")
        .await
        .unwrap();
    assert_eq!(literal, "plain-literal-password");

    // 2. sm:// URI without explicit version defaults to versions/latest and trims trailing newline.
    let parsed = SecretVersionRef::parse("sm://projects/my-proj/secrets/mcp-auth").unwrap();
    assert_eq!(
        parsed.resource_name,
        "projects/my-proj/secrets/mcp-auth/versions/latest"
    );

    let resolved = client
        .resolve_maybe_secret("sm://projects/my-proj/secrets/mcp-auth")
        .await
        .unwrap();
    assert_eq!(resolved, "super-secret-bearer-value");

    // 3. Missing secret surfaces structured AdminApi 404 error.
    let err = client
        .resolve_maybe_secret("sm://projects/my-proj/secrets/does-not-exist/versions/1")
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("404") || msg.contains("Secret Manager"),
        "{msg}"
    );
}
