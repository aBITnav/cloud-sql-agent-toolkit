use std::collections::HashMap;
use std::io::Cursor;
use std::sync::{Arc, Mutex};

use chrono::{Duration as ChronoDuration, Utc};
use cloud_sql_connector::{Dialer, IpType, RefreshStrategy, ServerCaMode, StaticTokenProvider};
use cloud_sql_guard::{AgentContext, GuardConfig, GuardError, SafePgExecutor};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SubjectPublicKeyInfo,
};
use rustls::pki_types::CertificateDer;
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

struct CapturedPgState {
    startup_options: Vec<String>,
    queries: Vec<String>,
}

async fn start_mock_guarded_pg() -> (String, u16, Arc<Mutex<CapturedPgState>>) {
    let server_ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Guard PG CA");
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let server_ca_cert = ca_params.self_signed(&server_ca_key).unwrap();
    let server_ca_pem = server_ca_cert.pem();

    let leaf_key = KeyPair::generate().unwrap();
    let mut leaf_params = CertificateParams::new(vec![]).unwrap();
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "my-proj:prod-pg");
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &server_ca_cert, &server_ca_key)
        .unwrap();

    let client_ca_key = Arc::new(KeyPair::generate().unwrap());
    let mut client_ca_params = CertificateParams::new(vec![]).unwrap();
    client_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    client_ca_params
        .distinguished_name
        .push(DnType::CommonName, "Guard Client CA");
    client_ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let client_ca_cert = Arc::new(client_ca_params.self_signed(&client_ca_key).unwrap());

    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(client_ca_cert.der().to_vec()))
        .unwrap();

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .unwrap();
    let mut key_cursor = Cursor::new(leaf_key.serialize_pem().into_bytes());
    let server_key = rustls_pemfile::private_key(&mut key_cursor)
        .unwrap()
        .unwrap();

    let tls_cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![CertificateDer::from(leaf_cert.der().to_vec())],
            server_key,
        )
        .unwrap();

    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
    let pg_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let pg_port = pg_listener.local_addr().unwrap().port();
    let captured = Arc::new(Mutex::new(CapturedPgState {
        startup_options: Vec::new(),
        queries: Vec::new(),
    }));
    let cap_clone = Arc::clone(&captured);

    tokio::spawn(async move {
        while let Ok((tcp, _)) = pg_listener.accept().await {
            let acceptor = acceptor.clone();
            let cap_clone = Arc::clone(&cap_clone);
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };

                let mut len_buf = [0u8; 4];
                if tls.read_exact(&mut len_buf).await.is_err() {
                    return;
                }
                let total_len = u32::from_be_bytes(len_buf) as usize;
                let mut body = vec![0u8; total_len - 4];
                if tls.read_exact(&mut body).await.is_err() {
                    return;
                }
                let kv: Vec<&[u8]> = body[4..]
                    .split(|&b| b == 0)
                    .filter(|s| !s.is_empty())
                    .collect();
                let mut params = HashMap::new();
                for chunk in kv.chunks_exact(2) {
                    params.insert(
                        String::from_utf8_lossy(chunk[0]).to_string(),
                        String::from_utf8_lossy(chunk[1]).to_string(),
                    );
                }
                if let Some(opts) = params.get("options") {
                    cap_clone.lock().unwrap().startup_options.push(opts.clone());
                }

                // AuthenticationOk + ReadyForQuery
                let mut init = vec![b'R', 0, 0, 0, 8, 0, 0, 0, 0, b'Z', 0, 0, 0, 5, b'I'];
                if tls.write_all(&init).await.is_err() {
                    return;
                }
                init.clear();

                loop {
                    let mut tag = [0u8; 1];
                    if tls.read_exact(&mut tag).await.is_err() {
                        break;
                    }
                    let mut mlen_buf = [0u8; 4];
                    if tls.read_exact(&mut mlen_buf).await.is_err() {
                        break;
                    }
                    let mlen = u32::from_be_bytes(mlen_buf) as usize;
                    let mut payload = vec![0u8; mlen.saturating_sub(4)];
                    if !payload.is_empty() && tls.read_exact(&mut payload).await.is_err() {
                        break;
                    }
                    if tag[0] != b'Q' {
                        break;
                    }

                    let query = String::from_utf8_lossy(&payload)
                        .trim_end_matches('\0')
                        .to_string();
                    cap_clone.lock().unwrap().queries.push(query.clone());

                    let mut out = Vec::new();
                    if query.starts_with("EXPLAIN (FORMAT JSON)") {
                        let plan = if query.contains("huge_events") {
                            r#"[{"Plan":{"Node Type":"Seq Scan","Relation Name":"huge_events","Total Cost":500000.0,"Plan Rows":3000000}}]"#
                        } else {
                            r#"[{"Plan":{"Node Type":"Index Scan","Index Name":"users_pkey","Relation Name":"users","Total Cost":8.5,"Plan Rows":1}}]"#
                        };
                        push_rows(&mut out, &["QUERY PLAN"], &[vec![plan]], "EXPLAIN");
                    } else if query.starts_with("BEGIN") || query.starts_with("ROLLBACK") {
                        push_command_complete(&mut out, "OK");
                    } else if query.starts_with("ALTER TABLE") {
                        push_command_complete(&mut out, "ALTER TABLE");
                    } else {
                        push_rows(
                            &mut out,
                            &["id", "user_email", "bio"],
                            &[vec![
                                "42",
                                "alice@example.com",
                                "reach bob@corp.io or ssn 123-45-6789",
                            ]],
                            "SELECT 1",
                        );
                    }
                    out.extend_from_slice(&[b'Z', 0, 0, 0, 5, b'I']);
                    if tls.write_all(&out).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    // Mock Admin API
    let admin_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = admin_listener.accept().await {
            let server_ca_pem = server_ca_pem.clone();
            let client_ca_cert = Arc::clone(&client_ca_cert);
            let client_ca_key = Arc::clone(&client_ca_key);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 2048];
                let header_end = loop {
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..header_end]);
                let first = head.lines().next().unwrap_or_default();
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or_default();
                let path = parts.next().unwrap_or_default();
                let content_len: usize = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                let mut body = buf[header_end..].to_vec();
                while body.len() < content_len {
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    body.extend_from_slice(&tmp[..n]);
                }

                let resp_json = if method == "GET" && path.ends_with("/connectSettings") {
                    json!({
                        "region": "us-central1",
                        "serverCaMode": ServerCaMode::GoogleManagedInternalCa,
                        "ipAddresses": [{ "type": "PRIMARY", "ipAddress": "127.0.0.1" }],
                        "serverCaCert": { "cert": server_ca_pem }
                    })
                } else {
                    let req: Value = serde_json::from_slice(&body).unwrap();
                    let spki = SubjectPublicKeyInfo::from_pem(req["public_key"].as_str().unwrap())
                        .unwrap();
                    let mut cp = CertificateParams::new(vec![]).unwrap();
                    cp.distinguished_name
                        .push(DnType::CommonName, "guard-client");
                    cp.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
                    let signed = cp
                        .signed_by(&spki, &client_ca_cert, &client_ca_key)
                        .unwrap();
                    json!({
                        "ephemeralCert": {
                            "cert": signed.pem(),
                            "expirationTime": (Utc::now() + ChronoDuration::hours(1)).to_rfc3339()
                        }
                    })
                };

                let bytes = serde_json::to_vec(&resp_json).unwrap();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    bytes.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(&bytes).await;
            });
        }
    });

    (format!("http://{admin_addr}"), pg_port, captured)
}

fn push_rows(out: &mut Vec<u8>, cols: &[&str], rows: &[Vec<&str>], tag: &str) {
    let mut rd = Vec::new();
    rd.extend_from_slice(&(cols.len() as i16).to_be_bytes());
    for col in cols {
        rd.extend_from_slice(col.as_bytes());
        rd.push(0);
        rd.extend_from_slice(&0u32.to_be_bytes());
        rd.extend_from_slice(&0i16.to_be_bytes());
        rd.extend_from_slice(&25u32.to_be_bytes());
        rd.extend_from_slice(&(-1i16).to_be_bytes());
        rd.extend_from_slice(&(-1i32).to_be_bytes());
        rd.extend_from_slice(&0i16.to_be_bytes());
    }
    out.push(b'T');
    out.extend_from_slice(&((rd.len() + 4) as u32).to_be_bytes());
    out.extend_from_slice(&rd);

    for row in rows {
        let mut dr = Vec::new();
        dr.extend_from_slice(&(row.len() as i16).to_be_bytes());
        for val in row {
            dr.extend_from_slice(&(val.len() as i32).to_be_bytes());
            dr.extend_from_slice(val.as_bytes());
        }
        out.push(b'D');
        out.extend_from_slice(&((dr.len() + 4) as u32).to_be_bytes());
        out.extend_from_slice(&dr);
    }

    push_command_complete(out, tag);
}

fn push_command_complete(out: &mut Vec<u8>, tag: &str) {
    out.push(b'C');
    out.extend_from_slice(&((tag.len() + 1 + 4) as u32).to_be_bytes());
    out.extend_from_slice(tag.as_bytes());
    out.push(0);
}

#[tokio::test]
async fn safe_pg_executor_enforces_engine_lock_explain_gate_pii_and_dry_run() {
    let (admin_url, pg_port, captured) = start_mock_guarded_pg().await;

    let dialer = Dialer::builder()
        .with_token_provider(Arc::new(StaticTokenProvider::new("mock-token")))
        .with_admin_api_base_url(&admin_url)
        .with_server_port(pg_port)
        .with_ip_type(IpType::Public)
        .with_iam_auth(true)
        .with_refresh_strategy(RefreshStrategy::Lazy)
        .build()
        .await
        .unwrap();

    let cfg = GuardConfig {
        allow_dry_run: true,
        agent_context: Some(AgentContext::new("antigravity-agent").with_model("gemini-2.5-pro")),
        ..Default::default()
    };

    let exec = SafePgExecutor::new(
        dialer.clone(),
        "my-proj:us-central1:prod-pg",
        "agent@my-proj.iam.gserviceaccount.com",
        "orders",
    )
    .with_guard_config(cfg);

    // 1. Cheap query passes EXPLAIN gate, redacts PII, and injects SQLCommenter + engine lock
    let res = exec
        .query_readonly("SELECT id, user_email, bio FROM users WHERE id = 42")
        .await
        .unwrap();
    assert!(res.explain.as_ref().unwrap().allowed);
    assert_eq!(res.data.rows_returned, 1);
    assert_eq!(res.data.redacted_columns, vec!["user_email"]);
    assert_eq!(res.data.rows[0][1], json!("[REDACTED]"));
    let bio = res.data.rows[0][2].as_str().unwrap();
    assert!(bio.contains("[REDACTED_EMAIL]"));
    assert!(bio.contains("[REDACTED_SSN]"));
    assert!(res
        .executed_sql
        .contains("/*agent='antigravity-agent',framework='cloud-sql-rust-connector',model='gemini-2.5-pro',tool='query_readonly'*/"));

    // Verify StartupMessage actually carried Cloud SQL's irreversible engine lock!
    {
        let state = captured.lock().unwrap();
        assert!(state
            .startup_options
            .iter()
            .any(|o| o.contains("cloudsql_session_read_only=locked")));
    }

    // 2. Expensive Seq Scan is blocked BEFORE executing the inner query!
    let queries_before = captured.lock().unwrap().queries.len();
    let blocked = exec
        .query_readonly("SELECT * FROM huge_events")
        .await
        .expect_err("large Seq Scan must be blocked by EXPLAIN gate");
    assert!(matches!(blocked, GuardError::CostBudgetExceeded { .. }));
    // Only the EXPLAIN query ran—not the actual SELECT!
    assert_eq!(captured.lock().unwrap().queries.len(), queries_before + 1);

    // 3. Mutating SQL & write-capable CTEs are blocked locally by AST gate (zero network round-trips!)
    let queries_before_ast = captured.lock().unwrap().queries.len();
    let delete_err = exec
        .query_readonly("DELETE FROM users WHERE id = 42")
        .await
        .expect_err("DELETE must be blocked by AST gate");
    assert!(matches!(delete_err, GuardError::ReadOnlyViolation { .. }));

    let cte_err = exec
        .query_readonly("WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d")
        .await
        .expect_err("write CTE must be blocked locally");
    assert!(matches!(
        cte_err,
        GuardError::ReadOnlyViolation { .. } | GuardError::SqlParse(_)
    ));
    assert_eq!(captured.lock().unwrap().queries.len(), queries_before_ast);

    // 4. Transactional dry-run runs BEGIN -> DDL -> unconditional ROLLBACK
    let dry = exec
        .dry_run_sql("ALTER TABLE orders ADD COLUMN tracking_code TEXT")
        .await
        .unwrap();
    assert!(dry.valid);
    assert!(dry.rolled_back);
    {
        let state = captured.lock().unwrap();
        assert!(state.queries.iter().any(|q| q.starts_with("BEGIN")));
        assert!(state.queries.iter().any(|q| q.starts_with("ROLLBACK")));
    }

    dialer.close().await;
}
