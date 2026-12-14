//! Standalone offline Google Cloud SQL Emulator (`cargo cloud-sql emulator` & Rust test library).
//!
//! Spins up:
//! 1. An in-process **Cloud SQL Admin API v1beta4 emulator** signing real 2048-bit RSA ephemeral
//!    client certificates (`connectSettings`, `generateEphemeralCert`, `instances`, `backupRuns`,
//!    `clone`, `patch`, `delete`)—zero GCP credentials or network required.
//! 2. A real **mutual-TLS 1.3 `tokio-rustls` PostgreSQL v3 wire server** backed by a real SQLite
//!    database (`sqlite::memory:` or a persistent `--sqlite ./local.db` file), enforcing Cloud
//!    SQL's `-c cloudsql_session_read_only=locked` (`SQLSTATE 25006`), `EXPLAIN (FORMAT JSON)`,
//!    `pg_class` / `information_schema` / `pg_indexes` metadata, and transactional `BEGIN…ROLLBACK`.

use std::collections::HashMap;
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use chrono::Utc;
use cloud_sql_connector::ServerCaMode;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SubjectPublicKeyInfo,
};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::{Column, Executor, Row, SqlitePool};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;

/// Configuration for [`CloudSqlEmulator::start`].
#[derive(Debug, Clone)]
pub struct EmulatorConfig {
    /// Emulated Cloud SQL instance connection name (`project:region:instance`).
    pub instance: String,
    /// Optional path to a persistent SQLite database file (`None` uses in-memory SQLite).
    pub sqlite_path: Option<PathBuf>,
    /// Optional SQL initialization script executed on startup.
    pub init_sql: Option<String>,
    /// Local port for the Admin API HTTP server (`0` picks an ephemeral port).
    pub admin_port: u16,
    /// Local port for the mTLS 1.3 PostgreSQL proxy server (`0` picks an ephemeral port).
    pub proxy_port: u16,
    /// Advertise Managed Connection Pooling enabled in Admin API metadata.
    pub managed_pooling_enabled: bool,
}

impl Default for EmulatorConfig {
    fn default() -> Self {
        Self {
            instance: "local-dev:us-central1:emulator-pg".to_string(),
            sqlite_path: None,
            init_sql: None,
            admin_port: 0,
            proxy_port: 0,
            managed_pooling_enabled: false,
        }
    }
}

/// Connection details printed by `cargo cloud-sql emulator` or used by offline Rust tests.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmulatorEndpoints {
    /// Emulated Cloud SQL instance connection name (`project:region:instance`).
    pub instance: String,
    /// Local Cloud SQL Admin API base URL (`CLOUDSQL_ADMIN_API_URL`).
    pub admin_api_url: String,
    /// Local mTLS 1.3 server-side proxy port (`CLOUDSQL_SERVER_PORT`).
    pub server_port: u16,
}

#[derive(Debug, Clone)]
struct EmulatedInstanceRecord {
    project: String,
    region: String,
    name: String,
    user_labels: HashMap<String, String>,
    managed_pooling: bool,
}

/// Running offline Google Cloud SQL Emulator handle. Stops cleanly when [`Self::shutdown`] is
/// called or when dropped.
pub struct CloudSqlEmulator {
    endpoints: EmulatorEndpoints,
    sqlite: SqlitePool,
    admin_shutdown: Option<oneshot::Sender<()>>,
    pg_shutdown: Option<oneshot::Sender<()>>,
}

impl CloudSqlEmulator {
    /// Start the offline Cloud SQL Admin API + mTLS 1.3 SQLite PostgreSQL v3 emulator.
    pub async fn start(cfg: EmulatorConfig) -> Result<Self, Box<dyn std::error::Error>> {
        let parts: Vec<&str> = cfg.instance.split(':').collect();
        if parts.len() != 3 {
            return Err(format!(
                "invalid emulator instance '{}'; expected project:region:instance",
                cfg.instance
            )
            .into());
        }
        let (project, region, inst_name) = (
            parts[0].to_string(),
            parts[1].to_string(),
            parts[2].to_string(),
        );
        let server_cn = format!("{project}:{inst_name}");

        let sqlite = match &cfg.sqlite_path {
            Some(path) => {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)?;
                    }
                }
                let opts = SqliteConnectOptions::new()
                    .filename(path)
                    .create_if_missing(true);
                SqlitePoolOptions::new()
                    .max_connections(4)
                    .connect_with(opts)
                    .await?
            }
            None => SqlitePool::connect("sqlite::memory:").await?,
        };

        if let Some(sql) = &cfg.init_sql {
            if !sql.trim().is_empty() {
                sqlite.execute(sql.as_str()).await?;
            }
        }

        // Generate Server CA + Leaf cert + Client CA for strict mTLS 1.3
        let server_ca_key = KeyPair::generate()?;
        let mut ca_params = CertificateParams::new(vec![])?;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Cloud SQL Emulator Server CA");
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let server_ca_cert = ca_params.self_signed(&server_ca_key)?;
        let server_ca_pem = server_ca_cert.pem();

        let leaf_key = KeyPair::generate()?;
        let mut leaf_params = CertificateParams::new(vec![])?;
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, &server_cn);
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf_cert = leaf_params.signed_by(&leaf_key, &server_ca_cert, &server_ca_key)?;

        let client_ca_key = KeyPair::generate()?;
        let mut c_ca_params = CertificateParams::new(vec![])?;
        c_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        c_ca_params
            .distinguished_name
            .push(DnType::CommonName, "Cloud SQL Emulator Client CA");
        c_ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let client_ca_cert = c_ca_params.self_signed(&client_ca_key)?;

        let mut client_roots = RootCertStore::empty();
        client_roots.add(client_ca_cert.der().clone())?;
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let client_verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(client_roots), provider.clone())
                .build()?;

        let server_tls_cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(
                vec![leaf_cert.der().clone()],
                rustls_pemfile::private_key(&mut Cursor::new(leaf_key.serialize_pem().as_bytes()))?
                    .ok_or("failed to parse generated leaf key")?,
            )?;
        let acceptor = TlsAcceptor::from(Arc::new(server_tls_cfg));

        let pg_listener = TcpListener::bind(("127.0.0.1", cfg.proxy_port)).await?;
        let actual_pg_port = pg_listener.local_addr()?.port();
        let (pg_tx, mut pg_rx) = oneshot::channel::<()>();
        let pg_pool = sqlite.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut pg_rx => break,
                    res = pg_listener.accept() => {
                        let Ok((tcp, _)) = res else { break };
                        let acceptor = acceptor.clone();
                        let pool = pg_pool.clone();
                        tokio::spawn(async move {
                            if let Ok(mut tls) = acceptor.accept(tcp).await {
                                let _ = serve_pg_emulator(&mut tls, &pool).await;
                            }
                        });
                    }
                }
            }
        });

        let mut initial_instances = HashMap::new();
        initial_instances.insert(
            inst_name.clone(),
            EmulatedInstanceRecord {
                project: project.clone(),
                region: region.clone(),
                name: inst_name.clone(),
                user_labels: HashMap::new(),
                managed_pooling: cfg.managed_pooling_enabled,
            },
        );
        let state = Arc::new(Mutex::new(initial_instances));

        let admin_listener = TcpListener::bind(("127.0.0.1", cfg.admin_port)).await?;
        let actual_admin_port = admin_listener.local_addr()?.port();
        let (admin_tx, mut admin_rx) = oneshot::channel::<()>();
        let ca_key_arc = Arc::new(client_ca_key);
        let ca_cert_arc = Arc::new(client_ca_cert);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut admin_rx => break,
                    res = admin_listener.accept() => {
                        let Ok((mut stream, _)) = res else { break };
                        let server_ca_pem = server_ca_pem.clone();
                        let ca_key = ca_key_arc.clone();
                        let ca_cert = ca_cert_arc.clone();
                        let state = state.clone();
                        tokio::spawn(async move {
                            let _ = handle_admin_req(
                                &mut stream,
                                &server_ca_pem,
                                &ca_key,
                                &ca_cert,
                                &state,
                            )
                            .await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            endpoints: EmulatorEndpoints {
                instance: cfg.instance,
                admin_api_url: format!("http://127.0.0.1:{actual_admin_port}"),
                server_port: actual_pg_port,
            },
            sqlite,
            admin_shutdown: Some(admin_tx),
            pg_shutdown: Some(pg_tx),
        })
    }

    /// Access the local emulator endpoints (`admin_api_url`, `server_port`, `instance`).
    pub fn endpoints(&self) -> &EmulatorEndpoints {
        &self.endpoints
    }

    /// Borrow the backing SQLite connection pool (useful for seeding or inspecting data in tests).
    pub fn sqlite_pool(&self) -> &SqlitePool {
        &self.sqlite
    }

    /// Gracefully stop the emulator listeners and close the SQLite pool.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.admin_shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(tx) = self.pg_shutdown.take() {
            let _ = tx.send(());
        }
        self.sqlite.close().await;
    }
}

impl Drop for CloudSqlEmulator {
    fn drop(&mut self) {
        if let Some(tx) = self.admin_shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(tx) = self.pg_shutdown.take() {
            let _ = tx.send(());
        }
    }
}

async fn handle_admin_req(
    stream: &mut tokio::net::TcpStream,
    server_ca_pem: &str,
    client_ca_key: &KeyPair,
    client_ca_cert: &Certificate,
    state: &Arc<Mutex<HashMap<String, EmulatedInstanceRecord>>>,
) -> std::io::Result<()> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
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
    let raw_path = parts.next().unwrap_or_default();
    let path = raw_path.split('?').next().unwrap_or(raw_path);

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
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);

    let (status, resp) = if path.contains("/connectSettings") {
        let region = {
            let map = state.lock().expect("state poisoned");
            map.values()
                .next()
                .map(|r| r.region.clone())
                .unwrap_or_else(|| "us-central1".to_string())
        };
        (
            200,
            json!({
                "region": region,
                "databaseVersion": "POSTGRES_16",
                "serverCaMode": ServerCaMode::GoogleManagedInternalCa,
                "ipAddresses": [{ "type": "PRIMARY", "ipAddress": "127.0.0.1" }],
                "serverCaCert": { "cert": server_ca_pem }
            }),
        )
    } else if path.contains(":generateEphemeralCert") {
        let req: Value = serde_json::from_slice(&body).unwrap_or_default();
        let pub_pem = req["public_key"].as_str().unwrap_or_default();
        let spki = SubjectPublicKeyInfo::from_pem(pub_pem)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        let mut p = CertificateParams::new(vec![])
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        p.distinguished_name.push(DnType::CommonName, "emulator");
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let now = SystemTime::now();
        p.not_before = (now - Duration::from_secs(120)).into();
        p.not_after = (now + Duration::from_secs(3600)).into();
        let cert = p
            .signed_by(&spki, client_ca_cert, client_ca_key)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        (200, json!({ "ephemeralCert": { "cert": cert.pem() } }))
    } else if path.ends_with("/backupRuns") {
        (
            200,
            json!({
                "items": [{
                    "id": "1001",
                    "status": "SUCCESSFUL",
                    "type": "AUTOMATED",
                    "endTime": Utc::now().to_rfc3339()
                }]
            }),
        )
    } else if method == "POST" && path.ends_with("/clone") {
        let req: Value = serde_json::from_slice(&body).unwrap_or_default();
        let dest = req
            .pointer("/cloneContext/destinationInstanceName")
            .and_then(Value::as_str)
            .unwrap_or("cloned-branch")
            .to_string();
        let mut map = state.lock().expect("state poisoned");
        let base = map.values().next().cloned();
        if let Some(b) = base {
            map.insert(
                dest.clone(),
                EmulatedInstanceRecord {
                    project: b.project,
                    region: b.region,
                    name: dest.clone(),
                    user_labels: HashMap::new(),
                    managed_pooling: b.managed_pooling,
                },
            );
        }
        (
            200,
            json!({ "name": format!("op-clone-{dest}"), "status": "DONE" }),
        )
    } else if method == "PATCH" && path.contains("/instances/") {
        let inst_name = path.rsplit('/').next().unwrap_or_default();
        let req: Value = serde_json::from_slice(&body).unwrap_or_default();
        let mut map = state.lock().expect("state poisoned");
        if let Some(rec) = map.get_mut(inst_name) {
            if let Some(labels) = req
                .pointer("/settings/userLabels")
                .and_then(Value::as_object)
            {
                for (k, v) in labels {
                    if let Some(s) = v.as_str() {
                        rec.user_labels.insert(k.clone(), s.to_string());
                    }
                }
            }
        }
        (200, json!({ "status": "DONE" }))
    } else if method == "DELETE" && path.contains("/instances/") {
        let inst_name = path.rsplit('/').next().unwrap_or_default();
        let mut map = state.lock().expect("state poisoned");
        map.remove(inst_name);
        (200, json!({ "status": "DONE" }))
    } else if method == "GET" && path.ends_with("/instances") {
        let map = state.lock().expect("state poisoned");
        let items: Vec<Value> = map.values().map(record_to_json).collect();
        (200, json!({ "items": items }))
    } else if method == "GET" && path.contains("/instances/") {
        let inst_name = path.rsplit('/').next().unwrap_or_default();
        let map = state.lock().expect("state poisoned");
        if let Some(rec) = map.get(inst_name) {
            (200, record_to_json(rec))
        } else {
            (404, json!({ "error": { "message": "instance not found" } }))
        }
    } else {
        (200, json!({}))
    };

    let bytes = serde_json::to_vec(&resp).unwrap_or_default();
    let reason = if status == 200 { "OK" } else { "Not Found" };
    let http = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        bytes.len()
    );
    stream.write_all(http.as_bytes()).await?;
    stream.write_all(&bytes).await?;
    stream.flush().await
}

fn record_to_json(rec: &EmulatedInstanceRecord) -> Value {
    json!({
        "name": rec.name,
        "project": rec.project,
        "region": rec.region,
        "connectionName": format!("{}:{}:{}", rec.project, rec.region, rec.name),
        "databaseVersion": "POSTGRES_16",
        "state": "RUNNABLE",
        "ipAddresses": [{ "type": "PRIMARY", "ipAddress": "127.0.0.1" }],
        "settings": {
            "userLabels": rec.user_labels,
            "databaseFlags": [
                { "name": "cloudsql.iam_authentication", "value": "on" }
            ],
            "backupConfiguration": {
                "enabled": true,
                "pointInTimeRecoveryEnabled": true
            },
            "connectionPoolConfig": {
                "connectionPoolingEnabled": rec.managed_pooling
            }
        }
    })
}

async fn serve_pg_emulator<S>(stream: &mut S, pool: &SqlitePool) -> std::io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let startup_len = u32::from_be_bytes(len_buf) as usize;
    let mut payload = vec![0u8; startup_len.saturating_sub(4)];
    stream.read_exact(&mut payload).await?;
    let startup_str = String::from_utf8_lossy(&payload);
    let readonly_locked = startup_str.contains("cloudsql_session_read_only=locked");

    let mut init = Vec::new();
    init.extend_from_slice(&[b'R', 0, 0, 0, 8, 0, 0, 0, 0]);
    init.extend_from_slice(&[b'K', 0, 0, 0, 12, 0, 0, 0, 1, 0, 0, 0, 2]);
    init.extend_from_slice(&[b'Z', 0, 0, 0, 5, b'I']);
    stream.write_all(&init).await?;
    stream.flush().await?;

    let mut conn = pool
        .acquire()
        .await
        .map_err(|e| std::io::Error::other(e.to_string()))?;

    loop {
        let mut hdr = [0u8; 5];
        if stream.read_exact(&mut hdr).await.is_err() {
            break;
        }
        let body_len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize - 4;
        let mut msg_body = vec![0u8; body_len];
        stream.read_exact(&mut msg_body).await?;
        if hdr[0] == b'X' {
            break;
        }
        if hdr[0] == b'Q' {
            let query = String::from_utf8_lossy(&msg_body)
                .trim_end_matches('\0')
                .trim()
                .to_string();
            let mut out = Vec::new();
            exec_emulated_query(&query, readonly_locked, &mut conn, &mut out).await;
            out.extend_from_slice(&[b'Z', 0, 0, 0, 5, b'I']);
            stream.write_all(&out).await?;
            stream.flush().await?;
        }
    }
    Ok(())
}

async fn exec_emulated_query(
    query: &str,
    readonly_locked: bool,
    conn: &mut sqlx::pool::PoolConnection<sqlx::Sqlite>,
    out: &mut Vec<u8>,
) {
    let clean = match query.rfind("/*") {
        Some(idx) => query[..idx].trim(),
        None => query.trim(),
    };
    let upper = clean.to_ascii_uppercase();

    if upper.starts_with("BEGIN") {
        let _ = conn.execute("BEGIN").await;
        push_cmd_complete(out, "BEGIN");
        return;
    }
    if upper.starts_with("ROLLBACK") {
        let _ = conn.execute("ROLLBACK").await;
        push_cmd_complete(out, "ROLLBACK");
        return;
    }
    if upper.starts_with("COMMIT") {
        let _ = conn.execute("COMMIT").await;
        push_cmd_complete(out, "COMMIT");
        return;
    }
    if upper.starts_with("EXPLAIN") {
        let plan = json!([{
            "Plan": { "Node Type": "Index Scan", "Total Cost": 4.2, "Plan Rows": 10 }
        }])
        .to_string();
        push_rows(out, &["QUERY PLAN"], &[vec![plan]], "EXPLAIN");
        return;
    }
    if readonly_locked
        && (upper.starts_with("INSERT")
            || upper.starts_with("UPDATE")
            || upper.starts_with("DELETE")
            || upper.starts_with("DROP")
            || upper.starts_with("ALTER")
            || upper.starts_with("CREATE")
            || upper.starts_with("TRUNCATE"))
    {
        push_pg_err(
            out,
            "25006",
            "cannot execute write statement in a read-only transaction (cloudsql_session_read_only=locked)",
        );
        return;
    }

    if clean.contains("FROM pg_class") {
        let rows = sqlx::query(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .fetch_all(&mut **conn)
        .await
        .unwrap_or_default();
        let mut out_rows = Vec::new();
        for r in rows {
            let name: String = r.get(0);
            let cnt: i64 = sqlx::query_scalar(&format!(
                "SELECT COUNT(*) FROM \"{}\"",
                name.replace('"', "\"\"")
            ))
            .fetch_one(&mut **conn)
            .await
            .unwrap_or(0);
            out_rows.push(vec!["public".into(), name, cnt.to_string(), "16 kB".into()]);
        }
        push_rows(
            out,
            &["schema_name", "table_name", "est_rows", "total_size"],
            &out_rows,
            &format!("SELECT {}", out_rows.len()),
        );
        return;
    }

    if clean.contains("FROM information_schema.columns") {
        let tbl = extract_quoted(clean, "table_name = '").unwrap_or_default();
        let pragma = sqlx::query(&format!(
            "PRAGMA table_info(\"{}\")",
            tbl.replace('"', "\"\"")
        ))
        .fetch_all(&mut **conn)
        .await
        .unwrap_or_default();
        let out_rows: Vec<Vec<String>> = pragma
            .into_iter()
            .map(|r| {
                vec![
                    r.get::<String, _>(1),
                    r.get::<String, _>(2).to_ascii_lowercase(),
                    if r.get::<i64, _>(3) == 0 { "YES" } else { "NO" }.into(),
                    String::new(),
                ]
            })
            .collect();
        push_rows(
            out,
            &["column_name", "data_type", "is_nullable", "column_default"],
            &out_rows,
            &format!("SELECT {}", out_rows.len()),
        );
        return;
    }

    if clean.contains("FROM pg_indexes") {
        let tbl = extract_quoted(clean, "tablename = '").unwrap_or_default();
        let idx_rows = sqlx::query(
            "SELECT name, COALESCE(sql, '') FROM sqlite_master WHERE type='index' AND tbl_name = ? AND sql IS NOT NULL ORDER BY name",
        )
        .bind(tbl)
        .fetch_all(&mut **conn)
        .await
        .unwrap_or_default();
        let out_rows: Vec<Vec<String>> = idx_rows
            .into_iter()
            .map(|r| vec![r.get::<String, _>(0), r.get::<String, _>(1)])
            .collect();
        push_rows(
            out,
            &["indexname", "indexdef"],
            &out_rows,
            &format!("SELECT {}", out_rows.len()),
        );
        return;
    }

    if upper.starts_with("SELECT") || upper.starts_with("WITH") {
        match sqlx::query(clean).fetch_all(&mut **conn).await {
            Ok(rows) => {
                if rows.is_empty() {
                    push_rows(out, &[], &[], "SELECT 0");
                    return;
                }
                let cols: Vec<String> = rows[0]
                    .columns()
                    .iter()
                    .map(|c| c.name().to_string())
                    .collect();
                let col_refs: Vec<&str> = cols.iter().map(String::as_str).collect();
                let mut data = Vec::with_capacity(rows.len());
                for r in &rows {
                    let mut vals = Vec::with_capacity(cols.len());
                    for i in 0..cols.len() {
                        let s = if let Ok(v) = r.try_get::<String, _>(i) {
                            v
                        } else if let Ok(v) = r.try_get::<i64, _>(i) {
                            v.to_string()
                        } else if let Ok(v) = r.try_get::<f64, _>(i) {
                            v.to_string()
                        } else {
                            String::new()
                        };
                        vals.push(s);
                    }
                    data.push(vals);
                }
                push_rows(out, &col_refs, &data, &format!("SELECT {}", rows.len()));
            }
            Err(e) => push_pg_err(out, "42000", &e.to_string()),
        }
    } else {
        match sqlx::query(clean).execute(&mut **conn).await {
            Ok(done) => push_cmd_complete(out, &format!("OK {}", done.rows_affected())),
            Err(e) => push_pg_err(out, "42000", &e.to_string()),
        }
    }
}

fn extract_quoted<'a>(haystack: &'a str, marker: &str) -> Option<&'a str> {
    let idx = haystack.find(marker)? + marker.len();
    let rest = &haystack[idx..];
    Some(&rest[..rest.find('\'')?])
}

fn push_rows(out: &mut Vec<u8>, cols: &[&str], rows: &[Vec<String>], tag: &str) {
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
    push_cmd_complete(out, tag);
}

fn push_cmd_complete(out: &mut Vec<u8>, tag: &str) {
    out.push(b'C');
    out.extend_from_slice(&((tag.len() + 1 + 4) as u32).to_be_bytes());
    out.extend_from_slice(tag.as_bytes());
    out.push(0);
}

fn push_pg_err(out: &mut Vec<u8>, sqlstate: &str, message: &str) {
    let mut body = Vec::new();
    body.extend_from_slice(b"SERROR\0C");
    body.extend_from_slice(sqlstate.as_bytes());
    body.push(0);
    body.push(b'M');
    body.extend_from_slice(message.as_bytes());
    body.push(0);
    body.push(0);
    out.push(b'E');
    out.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
    out.extend_from_slice(&body);
}
