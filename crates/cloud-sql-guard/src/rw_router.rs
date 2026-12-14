//! Transparent AST-based Read/Write Query Splitter with Read-Your-Own-Writes session stickiness
//! and Replica-Lag Circuit Breaker for Google Cloud SQL & AlloyDB.
//!
//! Solves a major Rust database ecosystem gap (`sqlx`, `tokio-postgres`, `SeaORM` do not ship
//! built-in read/write splitting):
//! - Automatically classifies every SQL statement via `sqlparser` (`ReadOnly`/`Explain` vs
//!   `Mutation`/`Ddl`/`SessionControl`).
//! - Sends writes to the primary and records a per-session stickiness timestamp.
//! - Routes reads to healthy read replicas via [`ReplicaRouter`], automatically pinning a session
//!   to primary during `stickiness_window` after a write (**read-your-own-writes consistency**).
//! - Sidelines replicas whose reported replication lag exceeds `max_replica_lag`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cloud_sql_connector::ReplicaRouter;
use serde::{Deserialize, Serialize};

use crate::ast::{classify_sql, SqlClassification};
use crate::error::Result;
use crate::policy::SqlDialectKind;

/// Routing target role selected by [`ReadWriteRouter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RouteRole {
    /// Routed to the primary read-write instance.
    Primary,
    /// Routed to a healthy read replica.
    Replica,
}

/// Configuration for [`ReadWriteRouter`].
#[derive(Debug, Clone)]
pub struct RwRouterConfig {
    /// SQL dialect for AST classification (`Postgres` or `Mysql`).
    pub dialect: SqlDialectKind,
    /// Duration after a write during which reads for the same `session_key` stick to primary
    /// (read-your-own-writes guarantee; default: `2s`).
    pub stickiness_window: Duration,
    /// Optional maximum acceptable replication lag before a replica is sidelined by the lag
    /// circuit breaker (default: `Some(5s)`).
    pub max_replica_lag: Option<Duration>,
}

impl Default for RwRouterConfig {
    fn default() -> Self {
        Self {
            dialect: SqlDialectKind::Postgres,
            stickiness_window: Duration::from_secs(2),
            max_replica_lag: Some(Duration::from_secs(5)),
        }
    }
}

/// Structured routing decision returned by [`ReadWriteRouter::route_sql`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteDecision {
    /// Selected Cloud SQL instance connection name.
    pub target_instance: String,
    /// Whether the target is `Primary` or `Replica`.
    pub role: RouteRole,
    /// SQL statement classification (`READ_ONLY`, `MUTATION`, `DDL`, etc.).
    pub classification: SqlClassification,
    /// Explanation of why this target was chosen (e.g., `read_your_own_writes`, `replica_round_robin`,
    /// `replica_lag_fallback`).
    pub reason: String,
}

/// Transparent AST-based Read/Write splitter with Read-Your-Own-Writes stickiness and a
/// Replica-Lag Circuit Breaker.
#[derive(Clone, Debug)]
pub struct ReadWriteRouter {
    primary: String,
    replicas: ReplicaRouter,
    config: RwRouterConfig,
    last_write_by_session: Arc<Mutex<HashMap<String, Instant>>>,
    replica_lags: Arc<Mutex<HashMap<String, Duration>>>,
}

impl ReadWriteRouter {
    /// Create a new [`ReadWriteRouter`] pairing `primary` with a [`ReplicaRouter`].
    pub fn new(primary: impl Into<String>, replicas: ReplicaRouter) -> Self {
        Self {
            primary: primary.into(),
            replicas,
            config: RwRouterConfig::default(),
            last_write_by_session: Arc::new(Mutex::new(HashMap::new())),
            replica_lags: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Customize [`RwRouterConfig`] (dialect, stickiness window, max replica lag).
    pub fn with_config(mut self, config: RwRouterConfig) -> Self {
        self.config = config;
        self
    }

    /// Record the latest observed replication lag for a replica (e.g., from
    /// `pg_last_xact_replay_timestamp()` or MySQL `Seconds_Behind_Master`).
    pub fn record_replica_lag(&self, replica: impl Into<String>, lag: Duration) {
        self.replica_lags
            .lock()
            .expect("lag mutex poisoned")
            .insert(replica.into(), lag);
    }

    /// Explicitly mark a write for `session_key` (starts the read-your-own-writes stickiness window).
    pub fn record_session_write(&self, session_key: &str) {
        self.last_write_by_session
            .lock()
            .expect("session mutex poisoned")
            .insert(session_key.to_string(), Instant::now());
    }

    /// Classify `sql` and select the optimal target instance (`Primary` vs `Replica`).
    pub async fn route_sql(&self, sql: &str, session_key: Option<&str>) -> Result<RouteDecision> {
        let classification = classify_sql(sql, self.config.dialect)?;

        let is_read = matches!(
            classification,
            SqlClassification::ReadOnly | SqlClassification::Explain
        );

        if !is_read {
            if let Some(key) = session_key {
                self.record_session_write(key);
            }
            return Ok(RouteDecision {
                target_instance: self.primary.clone(),
                role: RouteRole::Primary,
                classification,
                reason: "write_or_session_statement".to_string(),
            });
        }

        // Enforce Read-Your-Own-Writes consistency if this session recently wrote.
        if let Some(key) = session_key {
            if self.is_session_sticky(key) {
                return Ok(RouteDecision {
                    target_instance: self.primary.clone(),
                    role: RouteRole::Primary,
                    classification,
                    reason: "read_your_own_writes_stickiness".to_string(),
                });
            }
        }

        // Try selecting a healthy, non-lagging replica.
        let candidates = self.replicas.replicas().await;
        if candidates.is_empty() {
            return Ok(RouteDecision {
                target_instance: self.primary.clone(),
                role: RouteRole::Primary,
                classification,
                reason: "no_replicas_configured".to_string(),
            });
        }

        let max_attempts = candidates.len();
        for _ in 0..max_attempts {
            match self.replicas.select_read_target().await {
                Ok(target) if target != self.primary => {
                    if self.is_replica_lagging(&target) {
                        continue;
                    }
                    return Ok(RouteDecision {
                        target_instance: target,
                        role: RouteRole::Replica,
                        classification,
                        reason: "replica_round_robin".to_string(),
                    });
                }
                Ok(_) => {
                    return Ok(RouteDecision {
                        target_instance: self.primary.clone(),
                        role: RouteRole::Primary,
                        classification,
                        reason: "replica_router_primary_fallback".to_string(),
                    });
                }
                Err(err) => return Err(err.into()),
            }
        }

        // All replicas exceeded max_replica_lag -> fail over reads safely to primary.
        Ok(RouteDecision {
            target_instance: self.primary.clone(),
            role: RouteRole::Primary,
            classification,
            reason: "all_replicas_lagging_primary_fallback".to_string(),
        })
    }

    fn is_session_sticky(&self, session_key: &str) -> bool {
        if self.config.stickiness_window.is_zero() {
            return false;
        }
        let map = self
            .last_write_by_session
            .lock()
            .expect("session mutex poisoned");
        map.get(session_key)
            .is_some_and(|ts| ts.elapsed() < self.config.stickiness_window)
    }

    fn is_replica_lagging(&self, replica: &str) -> bool {
        let Some(max_lag) = self.config.max_replica_lag else {
            return false;
        };
        let lags = self.replica_lags.lock().expect("lag mutex poisoned");
        lags.get(replica).is_some_and(|&lag| lag > max_lag)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cloud_sql_connector::{Dialer, RefreshStrategy, StaticTokenProvider};

    #[tokio::test]
    async fn splits_reads_writes_enforces_stickiness_and_sidelines_lagging_replica() {
        let dialer = Dialer::builder()
            .with_token_provider(Arc::new(StaticTokenProvider::new("tok")))
            .with_refresh_strategy(RefreshStrategy::Lazy)
            .build()
            .await
            .unwrap();

        let replicas = ReplicaRouter::new(dialer.clone(), "p:r:primary")
            .with_replicas(vec!["p:r:rep-1".to_string(), "p:r:rep-2".to_string()]);

        let rw = ReadWriteRouter::new("p:r:primary", replicas).with_config(RwRouterConfig {
            dialect: SqlDialectKind::Postgres,
            stickiness_window: Duration::from_secs(5),
            max_replica_lag: Some(Duration::from_secs(3)),
        });

        // Pure SELECT without recent write -> Replica
        let r1 = rw
            .route_sql("SELECT * FROM orders", Some("sess-a"))
            .await
            .unwrap();
        assert_eq!(r1.role, RouteRole::Replica);

        // Write -> Primary, activates stickiness for sess-a
        let w = rw
            .route_sql("INSERT INTO orders (id) VALUES (1)", Some("sess-a"))
            .await
            .unwrap();
        assert_eq!(w.role, RouteRole::Primary);
        assert_eq!(w.target_instance, "p:r:primary");

        // Subsequent SELECT on sess-a sticks to Primary (read-your-own-writes!)
        let r_sticky = rw
            .route_sql("SELECT * FROM orders", Some("sess-a"))
            .await
            .unwrap();
        assert_eq!(r_sticky.role, RouteRole::Primary);
        assert_eq!(r_sticky.reason, "read_your_own_writes_stickiness");

        // Meanwhile sess-b still hits replicas, and lagging rep-1 is automatically skipped!
        rw.record_replica_lag("p:r:rep-1", Duration::from_secs(12));
        for _ in 0..4 {
            let r_b = rw.route_sql("SELECT 1", Some("sess-b")).await.unwrap();
            assert_eq!(r_b.role, RouteRole::Replica);
            assert_eq!(r_b.target_instance, "p:r:rep-2");
        }

        // If BOTH replicas lag, reads safely fall back to Primary
        rw.record_replica_lag("p:r:rep-2", Duration::from_secs(15));
        let r_fallback = rw.route_sql("SELECT 1", Some("sess-b")).await.unwrap();
        assert_eq!(r_fallback.role, RouteRole::Primary);
        assert_eq!(r_fallback.reason, "all_replicas_lagging_primary_fallback");

        dialer.close().await;
    }
}
