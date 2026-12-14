//! Human-in-the-Loop (HITL) Write Approval Queue & Idempotent Cryptographic Staging for AI
//! agents operating on Google Cloud SQL.
//!
//! Enables autonomous ops & coding agents to **propose** bounded DML or DDL changes
//! (`propose_write`) accompanied by:
//! - Canonical SHA-256 SQL digest (`sql_sha256`) preventing TOCTOU tampering between review & run,
//! - Pre-flight Migration Lock Lint (`MIG001`–`MIG008`) blast-radius report,
//! - Backup / PITR safety verification (`BackupSafetyReport`),
//! - Transactional `BEGIN…ROLLBACK` dry-run preview (`rows_affected`), and
//! - Strict `idempotency_key` deduplication guaranteeing an approved write executes **at most once**.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use cloud_sql_connector::BackupSafetyReport;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::ast::SqlClassification;
use crate::error::{GuardError, Result};
use crate::executor::DryRunResult;
use crate::migration_lint::MigrationLintReport;

/// Lifecycle status of a [`WriteProposal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalStatus {
    /// Awaiting human sign-off (`approve` or `reject`).
    PendingApproval,
    /// Approved by a human reviewer; eligible for one-time hash-verified execution.
    Approved,
    /// Rejected by a human reviewer.
    Rejected,
    /// Executed once against Cloud SQL.
    Executed,
    /// Exceeded TTL before execution.
    Expired,
}

/// Cryptographically hash-bound write proposal staged in [`ApprovalQueue`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WriteProposal {
    /// Unique proposal ticket ID (e.g., `prop-1`).
    pub id: String,
    /// Caller-supplied idempotency key preventing duplicate proposals or replay executions.
    pub idempotency_key: String,
    /// Exact SQL statement proposed by the agent.
    pub sql: String,
    /// Lowercase hex SHA-256 digest of the canonicalized SQL string.
    pub sql_sha256: String,
    /// Agent-provided business rationale for human reviewers.
    pub reason: String,
    /// Proposing agent identity.
    pub proposed_by: String,
    /// AST statement classification (`Mutation`, `Ddl`, etc.).
    pub classification: SqlClassification,
    /// Pre-flight zero-downtime migration lock lint report (if evaluated).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lint_report: Option<MigrationLintReport>,
    /// Transactional `BEGIN…ROLLBACK` dry-run preview (if evaluated).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dry_run: Option<DryRunResult>,
    /// Backup & PITR safety check snapshot (if evaluated).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup_report: Option<BackupSafetyReport>,
    /// Current approval lifecycle status.
    pub status: ProposalStatus,
    /// UTC creation timestamp.
    pub created_at: DateTime<Utc>,
    /// UTC expiration timestamp.
    pub expires_at: DateTime<Utc>,
    /// Human approver identity (once approved).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approved_by: Option<String>,
    /// UTC approval timestamp.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approved_at: Option<DateTime<Utc>>,
    /// Reviewer rejection reason (if rejected).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rejection_reason: Option<String>,
    /// UTC execution timestamp (once executed).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executed_at: Option<DateTime<Utc>>,
    /// Rows affected reported by Cloud SQL upon execution.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution_rows_affected: Option<u64>,
}

/// Compute the canonical lowercase hex SHA-256 digest of a SQL statement.
pub fn sql_sha256_hex(sql: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(sql.trim().as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

#[derive(Debug, Default)]
struct QueueState {
    by_id: HashMap<String, WriteProposal>,
    id_by_idempotency: HashMap<String, String>,
}

/// Thread-safe, idempotent Human-in-the-Loop write approval queue.
#[derive(Debug, Default, Clone)]
pub struct ApprovalQueue {
    state: Arc<Mutex<QueueState>>,
    next_id: Arc<AtomicU64>,
}

/// Input bundle for [`ApprovalQueue::propose`].
#[derive(Debug, Clone)]
pub struct ProposeWriteInput {
    /// SQL statement to stage for human approval.
    pub sql: String,
    /// Business justification shown to human approvers.
    pub reason: String,
    /// Caller-supplied idempotency key (required).
    pub idempotency_key: String,
    /// Proposing agent identifier.
    pub proposed_by: String,
    /// Proposal expiration TTL (default: 1 hour).
    pub ttl: Duration,
    /// AST classification of `sql`.
    pub classification: SqlClassification,
    /// Optional lock-hazard lint report.
    pub lint_report: Option<MigrationLintReport>,
    /// Optional dry-run preview.
    pub dry_run: Option<DryRunResult>,
    /// Optional backup/PITR readiness report.
    pub backup_report: Option<BackupSafetyReport>,
}

impl ApprovalQueue {
    /// Create an empty [`ApprovalQueue`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Stage a new [`WriteProposal`] (idempotent by `idempotency_key` + `sql_sha256`).
    pub fn propose(&self, input: ProposeWriteInput) -> Result<WriteProposal> {
        let trimmed_sql = input.sql.trim();
        if trimmed_sql.is_empty() {
            return Err(GuardError::EmptySql);
        }
        let key = input.idempotency_key.trim();
        if key.is_empty() {
            return Err(GuardError::PolicyViolation {
                rule: "APPROVAL_IDEMPOTENCY_KEY_REQUIRED".to_string(),
                detail: "propose_write requires a non-empty idempotency_key".to_string(),
            });
        }

        let sha = sql_sha256_hex(trimmed_sql);
        let mut st = self.state.lock().expect("approval queue mutex poisoned");

        if let Some(existing_id) = st.id_by_idempotency.get(key).cloned() {
            if let Some(existing) = st.by_id.get(&existing_id) {
                if existing.sql_sha256 == sha {
                    return Ok(existing.clone());
                }
                return Err(GuardError::PolicyViolation {
                    rule: "APPROVAL_IDEMPOTENCY_CONFLICT".to_string(),
                    detail: format!(
                        "idempotency_key '{key}' already bound to different SQL hash '{}' (cannot rebind to '{sha}')",
                        existing.sql_sha256
                    ),
                });
            }
        }

        let seq = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let id = format!("prop-{seq}");
        let now = Utc::now();
        let expires_at = now
            + chrono::Duration::from_std(input.ttl).unwrap_or_else(|_| chrono::Duration::hours(1));

        let proposal = WriteProposal {
            id: id.clone(),
            idempotency_key: key.to_string(),
            sql: trimmed_sql.to_string(),
            sql_sha256: sha,
            reason: input.reason,
            proposed_by: input.proposed_by,
            classification: input.classification,
            lint_report: input.lint_report,
            dry_run: input.dry_run,
            backup_report: input.backup_report,
            status: ProposalStatus::PendingApproval,
            created_at: now,
            expires_at,
            approved_by: None,
            approved_at: None,
            rejection_reason: None,
            executed_at: None,
            execution_rows_affected: None,
        };

        st.id_by_idempotency.insert(key.to_string(), id.clone());
        st.by_id.insert(id, proposal.clone());
        Ok(proposal)
    }

    /// Fetch a proposal by ID (updating status to `Expired` if past `expires_at`).
    pub fn get(&self, id: &str) -> Option<WriteProposal> {
        let mut st = self.state.lock().expect("approval queue mutex poisoned");
        let now = Utc::now();
        let prop = st.by_id.get_mut(id)?;
        refresh_expiry(prop, now);
        Some(prop.clone())
    }

    /// List proposals optionally filtered by [`ProposalStatus`], ordered newest-first.
    pub fn list(&self, filter: Option<ProposalStatus>) -> Vec<WriteProposal> {
        let mut st = self.state.lock().expect("approval queue mutex poisoned");
        let now = Utc::now();
        let mut out = Vec::new();
        for prop in st.by_id.values_mut() {
            refresh_expiry(prop, now);
            if filter.is_none() || filter == Some(prop.status) {
                out.push(prop.clone());
            }
        }
        out.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        out
    }

    /// Human sign-off: approve a pending proposal (optionally verifying `expected_sha256` to
    /// prevent TOCTOU tampering).
    pub fn approve(
        &self,
        id: &str,
        approver: impl Into<String>,
        expected_sha256: Option<&str>,
    ) -> Result<WriteProposal> {
        let approver = approver.into();
        if approver.trim().is_empty() {
            return Err(GuardError::PolicyViolation {
                rule: "APPROVER_REQUIRED".to_string(),
                detail: "human approver identity cannot be empty".to_string(),
            });
        }

        let mut st = self.state.lock().expect("approval queue mutex poisoned");
        let now = Utc::now();
        let prop = st
            .by_id
            .get_mut(id)
            .ok_or_else(|| GuardError::PolicyViolation {
                rule: "PROPOSAL_NOT_FOUND".to_string(),
                detail: format!("proposal '{id}' not found"),
            })?;
        refresh_expiry(prop, now);

        if prop.status != ProposalStatus::PendingApproval {
            return Err(GuardError::PolicyViolation {
                rule: "PROPOSAL_INVALID_STATE".to_string(),
                detail: format!(
                    "proposal '{id}' cannot be approved in state {:?}",
                    prop.status
                ),
            });
        }
        if let Some(exp) = expected_sha256 {
            if !exp.eq_ignore_ascii_case(&prop.sql_sha256) {
                return Err(GuardError::PolicyViolation {
                    rule: "PROPOSAL_HASH_MISMATCH".to_string(),
                    detail: format!(
                        "expected SQL SHA-256 '{exp}' does not match staged hash '{}'",
                        prop.sql_sha256
                    ),
                });
            }
        }

        prop.status = ProposalStatus::Approved;
        prop.approved_by = Some(approver);
        prop.approved_at = Some(now);
        Ok(prop.clone())
    }

    /// Human rejection of a pending proposal.
    pub fn reject(
        &self,
        id: &str,
        reviewer: impl Into<String>,
        reason: impl Into<String>,
    ) -> Result<WriteProposal> {
        let mut st = self.state.lock().expect("approval queue mutex poisoned");
        let now = Utc::now();
        let prop = st
            .by_id
            .get_mut(id)
            .ok_or_else(|| GuardError::PolicyViolation {
                rule: "PROPOSAL_NOT_FOUND".to_string(),
                detail: format!("proposal '{id}' not found"),
            })?;
        refresh_expiry(prop, now);

        if prop.status != ProposalStatus::PendingApproval {
            return Err(GuardError::PolicyViolation {
                rule: "PROPOSAL_INVALID_STATE".to_string(),
                detail: format!(
                    "proposal '{id}' cannot be rejected in state {:?}",
                    prop.status
                ),
            });
        }

        prop.status = ProposalStatus::Rejected;
        prop.approved_by = Some(reviewer.into());
        prop.rejection_reason = Some(reason.into());
        Ok(prop.clone())
    }

    /// Verify that `id` is `Approved`, non-expired, and matches `expected_sha256` before
    /// executing it against Cloud SQL.
    pub fn verify_executable(&self, id: &str, expected_sha256: &str) -> Result<WriteProposal> {
        let mut st = self.state.lock().expect("approval queue mutex poisoned");
        let now = Utc::now();
        let prop = st
            .by_id
            .get_mut(id)
            .ok_or_else(|| GuardError::PolicyViolation {
                rule: "PROPOSAL_NOT_FOUND".to_string(),
                detail: format!("proposal '{id}' not found"),
            })?;
        refresh_expiry(prop, now);

        if prop.status != ProposalStatus::Approved {
            return Err(GuardError::PolicyViolation {
                rule: "PROPOSAL_NOT_APPROVED".to_string(),
                detail: format!(
                    "proposal '{id}' is in state {:?} (must be Approved before execution)",
                    prop.status
                ),
            });
        }
        if !expected_sha256.eq_ignore_ascii_case(&prop.sql_sha256) {
            return Err(GuardError::PolicyViolation {
                rule: "PROPOSAL_HASH_MISMATCH".to_string(),
                detail: format!(
                    "execution hash '{expected_sha256}' does not match approved SHA-256 '{}'",
                    prop.sql_sha256
                ),
            });
        }
        Ok(prop.clone())
    }

    /// Mark an approved proposal as permanently `Executed` (blocks any replay execution).
    pub fn mark_executed(&self, id: &str, rows_affected: Option<u64>) -> Result<WriteProposal> {
        let mut st = self.state.lock().expect("approval queue mutex poisoned");
        let prop = st
            .by_id
            .get_mut(id)
            .ok_or_else(|| GuardError::PolicyViolation {
                rule: "PROPOSAL_NOT_FOUND".to_string(),
                detail: format!("proposal '{id}' not found"),
            })?;
        prop.status = ProposalStatus::Executed;
        prop.executed_at = Some(Utc::now());
        prop.execution_rows_affected = rows_affected;
        Ok(prop.clone())
    }
}

fn refresh_expiry(prop: &mut WriteProposal, now: DateTime<Utc>) {
    if matches!(
        prop.status,
        ProposalStatus::PendingApproval | ProposalStatus::Approved
    ) && now >= prop.expires_at
    {
        prop.status = ProposalStatus::Expired;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_sha256_binding_idempotency_approval_and_single_execution() {
        let q = ApprovalQueue::new();
        let p1 = q
            .propose(ProposeWriteInput {
                sql: "UPDATE orders SET status = 'refunded' WHERE id = 42".into(),
                reason: "Customer refund ticket #991".into(),
                idempotency_key: "refund-42".into(),
                proposed_by: "support-agent".into(),
                ttl: Duration::from_secs(3600),
                classification: SqlClassification::Mutation,
                lint_report: None,
                dry_run: None,
                backup_report: None,
            })
            .unwrap();
        assert_eq!(p1.status, ProposalStatus::PendingApproval);
        assert_eq!(p1.sql_sha256.len(), 64);

        // Idempotent retry with same SQL returns identical ticket
        let p1_dup = q
            .propose(ProposeWriteInput {
                sql: "UPDATE orders SET status = 'refunded' WHERE id = 42".into(),
                reason: "retry".into(),
                idempotency_key: "refund-42".into(),
                proposed_by: "support-agent".into(),
                ttl: Duration::from_secs(3600),
                classification: SqlClassification::Mutation,
                lint_report: None,
                dry_run: None,
                backup_report: None,
            })
            .unwrap();
        assert_eq!(p1_dup.id, p1.id);

        // Reusing idempotency key with DIFFERENT SQL is rejected!
        assert!(q
            .propose(ProposeWriteInput {
                sql: "DELETE FROM orders".into(),
                reason: "tamper".into(),
                idempotency_key: "refund-42".into(),
                proposed_by: "support-agent".into(),
                ttl: Duration::from_secs(3600),
                classification: SqlClassification::Mutation,
                lint_report: None,
                dry_run: None,
                backup_report: None,
            })
            .is_err());

        // Cannot execute before human approval
        assert!(q.verify_executable(&p1.id, &p1.sql_sha256).is_err());

        // Wrong hash during approval is rejected
        assert!(q
            .approve(&p1.id, "alice@corp.com", Some("deadbeef"))
            .is_err());

        // Valid human approval succeeds
        let approved = q
            .approve(&p1.id, "alice@corp.com", Some(&p1.sql_sha256))
            .unwrap();
        assert_eq!(approved.status, ProposalStatus::Approved);

        // Hash-verified execution passes once, then replay is blocked!
        q.verify_executable(&p1.id, &p1.sql_sha256).unwrap();
        let done = q.mark_executed(&p1.id, Some(1)).unwrap();
        assert_eq!(done.status, ProposalStatus::Executed);
        assert!(q.verify_executable(&p1.id, &p1.sql_sha256).is_err());
    }
}
