//! Cryptographic OIDC / JWT Bearer verification (`RS256` JWKS + `HS256`), per-request dynamic
//! tenant extraction, and Human-in-the-Loop Separation of Duties RBAC for `cloud-sql-mcp`.
//!
//! Zero external JWT dependencies—uses the workspace's existing `rsa`, `hmac`, `sha2`, and `base64`
//! crates to validate Google OIDC / corporate IdP tokens (`iss`, `aud`, `exp`, signature).

use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;

use base64::Engine;
use chrono::Utc;
use hmac::{Hmac, Mac};
use rsa::pkcs1v15::{Signature as RsaSignature, VerifyingKey};
use rsa::signature::Verifier;
use rsa::{BigUint, RsaPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// A single JSON Web Key (`kty = "RSA"`) from a Google / OIDC JWKS document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwkRsaKey {
    /// Key ID matching JWT header `kid` (optional).
    #[serde(default)]
    pub kid: Option<String>,
    /// Key type (must be `"RSA"`).
    pub kty: String,
    /// Base64URL-encoded RSA modulus `n`.
    pub n: String,
    /// Base64URL-encoded RSA public exponent `e`.
    pub e: String,
}

/// JWKS document (`{ "keys": [...] }`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JwksDocument {
    /// List of RSA public keys.
    #[serde(default)]
    pub keys: Vec<JwkRsaKey>,
}

/// Verified caller identity extracted from an OIDC / JWT Bearer token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticatedPrincipal {
    /// JWT `sub` claim.
    pub subject: String,
    /// Optional verified `email` claim.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Optional extracted tenant identifier (`tenant_id` claim or configured custom claim).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    /// Roles extracted from `roles` (array) or `role` (string) claim.
    #[serde(default)]
    pub roles: Vec<String>,
    /// Whether this principal is authorized to approve/reject/execute HITL write proposals
    /// (enforcing Separation of Duties between AI agents and human approvers).
    pub is_approver: bool,
}

impl AuthenticatedPrincipal {
    /// Display identity used for audit logs and `approved_by` attribution.
    pub fn identity_label(&self) -> &str {
        self.email.as_deref().unwrap_or(&self.subject)
    }
}

/// Configuration for [`OidcJwtVerifier`].
#[derive(Debug, Clone)]
pub struct OidcVerifierConfig {
    /// Trusted `iss` issuer URLs (e.g., `["https://accounts.google.com"]`). Empty allows any issuer.
    pub allowed_issuers: Vec<String>,
    /// Expected `aud` audience value (optional).
    pub expected_audience: Option<String>,
    /// RSA JWKS public keys for `RS256` verification.
    pub jwks: JwksDocument,
    /// Optional shared secret for `HS256` verification (useful for internal gateways & tests).
    pub hs256_secret: Option<String>,
    /// JWT claim name holding the caller's tenant ID (default: `"tenant_id"`).
    pub tenant_claim: String,
    /// Database column enforced when the JWT carries a tenant claim (e.g., `"tenant_id"`).
    pub tenant_column: Option<String>,
    /// Emails authorized to approve/reject/execute HITL write proposals.
    pub approver_emails: HashSet<String>,
    /// Roles authorized to approve/reject/execute HITL write proposals.
    pub approver_roles: HashSet<String>,
    /// Allowed clock skew in seconds for `exp` checks (default: 60).
    pub clock_skew_secs: i64,
}

impl Default for OidcVerifierConfig {
    fn default() -> Self {
        Self {
            allowed_issuers: vec!["https://accounts.google.com".to_string()],
            expected_audience: None,
            jwks: JwksDocument::default(),
            hs256_secret: None,
            tenant_claim: "tenant_id".to_string(),
            tenant_column: None,
            approver_emails: HashSet::new(),
            approver_roles: HashSet::new(),
            clock_skew_secs: 60,
        }
    }
}

/// Cryptographic OIDC / JWT Bearer verifier powering per-request RBAC and dynamic tenant scoping.
#[derive(Clone, Debug)]
pub struct OidcJwtVerifier {
    cfg: Arc<OidcVerifierConfig>,
}

impl OidcJwtVerifier {
    /// Construct a verifier from [`OidcVerifierConfig`].
    pub fn new(cfg: OidcVerifierConfig) -> Self {
        Self { cfg: Arc::new(cfg) }
    }

    /// Load a [`JwksDocument`] from a JSON file on disk.
    pub fn load_jwks_file(path: impl AsRef<Path>) -> std::io::Result<JwksDocument> {
        let raw = std::fs::read_to_string(path)?;
        serde_json::from_str(&raw)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }

    /// Fetch a live [`JwksDocument`] from an OIDC JWKS URL (e.g.,
    /// `https://www.googleapis.com/oauth2/v3/certs`).
    pub async fn fetch_jwks_url(url: &str) -> std::result::Result<JwksDocument, String> {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .map_err(|e| format!("JWKS HTTP client failed: {e}"))?;
        let resp = client
            .get(url)
            .send()
            .await
            .map_err(|e| format!("JWKS fetch error: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("JWKS endpoint returned HTTP {}", resp.status()));
        }
        resp.json::<JwksDocument>()
            .await
            .map_err(|e| format!("invalid JWKS JSON: {e}"))
    }

    /// Configured SQL tenant column to bind dynamically when the verified JWT contains a tenant
    /// claim.
    pub fn tenant_column(&self) -> Option<&str> {
        self.cfg.tenant_column.as_deref()
    }

    /// Verify a raw JWT compact serialization string (`header.payload.signature`) and return the
    /// [`AuthenticatedPrincipal`].
    pub fn verify_token(&self, token: &str) -> std::result::Result<AuthenticatedPrincipal, String> {
        let mut parts = token.trim().split('.');
        let (Some(h_b64), Some(p_b64), Some(s_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err("malformed JWT: expected 3 dot-separated segments".to_string());
        };

        let header_bytes = decode_b64url(h_b64)?;
        let payload_bytes = decode_b64url(p_b64)?;
        let sig_bytes = decode_b64url(s_b64)?;

        let header: Value = serde_json::from_slice(&header_bytes)
            .map_err(|e| format!("invalid JWT header JSON: {e}"))?;
        let claims: Value = serde_json::from_slice(&payload_bytes)
            .map_err(|e| format!("invalid JWT payload JSON: {e}"))?;

        let alg = header
            .get("alg")
            .and_then(Value::as_str)
            .ok_or_else(|| "JWT header missing 'alg'".to_string())?;
        let signing_input = format!("{h_b64}.{p_b64}");

        match alg {
            "RS256" => {
                let kid = header.get("kid").and_then(Value::as_str);
                self.verify_rs256(signing_input.as_bytes(), &sig_bytes, kid)?;
            }
            "HS256" => {
                let secret =
                    self.cfg.hs256_secret.as_deref().ok_or_else(|| {
                        "HS256 tokens are not enabled on this verifier".to_string()
                    })?;
                verify_hs256(secret, signing_input.as_bytes(), &sig_bytes)?;
            }
            other => {
                return Err(format!(
                    "unsupported JWT alg '{other}'; expected RS256 or HS256"
                ));
            }
        }

        // Standard claim checks: exp, iss, aud
        let now = Utc::now().timestamp();
        let exp = claims
            .get("exp")
            .and_then(Value::as_i64)
            .ok_or_else(|| "JWT payload missing numeric 'exp' claim".to_string())?;
        if now > exp + self.cfg.clock_skew_secs {
            return Err("JWT token has expired".to_string());
        }

        if !self.cfg.allowed_issuers.is_empty() {
            let iss = claims
                .get("iss")
                .and_then(Value::as_str)
                .ok_or_else(|| "JWT payload missing 'iss' claim".to_string())?;
            if !self
                .cfg
                .allowed_issuers
                .iter()
                .any(|allowed| allowed == iss)
            {
                return Err(format!("untrusted JWT issuer '{iss}'"));
            }
        }

        if let Some(expected_aud) = &self.cfg.expected_audience {
            let aud_ok = match claims.get("aud") {
                Some(Value::String(s)) => s == expected_aud,
                Some(Value::Array(arr)) => arr
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|s| s == expected_aud),
                _ => false,
            };
            if !aud_ok {
                return Err(format!("JWT audience does not match '{expected_aud}'"));
            }
        }

        let subject = claims
            .get("sub")
            .and_then(Value::as_str)
            .ok_or_else(|| "JWT payload missing 'sub' claim".to_string())?
            .to_string();
        let email = claims
            .get("email")
            .and_then(Value::as_str)
            .map(str::to_string);
        let tenant_id = claims
            .get(&self.cfg.tenant_claim)
            .and_then(Value::as_str)
            .map(str::to_string);

        let mut roles = Vec::new();
        if let Some(role_str) = claims.get("role").and_then(Value::as_str) {
            roles.push(role_str.to_string());
        }
        if let Some(arr) = claims.get("roles").and_then(Value::as_array) {
            for item in arr {
                if let Some(r) = item.as_str() {
                    roles.push(r.to_string());
                }
            }
        }

        let email_match = email
            .as_ref()
            .map(|e| {
                self.cfg
                    .approver_emails
                    .iter()
                    .any(|a| a.eq_ignore_ascii_case(e))
            })
            .unwrap_or(false);
        let role_match = roles
            .iter()
            .any(|r| self.cfg.approver_roles.contains(r.as_str()));
        let is_approver = email_match || role_match;

        Ok(AuthenticatedPrincipal {
            subject,
            email,
            tenant_id,
            roles,
            is_approver,
        })
    }

    fn verify_rs256(
        &self,
        signing_input: &[u8],
        sig_bytes: &[u8],
        kid: Option<&str>,
    ) -> std::result::Result<(), String> {
        let candidates: Vec<&JwkRsaKey> = self
            .cfg
            .jwks
            .keys
            .iter()
            .filter(|k| k.kty == "RSA")
            .filter(|k| match (kid, k.kid.as_deref()) {
                (Some(req_kid), Some(key_kid)) => req_kid == key_kid,
                _ => true,
            })
            .collect();

        if candidates.is_empty() {
            return Err("no matching RSA JWK available for RS256 verification".to_string());
        }

        let signature = RsaSignature::try_from(sig_bytes)
            .map_err(|_| "invalid RS256 signature length".to_string())?;

        for key in candidates {
            let n_bytes = decode_b64url(&key.n)?;
            let e_bytes = decode_b64url(&key.e)?;
            let pub_key = RsaPublicKey::new(
                BigUint::from_bytes_be(&n_bytes),
                BigUint::from_bytes_be(&e_bytes),
            )
            .map_err(|e| format!("invalid RSA JWK components: {e}"))?;
            let verifier = VerifyingKey::<Sha256>::new(pub_key);
            if verifier.verify(signing_input, &signature).is_ok() {
                return Ok(());
            }
        }

        Err("RS256 JWT signature verification failed".to_string())
    }
}

fn verify_hs256(
    secret: &str,
    signing_input: &[u8],
    sig_bytes: &[u8],
) -> std::result::Result<(), String> {
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts keys of any length");
    mac.update(signing_input);
    mac.verify_slice(sig_bytes)
        .map_err(|_| "HS256 JWT signature verification failed".to_string())
}

fn decode_b64url(input: &str) -> std::result::Result<Vec<u8>, String> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(input)
        .map_err(|e| format!("invalid base64url segment: {e}"))
}

/// Sign a test/gateway JWT with `HS256` (helper for integration tests and internal token issuers).
pub fn sign_hs256_jwt(secret: &str, claims: &Value) -> String {
    let h =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let p = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(claims).unwrap_or_default());
    let signing_input = format!("{h}.{p}");
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts keys of any length");
    mac.update(signing_input.as_bytes());
    let s = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    format!("{signing_input}.{s}")
}

/// Export an [`RsaPublicKey`] as a [`JwkRsaKey`] (for RS256 JWKS verification tests).
pub fn rsa_public_key_to_jwk(key: &RsaPublicKey, kid: Option<String>) -> JwkRsaKey {
    use rsa::traits::PublicKeyParts;
    JwkRsaKey {
        kid,
        kty: "RSA".to_string(),
        n: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key.n().to_bytes_be()),
        e: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key.e().to_bytes_be()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::pkcs1v15::SigningKey;
    use rsa::signature::{RandomizedSigner, SignatureEncoding};
    use rsa::RsaPrivateKey;
    use serde_json::json;

    #[test]
    fn verifies_rs256_jwks_jwt_and_enforces_separation_of_duties() {
        let mut rng = rand::thread_rng();
        let priv_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let pub_key = RsaPublicKey::from(&priv_key);
        let jwk = rsa_public_key_to_jwk(&pub_key, Some("k1".into()));

        let mut approvers = HashSet::new();
        approvers.insert("sre@acme.com".to_string());

        let verifier = OidcJwtVerifier::new(OidcVerifierConfig {
            allowed_issuers: vec!["https://accounts.google.com".into()],
            expected_audience: Some("https://cloud-sql-mcp.run.app".into()),
            jwks: JwksDocument { keys: vec![jwk] },
            hs256_secret: None,
            tenant_claim: "tenant_id".into(),
            tenant_column: Some("tenant_id".into()),
            approver_emails: approvers,
            approver_roles: HashSet::new(),
            clock_skew_secs: 60,
        });

        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"alg":"RS256","kid":"k1","typ":"JWT"}"#);
        let exp = Utc::now().timestamp() + 300;
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&json!({
                "iss": "https://accounts.google.com",
                "aud": "https://cloud-sql-mcp.run.app",
                "sub": "user-123",
                "email": "sre@acme.com",
                "tenant_id": "acme",
                "exp": exp
            }))
            .unwrap(),
        );
        let signing_input = format!("{header}.{payload}");
        let signing_key = SigningKey::<Sha256>::new(priv_key);
        let sig = signing_key.sign_with_rng(&mut rng, signing_input.as_bytes());
        let sig_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig.to_bytes());
        let token = format!("{signing_input}.{sig_b64}");

        let principal = verifier.verify_token(&token).unwrap();
        assert_eq!(principal.email.as_deref(), Some("sre@acme.com"));
        assert_eq!(principal.tenant_id.as_deref(), Some("acme"));
        assert!(principal.is_approver);

        // Tampered payload fails RS256 verification
        let bad = format!("{header}.{payload}.AAAA");
        assert!(verifier.verify_token(&bad).is_err());
    }
}
