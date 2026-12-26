//! Minimal HS256 JSON Web Token implementation.
//!
//! The Panel signs short lived tokens with the node secret so a browser can
//! open a console without ever seeing the node token, let alone the
//! hypervisor's credentials. Only HS256 is accepted, and the `alg` header is
//! always checked, so `none` and asymmetric confusion attacks are impossible.
//!
//! `exp`, `nbf` and `iat` are optional here; the rules specific to a token
//! kind live with the code that consumes it (see [`authorize`]).

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// Allowed clock skew between the Panel and the node, in seconds.
const LEEWAY: i64 = 10;

/// Token rejection reason. Messages are sent back to clients; none reveals
/// anything about the secret.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum JwtError {
    #[error("malformed token")]
    Malformed,
    #[error("unsupported signing algorithm {0}")]
    UnsupportedAlgorithm(String),
    #[error("invalid token signature")]
    InvalidSignature,
    #[error("token is expired")]
    Expired,
    #[error("token is not valid yet")]
    NotYetValid,
    #[error("invalid token claims: {0}")]
    Claims(String),
    #[error("token has already been used")]
    AlreadyUsed,
    #[error("token has been revoked")]
    Revoked,
    #[error("token was issued before this agent started")]
    BeforeBoot,
    #[error("token does not grant {0}")]
    MissingPermission(String),
}

/// Registered claims (RFC 7519). Times are unix seconds.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RegisteredClaims {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aud: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nbf: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iat: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
}

#[derive(Deserialize)]
struct Header {
    alg: String,
}

/// Verifies `token` with `secret` and decodes its claims.
pub fn decode<T: DeserializeOwned>(token: &str, secret: &[u8]) -> Result<(RegisteredClaims, T), JwtError> {
    let token = token.trim();
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return Err(JwtError::Malformed);
    };
    // Padding is tolerated, although JWTs normally omit it.
    let b64 = |s: &str| URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).map_err(|_| JwtError::Malformed);

    // The header is read before the signature is checked, only to refuse any
    // other algorithm.
    let header: Header = serde_json::from_slice(&b64(h)?).map_err(|_| JwtError::Malformed)?;
    if header.alg != "HS256" {
        return Err(JwtError::UnsupportedAlgorithm(header.alg));
    }

    // The MAC covers the encoded header and payload exactly as received, and
    // `verify_slice` compares in constant time. Nothing in the payload is
    // trusted before this check.
    let sig = b64(s)?;
    let mut mac = HmacSha256::new_from_slice(secret).map_err(|_| JwtError::InvalidSignature)?;
    mac.update(h.as_bytes());
    mac.update(b".");
    mac.update(p.as_bytes());
    mac.verify_slice(&sig).map_err(|_| JwtError::InvalidSignature)?;

    let payload = b64(p)?;
    let value: serde_json::Value = serde_json::from_slice(&payload).map_err(|e| JwtError::Claims(e.to_string()))?;
    let registered: RegisteredClaims =
        serde_json::from_value(value.clone()).map_err(|e| JwtError::Claims(e.to_string()))?;
    let now = now_seconds();
    if let Some(exp) = registered.exp
        && now > exp + LEEWAY
    {
        return Err(JwtError::Expired);
    }
    if let Some(nbf) = registered.nbf
        && now + LEEWAY < nbf
    {
        return Err(JwtError::NotYetValid);
    }
    let claims: T = serde_json::from_value(value).map_err(|e| JwtError::Claims(e.to_string()))?;
    Ok((registered, claims))
}

/// Signs a set of claims. The agent only ever verifies tokens — the Panel
/// issues them — so this exists to build them in the tests.
#[cfg(test)]
pub fn encode<T: Serialize>(claims: &T, secret: &[u8]) -> String {
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).expect("claims serialize"));
    let mut mac = HmacSha256::new_from_slice(secret).expect("hmac accepts any key size");
    mac.update(header.as_bytes());
    mac.update(b".");
    mac.update(payload.as_bytes());
    let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    format!("{header}.{payload}.{sig}")
}

/// Claims the Panel puts in a console token.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConsoleClaims {
    /// Machine the token grants access to.
    #[serde(default)]
    pub machine: String,
    /// Panel user the token was issued to, for revocation.
    #[serde(default)]
    pub user: String,
    /// What the holder may do: `console.view`, `console.interact`,
    /// `machine.power`...
    #[serde(default)]
    pub permissions: Vec<String>,
    /// Restricts the token to one console protocol. Empty allows any the
    /// hypervisor offers.
    #[serde(default)]
    pub console: String,
}

impl ConsoleClaims {
    /// Whether the token grants a permission, honouring the `*` wildcard the
    /// Panel issues to administrators.
    pub fn allows(&self, permission: &str) -> bool {
        self.permissions.iter().any(|p| p == "*" || p == permission)
    }
}

/// Verifies a console token and applies every rule a console token must obey.
///
/// Beyond the signature and the validity window:
///
/// - a token issued before this process started is refused, because
///   revocations are held in memory and would not have survived a restart;
/// - a revoked identifier, or one issued to a user who has since been
///   deauthorised, is refused;
/// - the requested permission must be granted.
pub fn authorize(token: &str, secret: &[u8], permission: &str) -> Result<ConsoleClaims, JwtError> {
    authorize_full(token, secret, permission).map(|(_, claims)| claims)
}

/// Verifies a console token and spends it, so it opens one session and no
/// more.
///
/// A console URL ends up in a browser's address bar, in a history file and
/// sometimes in a chat message. Letting the same token open a second console
/// would turn any of those into a lasting key to somebody else's machine.
///
/// A token with no identifier cannot be spent and is therefore refused here,
/// even though [`authorize`] accepts one: a console is exactly the place
/// where single use has to be enforceable.
pub fn authorize_once(token: &str, secret: &[u8], permission: &str) -> Result<ConsoleClaims, JwtError> {
    let (registered, claims) = authorize_full(token, secret, permission)?;
    let jti = registered.jti.as_deref().ok_or_else(|| JwtError::Claims("jti is missing".into()))?;
    consume_unique_id(jti, registered.exp)?;
    Ok(claims)
}

/// The shared body of [`authorize`] and [`authorize_once`].
fn authorize_full(
    token: &str,
    secret: &[u8],
    permission: &str,
) -> Result<(RegisteredClaims, ConsoleClaims), JwtError> {
    let (registered, claims): (RegisteredClaims, ConsoleClaims) = decode(token, secret)?;

    // A token with no issue time cannot be placed relative to the boot, and a
    // revocation could not be enforced on it either.
    let issued = registered.iat.ok_or_else(|| JwtError::Claims("iat is missing".into()))?;
    if issued + LEEWAY < boot_time() {
        return Err(JwtError::BeforeBoot);
    }
    if let Some(jti) = &registered.jti
        && is_revoked(jti)
    {
        return Err(JwtError::Revoked);
    }
    if !claims.user.is_empty() && user_deauthorized_after(&claims.user, issued) {
        return Err(JwtError::Revoked);
    }
    if !claims.allows(permission) {
        return Err(JwtError::MissingPermission(permission.to_string()));
    }
    Ok((registered, claims))
}

// --- revocation ------------------------------------------------------------

/// Unix seconds this process started, used to refuse tokens older than the
/// revocation state that would have covered them.
fn boot_time() -> i64 {
    static BOOT: OnceLock<i64> = OnceLock::new();
    *BOOT.get_or_init(now_seconds)
}

/// Records the boot time. Called once at startup so that the first token
/// verification does not set it late.
pub fn mark_boot() {
    let _ = boot_time();
}

type Revocations = (HashMap<String, i64>, HashMap<String, i64>);

/// Revoked token identifiers with their expiry, and the moment each user was
/// deauthorised.
fn revocations() -> &'static Mutex<Revocations> {
    static STORE: OnceLock<Mutex<Revocations>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new((HashMap::new(), HashMap::new())))
}

/// Refuses one token from now on. `expires_at` lets the entry be forgotten
/// once the token could no longer be used anyway.
pub fn revoke(jti: &str, expires_at: Option<i64>) {
    if jti.is_empty() {
        return;
    }
    let now = now_seconds();
    let mut store = revocations().lock().expect("revocation store poisoned");
    if store.0.len() > 1024 {
        store.0.retain(|_, exp| *exp + LEEWAY >= now);
    }
    store.0.insert(jti.to_string(), expires_at.unwrap_or(now + 3600));
}

fn is_revoked(jti: &str) -> bool {
    revocations().lock().expect("revocation store poisoned").0.contains_key(jti)
}

/// Refuses every token issued to a user up to this moment.
///
/// Later tokens still work, which is what makes this usable for "the user's
/// permissions changed" as well as "the user was removed".
pub fn deauthorize_user(user: &str) {
    if user.is_empty() {
        return;
    }
    revocations().lock().expect("revocation store poisoned").1.insert(user.to_string(), now_seconds());
}

fn user_deauthorized_after(user: &str, issued: i64) -> bool {
    revocations()
        .lock()
        .expect("revocation store poisoned")
        .1
        .get(user)
        .is_some_and(|at| issued <= *at + LEEWAY)
}

/// Consumed single use identifiers with the expiry of their token.
fn used_store() -> &'static Mutex<HashMap<String, i64>> {
    static STORE: OnceLock<Mutex<HashMap<String, i64>>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Marks a single use token identifier as consumed.
///
/// An empty identifier is not tracked: such a token can be replayed until it
/// expires. An identifier is remembered for as long as its token could still
/// pass [`decode`].
pub fn consume_unique_id(unique_id: &str, expires_at: Option<i64>) -> Result<(), JwtError> {
    if unique_id.is_empty() {
        return Ok(());
    }
    let now = now_seconds();
    let mut store = used_store().lock().expect("token store poisoned");
    if store.len() > 1024 {
        store.retain(|_, exp| *exp + LEEWAY >= now);
    }
    if store.contains_key(unique_id) {
        return Err(JwtError::AlreadyUsed);
    }
    store.insert(unique_id.to_string(), expires_at.unwrap_or(now + 3600));
    Ok(())
}

fn now_seconds() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Serialize, Deserialize, Debug, PartialEq)]
    struct Simple {
        machine: String,
        exp: i64,
    }

    fn console_token(user: &str, permissions: &[&str], jti: &str) -> String {
        let now = now_seconds();
        let claims = serde_json::json!({
            "machine": "7f1d-2e1e",
            "user": user,
            "permissions": permissions,
            "console": "vnc",
            "iat": now,
            "exp": now + 300,
            "jti": jti,
        });
        encode(&claims, b"node-secret")
    }

    #[test]
    fn round_trips() {
        let c = Simple { machine: "abc".into(), exp: now_seconds() + 60 };
        let t = encode(&c, b"secret");
        let (reg, out): (RegisteredClaims, Simple) = decode(&t, b"secret").unwrap();
        assert_eq!(out, c);
        assert_eq!(reg.exp, Some(c.exp));
    }

    #[test]
    fn refuses_another_secret_and_another_algorithm() {
        let c = Simple { machine: "abc".into(), exp: now_seconds() + 60 };
        let t = encode(&c, b"secret");
        assert_eq!(decode::<Simple>(&t, b"other").unwrap_err(), JwtError::InvalidSignature);
        let none = format!("{}.{}.", URL_SAFE_NO_PAD.encode(br#"{"alg":"none"}"#), t.split('.').nth(1).unwrap());
        assert!(matches!(decode::<Simple>(&none, b"secret").unwrap_err(), JwtError::UnsupportedAlgorithm(_)));
    }

    #[test]
    fn refuses_an_expired_token() {
        let c = Simple { machine: "abc".into(), exp: now_seconds() - 3600 };
        let t = encode(&c, b"secret");
        assert_eq!(decode::<Simple>(&t, b"secret").unwrap_err(), JwtError::Expired);
    }

    #[test]
    fn refuses_a_token_that_is_not_three_parts() {
        assert_eq!(decode::<Simple>("a.b", b"s").unwrap_err(), JwtError::Malformed);
        assert_eq!(decode::<Simple>("a.b.c.d", b"s").unwrap_err(), JwtError::Malformed);
        assert_eq!(decode::<Simple>("", b"s").unwrap_err(), JwtError::Malformed);
    }

    #[test]
    fn authorises_a_console_token_and_checks_its_permission() {
        mark_boot();
        let t = console_token("user-1", &["console.view"], "jti-ok");
        let claims = authorize(&t, b"node-secret", "console.view").unwrap();
        assert_eq!(claims.machine, "7f1d-2e1e");
        assert_eq!(
            authorize(&t, b"node-secret", "console.interact").unwrap_err(),
            JwtError::MissingPermission("console.interact".into())
        );
    }

    #[test]
    fn a_wildcard_grants_everything() {
        mark_boot();
        let t = console_token("admin", &["*"], "jti-admin");
        assert!(authorize(&t, b"node-secret", "machine.delete").is_ok());
    }

    #[test]
    fn a_token_with_no_issue_time_is_refused() {
        mark_boot();
        let claims = serde_json::json!({ "machine": "m", "permissions": ["*"], "exp": now_seconds() + 60 });
        let t = encode(&claims, b"node-secret");
        assert!(matches!(authorize(&t, b"node-secret", "console.view").unwrap_err(), JwtError::Claims(_)));
    }

    #[test]
    fn revoking_an_identifier_refuses_that_token_only() {
        mark_boot();
        let kept = console_token("user-2", &["*"], "jti-kept");
        let dropped = console_token("user-2", &["*"], "jti-dropped");
        revoke("jti-dropped", None);
        assert!(authorize(&kept, b"node-secret", "console.view").is_ok());
        assert_eq!(authorize(&dropped, b"node-secret", "console.view").unwrap_err(), JwtError::Revoked);
    }

    #[test]
    fn deauthorising_a_user_refuses_the_tokens_issued_so_far() {
        mark_boot();
        let before = console_token("user-3", &["*"], "jti-before");
        deauthorize_user("user-3");
        assert_eq!(authorize(&before, b"node-secret", "console.view").unwrap_err(), JwtError::Revoked);
        // Another user is untouched.
        let other = console_token("user-4", &["*"], "jti-other");
        assert!(authorize(&other, b"node-secret", "console.view").is_ok());
    }

    #[test]
    fn a_token_older_than_the_process_is_refused() {
        mark_boot();
        let now = now_seconds();
        let claims = serde_json::json!({
            "machine": "m", "user": "u", "permissions": ["*"],
            "iat": now - 86_400, "exp": now + 300, "jti": "jti-old",
        });
        let t = encode(&claims, b"node-secret");
        assert_eq!(authorize(&t, b"node-secret", "console.view").unwrap_err(), JwtError::BeforeBoot);
    }

    #[test]
    fn single_use_identifiers_are_consumed_once() {
        let id = uuid::Uuid::new_v4().to_string();
        assert!(consume_unique_id(&id, None).is_ok());
        assert_eq!(consume_unique_id(&id, None).unwrap_err(), JwtError::AlreadyUsed);
        // An empty identifier is simply not tracked.
        assert!(consume_unique_id("", None).is_ok());
        assert!(consume_unique_id("", None).is_ok());
    }
}
