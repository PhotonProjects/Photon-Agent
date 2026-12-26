//! HTTP client for the Proxmox VE API (`/api2/json`).
//!
//! Three things make this more than a thin wrapper around `reqwest`:
//!
//! - **Certificate checking.** A Proxmox node serves its API with a
//!   certificate from the cluster's own CA. Rather than disabling
//!   verification, the client pins a fingerprint or trusts the cluster CA
//!   file. See [`crate::config::HypervisorConfiguration`].
//! - **Two ways to authenticate.** An API token is a single header and never
//!   expires. A user name and password yields a ticket that lasts two hours,
//!   has to be refreshed, and requires a CSRF header on every write.
//! - **Error mapping.** Proxmox reports failures as a status code plus a
//!   sentence in the HTTP reason phrase. Those are turned into the variants of
//!   [`HypervisorError`] so callers can react without matching on text.
//!
//! The API answers `{"data": ...}`, so every response is unwrapped once.

use std::sync::Arc;
use std::sync::RwLock;
use std::time::{Duration, Instant};

use anyhow::{Context as _, bail};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::config::ProxmoxConfiguration;
use crate::hypervisor::error::{HypervisorError, Result};
use crate::hypervisor::types::ConsoleStream;

/// Parameters of one API call.
///
/// Keys are owned because most of them are built at run time: a machine's
/// disks and interfaces are numbered (`scsi0`, `net1`), so there is no fixed
/// set of names to borrow from.
pub type Params = Vec<(String, String)>;

/// Builds one parameter. Shortens the long lists the machine mapping produces.
pub fn p(key: &str, value: impl std::fmt::Display) -> (String, String) {
    (key.to_string(), value.to_string())
}

/// A ticket lasts two hours. Refreshing after one leaves a wide margin for a
/// node whose clock drifts or that is briefly unreachable.
const TICKET_LIFETIME: Duration = Duration::from_secs(3_600);

/// How Proxmox is told who the agent is.
enum Auth {
    /// `user@realm!tokenid` and its secret. Preferred: stateless, and the
    /// privileges can be narrowed to the paths the agent actually uses.
    Token { header: String },
    /// A user name and password, exchanged for a ticket.
    Password { username: String, password: String },
    /// Nothing configured. Every call fails with a message that says so,
    /// rather than a confusing 401 from the hypervisor.
    None,
}

/// A session ticket and the CSRF token that goes with it.
struct Ticket {
    cookie: String,
    csrf: String,
    obtained: Instant,
}

impl Ticket {
    fn is_fresh(&self) -> bool {
        self.obtained.elapsed() < TICKET_LIFETIME
    }
}

pub struct Client {
    http: reqwest::Client,
    /// `https://host:8006/api2/json`, without a trailing slash.
    base: String,
    auth: Auth,
    ticket: RwLock<Option<Ticket>>,
    /// Kept because the console websocket is opened outside `reqwest` and has
    /// to trust the node exactly as the API client does.
    tls: Arc<rustls::ClientConfig>,
}



/// Envelope every Proxmox answer is wrapped in.
#[derive(Deserialize)]
struct Envelope<T> {
    data: T,
}

impl Client {
    pub fn new(cfg: &ProxmoxConfiguration) -> anyhow::Result<Self> {
        let tls = tls_config(cfg)?;
        let http = reqwest::Client::builder()
            .user_agent(format!("Photon Agent/v{}", crate::VERSION))
            .use_preconfigured_tls(tls.clone())
            .connect_timeout(Duration::from_secs(10))
            .pool_idle_timeout(Duration::from_secs(60))
            .pool_max_idle_per_host(4)
            .build()
            .context("unable to build the hypervisor HTTP client")?;

        let auth = if cfg.uses_token() {
            Auth::Token { header: format!("PVEAPIToken={}={}", cfg.token_id, cfg.token_secret) }
        } else if !cfg.username.is_empty() {
            Auth::Password { username: cfg.username.clone(), password: cfg.password.clone() }
        } else {
            Auth::None
        };

        Ok(Self {
            http,
            base: format!("{}/api2/json", cfg.endpoint),
            auth,
            ticket: RwLock::new(None),
            tls: Arc::new(tls),
        })
    }

    /// Opens a console websocket on the node.
    ///
    /// Done here rather than in a generic websocket helper because only this
    /// client knows how the node is authenticated and which certificate it is
    /// allowed to present. The credential never leaves this process: the
    /// browser is talking to the agent, and the agent is talking to Proxmox.
    pub async fn websocket(&self, url: &str) -> Result<ConsoleStream> {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;

        // The console lives at the same host as the API, which was given as
        // an `https://` URL.
        let url = match url.strip_prefix("https://") {
            Some(rest) => format!("wss://{rest}"),
            None => url.replacen("http://", "ws://", 1),
        };
        let mut request = url
            .as_str()
            .into_client_request()
            .map_err(|e| HypervisorError::Invalid(format!("invalid console address: {e}")))?;
        let headers = request.headers_mut();
        match &self.auth {
            Auth::Token { header } => {
                headers.insert(
                    reqwest::header::AUTHORIZATION,
                    header.parse().map_err(|_| HypervisorError::Unauthorized("malformed API token".into()))?,
                );
            }
            Auth::Password { .. } => {
                let (cookie, _) = self.session().await?;
                let value = format!("PVEAuthCookie={cookie}");
                headers.insert(
                    reqwest::header::COOKIE,
                    value.parse().map_err(|_| HypervisorError::Unauthorized("malformed session ticket".into()))?,
                );
            }
            Auth::None => {
                return Err(HypervisorError::Unauthorized("no hypervisor credentials are configured".into()));
            }
        }
        // Proxmox speaks the `binary` subprotocol on its console sockets.
        headers.insert("Sec-WebSocket-Protocol", "binary".parse().expect("a static header value"));

        let connector = tokio_tungstenite::Connector::Rustls(Arc::clone(&self.tls));
        let (stream, _) = tokio_tungstenite::connect_async_tls_with_config(request, None, false, Some(connector))
            .await
            .map_err(|e| HypervisorError::Transport(format!("unable to open the console socket: {e}")))?;
        Ok(stream)
    }

    /// Reads a resource.
    pub async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        self.request(reqwest::Method::GET, path, &[]).await
    }

    /// Creates a resource or starts an operation.
    pub async fn post<T: DeserializeOwned>(&self, path: &str, form: &[(&str, String)]) -> Result<T> {
        self.request(reqwest::Method::POST, path, form).await
    }

    /// Changes a resource.
    pub async fn put<T: DeserializeOwned>(&self, path: &str, form: &[(&str, String)]) -> Result<T> {
        self.request(reqwest::Method::PUT, path, form).await
    }

    pub async fn delete<T: DeserializeOwned>(&self, path: &str, form: &[(&str, String)]) -> Result<T> {
        self.request(reqwest::Method::DELETE, path, form).await
    }

    /// Sends one request, with the timeout from the configuration.
    async fn request<T: DeserializeOwned>(
        &self,
        method: reqwest::Method,
        path: &str,
        form: &[(&str, String)],
    ) -> Result<T> {
        let timeout = Duration::from_secs(crate::config::get().hypervisor.timeout);
        let url = format!("{}{}", self.base, path);
        let writes = method != reqwest::Method::GET;

        let mut req = self.http.request(method, &url).timeout(timeout);
        match &self.auth {
            Auth::Token { header } => {
                req = req.header(reqwest::header::AUTHORIZATION, header);
            }
            Auth::Password { .. } => {
                let (cookie, csrf) = self.session().await?;
                req = req.header(reqwest::header::COOKIE, format!("PVEAuthCookie={cookie}"));
                if writes {
                    req = req.header("CSRFPreventionToken", csrf);
                }
            }
            Auth::None => {
                return Err(HypervisorError::Unauthorized(
                    "no hypervisor credentials are configured: set hypervisor.proxmox.token_id and \
                     hypervisor.proxmox.token_secret"
                        .into(),
                ));
            }
        }
        // Proxmox reads parameters from the body on writes, and only from the
        // query string on reads.
        if !form.is_empty() {
            req = if writes { req.form(form) } else { req.query(form) };
        }

        let res = req.send().await.map_err(transport_error)?;
        let status = res.status();
        // The useful part of a Proxmox failure is the reason phrase, not the
        // body, which is usually `{"data":null}`.
        let reason = res
            .headers()
            .get("x-proxmox-error")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
            .or_else(|| status.canonical_reason().map(str::to_string))
            .unwrap_or_default();
        let body = res.text().await.map_err(transport_error)?;

        if !status.is_success() {
            return Err(api_error(status.as_u16(), &reason, &body));
        }
        // Several endpoints answer `{"data": null}` on success; `()` and
        // `Option<T>` both decode from it.
        serde_json::from_str::<Envelope<T>>(&body)
            .map(|e| e.data)
            .map_err(|e| HypervisorError::Decode(format!("{e} while reading {path}")))
    }

    /// Returns a valid ticket, opening or refreshing one when needed.
    async fn session(&self) -> Result<(String, String)> {
        if let Some(t) = self.ticket.read().expect("ticket lock poisoned").as_ref()
            && t.is_fresh()
        {
            return Ok((t.cookie.clone(), t.csrf.clone()));
        }
        let Auth::Password { username, password } = &self.auth else {
            return Err(HypervisorError::Unauthorized("no password is configured".into()));
        };

        #[derive(Deserialize)]
        struct TicketResponse {
            ticket: String,
            #[serde(rename = "CSRFPreventionToken")]
            csrf: String,
        }

        let url = format!("{}/access/ticket", self.base);
        let timeout = Duration::from_secs(crate::config::get().hypervisor.timeout);
        let res = self
            .http
            .post(&url)
            .timeout(timeout)
            .form(&[("username", username.as_str()), ("password", password.as_str())])
            .send()
            .await
            .map_err(transport_error)?;
        let status = res.status();
        let reason = status.canonical_reason().unwrap_or_default().to_string();
        let body = res.text().await.map_err(transport_error)?;
        if !status.is_success() {
            return Err(HypervisorError::Unauthorized(format!("{reason} ({status})")));
        }
        let parsed: Envelope<TicketResponse> =
            serde_json::from_str(&body).map_err(|e| HypervisorError::Decode(e.to_string()))?;

        let (cookie, csrf) = (parsed.data.ticket, parsed.data.csrf);
        *self.ticket.write().expect("ticket lock poisoned") =
            Some(Ticket { cookie: cookie.clone(), csrf: csrf.clone(), obtained: Instant::now() });
        tracing::debug!("opened a new hypervisor session ticket");
        Ok((cookie, csrf))
    }
}

/// Percent-encodes one path segment.
///
/// Volume identifiers carry `:` and `/` (`local:backup/vzdump-qemu-100.vma.zst`)
/// and would otherwise be read as extra path components.
pub fn segment(s: &str) -> String {
    utf8_percent_encode(s, NON_ALPHANUMERIC).to_string()
}

fn transport_error(e: reqwest::Error) -> HypervisorError {
    if e.is_timeout() {
        return HypervisorError::Transport(format!("{e}, the hypervisor did not answer in time"));
    }
    HypervisorError::Transport(e.to_string())
}

/// Classifies a Proxmox failure.
///
/// The wording is matched loosely on purpose: these sentences are not a
/// stable interface, so a message that stops matching degrades to a generic
/// [`HypervisorError::Api`] rather than being mistaken for something else.
fn api_error(status: u16, reason: &str, body: &str) -> HypervisorError {
    let (message, details) = body_error(body);
    // Proxmox says what went wrong on the status line, which HTTP clients
    // drop, and in the body, which they do not. The body wins: `reason` is
    // usually only the status code spelled out.
    let head = match (message.as_str(), reason) {
        ("", "") => body,
        ("", reason) => reason,
        (message, _) => message,
    };
    let text = match details {
        details if details.is_empty() => head.to_string(),
        details if head.is_empty() => details,
        details => format!("{head}: {details}"),
    };
    let text = text.as_str();
    let lower = text.to_ascii_lowercase();
    match status {
        401 => HypervisorError::Unauthorized(text.to_string()),
        403 => HypervisorError::Forbidden(text.to_string()),
        404 => HypervisorError::NotFound(text.to_string()),
        _ if lower.contains("does not exist") || lower.contains("no such") => {
            HypervisorError::NotFound(text.to_string())
        }
        _ if lower.contains("can't lock") || lower.contains("got lock request timeout") || lower.contains("locked") => {
            HypervisorError::Busy { what: "the machine".into(), reason: text.to_string() }
        }
        400 | 422 => HypervisorError::Invalid(text.to_string()),
        _ => HypervisorError::Api { status, message: text.to_string() },
    }
}

/// Reads what Proxmox put in the body of a failure: the sentence it also
/// wrote on the status line, and the reason each parameter was refused.
///
/// Both matter. A failed call answers `500 QEMU guest agent is not running`
/// with that sentence in `message`, and a refused one answers `400 Bad
/// Request` with the useful part in `errors` — neither survives in the status
/// code alone.
fn body_error(body: &str) -> (String, String) {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(body) else {
        return (String::new(), String::new());
    };
    let message = value.get("message").and_then(serde_json::Value::as_str).unwrap_or_default().trim().to_string();
    let details = match value.get("errors").and_then(serde_json::Value::as_object) {
        Some(errors) => errors
            .iter()
            .map(|(parameter, reason)| match reason.as_str() {
                Some(reason) => format!("{parameter}: {}", reason.trim()),
                None => parameter.clone(),
            })
            .collect::<Vec<_>>()
            .join(", "),
        None => String::new(),
    };
    (message, details)
}

/// Builds the TLS configuration described by [`ProxmoxConfiguration`].
///
/// `ring` is deprecated upstream for lacking post-quantum key exchanges. That
/// does not matter for a connection to loopback or to a peer on the same
/// management network, and it keeps the binary small and free of a C
/// toolchain at build time, as in Photon Daemon.
#[allow(deprecated)]
fn tls_config(cfg: &ProxmoxConfiguration) -> anyhow::Result<rustls::ClientConfig> {
    use rustls_pki_types::pem::PemObject as _;

    crate::utils::init_crypto();
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::ring::default_provider()));
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .context("unable to select TLS protocol versions")?;

    if cfg.insecure {
        tracing::warn!(
            "hypervisor.proxmox.insecure is set: the API certificate is not checked at all, which leaves the \
             connection open to interception"
        );
        return Ok(builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier::AcceptAny::new(provider)))
            .with_no_client_auth());
    }

    if !cfg.fingerprint.is_empty() {
        let mut expected = [0u8; 32];
        hex::decode_to_slice(&cfg.fingerprint, &mut expected)
            .context("hypervisor.proxmox.fingerprint is not a 32 byte hexadecimal digest")?;
        tracing::debug!("pinning the hypervisor API certificate to its fingerprint");
        return Ok(builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier::Pinned::new(expected, provider)))
            .with_no_client_auth());
    }

    let mut roots = rustls::RootCertStore::empty();
    let ca = std::path::Path::new(&cfg.ca_file);
    if !cfg.ca_file.is_empty() && ca.exists() {
        let mut added = 0usize;
        for cert in rustls_pki_types::CertificateDer::pem_file_iter(ca)
            .with_context(|| format!("unable to read the hypervisor CA bundle {}", ca.display()))?
        {
            let cert = cert.with_context(|| format!("unable to parse the hypervisor CA bundle {}", ca.display()))?;
            roots.add(cert).context("unable to trust a certificate of the hypervisor CA bundle")?;
            added += 1;
        }
        if added == 0 {
            bail!("the hypervisor CA bundle {} holds no certificate", ca.display());
        }
        tracing::debug!(path = %ca.display(), certificates = added, "trusting the hypervisor CA bundle");
    } else {
        // No cluster CA to be found: fall back to the system store, which is
        // right for a node given a publicly issued certificate.
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = roots.add(cert);
        }
        if roots.is_empty() {
            bail!(
                "no certificate authority is available to check the hypervisor API: {} does not exist and the \
                 system trust store is empty. Set hypervisor.proxmox.ca_file or hypervisor.proxmox.fingerprint.",
                ca.display()
            );
        }
    }
    Ok(builder.with_root_certificates(roots).with_no_client_auth())
}

/// Certificate verifiers for the two cases a public root store cannot cover.
mod verifier {
    use std::sync::Arc;

    use rustls::DigitallySignedStruct;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
    use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
    use sha2::{Digest, Sha256};

    /// Accepts a certificate only when its SHA-256 digest matches.
    ///
    /// This is what the Proxmox interface shows when joining a cluster. It is
    /// stronger than a chain check for a node whose certificate is self
    /// signed: the digest cannot be forged by anyone who merely controls a
    /// certificate authority.
    #[derive(Debug)]
    pub struct Pinned {
        expected: [u8; 32],
        provider: Arc<CryptoProvider>,
    }

    impl Pinned {
        pub fn new(expected: [u8; 32], provider: Arc<CryptoProvider>) -> Self {
            Self { expected, provider }
        }
    }

    impl ServerCertVerifier for Pinned {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            let digest = Sha256::digest(end_entity.as_ref());
            // Constant time: the digest is public, but there is no reason to
            // leak where a mismatch starts either.
            let same = digest.iter().zip(self.expected.iter()).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0;
            if same {
                Ok(ServerCertVerified::assertion())
            } else {
                Err(rustls::Error::General(format!(
                    "the hypervisor API certificate does not match the pinned fingerprint (got {})",
                    hex::encode(digest)
                )))
            }
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.provider.signature_verification_algorithms.supported_schemes()
        }
    }

    /// Accepts anything. Only reachable through `hypervisor.proxmox.insecure`,
    /// which logs a warning on every start.
    #[derive(Debug)]
    pub struct AcceptAny {
        provider: Arc<CryptoProvider>,
    }

    impl AcceptAny {
        pub fn new(provider: Arc<CryptoProvider>) -> Self {
            Self { provider }
        }
    }

    impl ServerCertVerifier for AcceptAny {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.provider.signature_verification_algorithms.supported_schemes()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segments_hide_volume_separators() {
        assert_eq!(segment("local:backup/vzdump-qemu-100.vma.zst"), "local%3Abackup%2Fvzdump%2Dqemu%2D100%2Evma%2Ezst");
        assert_eq!(segment("vmbr0"), "vmbr0");
    }

    #[test]
    fn a_refusal_says_which_parameter_was_refused() {
        // What Proxmox actually answers a creation it does not like.
        let body = r#"{"data":null,"errors":{"scsi0":"invalid format - format error\nsize: property is missing and it is not optional\n"}}"#;
        let e = api_error(400, "Parameter verification failed.", body);
        let message = e.to_string();
        assert!(message.contains("scsi0"), "{message}");
        assert!(message.contains("property is missing"), "{message}");
        assert!(message.contains("Parameter verification failed."), "{message}");
    }

    #[test]
    fn a_failure_keeps_the_sentence_the_status_line_lost() {
        // What Proxmox answers when the guest agent is not there; the status
        // line that carried it is gone by the time the client sees it.
        let body = r#"{"message":"QEMU guest agent is not running\n","data":null}"#;
        let e = api_error(500, "Internal Server Error", body);
        assert_eq!(e.to_string(), "the hypervisor answered 500: QEMU guest agent is not running");
    }

    #[test]
    fn a_body_with_nothing_to_add_is_left_alone() {
        assert_eq!(body_error(""), (String::new(), String::new()));
        assert_eq!(body_error(r#"{"data":null}"#), (String::new(), String::new()));
        assert_eq!(body_error("not json at all"), (String::new(), String::new()));
        assert_eq!(api_error(500, "start failed: QEMU exited with code 1", "").to_string(),
            "the hypervisor answered 500: start failed: QEMU exited with code 1");
    }

    #[test]
    fn missing_objects_are_recognised_whatever_the_status() {
        // Proxmox answers 500 for a machine that is not there.
        let e = api_error(500, "Configuration file 'nodes/pve/qemu-server/999.conf' does not exist", "");
        assert!(matches!(e, HypervisorError::NotFound(_)));
        assert_eq!(e.status(), 404);

        let e = api_error(404, "Not Found", "");
        assert!(matches!(e, HypervisorError::NotFound(_)));
    }

    #[test]
    fn locks_are_reported_as_busy_and_retried() {
        let e = api_error(500, "can't lock file '/var/lock/qemu-server/lock-101.conf' - got timeout", "");
        assert!(matches!(e, HypervisorError::Busy { .. }));
        assert!(e.is_transient());
    }

    #[test]
    fn credentials_and_privileges_are_told_apart() {
        assert!(matches!(api_error(401, "authentication failure", ""), HypervisorError::Unauthorized(_)));
        assert!(matches!(api_error(403, "Permission check failed", ""), HypervisorError::Forbidden(_)));
    }

    #[test]
    fn bad_requests_are_not_retried() {
        let e = api_error(400, "parameter verification failed", "");
        assert!(matches!(e, HypervisorError::Invalid(_)));
        assert!(!e.is_transient());
    }

    #[test]
    fn unclassified_failures_keep_the_hypervisors_wording() {
        let e = api_error(500, "start failed: QEMU exited with code 1", "");
        match e {
            HypervisorError::Api { status, message } => {
                assert_eq!(status, 500);
                assert!(message.contains("QEMU exited"));
            }
            other => panic!("unexpected classification: {other}"),
        }
    }

    #[test]
    fn a_body_is_used_when_there_is_no_reason_phrase() {
        let e = api_error(500, "", "storage 'ceph' does not exist");
        assert!(matches!(e, HypervisorError::NotFound(_)));
    }
}
