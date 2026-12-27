//! HTTP client for the Incus API (`/1.0`).
//!
//! Written on `hyper` rather than `reqwest` for one reason: the usual way to
//! reach an Incus daemon is the unix socket it listens on, and `reqwest`
//! cannot dial one. Everything else follows from that choice — one connection
//! per call, which costs nothing when the other end is a process on the same
//! host, and no pool to keep warm.
//!
//! # The envelope
//!
//! Every answer carries the same wrapper and says which of three it is:
//!
//! ```text
//! {"type":"sync",  "status":"Success", "status_code":200, "metadata": …}
//! {"type":"async", "operation":"/1.0/operations/<uuid>", "metadata": {…}}
//! {"type":"error", "error":"not found", "error_code":404}
//! ```
//!
//! A write almost always answers `async` with HTTP 202: the work is a
//! background operation, and the identifier is what the agent then polls. The
//! driver turns that into a [`TaskRef`](crate::hypervisor::types::TaskRef) and
//! waits on it with the same loop every other driver uses.
//!
//! # Authentication
//!
//! There is none to configure on the local socket: the file's permissions say
//! who may speak to it. A remote daemon knows a client by its certificate and
//! nothing else, so the agent presents one it generates on first use, whose
//! fingerprint an operator trusts once.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use http_body_util::{BodyExt as _, Full};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::config::IncusConfiguration;
use crate::hypervisor::error::{HypervisorError, Result};
use crate::hypervisor::tls;
use crate::hypervisor::types::{ConsoleStream, Transport};

/// Where the daemon listens.
pub enum Target {
    /// The unix socket of a daemon on this host.
    Local(std::path::PathBuf),
    /// `host:port` of a daemon reached over TLS.
    Remote { host: String, port: u16 },
}

pub struct Client {
    target: Target,
    /// Only set for a remote daemon; the local socket needs no certificate.
    tls: Option<Arc<rustls::ClientConfig>>,
    /// Project every call is scoped to.
    project: String,
    timeout: Duration,
}

/// One answer, with the envelope already unwrapped.
pub struct Answer {
    /// `/1.0/operations/<uuid>` for an asynchronous call, empty otherwise.
    pub operation: String,
    pub metadata: serde_json::Value,
    /// Version of the object, for a conditional write. Incus answers a read
    /// with one and refuses a write whose `If-Match` no longer matches, which
    /// is what keeps a read-modify-write from overwriting a change made in
    /// between.
    pub etag: Option<String>,
}

impl Answer {
    /// The identifier of the operation this call started.
    pub fn operation_id(&self) -> Result<String> {
        self.operation
            .rsplit('/')
            .next()
            .filter(|id| !id.is_empty())
            .map(str::to_string)
            .ok_or_else(|| HypervisorError::Decode("the daemon started an operation without naming it".into()))
    }

    /// The answer's payload, as the type the caller expects.
    pub fn parse<T: DeserializeOwned>(self) -> Result<T> {
        serde_json::from_value(self.metadata).map_err(|e| HypervisorError::Decode(e.to_string()))
    }
}

impl Client {
    pub fn new(cfg: &IncusConfiguration) -> anyhow::Result<Self> {
        let (target, tls) = if cfg.is_local() {
            (Target::Local(cfg.socket.clone().into()), None)
        } else {
            let (host, port) = split_endpoint(&cfg.endpoint)?;
            let identity = identity(cfg)?;
            let trust = tls::Trust {
                insecure: cfg.insecure,
                fingerprint: &cfg.fingerprint,
                ca_file: &cfg.ca_file,
                settings: "hypervisor.incus",
            };
            (Target::Remote { host, port }, Some(Arc::new(tls::client_config(&trust, Some(identity))?)))
        };
        Ok(Self {
            target,
            tls,
            project: cfg.project.clone(),
            timeout: Duration::from_secs(crate::config::get().hypervisor.timeout),
        })
    }

    /// Reads a resource.
    pub async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        self.call(http::Method::GET, path, None, None).await?.parse()
    }

    /// Reads a resource and the version to write it back against.
    pub async fn get_versioned<T: DeserializeOwned>(&self, path: &str) -> Result<(T, Option<String>)> {
        let answer = self.call(http::Method::GET, path, None, None).await?;
        let etag = answer.etag.clone();
        Ok((answer.parse()?, etag))
    }

    pub async fn post(&self, path: &str, body: &serde_json::Value) -> Result<Answer> {
        self.call(http::Method::POST, path, Some(body), None).await
    }

    /// Replaces a resource, refusing the write if it changed since it was
    /// read.
    pub async fn put(&self, path: &str, body: &serde_json::Value, etag: Option<&str>) -> Result<Answer> {
        self.call(http::Method::PUT, path, Some(body), etag).await
    }

    pub async fn patch(&self, path: &str, body: &serde_json::Value) -> Result<Answer> {
        self.call(http::Method::PATCH, path, Some(body), None).await
    }

    pub async fn delete(&self, path: &str) -> Result<Answer> {
        self.call(http::Method::DELETE, path, None, None).await
    }

    /// Opens one of the daemon's websockets, which is how a console session
    /// and an operation's events are carried.
    pub async fn websocket(&self, path: &str) -> Result<ConsoleStream> {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;

        let url = match &self.target {
            // The authority of a unix socket request is a formality; the
            // daemon does not read it, but a websocket handshake needs one.
            Target::Local(_) => format!("ws://localhost{}", self.path(path)),
            Target::Remote { host, port } => format!("wss://{host}:{port}{}", self.path(path)),
        };
        let request = url
            .as_str()
            .into_client_request()
            .map_err(|e| HypervisorError::Invalid(format!("invalid console address: {e}")))?;
        let transport = self.connect().await?;
        let (stream, _) = tokio_tungstenite::client_async(request, transport)
            .await
            .map_err(|e| HypervisorError::Transport(format!("unable to open the console socket: {e}")))?;
        Ok(ConsoleStream::websocket(stream))
    }

    /// The full path of a call, with the project every object is scoped to.
    ///
    /// Added to every call rather than only the ones that need it: the daemon
    /// reads the parameter generically and ignores it where it means nothing,
    /// and leaving it off anywhere is how an agent ends up quietly working in
    /// the wrong project.
    fn path(&self, path: &str) -> String {
        if path.contains("project=") {
            return path.to_string();
        }
        let separator = if path.contains('?') { '&' } else { '?' };
        format!("{path}{separator}project={}", escape(&self.project))
    }

    async fn connect(&self) -> Result<Transport> {
        match &self.target {
            #[cfg(unix)]
            Target::Local(socket) => {
                let stream = tokio::net::UnixStream::connect(socket).await.map_err(|e| {
                    HypervisorError::Transport(format!(
                        "unable to reach the Incus daemon on {}: {e}. Is incus running, and may this agent's user \
                         read its socket?",
                        socket.display()
                    ))
                })?;
                Ok(Transport::Unix(stream))
            }
            #[cfg(not(unix))]
            Target::Local(socket) => Err(HypervisorError::Transport(format!(
                "a unix socket ({}) cannot be reached on this platform",
                socket.display()
            ))),
            Target::Remote { host, port } => {
                let config = self.tls.clone().ok_or_else(|| {
                    HypervisorError::Transport("the remote Incus daemon has no TLS configuration".into())
                })?;
                let stream = tls::connect(config, host, *port)
                    .await
                    .map_err(|e| HypervisorError::Transport(format!("unable to reach {host}:{port}: {e}")))?;
                Ok(Transport::Tls(Box::new(stream)))
            }
        }
    }

    /// Sends one request and unwraps the envelope it answers with.
    async fn call(
        &self,
        method: http::Method,
        path: &str,
        body: Option<&serde_json::Value>,
        etag: Option<&str>,
    ) -> Result<Answer> {
        let authority = match &self.target {
            Target::Local(_) => "localhost".to_string(),
            Target::Remote { host, port } => format!("{host}:{port}"),
        };
        let payload = match body {
            Some(value) => serde_json::to_vec(value).map_err(|e| HypervisorError::Invalid(e.to_string()))?,
            None => Vec::new(),
        };

        let mut request = http::Request::builder()
            .method(&method)
            .uri(self.path(path))
            .header(http::header::HOST, authority)
            .header(http::header::USER_AGENT, format!("Photon Agent/v{}", crate::VERSION))
            .header(http::header::ACCEPT, "application/json");
        if body.is_some() {
            request = request.header(http::header::CONTENT_TYPE, "application/json");
        }
        if let Some(etag) = etag {
            request = request.header(http::header::IF_MATCH, etag);
        }
        let request = request
            .body(Full::new(bytes::Bytes::from(payload)))
            .map_err(|e| HypervisorError::Invalid(format!("unable to build the request: {e}")))?;

        let exchange = async {
            let io = TokioIo::new(self.connect().await?);
            let (mut sender, connection) = hyper::client::conn::http1::handshake(io)
                .await
                .map_err(|e| HypervisorError::Transport(format!("the Incus daemon refused the connection: {e}")))?;
            // The connection drives itself until the body has been read. It
            // ends when `sender` is dropped at the end of this call.
            tokio::spawn(async move {
                if let Err(e) = connection.await {
                    tracing::debug!(error = %e, "an Incus connection ended");
                }
            });
            let response = sender
                .send_request(request)
                .await
                .map_err(|e| HypervisorError::Transport(format!("the Incus daemon did not answer: {e}")))?;
            let status = response.status();
            let etag = response.headers().get(http::header::ETAG).and_then(|v| v.to_str().ok()).map(str::to_string);
            let body = response
                .into_body()
                .collect()
                .await
                .map_err(|e| HypervisorError::Transport(format!("the Incus answer was cut short: {e}")))?
                .to_bytes();
            Ok::<_, HypervisorError>((status, etag, body))
        };

        let (status, etag, body) = tokio::time::timeout(self.timeout, exchange)
            .await
            .map_err(|_| HypervisorError::Transport(format!("{method} {path} timed out")))??;

        tracing::trace!(%method, path, status = status.as_u16(), "incus");
        unwrap(status.as_u16(), etag, &body)
    }
}

/// The envelope every answer is wrapped in.
#[derive(Deserialize)]
struct Envelope {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    operation: String,
    #[serde(default)]
    error: String,
    #[serde(default)]
    error_code: u16,
    #[serde(default)]
    metadata: serde_json::Value,
}

/// Turns one answer into either a payload or the right error.
fn unwrap(status: u16, etag: Option<String>, body: &[u8]) -> Result<Answer> {
    let envelope: Envelope = serde_json::from_slice(body).map_err(|e| {
        // A daemon that answers something other than its own envelope is
        // usually a proxy or an error page in front of it; quoting it is more
        // use than quoting the parser.
        let text = String::from_utf8_lossy(body);
        let excerpt: String = text.chars().take(200).collect();
        HypervisorError::Decode(format!(
            "the daemon answered {status} with something that is not an Incus answer ({e}): {excerpt}"
        ))
    })?;

    if envelope.kind == "error" || envelope.error_code >= 400 || status >= 400 {
        let code = if envelope.error_code >= 400 { envelope.error_code } else { status };
        let message = if envelope.error.is_empty() { format!("the daemon answered {code}") } else { envelope.error };
        return Err(api_error(code, &message));
    }

    Ok(Answer { operation: envelope.operation, metadata: envelope.metadata, etag })
}

/// Maps a refusal to the variant the HTTP layer and the machine manager read.
///
/// Incus answers with the HTTP status in `error_code` and a sentence it wrote
/// itself, so the status carries most of the meaning and the sentence is
/// consulted only where it does not — a 400 that is really "already exists"
/// being the one that matters, because the Panel retries that one.
pub fn api_error(code: u16, message: &str) -> HypervisorError {
    if let Some(classified) = HypervisorError::classify(message) {
        // A status that is more precise than the sentence wins.
        if !matches!(code, 404 | 409) {
            return classified;
        }
    }
    match code {
        400 => HypervisorError::Invalid(message.to_string()),
        401 => HypervisorError::Unauthorized(message.to_string()),
        403 => HypervisorError::Forbidden(message.to_string()),
        404 => HypervisorError::NotFound(message.to_string()),
        409 => HypervisorError::Conflict(message.to_string()),
        _ => HypervisorError::Api { status: code, message: message.to_string() },
    }
}

/// Percent-encodes one path or query segment.
pub fn escape(value: &str) -> String {
    percent_encoding::utf8_percent_encode(value, percent_encoding::NON_ALPHANUMERIC).to_string()
}

/// Splits `https://host:8443` into its host and port.
fn split_endpoint(endpoint: &str) -> anyhow::Result<(String, u16)> {
    let rest = endpoint.strip_prefix("https://").unwrap_or(endpoint);
    let authority = rest.split('/').next().unwrap_or("");
    // An IPv6 literal carries colons of its own, so the brackets decide.
    let (host, port) = match authority.strip_prefix('[') {
        Some(v6) => {
            let (host, tail) = v6.split_once(']').context("hypervisor.incus.endpoint has an unclosed [")?;
            (host.to_string(), tail.strip_prefix(':').map(str::to_string))
        }
        None => match authority.rsplit_once(':') {
            Some((host, port)) => (host.to_string(), Some(port.to_string())),
            None => (authority.to_string(), None),
        },
    };
    anyhow::ensure!(!host.is_empty(), "hypervisor.incus.endpoint names no host");
    let port = match port {
        Some(p) => p.parse().context("hypervisor.incus.endpoint has an invalid port")?,
        None => 8443,
    };
    Ok((host, port))
}

/// The certificate the agent shows a remote daemon, generating it if the
/// files are not there yet.
///
/// Generated rather than demanded of the operator because there is nothing to
/// decide about it: Incus trusts a certificate by its fingerprint, not by who
/// issued it, so a self-signed pair the agent made is exactly as good as one
/// from any authority — and one fewer step before the node works.
fn identity(cfg: &IncusConfiguration) -> anyhow::Result<tls::Identity> {
    let certificate = Path::new(&cfg.client_certificate);
    let key = Path::new(&cfg.client_key);
    if !certificate.exists() || !key.exists() {
        generate(certificate, key)?;
    }
    tls::Identity::load(&cfg.client_certificate, &cfg.client_key)
}

/// Writes a fresh self-signed client certificate and says what to do with it.
fn generate(certificate: &Path, key: &Path) -> anyhow::Result<()> {
    if let Some(dir) = certificate.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("unable to create {}", dir.display()))?;
    }
    if let Some(dir) = key.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("unable to create {}", dir.display()))?;
    }

    let mut params = rcgen::CertificateParams::new(vec!["photon-agent".to_string()])
        .context("unable to prepare an Incus client certificate")?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.distinguished_name.push(rcgen::DnType::CommonName, "photon-agent");
    // A client certificate, and only that: it is never served to anyone.
    params.is_ca = rcgen::IsCa::NoCa;
    params.use_authority_key_identifier_extension = false;
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];

    let pair = rcgen::KeyPair::generate().context("unable to generate an Incus client key")?;
    let signed = params.self_signed(&pair).context("unable to sign the Incus client certificate")?;

    std::fs::write(certificate, signed.pem()).with_context(|| format!("unable to write {}", certificate.display()))?;
    write_private(key, pair.serialize_pem().as_bytes())
        .with_context(|| format!("unable to write {}", key.display()))?;

    let digest = <sha2::Sha256 as sha2::Digest>::digest(signed.der());
    tracing::warn!(
        certificate = %certificate.display(),
        fingerprint = %hex::encode(digest),
        "generated a client certificate for Incus. Trust it once on the daemon with: incus config trust add {}",
        certificate.display()
    );
    Ok(())
}

/// Writes a private key readable by nobody else.
#[cfg(unix)]
fn write_private(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut file = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
    file.write_all(contents)
}

#[cfg(not(unix))]
fn write_private(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, contents)
}

/// The configuration of one Incus object: a flat map of string keys, which is
/// how both instance settings and device settings are expressed.
pub type Config = BTreeMap<String, String>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_endpoint_is_split_into_a_host_and_a_port() {
        assert_eq!(split_endpoint("https://incus.example.com:8443").unwrap(), ("incus.example.com".into(), 8443));
        // The port is Incus's own when it is left out.
        assert_eq!(split_endpoint("https://incus.example.com").unwrap(), ("incus.example.com".into(), 8443));
        assert_eq!(split_endpoint("https://[fd00::1]:9000").unwrap(), ("fd00::1".into(), 9000));
        assert_eq!(split_endpoint("https://[fd00::1]").unwrap(), ("fd00::1".into(), 8443));
        assert_eq!(split_endpoint("https://10.0.0.5:8443/").unwrap(), ("10.0.0.5".into(), 8443));
        assert!(split_endpoint("https://").is_err());
        assert!(split_endpoint("https://host:not-a-port").is_err());
    }

    #[test]
    fn every_call_names_the_project_it_works_in() {
        let client = Client {
            target: Target::Local("/var/lib/incus/unix.socket".into()),
            tls: None,
            project: "hosting".into(),
            timeout: Duration::from_secs(1),
        };
        assert_eq!(client.path("/1.0/instances"), "/1.0/instances?project=hosting");
        assert_eq!(client.path("/1.0/instances?recursion=1"), "/1.0/instances?recursion=1&project=hosting");
        // A call that already named one keeps it: moving an instance between
        // projects has to name both, and neither is the agent's own.
        assert_eq!(client.path("/1.0/instances/web?project=other"), "/1.0/instances/web?project=other");
    }

    #[test]
    fn a_project_name_that_needs_escaping_gets_it() {
        let client = Client {
            target: Target::Local("/var/lib/incus/unix.socket".into()),
            tls: None,
            project: "a b&c".into(),
            timeout: Duration::from_secs(1),
        };
        assert_eq!(client.path("/1.0/instances"), "/1.0/instances?project=a%20b%26c");
    }

    #[test]
    fn a_sync_answer_carries_its_payload() {
        let body = br#"{"type":"sync","status":"Success","status_code":200,"metadata":{"name":"web-01"}}"#;
        let answer = unwrap(200, Some("abc123".into()), body).unwrap();
        assert_eq!(answer.etag.as_deref(), Some("abc123"));
        assert!(answer.operation.is_empty());
        assert_eq!(answer.metadata["name"], "web-01");
    }

    #[test]
    fn an_async_answer_names_the_operation_to_wait_on() {
        let body = br#"{"type":"async","status":"Operation created","status_code":100,
            "operation":"/1.0/operations/6b1f0f0e-0000-4000-8000-000000000001","metadata":{"class":"task"}}"#;
        let answer = unwrap(202, None, body).unwrap();
        assert_eq!(answer.operation_id().unwrap(), "6b1f0f0e-0000-4000-8000-000000000001");
    }

    #[test]
    fn a_refusal_becomes_the_variant_its_status_means() {
        let missing = unwrap(404, None, br#"{"type":"error","error":"Instance not found","error_code":404}"#);
        assert!(matches!(missing, Err(HypervisorError::NotFound(_))));

        let refused = unwrap(403, None, br#"{"type":"error","error":"not authorized","error_code":403}"#);
        assert!(matches!(refused, Err(HypervisorError::Forbidden(_))));

        // Incus answers a name collision with a 400 and says so in words. The
        // Panel retries that one, so it must not look like a bad request.
        let taken = unwrap(400, None, br#"{"type":"error","error":"Instance already exists","error_code":400}"#);
        assert!(matches!(taken, Err(HypervisorError::Conflict(_))), "{taken:?}", taken = taken.err());

        // A body that is not an Incus answer at all quotes what came back.
        let nonsense = unwrap(502, None, b"<html>bad gateway</html>");
        let message = nonsense.err().unwrap().to_string();
        assert!(message.contains("bad gateway"), "{message}");
    }

    #[test]
    fn an_error_status_is_a_failure_even_when_the_envelope_forgot_to_say_so() {
        let body = br#"{"type":"sync","status":"Failure","status_code":500,"metadata":null}"#;
        let answer = unwrap(500, None, body);
        assert!(answer.is_err());
    }
}
