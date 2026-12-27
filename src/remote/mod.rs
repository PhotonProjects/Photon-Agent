//! The Panel client (`/api/remote/*`).
//!
//! The agent authenticates with `Authorization: Bearer <token_id>.<token>`;
//! the Panel calling back into the agent uses the bare node token. Requests
//! are retried on transport errors, 5xx and 429, with backoff.
//!
//! Everything is read from the live configuration on each attempt, so a token
//! the Panel rotates through `POST /api/update` takes effect immediately —
//! including on the retries of a request already in flight.

mod types;

pub use types::*;

use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{Context, Result};
use reqwest::{Method, StatusCode};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::config;

/// Machines fetched per page when the caller does not say.
pub const DEFAULT_PAGE_SIZE: u32 = 50;
/// Pages fetched at once. The Panel is a web application, not a database.
const PAGE_CONCURRENCY: usize = 4;

/// `--ignore-certificate-errors`, set once at startup. Unset means `false`.
static INSECURE: OnceLock<bool> = OnceLock::new();

/// Must be called once at startup when `--ignore-certificate-errors` is set.
/// Later calls are ignored.
pub fn set_insecure(value: bool) {
    let _ = INSECURE.set(value);
}

/// Whether invalid TLS certificates are accepted on calls to the Panel.
///
/// This says nothing about the hypervisor connection, which has its own
/// setting: trusting a Proxmox node's self-signed certificate on a local
/// socket is ordinary, trusting any certificate for the Panel is not.
pub fn insecure() -> bool {
    INSECURE.get().copied().unwrap_or(false)
}

/// Builds an HTTP client honouring the agent's TLS settings.
///
/// `timeout` bounds each whole request; `None` leaves it unbounded, for the
/// few transfers that can last hours. The user agent carries the node's
/// `token_id` so an administrator can tell nodes apart in the Panel's logs.
pub fn http_client(timeout: Option<Duration>) -> Result<reqwest::Client> {
    let cfg = config::get();
    let mut builder = reqwest::Client::builder()
        .user_agent(format!("Photon Agent/v{} (id:{})", crate::VERSION, cfg.token_id))
        .connect_timeout(Duration::from_secs(15))
        .pool_idle_timeout(Duration::from_secs(60))
        .pool_max_idle_per_host(4);
    if let Some(t) = timeout {
        builder = builder.timeout(t);
    }
    if insecure() {
        builder = builder.danger_accept_invalid_certs(true);
    }
    builder.build().context("unable to build the HTTP client")
}

/// What went wrong talking to the Panel.
#[derive(Debug, thiserror::Error)]
pub enum RemoteError {
    /// A non-success answer. `code` and `detail` come from the first entry of
    /// the Panel's `{"errors": [...]}` body when there is one; otherwise
    /// `code` is empty and `detail` holds the start of the body.
    #[error("the panel answered HTTP {status}: {detail}")]
    Http { status: StatusCode, code: String, detail: String },
    #[error("unable to reach the panel: {0}")]
    Transport(#[from] reqwest::Error),
    #[error("the panel sent something this agent cannot read: {0}")]
    Decode(String),
}

impl RemoteError {
    pub fn status(&self) -> Option<StatusCode> {
        match self {
            RemoteError::Http { status, .. } => Some(*status),
            RemoteError::Transport(e) => e.status(),
            RemoteError::Decode(_) => None,
        }
    }

    /// A machine the Panel does not know, or one that is not on this node.
    pub fn is_not_found(&self) -> bool {
        self.status() == Some(StatusCode::NOT_FOUND)
    }

    /// Whether the node's credentials were refused, which no retry fixes.
    pub fn is_unauthorized(&self) -> bool {
        matches!(self.status(), Some(StatusCode::UNAUTHORIZED) | Some(StatusCode::FORBIDDEN))
    }
}

/// Client for the Panel's remote API.
#[derive(Clone)]
pub struct Client {
    http: reqwest::Client,
    /// Attempts after the first, so at most `retries + 1` requests.
    retries: u32,
}

impl Client {
    /// The request timeout is `remote_timeout` seconds, at least 5.
    pub fn new() -> Result<Self> {
        let timeout = config::get().remote_timeout.max(5);
        Ok(Self { http: http_client(Some(Duration::from_secs(timeout)))?, retries: 3 })
    }

    /// The underlying HTTP client, which already carries the Panel timeout.
    pub fn http(&self) -> &reqwest::Client {
        &self.http
    }

    /// Whether a Panel is configured at all.
    ///
    /// A node can run standalone — driven only through its own API — and must
    /// not fill the log with failures to reach a Panel that does not exist.
    pub fn is_configured() -> bool {
        !config::get().remote.is_empty()
    }

    fn url(path: &str) -> String {
        format!("{}/api/remote{path}", config::get().remote)
    }

    /// Sends a request, retrying 5xx and 429 answers (honouring `Retry-After`)
    /// and connection, timeout and request errors with backoff.
    ///
    /// POST requests are retried too: after a timeout the Panel may well have
    /// recorded the report already, and a report arriving twice is a far
    /// smaller problem than one never arriving.
    async fn send<B: Serialize + ?Sized>(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&B>,
    ) -> Result<reqwest::Response, RemoteError> {
        let url = Self::url(path);
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            // Read on every attempt so a rotated token applies to the retries.
            let cfg = config::get();
            // Asking for JSON keeps the Panel from answering an error with an
            // HTML page or a redirect to a login form.
            let mut request = self
                .http
                .request(method.clone(), &url)
                .header(reqwest::header::AUTHORIZATION, cfg.panel_authorization())
                .header(reqwest::header::ACCEPT, "application/vnd.photon.v1+json, application/json");
            if !query.is_empty() {
                request = request.query(query);
            }
            if let Some(b) = body {
                request = request.json(b);
            }

            let started = std::time::Instant::now();
            match request.send().await {
                Ok(r) if r.status().is_success() => {
                    tracing::debug!(
                        method = %method,
                        %url,
                        status = r.status().as_u16(),
                        elapsed_ms = started.elapsed().as_millis() as u64,
                        "panel request"
                    );
                    return Ok(r);
                }
                Ok(r) => {
                    let status = r.status();
                    let retryable = status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS;
                    if retryable && attempt <= self.retries {
                        let wait = retry_after(&r).unwrap_or_else(|| backoff(attempt));
                        tracing::warn!(method = %method, %url, status = status.as_u16(), attempt, "panel request failed, retrying");
                        tokio::time::sleep(wait).await;
                        continue;
                    }
                    return Err(parse_error(r).await);
                }
                // A body that could not be decoded, or a redirect loop, is not
                // going to decode differently next time.
                Err(e) => {
                    if (e.is_connect() || e.is_timeout() || e.is_request()) && attempt <= self.retries {
                        tracing::warn!(method = %method, %url, error = %e, attempt, "unable to reach the panel, retrying");
                        tokio::time::sleep(backoff(attempt)).await;
                        continue;
                    }
                    return Err(RemoteError::Transport(e));
                }
            }
        }
    }

    async fn get_json<T: DeserializeOwned>(&self, path: &str, query: &[(&str, String)]) -> Result<T, RemoteError> {
        let response = self.send::<()>(Method::GET, path, query, None).await?;
        let body = response.bytes().await?;
        serde_json::from_slice(&body).map_err(|e| RemoteError::Decode(e.to_string()))
    }

    async fn post<B: Serialize + ?Sized>(&self, path: &str, body: &B) -> Result<(), RemoteError> {
        self.send(Method::POST, path, &[], Some(body)).await.map(|_| ())
    }

    /// Every machine the Panel assigned to this node.
    ///
    /// The first page gives `meta.last_page`; the rest are fetched a few at a
    /// time and reassembled in order. One failed page fails the whole call, so
    /// a partial list — which the caller would read as "these machines were
    /// deleted" — is never returned.
    pub async fn machines(&self, per_page: u32) -> Result<Vec<RawMachineData>, RemoteError> {
        let per_page = per_page.clamp(1, 500);
        let first: Paginated<RawMachineData> = self.get_json("/machines", &page_query(1, per_page)).await?;
        let last = first.meta.last_page.max(1);
        let mut out = first.data;
        if last == 1 {
            return Ok(out);
        }

        let mut set = tokio::task::JoinSet::new();
        let permits = std::sync::Arc::new(tokio::sync::Semaphore::new(PAGE_CONCURRENCY));
        for number in 2..=last {
            let me = self.clone();
            let permits = std::sync::Arc::clone(&permits);
            set.spawn(async move {
                let _permit = permits.acquire_owned().await;
                let result: Result<Paginated<RawMachineData>, RemoteError> =
                    me.get_json("/machines", &page_query(number, per_page)).await;
                (number, result)
            });
        }
        let mut pages = Vec::with_capacity(last as usize - 1);
        while let Some(joined) = set.join_next().await {
            let (number, result) = joined.map_err(|e| RemoteError::Decode(e.to_string()))?;
            pages.push((number, result?.data));
        }
        pages.sort_by_key(|(number, _)| *number);
        for (_, data) in pages {
            out.extend(data);
        }
        Ok(out)
    }

    /// One machine's definition. A 404 means the Panel does not know it, or no
    /// longer places it on this node.
    pub async fn machine(&self, uuid: &str) -> Result<RawMachineData, RemoteError> {
        let mut raw: RawMachineData = self.get_json(&format!("/machines/{uuid}"), &[]).await?;
        // The single-machine route may leave the identifier out of the body.
        if raw.uuid.is_empty() {
            raw.uuid = uuid.to_string();
        }
        Ok(raw)
    }

    /// Clears the state of machines left mid-operation by a restart.
    ///
    /// An agent that is killed while creating a machine never reports the
    /// outcome, and the Panel would otherwise show it as installing for ever.
    pub async fn reset_machine_states(&self) -> Result<(), RemoteError> {
        self.post("/machines/reset", &serde_json::json!({})).await
    }

    /// Describes this node and what it can do.
    pub async fn report_node(&self, report: &NodeReport) -> Result<(), RemoteError> {
        self.post("/node", report).await
    }

    /// Reports the end of a provisioning run.
    pub async fn report_provision(&self, uuid: &str, report: &ProvisionReport) -> Result<(), RemoteError> {
        self.post(&format!("/machines/{uuid}/provision"), report).await
    }

    /// Tells the Panel a machine changed state.
    pub async fn push_state_change(&self, uuid: &str, change: &StateChange) -> Result<(), RemoteError> {
        self.post(&format!("/machines/{uuid}/state"), &serde_json::json!({ "data": change })).await
    }

    /// Reports the end of a backup, successful or not.
    pub async fn report_backup(&self, backup: &str, report: &BackupReport) -> Result<(), RemoteError> {
        self.post(&format!("/backups/{backup}"), report).await
    }

    /// Reports the end of a restoration.
    pub async fn report_restore(&self, backup: &str, successful: bool, error: &str) -> Result<(), RemoteError> {
        self.post(
            &format!("/backups/{backup}/restore"),
            &serde_json::json!({ "successful": successful, "error": error }),
        )
        .await
    }

    /// Sends a batch of audit entries.
    pub async fn send_activity(&self, entries: &[Activity]) -> Result<(), RemoteError> {
        if entries.is_empty() {
            return Ok(());
        }
        self.post("/activity", &serde_json::json!({ "data": entries })).await
    }
}

fn page_query(number: u32, per_page: u32) -> [(&'static str, String); 2] {
    [("page", number.to_string()), ("per_page", per_page.to_string())]
}

/// Delay before retry number `attempt`, 1-based: 1 s, 2 s, 4 s… capped at
/// 32 s.
fn backoff(attempt: u32) -> Duration {
    Duration::from_millis(500u64.saturating_mul(1 << attempt.min(6)))
}

/// `Retry-After` in its delay-seconds form, capped at 30 s. The HTTP-date form
/// is ignored and the caller falls back to [`backoff`].
fn retry_after(response: &reqwest::Response) -> Option<Duration> {
    response
        .headers()
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .parse::<u64>()
        .ok()
        .map(|s| Duration::from_secs(s.min(30)))
}

/// Builds an error from a failed response, keeping at most 256 characters of
/// a body that is not a Panel error document — enough to recognise a proxy's
/// error page in a log without pasting the whole thing into it.
async fn parse_error(response: reqwest::Response) -> RemoteError {
    let status = response.status();
    let body = response.bytes().await.unwrap_or_default();
    if let Ok(document) = serde_json::from_slice::<PanelErrors>(&body)
        && let Some(first) = document.errors.into_iter().next()
    {
        return RemoteError::Http { status, code: first.code, detail: first.detail };
    }
    let detail: String = String::from_utf8_lossy(&body).chars().take(256).collect();
    let detail = match detail.trim().is_empty() {
        true => status.canonical_reason().unwrap_or("error").to_string(),
        false => detail,
    };
    RemoteError::Http { status, code: String::new(), detail }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_and_then_stops_growing() {
        assert_eq!(backoff(1), Duration::from_secs(1));
        assert_eq!(backoff(2), Duration::from_secs(2));
        assert_eq!(backoff(3), Duration::from_secs(4));
        assert_eq!(backoff(20), backoff(6), "the delay is capped rather than overflowing");
    }

    #[test]
    fn an_error_is_recognised_by_what_it_is_rather_than_by_its_text() {
        let not_found = RemoteError::Http { status: StatusCode::NOT_FOUND, code: String::new(), detail: String::new() };
        assert!(not_found.is_not_found());
        assert!(!not_found.is_unauthorized());

        let refused = RemoteError::Http { status: StatusCode::FORBIDDEN, code: String::new(), detail: String::new() };
        assert!(refused.is_unauthorized());

        assert_eq!(RemoteError::Decode("bad".into()).status(), None);
    }

    #[test]
    fn a_panel_error_document_is_read_rather_than_dumped() {
        let body = br#"{"errors":[{"code":"MachineNotFound","detail":"no such machine"}]}"#;
        let document: PanelErrors = serde_json::from_slice(body).unwrap();
        assert_eq!(document.errors[0].code, "MachineNotFound");
        assert_eq!(document.errors[0].detail, "no such machine");
    }
}
