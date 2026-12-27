//! HTTP client for the Virtualizor admin API.
//!
//! Virtualizor's API is one endpoint, `index.php`, with the operation in the
//! `act` query parameter and everything else in the query string or the form
//! body. `api=json` asks for JSON rather than the PHP-serialised format its own
//! SDK uses, and the credentials — `adminapikey` and `adminapipass`, which the
//! Server Info page of the master node shows — go on every call. There is no
//! session to open and no token to refresh.
//!
//! Three things make this more than a thin wrapper around `reqwest`:
//!
//! - **A failure is still a `200`.** Virtualizor answers a refused call with
//!   the same status as an accepted one and puts the reason in an `error`
//!   field, which is sometimes a list, sometimes a map of parameter to reason
//!   and sometimes a bare string. [`failure`] flattens all three, and
//!   [`api_error`] turns the sentence into the right [`HypervisorError`] so
//!   callers never match on text.
//! - **PHP writes before the JSON.** A notice or a warning from the panel's own
//!   code lands on standard output ahead of the document, which makes the body
//!   unparseable for a reason that has nothing to do with the call. The parser
//!   skips to the first brace rather than failing.
//! - **The certificate.** A Virtualizor master serves its API with a
//!   self-signed certificate on port 4085, so the same pinning the other
//!   drivers use applies here: a fingerprint, a CA file, or the system store.
//!
//! Answers come back as [`serde_json::Value`] rather than typed structures.
//! Virtualizor is PHP, so a number may arrive as `37` or as `"37"`, an empty
//! collection as `{}` or as `[]`, and the field set of a record differs between
//! releases. [`super::model::Record`] reads that tolerantly; a `#[derive]`
//! would only turn a new release into a decode error.

use std::time::Duration;

use anyhow::Context as _;
use serde_json::Value;

use crate::config::VirtualizorConfiguration;
use crate::hypervisor::error::{HypervisorError, Result};

/// Parameters of one call.
///
/// Owned keys, because most of them are built at run time: Virtualizor takes
/// its arrays as `space[0]`, `ips[1]` and so on, so there is no fixed set of
/// names to borrow from.
pub type Params = Vec<(String, String)>;

/// Builds one parameter. Shortens the long lists the machine mapping produces.
pub fn p(key: impl Into<String>, value: impl std::fmt::Display) -> (String, String) {
    (key.into(), value.to_string())
}

pub struct Client {
    http: reqwest::Client,
    /// `https://host:4085/index.php`.
    base: String,
    key: String,
    pass: String,
}

impl Client {
    pub fn new(cfg: &VirtualizorConfiguration) -> anyhow::Result<Self> {
        let tls = crate::hypervisor::tls::client_config(
            &crate::hypervisor::tls::Trust {
                insecure: cfg.insecure,
                fingerprint: &cfg.fingerprint,
                ca_file: &cfg.ca_file,
                settings: "hypervisor.virtualizor",
            },
            None,
        )?;
        let http = reqwest::Client::builder()
            .user_agent(format!("Photon Agent/v{}", crate::VERSION))
            .use_preconfigured_tls(tls)
            .connect_timeout(Duration::from_secs(10))
            .pool_idle_timeout(Duration::from_secs(60))
            .pool_max_idle_per_host(4)
            .build()
            .context("unable to build the hypervisor HTTP client")?;
        Ok(Self {
            http,
            base: format!("{}/index.php", cfg.endpoint),
            key: cfg.api_key.clone(),
            pass: cfg.api_password.clone(),
        })
    }

    /// Reads through one of the `act` endpoints.
    pub async fn get(&self, act: &str, query: &Params) -> Result<Value> {
        self.call(act, query, None).await
    }

    /// Asks one of the `act` endpoints to do something.
    ///
    /// Virtualizor reads an action's own parameters from the query string and
    /// the data it acts on from the form body, so both are passed.
    pub async fn post(&self, act: &str, query: &Params, form: &Params) -> Result<Value> {
        self.call(act, query, Some(form)).await
    }

    async fn call(&self, act: &str, query: &Params, form: Option<&Params>) -> Result<Value> {
        if self.key.is_empty() || self.pass.is_empty() {
            return Err(HypervisorError::Unauthorized(
                "no hypervisor credentials are configured: set hypervisor.virtualizor.api_key and \
                 hypervisor.virtualizor.api_password from the master node's Server Info page"
                    .into(),
            ));
        }
        let timeout = Duration::from_secs(crate::config::get().hypervisor.timeout);
        let mut parameters: Params =
            vec![p("act", act), p("api", "json"), p("adminapikey", &self.key), p("adminapipass", &self.pass)];
        parameters.extend(query.iter().cloned());

        let method = if form.is_some() { reqwest::Method::POST } else { reqwest::Method::GET };
        let mut request = self.http.request(method, &self.base).timeout(timeout).query(&parameters);
        if let Some(form) = form {
            request = request.form(form);
        }

        let response = request.send().await.map_err(transport_error)?;
        let status = response.status().as_u16();
        let body = response.text().await.map_err(transport_error)?;
        let value = json_of(&body).ok_or_else(|| {
            // A body that is not JSON at all is almost always the panel's login
            // page, which is what Virtualizor serves when the credentials are
            // wrong and the request reaches the web interface rather than the
            // API. Saying so beats quoting HTML at an administrator.
            if body.contains("<html") || body.contains("<!DOCTYPE") {
                HypervisorError::Unauthorized(format!(
                    "the admin API at {} answered with a web page rather than JSON, which is what it does when \
                     adminapikey and adminapipass are not accepted",
                    self.base
                ))
            } else {
                HypervisorError::Decode(format!("{act} answered with something that is not JSON: {}", excerpt(&body)))
            }
        })?;

        match failure(&value) {
            Some(reason) => Err(api_error(status, &reason)),
            None if (200..300).contains(&status) => Ok(value),
            None => Err(api_error(status, &format!("{act} was refused with no reason given"))),
        }
    }
}

/// The reason Virtualizor refused a call, if it refused one.
///
/// Three shapes, all of which this API uses: `[]` for "nothing went wrong",
/// a bare sentence, and a map of the parameter at fault to what is wrong with
/// it. An empty map and an empty list both mean success — PHP writes an empty
/// array as `[]` and a populated one as an object, so the same field changes
/// JSON type depending on whether anything is in it.
pub fn failure(value: &Value) -> Option<String> {
    let said = flatten(value.get("error")?);
    if said.is_empty() { None } else { Some(said) }
}

/// Reads whatever Virtualizor put in an `error` field as one sentence.
fn flatten(value: &Value) -> String {
    match value {
        Value::String(s) => s.trim().to_string(),
        Value::Array(items) => items.iter().map(flatten).filter(|s| !s.is_empty()).collect::<Vec<_>>().join(", "),
        Value::Object(fields) => fields
            .iter()
            .map(|(parameter, reason)| match flatten(reason) {
                reason if reason.is_empty() => parameter.clone(),
                // A map keyed by an index says nothing the value does not.
                reason if parameter.chars().all(|c| c.is_ascii_digit()) => reason,
                reason => format!("{parameter}: {reason}"),
            })
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(", "),
        Value::Null | Value::Bool(false) => String::new(),
        other => other.to_string(),
    }
}

/// Classifies a Virtualizor failure.
///
/// The wording is matched loosely on purpose: these sentences are not a stable
/// interface, so a message that stops matching degrades to a generic
/// [`HypervisorError::Api`] rather than being mistaken for something else.
fn api_error(status: u16, reason: &str) -> HypervisorError {
    let lower = reason.to_ascii_lowercase();
    if lower.contains("api key") || lower.contains("apikey") || lower.contains("invalid credential") {
        return HypervisorError::Unauthorized(reason.to_string());
    }
    if lower.contains("not allowed") || lower.contains("permission") || lower.contains("acl") {
        return HypervisorError::Forbidden(reason.to_string());
    }
    // Virtualizor says "Invalid VPS" or "The VPS does not exist" for a guest
    // it cannot find, and the second already reads as missing to `classify`.
    if lower.contains("invalid vps") || lower.contains("invalid server") || lower.contains("invalid user") {
        return HypervisorError::NotFound(reason.to_string());
    }
    match HypervisorError::classify(reason) {
        Some(e) => e,
        None if (200..300).contains(&status) => HypervisorError::Invalid(reason.to_string()),
        None => HypervisorError::Api { status, message: reason.to_string() },
    }
}

/// Parses the JSON document out of a body that may not start with one.
///
/// PHP writes a notice or a warning to standard output, ahead of everything
/// the script meant to send, and Virtualizor is PHP. The document itself
/// always begins at the first brace or bracket.
fn json_of(body: &str) -> Option<Value> {
    if let Ok(value) = serde_json::from_str::<Value>(body.trim()) {
        return Some(value);
    }
    let start = body.find(['{', '['])?;
    serde_json::from_str(body[start..].trim()).ok()
}

/// As much of an unreadable body as is worth putting in a log line.
fn excerpt(body: &str) -> String {
    let text: String = body.trim().chars().take(200).collect();
    if text.is_empty() { "an empty body".into() } else { text }
}

fn transport_error(e: reqwest::Error) -> HypervisorError {
    if e.is_timeout() {
        return HypervisorError::Transport(format!("{e}, the hypervisor did not answer in time"));
    }
    HypervisorError::Transport(e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn an_empty_error_is_not_an_error() {
        // What PHP writes for an array nothing was put in, which is what every
        // successful call carries.
        assert_eq!(failure(&json!({"title": "Virtual Servers", "error": []})), None);
        assert_eq!(failure(&json!({"error": {}})), None);
        assert_eq!(failure(&json!({"error": ""})), None);
        assert_eq!(failure(&json!({"error": null})), None);
        // A call with nothing to say about errors at all did not fail either.
        assert_eq!(failure(&json!({"done": true})), None);
    }

    #[test]
    fn an_error_is_read_whatever_shape_it_arrives_in() {
        assert_eq!(failure(&json!({"error": "Invalid VPS"})).as_deref(), Some("Invalid VPS"));
        assert_eq!(
            failure(&json!({"error": {"hostname": "Invalid hostname", "ram": "RAM is required"}})).as_deref(),
            Some("hostname: Invalid hostname, ram: RAM is required")
        );
        // A list of sentences is a list of sentences, not a list of indexes.
        assert_eq!(
            failure(&json!({"error": ["Invalid VPS", "The VPS is locked"]})).as_deref(),
            Some("Invalid VPS, The VPS is locked")
        );
        assert_eq!(failure(&json!({"error": {"0": "Invalid VPS"}})).as_deref(), Some("Invalid VPS"));
    }

    #[test]
    fn failures_are_classified_without_reading_them_twice() {
        assert!(matches!(api_error(200, "Invalid API Key"), HypervisorError::Unauthorized(_)));
        assert!(matches!(api_error(200, "You are not allowed to do this"), HypervisorError::Forbidden(_)));

        let missing = api_error(200, "Invalid VPS");
        assert!(missing.is_not_found(), "a guest that is not there is a 404, whatever the status line said");
        assert_eq!(missing.status(), 404);

        // A refusal the state causes is one the Panel can retry later.
        assert_eq!(api_error(200, "The hostname already exists").status(), 409);

        // Anything else keeps Virtualizor's own wording.
        let other = api_error(200, "Unable to connect to the slave server");
        assert_eq!(other.status(), 422);
        assert!(other.to_string().contains("slave server"));
    }

    #[test]
    fn a_notice_in_front_of_the_document_is_stepped_over() {
        // What a PHP warning does to an API answer.
        let body = "<br />\n<b>Warning</b>: fopen(): failed in <b>/usr/local/virtualizor/x.php</b> on line 12\
                    {\"title\":\"Tasks List\",\"error\":[]}";
        let value = json_of(body).expect("the document starts at the first brace");
        assert_eq!(value.get("title").and_then(Value::as_str), Some("Tasks List"));

        assert_eq!(json_of("  {\"a\":1} ").and_then(|v| v.get("a").cloned()), Some(json!(1)));
        assert!(json_of("not a document at all").is_none());
        assert!(json_of("").is_none());
    }

    #[test]
    fn an_unreadable_body_is_quoted_but_not_in_full() {
        assert_eq!(excerpt("   "), "an empty body");
        assert_eq!(excerpt(&"x".repeat(500)).len(), 200);
    }
}
