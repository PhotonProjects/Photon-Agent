//! Automatic TLS certificates for the agent's own API (`--auto-tls`).
//!
//! A node that a browser reaches directly — which is what the console proxy
//! means — needs a certificate a browser trusts. Asking every operator to
//! wire up `certbot` for that is how nodes end up served over plain HTTP, so
//! the agent can obtain one itself.
//!
//! Only the HTTP-01 challenge is implemented, because it needs nothing but
//! port 80 being reachable. DNS-01 would mean holding credentials for the
//! operator's DNS provider, which is a great deal of trust for a convenience
//! feature.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt, NewAccount, NewOrder,
    OrderStatus, RetryPolicy,
};
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;

/// Port the challenge is answered on. Fixed by the protocol: the ACME server
/// always connects to 80.
const CHALLENGE_PORT: u16 = 80;
/// How long before expiry a certificate is renewed.
const RENEW_BEFORE: Duration = Duration::from_secs(30 * 24 * 3600);
/// How often expiry is checked.
const CHECK_INTERVAL: Duration = Duration::from_secs(12 * 3600);

#[derive(Debug, Clone)]
pub struct Options {
    pub hostname: String,
    /// Contact address registered with the ACME account.
    pub email: Option<String>,
    /// Defaults to Let's Encrypt production.
    pub directory_url: Option<String>,
}

/// Where the certificate and its key were written.
#[derive(Debug, Clone)]
pub struct Paths {
    pub cert: PathBuf,
    pub key: PathBuf,
}

impl Options {
    fn directory(&self) -> String {
        self.directory_url.clone().unwrap_or_else(|| LetsEncrypt::Production.url().to_owned())
    }
}

/// Returns a certificate for `options.hostname`, obtaining one if what is on
/// disk is missing or close to expiring.
pub async fn ensure_certificate(options: &Options) -> Result<Paths> {
    let paths = paths_for(&options.hostname);
    match remaining_validity(&paths.cert) {
        Some(left) if left > RENEW_BEFORE => {
            tracing::info!(
                hostname = %options.hostname,
                days = left.as_secs() / 86_400,
                "the certificate on disk is still valid"
            );
            return Ok(paths);
        }
        Some(left) => tracing::info!(days = left.as_secs() / 86_400, "renewing the certificate"),
        None => tracing::info!(hostname = %options.hostname, "obtaining a certificate"),
    }
    obtain(options, &paths).await?;
    Ok(paths)
}

/// Renews in the background for as long as the agent runs.
///
/// A failure is logged and retried at the next check rather than taken as
/// fatal: the current certificate is still being served, and a node that
/// stops answering because a renewal failed is worse than one serving a
/// certificate that expires in three weeks.
pub fn spawn_renewal(options: Options, shutdown: CancellationToken) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(CHECK_INTERVAL);
        tick.tick().await;
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    if let Err(e) = ensure_certificate(&options).await {
                        tracing::warn!(error = %format!("{e:#}"), "unable to renew the TLS certificate");
                    }
                }
                _ = shutdown.cancelled() => break,
            }
        }
    });
}

/// `<root>/certificates/<hostname>.{crt,key}`.
fn paths_for(hostname: &str) -> Paths {
    let directory = crate::config::get().root_path("certificates");
    // A hostname comes from the command line, but it still ends up as a file
    // name; anything that is not part of a host name is replaced.
    let safe: String =
        hostname.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '.' { c } else { '_' }).collect();
    Paths { cert: directory.join(format!("{safe}.crt")), key: directory.join(format!("{safe}.key")) }
}

/// How long a certificate on disk is still valid for, or `None` when there is
/// none or it cannot be read.
fn remaining_validity(path: &Path) -> Option<Duration> {
    let pem = std::fs::read(path).ok()?;
    let expiry = certificate_expiry(&pem)?;
    let now = chrono::Utc::now().timestamp();
    (expiry > now).then(|| Duration::from_secs((expiry - now) as u64))
}

/// Reads `notAfter` out of the first certificate of a PEM chain.
///
/// Done by hand rather than with an X.509 crate: this is the only field the
/// agent ever needs from a certificate, and a parser for the whole format is
/// a large dependency and a large attack surface for one date.
fn certificate_expiry(pem: &[u8]) -> Option<i64> {
    use base64::Engine as _;

    let text = std::str::from_utf8(pem).ok()?;
    let body: String = text
        .lines()
        .skip_while(|l| !l.starts_with("-----BEGIN CERTIFICATE-----"))
        .skip(1)
        .take_while(|l| !l.starts_with("-----END CERTIFICATE-----"))
        .collect();
    let der = base64::engine::general_purpose::STANDARD.decode(body.trim()).ok()?;
    not_after(&der)
}

/// Walks the DER far enough to reach `Validity.notAfter`.
///
/// `Certificate ::= SEQUENCE { tbsCertificate SEQUENCE { [0] version,
/// serialNumber, signature, issuer, validity SEQUENCE { notBefore, notAfter
/// }, ... } }` — so: into the outer sequence, into the first field, then past
/// the first four or five elements depending on whether the version tag is
/// there.
fn not_after(der: &[u8]) -> Option<i64> {
    fn element(data: &[u8], at: usize) -> Option<(u8, usize, usize)> {
        let tag = *data.get(at)?;
        let first = *data.get(at + 1)? as usize;
        if first < 0x80 {
            return Some((tag, at + 2, first));
        }
        let count = first & 0x7f;
        if count == 0 || count > 4 {
            return None;
        }
        let mut length = 0usize;
        for i in 0..count {
            length = (length << 8) | *data.get(at + 2 + i)? as usize;
        }
        Some((tag, at + 2 + count, length))
    }

    let (_, certificate, _) = element(der, 0)?;
    let (_, mut at, _) = element(der, certificate)?;
    // An explicit [0] version tag, present on every v3 certificate.
    if der.get(at) == Some(&0xa0) {
        let (_, start, length) = element(der, at)?;
        at = start + length;
    }
    // serialNumber, signature, issuer, subject… no: validity comes right
    // after issuer, so three elements are skipped.
    for _ in 0..3 {
        let (_, start, length) = element(der, at)?;
        at = start + length;
    }
    let (_, validity, _) = element(der, at)?;
    // notBefore, then notAfter.
    let (_, start, length) = element(der, validity)?;
    let (tag, start, length) = element(der, start + length)?;
    let text = std::str::from_utf8(der.get(start..start + length)?).ok()?;

    // UTCTime is `YYMMDDHHMMSSZ`, GeneralizedTime `YYYYMMDDHHMMSSZ`.
    let parsed = match tag {
        0x17 => chrono::NaiveDateTime::parse_from_str(text, "%y%m%d%H%M%SZ").ok()?,
        0x18 => chrono::NaiveDateTime::parse_from_str(text, "%Y%m%d%H%M%SZ").ok()?,
        _ => return None,
    };
    Some(parsed.and_utc().timestamp())
}

/// Runs one ACME order from start to finish.
async fn obtain(options: &Options, paths: &Paths) -> Result<()> {
    let account = account(options).await?;
    let identifier = Identifier::Dns(options.hostname.clone());
    let mut order =
        account.new_order(&NewOrder::new(&[identifier])).await.context("the ACME server refused the order")?;

    // Answers served while the challenge is being validated, keyed by token.
    let answers: Arc<RwLock<std::collections::HashMap<String, String>>> = Arc::default();
    let server = spawn_challenge_server(Arc::clone(&answers)).await?;

    let result = run_order(&mut order, &answers).await;
    server.abort();
    result?;

    let key = order.finalize().await.context("the ACME server refused to finalise the order")?;
    let chain = order
        .poll_certificate(&RetryPolicy::default())
        .await
        .context("the ACME server did not issue the certificate")?;

    write_secret(&paths.key, key.as_bytes())?;
    write_secret(&paths.cert, chain.as_bytes())?;
    tracing::info!(hostname = %options.hostname, certificate = %paths.cert.display(), "obtained a TLS certificate");
    Ok(())
}

/// Answers every pending authorisation and waits for the order to be ready.
async fn run_order(
    order: &mut instant_acme::Order,
    answers: &Arc<RwLock<std::collections::HashMap<String, String>>>,
) -> Result<()> {
    // The stream borrows the order, so it lives in a block of its own: the
    // poll below needs the order back.
    {
        let mut authorizations = order.authorizations();
        while let Some(result) = authorizations.next().await {
            let mut authorization = result.context("unable to read an ACME authorization")?;
            match authorization.status {
                AuthorizationStatus::Pending => {}
                AuthorizationStatus::Valid => continue,
                other => bail!("the ACME server reported an authorization as {other:?}"),
            }
            let mut challenge = authorization
                .challenge(ChallengeType::Http01)
                .context("the ACME server offered no HTTP-01 challenge")?;
            answers.write().await.insert(challenge.token.clone(), challenge.key_authorization().as_str().to_string());
            challenge.set_ready().await.context("unable to tell the ACME server the challenge is ready")?;
        }
    }

    let status = order.poll_ready(&RetryPolicy::default()).await.context("the ACME order never became ready")?;
    if status != OrderStatus::Ready {
        bail!("the ACME order ended as {status:?}");
    }
    Ok(())
}

/// Loads the ACME account, creating and saving one the first time.
///
/// Reusing the account matters: creating a new one on every renewal runs into
/// the registration rate limit of a busy address, and the failure would only
/// show up weeks later.
async fn account(options: &Options) -> Result<Account> {
    let path = crate::config::get().root_path("acme-account.json");
    if let Ok(raw) = std::fs::read(&path)
        && let Ok(credentials) = serde_json::from_slice::<AccountCredentials>(&raw)
    {
        match Account::builder()?.from_credentials(credentials).await {
            Ok(account) => return Ok(account),
            Err(e) => tracing::warn!(error = %e, "the saved ACME account could not be used, registering a new one"),
        }
    }

    let contact: Vec<String> = options.email.iter().map(|mail| format!("mailto:{mail}")).collect();
    let contact: Vec<&str> = contact.iter().map(String::as_str).collect();
    let (account, credentials) = Account::builder()?
        .create(
            &NewAccount { contact: &contact, terms_of_service_agreed: true, only_return_existing: false },
            options.directory(),
            None,
        )
        .await
        .context("unable to register an ACME account")?;

    match serde_json::to_vec(&credentials) {
        Ok(body) => write_secret(&path, &body)?,
        Err(e) => tracing::warn!(error = %e, "unable to save the ACME account"),
    }
    Ok(account)
}

/// Serves `/.well-known/acme-challenge/{token}` on port 80 until it is
/// aborted.
async fn spawn_challenge_server(
    answers: Arc<RwLock<std::collections::HashMap<String, String>>>,
) -> Result<tokio::task::JoinHandle<()>> {
    use axum::Router;
    use axum::extract::{Path as AxumPath, State};
    use axum::http::StatusCode;
    use axum::routing::get;

    async fn answer(
        State(answers): State<Arc<RwLock<std::collections::HashMap<String, String>>>>,
        AxumPath(token): AxumPath<String>,
    ) -> Result<String, StatusCode> {
        answers.read().await.get(&token).cloned().ok_or(StatusCode::NOT_FOUND)
    }

    let app = Router::new().route("/.well-known/acme-challenge/{token}", get(answer)).with_state(answers);
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", CHALLENGE_PORT)).await.with_context(|| {
        format!("unable to listen on port {CHALLENGE_PORT} for the ACME challenge; is something else using it?")
    })?;
    Ok(tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app).await {
            tracing::warn!(error = %e, "the ACME challenge server stopped");
        }
    }))
}

/// Writes a file only its owner can read.
fn write_secret(path: &Path, body: &[u8]) -> Result<()> {
    if let Some(directory) = path.parent() {
        std::fs::create_dir_all(directory).with_context(|| format!("unable to create {}", directory.display()))?;
    }
    std::fs::write(path, body).with_context(|| format!("unable to write {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("unable to restrict {}", path.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hostname_cannot_escape_the_certificate_directory() {
        let paths = paths_for("../../etc/shadow");
        let name = paths.cert.file_name().unwrap().to_string_lossy().to_string();
        assert!(!name.contains('/'), "{name}");
        assert!(!name.contains('\\'), "{name}");
        assert_eq!(name, ".._.._etc_shadow.crt");
    }

    #[test]
    fn the_expiry_of_a_real_certificate_is_read_back() {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["node.example.com".into()]).unwrap();
        let expires = chrono::Utc::now() + chrono::Duration::days(42);
        params.not_after = rcgen::date_time_ymd(expires.format("%Y").to_string().parse().unwrap(), 1, 1);
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        let certificate = params.self_signed(&key).unwrap();

        let parsed = certificate_expiry(certificate.pem().as_bytes()).expect("the expiry is readable");
        let expected = chrono::NaiveDate::from_ymd_opt(expires.format("%Y").to_string().parse().unwrap(), 1, 1)
            .unwrap()
            .and_hms_opt(0, 0, 0)
            .unwrap()
            .and_utc()
            .timestamp();
        assert_eq!(parsed, expected);
    }

    #[test]
    fn anything_that_is_not_a_certificate_is_refused_rather_than_guessed_at() {
        assert_eq!(certificate_expiry(b"not a certificate"), None);
        assert_eq!(certificate_expiry(b"-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----"), None);
        assert_eq!(not_after(&[0x30, 0x02, 0x30, 0x00]), None);
    }
}
