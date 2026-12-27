//! The HTTP API, spoken by the Panel and by browsers.
//!
//! Two kinds of caller reach this agent and they are authenticated
//! differently on purpose:
//!
//! - **The Panel** presents the node token as a bearer token. It is the
//!   shared secret between the two and never leaves the server side.
//! - **A browser** — opening a console or watching a dashboard — presents a
//!   short-lived JWT that the Panel signed with that same node token. The
//!   browser therefore proves what the Panel allowed it to do without ever
//!   holding the secret that would let it do anything else.
//!
//! The hypervisor's own credentials never appear in either direction. A
//! browser talking to a console is talking to this agent, which holds the
//! only connection to the hypervisor.

mod console;
mod error;
mod machines;
mod network;
mod system;
mod ws;

pub use error::{ApiError, ApiResult};

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use axum::Router;
use axum::extract::{DefaultBodyLimit, FromRef, Request};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use tower_http::cors::{AllowOrigin, CorsLayer};

use crate::config;
use crate::machine::Manager;
use crate::stats::Collector;

/// Shared state of the handlers.
#[derive(Clone)]
pub struct AppState {
    pub manager: Arc<Manager>,
    pub stats: Arc<Collector>,
}

impl FromRef<AppState> for Arc<Manager> {
    fn from_ref(state: &AppState) -> Self {
        Arc::clone(&state.manager)
    }
}

impl FromRef<AppState> for Arc<Collector> {
    fn from_ref(state: &AppState) -> Self {
        Arc::clone(&state.stats)
    }
}

/// Compares two secrets without leaking where they differ.
///
/// Only the length check returns early: a secret's length is not what an
/// attacker is after, and refusing to compare different lengths at all would
/// mean padding every comparison.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Requires `Authorization: Bearer <node token>`.
///
/// A missing or malformed header is a 401, a wrong token a 403. The expected
/// token is read on every request so one pushed through `POST /api/update`
/// applies at once. An empty configured token refuses everything, so a node
/// that was never configured cannot be driven with an empty bearer.
async fn require_token(request: Request, next: Next) -> Response {
    let header = request.headers().get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or("");
    let Some(token) = header.strip_prefix("Bearer ").or_else(|| header.strip_prefix("bearer ")) else {
        let mut response = ApiError::unauthorized("Missing or malformed Authorization header.").into_response();
        response.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        return response;
    };
    let expected = config::get().token.clone();
    if expected.is_empty() || !constant_time_eq(token.trim().as_bytes(), expected.as_bytes()) {
        return ApiError::forbidden("You are not authorized to access this endpoint.").into_response();
    }
    next.run(request).await
}

/// Adds a request identifier and the common headers to every response.
async fn common_headers(request: Request, next: Next) -> Response {
    let id = uuid::Uuid::new_v4().to_string();
    let method = request.method().clone();
    let path = request.uri().path().to_string();
    let started = std::time::Instant::now();

    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    if let Ok(value) = HeaderValue::from_str(&id) {
        headers.insert("x-request-id", value);
    }
    headers.insert(header::SERVER, HeaderValue::from_static("Photon Agent"));
    tracing::debug!(
        %method,
        path,
        status = response.status().as_u16(),
        elapsed_ms = started.elapsed().as_millis() as u64,
        request_id = %id,
        "http request"
    );
    response
}

/// The origin of a URL — `scheme://host[:port]` — with the default port left
/// out, as a browser writes it in `Origin`.
pub fn origin_of(url: &str) -> String {
    match reqwest::Url::parse(url) {
        Ok(u) => u.origin().ascii_serialization(),
        Err(_) => url.trim_end_matches('/').to_string(),
    }
}

/// Whether a browser `Origin` may talk to this agent.
///
/// The Panel's own origin always may. Everything else has to be listed, by
/// exact scheme, host and port; `*` allows any.
pub fn origin_allowed(origin: &str) -> bool {
    let cfg = config::get();
    let origin = origin.trim_end_matches('/');
    if !cfg.remote.is_empty() && origin == origin_of(&cfg.remote) {
        return true;
    }
    cfg.allowed_origins.iter().any(|o| o == "*" || o.trim_end_matches('/') == origin)
}

/// CORS for browsers calling the agent directly. Only an allowed origin is
/// echoed back, which is what credentials require.
fn cors() -> CorsLayer {
    let layer = CorsLayer::new()
        .allow_origin(AllowOrigin::predicate(|origin: &HeaderValue, _| {
            origin.to_str().map(origin_allowed).unwrap_or(false)
        }))
        .allow_methods([Method::GET, Method::POST, Method::PATCH, Method::PUT, Method::DELETE, Method::OPTIONS])
        .allow_headers([
            header::ACCEPT,
            header::ACCEPT_ENCODING,
            header::AUTHORIZATION,
            header::CACHE_CONTROL,
            header::CONTENT_TYPE,
            header::CONTENT_LENGTH,
            header::ORIGIN,
            header::HeaderName::from_static("x-real-ip"),
        ])
        .allow_credentials(true)
        // Two hours, the longest Chromium honours.
        .max_age(Duration::from_secs(7200));
    if config::get().allow_cors_private_network { layer.allow_private_network(true) } else { layer }
}

/// Builds the application.
pub fn build(state: AppState) -> Router {
    let machine_routes = Router::new()
        .route("/", get(machines::get_machine).patch(machines::patch_machine).delete(machines::delete_machine))
        .route("/power", post(machines::post_power))
        .route("/release", post(machines::post_release))
        .route("/stats", get(machines::get_stats))
        .route("/interfaces", get(machines::get_interfaces))
        .route("/clone", post(machines::post_clone))
        .route("/template", post(machines::post_template))
        .route("/migrate", post(machines::post_migrate))
        .route("/disks/{slot}/resize", post(machines::post_resize_disk))
        .route("/disks/{slot}/move", post(machines::post_move_disk))
        .route("/snapshots", get(machines::get_snapshots).post(machines::post_snapshot))
        .route("/snapshots/{snapshot}", delete(machines::delete_snapshot))
        .route("/snapshots/{snapshot}/rollback", post(machines::post_rollback))
        .route("/backups", get(machines::get_backups).post(machines::post_backup))
        .route("/backups/{backup}", delete(machines::delete_backup))
        .route("/backups/{backup}/restore", post(machines::post_restore))
        .route("/backups/{backup}/protect", post(machines::post_protect));

    let node_routes = Router::new()
        .route("/", get(system::list_nodes))
        .route("/{node}/status", get(system::get_node_status))
        .route("/{node}/storages", get(system::get_storages))
        .route("/{node}/storages/{storage}/volumes", get(system::get_volumes))
        .route("/{node}/bridges", get(system::get_bridges))
        .route("/{node}/cpu-models", get(system::get_cpu_models));

    // Routes the Panel calls with the node token. `route_layer` only wraps
    // routes that matched, so an unknown path still reaches the fallback
    // instead of being answered with a 401 that hides the typo.
    let protected = Router::new()
        .route("/api/system", get(system::get_system))
        .route("/api/system/utilization", get(system::get_utilization))
        .route("/api/system/history", get(system::get_history))
        .route("/api/diagnostics", get(system::get_diagnostics))
        .route("/api/update", post(system::post_update))
        .route("/api/deauthorize-user", post(system::post_deauthorize))
        .route("/api/revoke-token", post(system::post_revoke))
        .route("/api/machines", get(machines::list_machines).post(machines::post_machine))
        // Both sit above `/api/machines/{machine}`, which only matches a
        // uuid the Panel already has; a static segment wins over a parameter.
        .route("/api/machines/importable", get(machines::list_importable))
        .route("/api/machines/import", post(machines::post_import))
        .route("/api/backups", get(machines::list_backups))
        .route("/api/backups/{backup}", delete(machines::delete_any_backup))
        .route("/api/network/pools", get(network::get_pools))
        .route("/api/network/bindings", get(network::get_bindings).post(network::post_binding))
        .route("/api/network/bindings/{mac}", delete(network::delete_binding))
        .nest("/api/nodes", node_routes)
        .nest("/api/machines/{machine}", machine_routes)
        .route_layer(middleware::from_fn(require_token));

    // These authenticate on their own, with a token the Panel signed.
    Router::new()
        .route("/", get(|| async { (StatusCode::OK, "Photon Agent") }))
        .route("/api/machines/{machine}/console", get(console::handler))
        .route("/api/machines/{machine}/ws", get(ws::handler))
        .merge(protected)
        .fallback(|| async { ApiError::not_found("The requested resource does not exist on this instance.") })
        .layer(middleware::from_fn(common_headers))
        .layer(cors())
        .layer(DefaultBodyLimit::max(config::get().api.request_body_limit))
        .with_state(state)
}

/// Serves until `shutdown` resolves.
///
/// The listen address and the TLS settings are read once: changing them
/// through `POST /api/update` takes effect at the next restart, because
/// moving a listening socket under live console sessions is worse than
/// waiting.
pub async fn serve(state: AppState, shutdown: impl std::future::Future<Output = ()> + Send + 'static) -> Result<()> {
    let cfg = config::get();
    // `api.host` may be a bare IPv6 address, which only parses once bracketed.
    let address: SocketAddr = format!("{}:{}", cfg.api.host, cfg.api.port)
        .parse()
        .or_else(|_| format!("[{}]:{}", cfg.api.host, cfg.api.port).parse())
        .with_context(|| format!("invalid api.host / api.port: {}:{}", cfg.api.host, cfg.api.port))?;
    let app = build(state).into_make_service_with_connect_info::<SocketAddr>();

    let handle = axum_server::Handle::new();
    let closing = handle.clone();
    // Open consoles get ten seconds to finish before they are cut.
    tokio::spawn(async move {
        shutdown.await;
        closing.graceful_shutdown(Some(Duration::from_secs(10)));
    });

    if cfg.api.ssl.enabled {
        let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(&cfg.api.ssl.cert, &cfg.api.ssl.key)
            .await
            .with_context(|| {
                format!("unable to load the TLS certificate {} / {}", cfg.api.ssl.cert, cfg.api.ssl.key)
            })?;
        spawn_certificate_reload(tls.clone(), cfg.api.ssl.cert.clone(), cfg.api.ssl.key.clone());
        tracing::info!(%address, "https server listening");
        axum_server::bind_rustls(address, tls).handle(handle).serve(app).await.context("https server error")?;
    } else {
        tracing::info!(%address, "http server listening");
        axum_server::bind(address).handle(handle).serve(app).await.context("http server error")?;
    }
    Ok(())
}

/// Reloads the certificate when the files change, so a renewal — by `certbot`
/// or by the agent's own ACME client — is served without a restart.
fn spawn_certificate_reload(tls: axum_server::tls_rustls::RustlsConfig, cert: String, key: String) {
    tokio::spawn(async move {
        let modified = |path: &str| std::fs::metadata(path).and_then(|m| m.modified()).ok();
        let mut last = (modified(&cert), modified(&key));
        let mut tick = tokio::time::interval(Duration::from_secs(3600));
        tick.tick().await;
        loop {
            tick.tick().await;
            let now = (modified(&cert), modified(&key));
            if now == last {
                continue;
            }
            match tls.reload_from_pem_file(&cert, &key).await {
                Ok(()) => {
                    tracing::info!("reloaded the TLS certificate");
                    last = now;
                }
                // `last` is kept, so a certificate replaced before its key is
                // tried again at the next check rather than given up on.
                Err(e) => tracing::warn!(error = %e, "unable to reload the TLS certificate, retrying in an hour"),
            }
        }
    });
}

/// The caller's address, honouring `X-Forwarded-For` from a trusted proxy.
pub fn client_ip(headers: &axum::http::HeaderMap, peer: SocketAddr) -> String {
    resolve_client_ip(headers, peer.ip(), &config::get().api.trusted_proxies).to_string()
}

/// Entries are single addresses or CIDRs; anything that does not parse never
/// matches.
fn is_trusted(ip: &IpAddr, proxies: &[String]) -> bool {
    proxies.iter().any(|entry| {
        entry.parse::<ipnet::IpNet>().map(|net| net.contains(ip)).unwrap_or(false)
            || entry.parse::<IpAddr>().map(|a| a == *ip).unwrap_or(false)
    })
}

/// Accepts a bare address or `address:port`, since some proxies append the
/// client's port.
fn parse_ip(value: &str) -> Option<IpAddr> {
    let value = value.trim();
    value.parse::<IpAddr>().ok().or_else(|| value.parse::<SocketAddr>().ok().map(|a| a.ip()))
}

/// Every proxy appends the address it received a request from, so only the
/// entries a trusted proxy added can be believed: the client is the rightmost
/// address that is not itself a trusted proxy. Anything further left was
/// written by whoever is further left, including the client.
fn resolve_client_ip(headers: &axum::http::HeaderMap, peer: IpAddr, proxies: &[String]) -> IpAddr {
    if !is_trusted(&peer, proxies) {
        return peer;
    }
    let forwarded: Vec<&str> =
        headers.get_all("x-forwarded-for").iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(',')).collect();
    if !forwarded.is_empty() {
        let mut client = peer;
        for entry in forwarded.iter().rev() {
            // An entry that does not parse stops the walk at the last one
            // that did, rather than trusting whatever is beyond it.
            let Some(ip) = parse_ip(entry) else { break };
            client = ip;
            if !is_trusted(&ip, proxies) {
                break;
            }
        }
        return client;
    }
    headers.get("x-real-ip").and_then(|v| v.to_str().ok()).and_then(parse_ip).unwrap_or(peer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderMap, Request};
    use tower::ServiceExt as _;

    /// The application over a driver nothing in these tests ever calls: what
    /// is being checked is which route a path reaches, not what the handler
    /// behind it would answer.
    ///
    /// Built over whichever driver this build carries, so the route table is
    /// checked on a single-driver release exactly as it is on a full one.
    fn app() -> Router {
        let mut cfg = config::Config::default();
        cfg.hypervisor.driver = match crate::hypervisor::DRIVERS.first() {
            Some(&"incus") => config::Driver::Incus,
            Some(&"libvirt") => config::Driver::Libvirt,
            Some(&"virtualizor") => config::Driver::Virtualizor,
            _ => config::Driver::Proxmox,
        };
        cfg.hypervisor.proxmox.token_id = "root@pam!photon".into();
        cfg.hypervisor.proxmox.token_secret = "secret".into();
        cfg.hypervisor.virtualizor.api_key = "key".into();
        cfg.hypervisor.virtualizor.api_password = "secret".into();
        let hypervisor = Arc::new(crate::hypervisor::Backend::from_config(&cfg).expect("a driver this build carries"));
        let root = tempfile::tempdir().expect("a temporary directory");
        let network = Arc::new(crate::network::Network::new(&cfg.network, root.path()).expect("empty bookkeeping"));
        let manager = Arc::new(Manager::new(hypervisor, network, None));
        let stats = Collector::new(Arc::clone(&manager));
        build(AppState { manager, stats })
    }

    async fn status(method: Method, path: &str) -> StatusCode {
        let request = Request::builder().method(method).uri(path).body(axum::body::Body::empty()).expect("a request");
        app().oneshot(request).await.expect("the router answers").status()
    }

    /// 401 means the path matched a route and was stopped by the node token;
    /// 404 means it matched nothing at all. Which is which is the whole test:
    /// a route table that silently lost an endpoint answers the same as a
    /// typo.
    #[tokio::test]
    async fn linking_an_existing_guest_has_routes_of_its_own() {
        assert_eq!(status(Method::GET, "/api/machines/importable").await, StatusCode::UNAUTHORIZED);
        assert_eq!(status(Method::POST, "/api/machines/import").await, StatusCode::UNAUTHORIZED);
        assert_eq!(status(Method::POST, "/api/machines/7f1d2e1e-0000/release").await, StatusCode::UNAUTHORIZED);
        // And the static segments did not swallow the machines themselves.
        assert_eq!(status(Method::GET, "/api/machines/7f1d2e1e-0000").await, StatusCode::UNAUTHORIZED);
        assert_eq!(status(Method::GET, "/api/machines/importable/again").await, StatusCode::NOT_FOUND);
    }

    fn resolve(forwarded: &[&str], peer: &str) -> String {
        let mut headers = HeaderMap::new();
        for value in forwarded {
            headers.append("x-forwarded-for", value.parse().unwrap());
        }
        let proxies = vec!["10.0.0.0/8".to_string(), "192.168.1.1".to_string()];
        resolve_client_ip(&headers, peer.parse().unwrap(), &proxies).to_string()
    }

    #[test]
    fn a_client_cannot_choose_its_own_address() {
        assert_eq!(resolve(&["1.1.1.1"], "8.8.8.8"), "8.8.8.8", "an untrusted peer is taken at face value");
        assert_eq!(resolve(&["1.1.1.1"], "10.0.0.2"), "1.1.1.1");
        assert_eq!(resolve(&["6.6.6.6, 1.1.1.1"], "10.0.0.2"), "1.1.1.1", "a forged leftmost entry is ignored");
        assert_eq!(resolve(&["6.6.6.6", "1.1.1.1, 10.0.0.3"], "192.168.1.1"), "1.1.1.1");
    }

    #[test]
    fn a_chain_of_trusted_proxies_ends_at_the_leftmost() {
        assert_eq!(resolve(&["10.0.0.4, 10.0.0.3"], "10.0.0.2"), "10.0.0.4");
        assert_eq!(resolve(&["1.1.1.1, nope, 10.0.0.3"], "10.0.0.2"), "10.0.0.3", "garbage stops the walk");
        assert_eq!(resolve(&[], "10.0.0.2"), "10.0.0.2");
        assert_eq!(resolve(&["[2001:db8::1]:443"], "10.0.0.2"), "2001:db8::1");
    }

    #[test]
    fn secrets_are_compared_whole() {
        assert!(constant_time_eq(b"abcdef", b"abcdef"));
        assert!(!constant_time_eq(b"abcdef", b"abcdeg"));
        assert!(!constant_time_eq(b"abcdef", b"abcde"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn an_origin_is_reduced_to_what_a_browser_would_send() {
        assert_eq!(origin_of("https://panel.example.com/some/path"), "https://panel.example.com");
        assert_eq!(origin_of("https://panel.example.com:443"), "https://panel.example.com");
        assert_eq!(origin_of("http://panel.example.com:8080/"), "http://panel.example.com:8080");
        assert_eq!(origin_of("not a url/"), "not a url");
    }
}
