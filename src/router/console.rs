//! The console proxy.
//!
//! A browser opens a websocket here, the agent opens one on the hypervisor,
//! and bytes move between the two. Nothing in between inspects the VNC or
//! serial protocol: the agent is a pipe, which is why a `noVNC` or `xterm.js`
//! that would talk to the hypervisor directly works here unchanged.
//!
//! The point of the pipe is that the hypervisor's credentials stay on this
//! node. A browser presents a short-lived token the Panel signed; it never
//! sees the ticket, the API token or the address of the hypervisor.

use std::sync::Arc;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use tokio_tungstenite::tungstenite::Message as Upstream;

use crate::hypervisor::{ConsoleKind, ConsoleStream};
use crate::machine::Manager;
use crate::router::{ApiError, origin_allowed};
use crate::{config, jwt};

/// Permission a token must carry to open a console at all.
const VIEW: &str = "console.view";

#[derive(Debug, Deserialize)]
pub struct ConsoleQuery {
    /// The short-lived token the Panel issued to the browser.
    pub token: String,
    /// `vnc`, `serial` or `spice`. Defaults to what the machine offers.
    #[serde(default)]
    pub kind: Option<ConsoleKind>,
}

pub async fn handler(
    State(manager): State<Arc<Manager>>,
    Path(machine): Path<String>,
    Query(query): Query<ConsoleQuery>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> Response {
    // A browser that is not allowed to talk to this agent is refused before
    // the token is even looked at.
    if let Some(origin) = headers.get(axum::http::header::ORIGIN).and_then(|v| v.to_str().ok())
        && !origin_allowed(origin)
    {
        tracing::warn!(%origin, machine = %machine, "refused a console from an origin that is not allowed");
        return ApiError::forbidden("This origin is not allowed to open a console.").into_response();
    }

    // Spent as it is used: a console URL that is reused — out of a history
    // file, out of a pasted link — opens nothing.
    let claims = match jwt::authorize_once(&query.token, config::get().token.as_bytes(), VIEW) {
        Ok(claims) => claims,
        Err(e) => {
            tracing::debug!(machine = %machine, error = %e, "refused a console token");
            return ApiError::unauthorized("This console token is not valid.").into_response();
        }
    };
    // A token is issued for one machine. Without this check any valid token
    // would open any console on the node.
    if claims.machine != machine {
        tracing::warn!(machine = %machine, token_machine = %claims.machine, "a console token was used on another machine");
        return ApiError::forbidden("This token is not valid for this machine.").into_response();
    }

    let kind = match resolve_kind(&claims.console, query.kind) {
        Ok(kind) => kind,
        Err(e) => return e.into_response(),
    };

    let endpoint = match manager.console(&machine, kind).await {
        Ok(endpoint) => endpoint,
        Err(e) => return ApiError::from(e).into_response(),
    };
    let upstream = match manager.hypervisor().console_connect(&endpoint).await {
        Ok(stream) => stream,
        Err(e) => return ApiError::from(e).into_response(),
    };
    tracing::info!(machine = %machine, kind = kind.as_str(), user = %claims.user, "opened a console");

    // `binary` is what noVNC asks for and what the hypervisor speaks.
    upgrade
        .protocols(["binary"])
        .on_upgrade(move |socket| async move {
            let reason = pump(socket, upstream).await;
            tracing::info!(machine = %machine, reason, "closed a console");
        })
}

/// Which console protocol to open.
///
/// A token may be restricted to one; an unrestricted token lets the caller
/// choose, and VNC is the default because it is the one every guest has.
fn resolve_kind(restriction: &str, asked: Option<ConsoleKind>) -> Result<ConsoleKind, ApiError> {
    let restricted = match restriction.trim() {
        "" => None,
        other => Some(
            serde_json::from_value::<ConsoleKind>(serde_json::Value::String(other.to_ascii_lowercase()))
                .map_err(|_| ApiError::bad_request(format!("{other} is not a console protocol.")))?,
        ),
    };
    match (restricted, asked) {
        (Some(allowed), Some(asked)) if allowed != asked => {
            Err(ApiError::forbidden("This token does not allow that console protocol."))
        }
        (Some(allowed), _) => Ok(allowed),
        (None, Some(asked)) => Ok(asked),
        (None, None) => Ok(ConsoleKind::Vnc),
    }
}

/// Moves bytes both ways until either side goes away.
///
/// Returns why it stopped, which is the only thing worth logging: a console
/// that closes is normal, a console that closes immediately every time is
/// not, and the two are told apart by this string.
async fn pump(browser: WebSocket, hypervisor: ConsoleStream) -> &'static str {
    let (mut to_browser, mut from_browser) = browser.split();
    let (mut to_hypervisor, mut from_hypervisor) = hypervisor.split();

    loop {
        tokio::select! {
            // Everything the browser types.
            incoming = from_browser.next() => match incoming {
                Some(Ok(Message::Binary(data))) => {
                    if to_hypervisor.send(Upstream::Binary(data)).await.is_err() {
                        return "the hypervisor stopped reading";
                    }
                }
                Some(Ok(Message::Text(text))) => {
                    // A browser that sends text on a binary socket is still
                    // sending keystrokes; passing them through as bytes is
                    // what a terminal expects.
                    if to_hypervisor.send(Upstream::Binary(text.as_bytes().to_vec().into())).await.is_err() {
                        return "the hypervisor stopped reading";
                    }
                }
                Some(Ok(Message::Close(_))) | None => {
                    let _ = to_hypervisor.send(Upstream::Close(None)).await;
                    return "the browser closed the console";
                }
                // Ping and pong are answered by the layers below.
                Some(Ok(_)) => {}
                Some(Err(e)) => {
                    tracing::debug!(error = %e, "console websocket error on the browser side");
                    let _ = to_hypervisor.send(Upstream::Close(None)).await;
                    return "the browser connection failed";
                }
            },
            // Everything the machine prints.
            outgoing = from_hypervisor.next() => match outgoing {
                Some(Ok(Upstream::Binary(data))) => {
                    if to_browser.send(Message::Binary(data)).await.is_err() {
                        return "the browser stopped reading";
                    }
                }
                Some(Ok(Upstream::Text(text))) => {
                    if to_browser.send(Message::Binary(text.as_bytes().to_vec().into())).await.is_err() {
                        return "the browser stopped reading";
                    }
                }
                Some(Ok(Upstream::Close(_))) | None => {
                    let _ = to_browser.send(Message::Close(None)).await;
                    return "the hypervisor closed the console";
                }
                Some(Ok(_)) => {}
                Some(Err(e)) => {
                    tracing::debug!(error = %e, "console websocket error on the hypervisor side");
                    let _ = to_browser.send(Message::Close(None)).await;
                    return "the hypervisor connection failed";
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unrestricted_token_lets_the_caller_choose() {
        assert_eq!(resolve_kind("", None).unwrap(), ConsoleKind::Vnc);
        assert_eq!(resolve_kind("", Some(ConsoleKind::Serial)).unwrap(), ConsoleKind::Serial);
    }

    #[test]
    fn a_restricted_token_decides_on_its_own() {
        assert_eq!(resolve_kind("serial", None).unwrap(), ConsoleKind::Serial);
        assert_eq!(resolve_kind("SERIAL", Some(ConsoleKind::Serial)).unwrap(), ConsoleKind::Serial);
    }

    #[test]
    fn a_restricted_token_cannot_be_talked_into_another_protocol() {
        let refused = resolve_kind("serial", Some(ConsoleKind::Vnc)).unwrap_err();
        assert_eq!(refused.status, axum::http::StatusCode::FORBIDDEN);
    }

    #[test]
    fn a_restriction_nobody_understands_is_refused_rather_than_ignored() {
        let refused = resolve_kind("telepathy", None).unwrap_err();
        assert_eq!(refused.status, axum::http::StatusCode::BAD_REQUEST);
    }
}
