//! The control channel a browser keeps open on a machine.
//!
//! Separate from the console on purpose. The console is a byte pipe with a
//! binary subprotocol, which is what `noVNC` and `xterm.js` expect; mixing
//! JSON control messages into it would mean neither of them could be used
//! unchanged. This socket carries the small JSON protocol instead:
//!
//! ```text
//! -> {"event": "auth",  "token": "<jwt>"}
//! -> {"event": "power", "action": "start"}
//! <- {"event": "stats", "data": { … }}
//! <- {"event": "token expired"}
//! <- {"event": "error", "data": {"message": "…"}}
//! ```
//!
//! The token is verified again every minute rather than only at the start, so
//! that revoking a user's access closes the sockets they already have open
//! instead of waiting for them to reconnect.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::json;

use crate::machine::{Actor, Manager};
use crate::router::{ApiError, AppState, client_ip, origin_allowed};
use crate::stats::Collector;
use crate::{config, jwt};

/// Permission needed to watch a machine at all.
const WATCH: &str = "console.view";
/// Permission needed to act on its power state.
const POWER: &str = "machine.power";
/// How often the token is checked again.
const RECHECK: Duration = Duration::from_secs(60);
/// How long a client has to send a fresh token once its own has expired.
const GRACE: Duration = Duration::from_secs(30);

#[derive(Debug, Deserialize)]
pub struct WsQuery {
    pub token: String,
}

/// What a browser may send.
#[derive(Debug, Deserialize)]
#[serde(tag = "event", rename_all = "lowercase")]
enum Incoming {
    /// Replaces the token this socket is authorised by.
    Auth {
        token: String,
    },
    Power {
        action: crate::hypervisor::PowerAction,
    },
}

pub async fn handler(
    State(state): State<AppState>,
    Path(machine): Path<String>,
    Query(query): Query<WsQuery>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    upgrade: WebSocketUpgrade,
) -> Response {
    if let Some(origin) = headers.get(axum::http::header::ORIGIN).and_then(|v| v.to_str().ok())
        && !origin_allowed(origin)
    {
        return ApiError::forbidden("This origin is not allowed.").into_response();
    }
    let claims = match jwt::authorize(&query.token, config::get().token.as_bytes(), WATCH) {
        Ok(claims) => claims,
        Err(e) => {
            tracing::debug!(machine = %machine, error = %e, "refused a websocket token");
            return ApiError::unauthorized("This token is not valid.").into_response();
        }
    };
    if claims.machine != machine {
        return ApiError::forbidden("This token is not valid for this machine.").into_response();
    }

    let ip = client_ip(&headers, peer);
    upgrade.on_upgrade(move |socket| serve(socket, state.manager, state.stats, machine, query.token, claims.user, ip))
}

async fn serve(
    socket: WebSocket,
    manager: Arc<Manager>,
    stats: Arc<Collector>,
    machine: String,
    mut token: String,
    user: String,
    ip: String,
) {
    let (mut sink, mut stream) = socket.split();
    let mut updates = stats.subscribe();
    let mut recheck = tokio::time::interval(RECHECK);
    recheck.tick().await;
    // Set once the token stops verifying, to give the client a moment to send
    // a new one before the socket is closed.
    let mut expired_at: Option<std::time::Instant> = None;

    // Whatever was measured before this socket opened, so a dashboard is not
    // blank for the first few seconds.
    if let Some(usage) = stats.machine(&machine) {
        let _ = sink.send(Message::Text(json!({"event": "stats", "data": usage}).to_string().into())).await;
    }

    loop {
        tokio::select! {
            snapshot = updates.recv() => match snapshot {
                Ok(snapshot) => {
                    let Some(usage) = snapshot.machines.iter().find(|m| m.uuid == machine) else { continue };
                    let payload = json!({"event": "stats", "data": usage}).to_string();
                    if sink.send(Message::Text(payload.into())).await.is_err() {
                        return;
                    }
                }
                // Falling behind only means some samples were skipped, which
                // for live metrics is not worth closing a socket over.
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
            },

            incoming = stream.next() => match incoming {
                Some(Ok(Message::Text(text))) => {
                    match serde_json::from_str::<Incoming>(&text) {
                        Ok(Incoming::Auth { token: fresh }) => {
                            match jwt::authorize(&fresh, config::get().token.as_bytes(), WATCH) {
                                Ok(claims) if claims.machine == machine => {
                                    token = fresh;
                                    expired_at = None;
                                    let _ = sink.send(Message::Text(json!({"event": "auth success"}).to_string().into())).await;
                                }
                                _ => {
                                    let _ = send_error(&mut sink, "This token is not valid.").await;
                                    return;
                                }
                            }
                        }
                        Ok(Incoming::Power { action }) => {
                            // Watching a machine and controlling it are two
                            // different permissions; the token carries both
                            // or only the first.
                            let Ok(claims) = jwt::authorize(&token, config::get().token.as_bytes(), POWER) else {
                                let _ = send_error(&mut sink, "This token does not allow power actions.").await;
                                continue;
                            };
                            let actor = Actor { user: Some(claims.user), ip: Some(ip.clone()) };
                            let manager = Arc::clone(&manager);
                            let machine = machine.clone();
                            // Spawned so that a shutdown waiting on a guest
                            // does not stop the metrics flowing meanwhile.
                            tokio::spawn(async move {
                                if let Err(e) = manager.power(&machine, action, &actor).await {
                                    tracing::warn!(%machine, error = %e, "a power action asked for over the websocket failed");
                                }
                            });
                        }
                        Err(e) => {
                            let _ = send_error(&mut sink, &format!("Unreadable message: {e}")).await;
                        }
                    }
                }
                Some(Ok(Message::Close(_))) | None => return,
                Some(Ok(_)) => {}
                Some(Err(_)) => return,
            },

            _ = recheck.tick() => {
                let still_valid = jwt::authorize(&token, config::get().token.as_bytes(), WATCH)
                    .is_ok_and(|claims| claims.machine == machine);
                match (still_valid, expired_at) {
                    (true, _) => expired_at = None,
                    (false, None) => {
                        tracing::debug!(%machine, %user, "a websocket token stopped being valid");
                        let _ = sink.send(Message::Text(json!({"event": "token expired"}).to_string().into())).await;
                        expired_at = Some(std::time::Instant::now());
                    }
                    (false, Some(since)) if since.elapsed() >= GRACE => {
                        let _ = sink.send(Message::Close(None)).await;
                        return;
                    }
                    (false, Some(_)) => {}
                }
            }
        }
    }
}

async fn send_error<S>(sink: &mut S, message: &str) -> Result<(), S::Error>
where
    S: SinkExt<Message> + Unpin,
{
    let payload = json!({"event": "error", "data": {"message": message}}).to_string();
    sink.send(Message::Text(payload.into())).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hypervisor::PowerAction;

    #[test]
    fn the_messages_a_browser_sends_are_understood() {
        let auth: Incoming = serde_json::from_str(r#"{"event":"auth","token":"abc"}"#).unwrap();
        assert!(matches!(auth, Incoming::Auth { token } if token == "abc"));

        let power: Incoming = serde_json::from_str(r#"{"event":"power","action":"reboot"}"#).unwrap();
        assert!(matches!(power, Incoming::Power { action: PowerAction::Reboot }));
    }

    #[test]
    fn anything_else_is_refused_rather_than_guessed_at() {
        assert!(serde_json::from_str::<Incoming>(r#"{"event":"delete"}"#).is_err());
        assert!(serde_json::from_str::<Incoming>(r#"{"event":"power","action":"explode"}"#).is_err());
        assert!(serde_json::from_str::<Incoming>("not json").is_err());
    }
}
