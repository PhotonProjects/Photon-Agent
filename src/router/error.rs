//! What a failed request looks like.
//!
//! Every error is rendered as `{"error": "<message>"}`. The message of a 4xx
//! is written to be read by whoever asked; the detail of a 5xx is logged and
//! replaced by an identifier, because the inside of a hypervisor API error is
//! not something to hand to a browser.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

use crate::hypervisor::HypervisorError;
use crate::remote::RemoteError;

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub message: String,
}

impl ApiError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self { status, message: message.into() }
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, message)
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, message)
    }

    pub fn unprocessable(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNPROCESSABLE_ENTITY, message)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, message)
    }

    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, message)
    }

    /// An error nobody asking could have prevented: logged in full, answered
    /// with an identifier that ties the response to the log line.
    pub fn internal(e: impl std::fmt::Display) -> Self {
        let id = uuid::Uuid::new_v4();
        tracing::error!(error = %e, error_id = %id, "unexpected error while handling a request");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("An unexpected error was encountered while processing this request (error id {id})."),
        )
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(serde_json::json!({ "error": self.message }))).into_response()
    }
}

/// The hypervisor's own refusals keep their meaning.
///
/// A machine that does not exist is a 404 and a machine the hypervisor is
/// busy with is a 409, whoever asked: turning both into "internal error"
/// would leave the Panel unable to tell "try again in a moment" from "this is
/// never going to work".
impl From<HypervisorError> for ApiError {
    fn from(e: HypervisorError) -> Self {
        let status = StatusCode::from_u16(e.status()).unwrap_or(StatusCode::BAD_GATEWAY);
        match status {
            StatusCode::INTERNAL_SERVER_ERROR => ApiError::internal(e),
            // A bad gateway means the hypervisor itself failed. Its words are
            // the only useful thing to say, and they do not leak anything the
            // caller could not see by looking at its own machine.
            _ => ApiError::new(status, e.to_string()),
        }
    }
}

impl From<RemoteError> for ApiError {
    fn from(e: RemoteError) -> Self {
        if e.is_not_found() {
            return ApiError::not_found("The requested resource does not exist on the panel.");
        }
        ApiError::new(StatusCode::BAD_GATEWAY, format!("The panel could not be reached: {e}"))
    }
}

/// Recognises an error this layer already knows how to render inside an
/// `anyhow` chain, with or without added context.
impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        if let Some(h) = e.downcast_ref::<HypervisorError>() {
            return ApiError::from(h.clone());
        }
        if let Some(r) = e.downcast_ref::<RemoteError>()
            && r.is_not_found()
        {
            return ApiError::not_found("The requested resource does not exist on the panel.");
        }
        ApiError::internal(format!("{e:#}"))
    }
}

pub type ApiResult<T> = Result<T, ApiError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hypervisor_refusal_keeps_the_status_that_explains_it() {
        let missing: ApiError = HypervisorError::not_found("machine", "abc").into();
        assert_eq!(missing.status, StatusCode::NOT_FOUND);
        assert!(missing.message.contains("abc"));

        let busy: ApiError =
            HypervisorError::Busy { what: "machine 101".into(), reason: "backup".into() }.into();
        assert_eq!(busy.status, StatusCode::CONFLICT);

        let refused: ApiError = HypervisorError::Invalid("cores must be at least 1".into()).into();
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[test]
    fn an_unexpected_failure_says_nothing_but_its_identifier() {
        let e: ApiError = HypervisorError::Transport("connection reset".into()).into();
        assert_eq!(e.status, StatusCode::BAD_GATEWAY);

        let e = ApiError::internal("the disk caught fire");
        assert_eq!(e.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(!e.message.contains("fire"), "the detail belongs in the log, not in the answer");
        assert!(e.message.contains("error id"));
    }

    #[test]
    fn a_hypervisor_error_wrapped_in_context_is_still_recognised() {
        let wrapped = anyhow::Error::new(HypervisorError::not_found("machine", "abc")).context("while starting it");
        let e: ApiError = wrapped.into();
        assert_eq!(e.status, StatusCode::NOT_FOUND);
    }
}
