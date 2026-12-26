//! Errors a driver reports.
//!
//! The variants exist so that the HTTP layer can map a failure to the right
//! status without parsing messages, and so that the machine manager can tell
//! "ask again later" apart from "this will never work". Anything a driver
//! cannot classify becomes [`HypervisorError::Api`] with the hypervisor's own
//! wording, which is more useful to an administrator than a generic phrase.

use std::time::Duration;

/// Result of every driver call.
pub type Result<T> = std::result::Result<T, HypervisorError>;

#[derive(Debug, Clone, thiserror::Error)]
pub enum HypervisorError {
    /// The machine, storage, backup or snapshot does not exist.
    #[error("{0} does not exist on this node")]
    NotFound(String),

    /// The hypervisor holds the object for another operation. Retrying once
    /// that operation finishes usually works.
    #[error("{what} is busy: {reason}")]
    Busy { what: String, reason: String },

    /// The request contradicts the current state: starting a template,
    /// deleting a protected machine, rolling back to a snapshot that has
    /// children.
    #[error("{0}")]
    Conflict(String),

    /// The credentials were refused. Worth logging loudly: the agent cannot
    /// do anything at all until they are fixed.
    #[error("the hypervisor refused the agent's credentials: {0}")]
    Unauthorized(String),

    /// The agent authenticated but lacks the privilege for this call.
    #[error("the agent's hypervisor account lacks the privilege for {0}")]
    Forbidden(String),

    /// This hypervisor cannot do it at all.
    #[error("this hypervisor does not support {0}")]
    Unsupported(&'static str),

    /// The request would never be accepted as written.
    #[error("{0}")]
    Invalid(String),

    /// The hypervisor answered with a failure this agent does not classify.
    #[error("the hypervisor answered {status}: {message}")]
    Api { status: u16, message: String },

    /// A long running operation finished badly.
    #[error("the hypervisor task {id} failed: {message}")]
    Task { id: String, message: String },

    /// A long running operation outlived its budget.
    #[error("the hypervisor task {id} is still running after {}s", .waited.as_secs())]
    TaskTimeout { id: String, waited: Duration },

    /// The hypervisor could not be reached.
    #[error("unable to reach the hypervisor: {0}")]
    Transport(String),

    /// The hypervisor answered with something that did not fit the model.
    #[error("unexpected answer from the hypervisor: {0}")]
    Decode(String),
}

impl HypervisorError {
    /// Whether the same call has a reasonable chance of working shortly.
    ///
    /// Transport failures and locks pass; a rejected request or missing
    /// privilege does not, and retrying it only delays the error reaching the
    /// Panel.
    pub fn is_transient(&self) -> bool {
        match self {
            HypervisorError::Transport(_) | HypervisorError::Busy { .. } => true,
            HypervisorError::Api { status, .. } => *status == 429 || (500..600).contains(status),
            _ => false,
        }
    }

    /// Status the HTTP layer answers the Panel with.
    pub fn status(&self) -> u16 {
        match self {
            HypervisorError::NotFound(_) => 404,
            HypervisorError::Busy { .. } => 409,
            HypervisorError::Conflict(_) => 409,
            HypervisorError::Unauthorized(_) => 502,
            HypervisorError::Forbidden(_) => 502,
            HypervisorError::Unsupported(_) => 501,
            HypervisorError::Invalid(_) => 422,
            HypervisorError::Api { status, .. } if (400..500).contains(status) => 502,
            _ => 502,
        }
    }

    /// Builds the error for an object the hypervisor does not know.
    pub fn not_found(kind: &str, name: impl std::fmt::Display) -> Self {
        HypervisorError::NotFound(format!("the {kind} {name}"))
    }

    /// Whether the hypervisor says the object is not there.
    ///
    /// Worth telling apart from any other failure: a machine that moved or
    /// was deleted behind the agent's back is fixed by rereading the cluster,
    /// not by retrying the same call against the same stale identifier.
    pub fn is_not_found(&self) -> bool {
        matches!(self, HypervisorError::NotFound(_)) || matches!(self, HypervisorError::Api { status: 404, .. })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transient_errors_are_the_ones_worth_retrying() {
        assert!(HypervisorError::Transport("connection reset".into()).is_transient());
        assert!(HypervisorError::Busy { what: "vm 101".into(), reason: "backup".into() }.is_transient());
        assert!(HypervisorError::Api { status: 503, message: String::new() }.is_transient());
        assert!(HypervisorError::Api { status: 429, message: String::new() }.is_transient());

        assert!(!HypervisorError::Api { status: 400, message: String::new() }.is_transient());
        assert!(!HypervisorError::Invalid("no such storage".into()).is_transient());
        assert!(!HypervisorError::Unauthorized("bad token".into()).is_transient());
    }

    #[test]
    fn statuses_separate_the_panels_fault_from_the_hypervisors() {
        // The Panel asked for something that is not there, or cannot be done.
        assert_eq!(HypervisorError::not_found("machine", 101).status(), 404);
        assert_eq!(HypervisorError::Invalid("memory must be positive".into()).status(), 422);
        assert_eq!(HypervisorError::Conflict("the machine is protected".into()).status(), 409);
        // The node itself is misconfigured, which is never the Panel's fault.
        assert_eq!(HypervisorError::Unauthorized("expired token".into()).status(), 502);
        assert_eq!(HypervisorError::Transport("timed out".into()).status(), 502);
    }

    #[test]
    fn messages_name_the_object() {
        let e = HypervisorError::not_found("machine", 101);
        assert_eq!(e.to_string(), "the machine 101 does not exist on this node");
    }
}
