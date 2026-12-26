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
    /// The machine, storage, backup or snapshot does not exist. The message
    /// is the whole sentence: a hypervisor that already said "no such volume"
    /// must not be made to say it twice.
    #[error("{0}")]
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
        HypervisorError::NotFound(format!("the {kind} {name} does not exist on this node"))
    }

    /// Builds the error for a long running operation that ended badly.
    ///
    /// A task's reason reads like the one a refused call carries, so it is
    /// classified the same way: a snapshot that is not there is a 404 whether
    /// the hypervisor refused the call or the task it started.
    pub fn task(id: &str, reason: &str) -> Self {
        Self::classify(reason)
            .unwrap_or_else(|| HypervisorError::Task { id: id.to_string(), message: reason.to_string() })
    }

    /// Recognises the failures hypervisors word the same way everywhere.
    ///
    /// Matched loosely on purpose: these sentences are not a stable
    /// interface, so wording that stops matching leaves the error generic
    /// rather than mistaking it for something else.
    pub fn classify(text: &str) -> Option<Self> {
        let lower = text.to_ascii_lowercase();
        if lower.contains("does not exist") || lower.contains("no such") {
            return Some(HypervisorError::NotFound(text.to_string()));
        }
        if lower.contains("can't lock") || lower.contains("got lock request timeout") || lower.contains("locked") {
            return Some(HypervisorError::Busy { what: "the machine".into(), reason: text.to_string() });
        }
        // A refusal the state causes rather than the request: the same call
        // works once the machine is stopped, the template is a machine again
        // or the name is free, so the Panel is told to try again rather than
        // that the node is broken. Either the sentence is one of the few
        // Proxmox always words the same way, or it refuses something and
        // names the state in the same breath — "cannot move volumes of a
        // running container". A refusal alone is not enough: "unable to open
        // /dev/…" is a node's problem, not a moment's.
        const NAMED: [&str; 4] = ["you can't", "already exists", "already used", "protection mode enabled"];
        const REFUSES: [&str; 4] = ["can't ", "cannot ", "unable to", "not possible"];
        const STATE: [&str; 4] = ["running", "is a template", "has snapshots", "protection"];
        let says = |words: &[&str]| words.iter().any(|w| lower.contains(w));
        if says(&NAMED) || (says(&REFUSES) && says(&STATE)) {
            return Some(HypervisorError::Conflict(text.to_string()));
        }
        None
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
    fn a_task_failure_is_classified_like_a_refusal() {
        // What a snapshot deletion of something that is not there reports.
        let e = HypervisorError::task("UPID:pve:00056917::qmdelsnapshot:104:", "snapshot 'ghost' does not exist");
        assert_eq!(e.status(), 404, "a missing object is a 404, task or not");
        assert_eq!(e.to_string(), "snapshot 'ghost' does not exist");

        let e = HypervisorError::task("UPID:pve:1::qmstart:104:", "start failed: QEMU exited with code 1");
        assert_eq!(e.status(), 502);
        assert!(matches!(e, HypervisorError::Task { .. }));
    }

    #[test]
    fn a_refusal_the_state_causes_is_a_conflict() {
        // Each of these is answered differently once the machine is stopped,
        // unprotected, or the name is free, so the Panel is told to retry
        // later rather than that the node is broken.
        for reason in [
            "you can't convert a VM to template if VM is running",
            "snapshot name 'dup' already used",
            "unable to create snapshot 'nightly' - snapshot already exists",
            "can't remove VM 104 - protection mode enabled",
            "cannot move volumes of a running container",
        ] {
            let e = HypervisorError::task("UPID:pve:1::qmtemplate:104:", reason);
            assert_eq!(e.status(), 409, "{reason}");
            assert_eq!(e.to_string(), reason);
        }

        // A lock still reads as busy: that one is worth retrying by itself.
        let e = HypervisorError::task("UPID:pve:1::qmsnapshot:104:", "VM is locked (backup)");
        assert!(e.is_transient());

        // A node's own trouble is not the Panel's to retry, however it is
        // worded, and neither is a guest that simply has nothing to say.
        for reason in ["unable to open '/dev/sdb' - Permission denied", "unable to find a serial interface"] {
            assert!(HypervisorError::classify(reason).is_none(), "{reason}");
        }
    }

    #[test]
    fn messages_name_the_object() {
        let e = HypervisorError::not_found("machine", 101);
        assert_eq!(e.to_string(), "the machine 101 does not exist on this node");
    }
}
