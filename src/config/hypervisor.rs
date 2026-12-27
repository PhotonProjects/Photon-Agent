//! Hypervisor connection settings (`hypervisor`).
//!
//! The agent is installed on the virtualisation host itself and talks to the
//! API that is already listening there, so `endpoint` points at loopback by
//! default. It stays configurable because a Proxmox cluster exposes the same
//! API on every node: pointing one agent at a peer is enough to drive the
//! whole cluster when `cluster_wide` is set.
//!
//! # How the API certificate is checked
//!
//! A freshly installed Proxmox node serves its API with a certificate issued by
//! the cluster's own CA, which no public root store knows about. Rather than
//! turning verification off, the agent checks, in this order:
//!
//! 1. `fingerprint`, when set: the SHA-256 of the server certificate must match
//!    exactly. This is what the Proxmox web interface shows when joining a
//!    cluster, and it is the strongest option.
//! 2. `ca_file`, when the file exists: the certificate must chain to it.
//!    `/etc/pve/pve-root-ca.pem` is present on every Proxmox node, so the
//!    default works with no configuration at all.
//! 3. the system root store, for a node that was given a public certificate.
//!
//! `insecure` disables all of it and is only meant for a throwaway lab.

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

/// Which hypervisor the agent drives.
///
/// Every driver the agent knows of is named here whether or not this build
/// carries it, so that a configuration file is read the same way everywhere.
/// A node told to use a driver that was compiled out is refused at startup
/// with a sentence that says which build to install — far better than
/// `unknown variant "incus"` from a deserialiser.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Driver {
    /// Proxmox VE, through its `/api2/json` API.
    #[default]
    Proxmox,
}

impl Driver {
    pub fn as_str(self) -> &'static str {
        match self {
            Driver::Proxmox => "proxmox",
        }
    }
}

impl std::fmt::Display for Driver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct HypervisorConfiguration {
    pub driver: Driver,
    pub proxmox: ProxmoxConfiguration,
    /// Seconds a single API call may take before it is given up on. Long
    /// running work (a backup, a clone) is not bounded by this: the API answers
    /// at once with a task identifier that the agent then polls.
    pub timeout: u64,
    /// Milliseconds between two polls of a running hypervisor task.
    pub task_poll_interval: u64,
    /// Seconds the agent waits for a hypervisor task before it reports it as
    /// stuck. Restoring a large backup is slow, hence the generous default.
    pub task_timeout: u64,
}

impl Default for HypervisorConfiguration {
    fn default() -> Self {
        Self {
            driver: Driver::Proxmox,
            proxmox: ProxmoxConfiguration::default(),
            timeout: 30,
            task_poll_interval: 1_000,
            task_timeout: 86_400,
        }
    }
}

/// Proxmox VE API access (`hypervisor.proxmox`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxmoxConfiguration {
    /// Base URL of the API, without `/api2/json`.
    pub endpoint: String,
    /// Name of the node this agent runs on, as the cluster knows it. Read from
    /// the host name at boot when empty.
    pub node: String,
    /// API token, `user@realm!tokenid`. Preferred over a password: it cannot
    /// open a web session and its privileges can be narrowed per path.
    pub token_id: String,
    pub token_secret: String,
    /// User name used when no API token is configured. The agent then opens a
    /// ticket and refreshes it before it expires.
    pub username: String,
    pub password: String,
    /// PEM bundle the API certificate must chain to.
    pub ca_file: String,
    /// SHA-256 fingerprint of the API certificate, hex, with or without
    /// colons. Checked instead of any chain when set.
    pub fingerprint: String,
    /// Accepts any API certificate. Never use outside a lab.
    pub insecure: bool,
    /// Manages every node of the cluster rather than only the local one.
    pub cluster_wide: bool,
}

impl Default for ProxmoxConfiguration {
    fn default() -> Self {
        Self {
            endpoint: "https://127.0.0.1:8006".into(),
            node: String::new(),
            token_id: String::new(),
            token_secret: String::new(),
            username: String::new(),
            password: String::new(),
            ca_file: "/etc/pve/pve-root-ca.pem".into(),
            fingerprint: String::new(),
            insecure: false,
            cluster_wide: false,
        }
    }
}

impl HypervisorConfiguration {
    pub fn normalise(&mut self) {
        let p = &mut self.proxmox;
        p.endpoint = p.endpoint.trim().trim_end_matches('/').to_string();
        p.node = p.node.trim().to_string();
        p.token_id = p.token_id.trim().to_string();
        p.username = p.username.trim().to_string();
        // Accept the colon separated form the Proxmox interface displays.
        p.fingerprint = p.fingerprint.trim().replace([':', ' '], "").to_ascii_lowercase();
    }

    pub fn validate(&self) -> Result<()> {
        let p = &self.proxmox;
        if p.endpoint.is_empty() {
            bail!("hypervisor.proxmox.endpoint must not be empty");
        }
        if !(p.endpoint.starts_with("https://") || p.endpoint.starts_with("http://")) {
            bail!("hypervisor.proxmox.endpoint must start with https:// or http://");
        }
        if !p.fingerprint.is_empty() {
            if p.fingerprint.len() != 64 || !p.fingerprint.chars().all(|c| c.is_ascii_hexdigit()) {
                bail!("hypervisor.proxmox.fingerprint must be a SHA-256 digest, 64 hexadecimal characters");
            }
            if p.insecure {
                bail!("hypervisor.proxmox.fingerprint and hypervisor.proxmox.insecure contradict each other");
            }
        }
        if !p.token_id.is_empty() && !p.token_id.contains('!') {
            bail!("hypervisor.proxmox.token_id must have the form user@realm!tokenid");
        }
        if self.timeout == 0 {
            bail!("hypervisor.timeout must be at least 1 second");
        }
        if self.task_poll_interval < 100 {
            bail!("hypervisor.task_poll_interval must be at least 100 milliseconds");
        }
        Ok(())
    }
}

impl ProxmoxConfiguration {
    /// Whether an API token is configured, which the agent prefers over the
    /// user name and password.
    pub fn uses_token(&self) -> bool {
        !self.token_id.is_empty() && !self.token_secret.is_empty()
    }

    /// Whether the endpoint names the machine the agent runs on. Loopback
    /// endpoints need no TLS hardening beyond the defaults and let the agent
    /// read local files to learn about the node.
    pub fn is_local(&self) -> bool {
        let rest = self.endpoint.split_once("://").map_or(self.endpoint.as_str(), |(_, r)| r);
        let authority = rest.split('/').next().unwrap_or("");
        // The port is optional, and an IPv6 literal carries colons of its own.
        let host = match authority.strip_prefix('[') {
            Some(v6) => v6.split(']').next().unwrap_or(""),
            None => authority.rsplit_once(':').map_or(authority, |(h, _)| h),
        };
        matches!(host, "::1" | "localhost") || host.starts_with("127.")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_validate() {
        let mut h = HypervisorConfiguration::default();
        h.normalise();
        h.validate().unwrap();
    }

    #[test]
    fn fingerprints_are_normalised_and_checked() {
        let mut h = HypervisorConfiguration::default();
        h.proxmox.fingerprint = "AB:CD:EF:01".into();
        h.normalise();
        assert_eq!(h.proxmox.fingerprint, "abcdef01");
        // Too short to be a SHA-256 digest.
        assert!(h.validate().is_err());

        h.proxmox.fingerprint = "a".repeat(64);
        h.validate().unwrap();

        h.proxmox.insecure = true;
        assert!(h.validate().is_err());
    }

    #[test]
    fn token_ids_must_name_a_token() {
        let mut h = HypervisorConfiguration::default();
        h.proxmox.token_id = "root@pam".into();
        assert!(h.validate().is_err());
        h.proxmox.token_id = "root@pam!photon".into();
        h.validate().unwrap();
    }

    #[test]
    fn locality_is_read_from_the_endpoint() {
        let local = |e: &str| ProxmoxConfiguration { endpoint: e.into(), ..Default::default() }.is_local();
        assert!(local("https://127.0.0.1:8006"));
        assert!(local("https://localhost:8006"));
        assert!(local("https://[::1]:8006"));
        // The port is optional on both forms.
        assert!(local("https://localhost"));
        assert!(local("https://[::1]"));
        assert!(local("https://127.0.0.1/api2/json"));
        assert!(!local("https://pve1.example.com:8006"));
        assert!(!local("https://10.0.0.5:8006"));
        assert!(!local(""));
    }
}
