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
    /// Incus, and the LXD it was forked from, through their `/1.0` API.
    Incus,
    /// Plain QEMU/KVM through the host's own libvirt library.
    Libvirt,
    /// Virtualizor, through its admin API on port 4085.
    Virtualizor,
}

impl Driver {
    pub fn as_str(self) -> &'static str {
        match self {
            Driver::Proxmox => "proxmox",
            Driver::Incus => "incus",
            Driver::Libvirt => "libvirt",
            Driver::Virtualizor => "virtualizor",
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
    pub incus: IncusConfiguration,
    #[serde(default)]
    pub libvirt: LibvirtConfiguration,
    #[serde(default)]
    pub virtualizor: VirtualizorConfiguration,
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
            incus: IncusConfiguration::default(),
            libvirt: LibvirtConfiguration::default(),
            virtualizor: VirtualizorConfiguration::default(),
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

/// Incus API access (`hypervisor.incus`).
///
/// The defaults describe the usual installation: an Incus daemon on this very
/// host, reached over its unix socket. That path needs no certificate, no
/// token and no password — the socket's own permissions decide who may speak
/// to it, which is why the agent's service unit is what grants it access.
///
/// `endpoint` is for the other case, a daemon on another machine with
/// `core.https_address` set. Incus authenticates a remote client by its
/// certificate and nothing else, so the agent presents one of its own,
/// generating it on first use if the files are not there. Its fingerprint then
/// has to be trusted once with `incus config trust add`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct IncusConfiguration {
    /// Unix socket of the local daemon. Used unless `endpoint` is set.
    pub socket: String,
    /// `https://host:8443` of a remote daemon. Empty means the local socket.
    pub endpoint: String,
    /// Incus project the agent works in. Everything it creates, lists and
    /// counts stays inside it, which is how one daemon can be shared between a
    /// Panel and its host's own instances.
    pub project: String,
    /// Cluster member this agent is attached to. Read from the daemon when
    /// empty.
    pub node: String,
    /// PEM certificate the agent presents to a remote daemon. Generated on
    /// first use when the file does not exist.
    pub client_certificate: String,
    pub client_key: String,
    /// PEM bundle the daemon's certificate must chain to.
    pub ca_file: String,
    /// SHA-256 fingerprint of the daemon's certificate, which is what
    /// `incus info` prints. Checked instead of any chain when set.
    pub fingerprint: String,
    /// Accepts any daemon certificate. Never use outside a lab.
    pub insecure: bool,
    /// Manages instances on every member of the cluster rather than only the
    /// local one.
    pub cluster_wide: bool,
}

impl Default for IncusConfiguration {
    fn default() -> Self {
        Self {
            socket: "/var/lib/incus/unix.socket".into(),
            endpoint: String::new(),
            project: "default".into(),
            node: String::new(),
            client_certificate: "/var/lib/photon-agent/incus/client.crt".into(),
            client_key: "/var/lib/photon-agent/incus/client.key".into(),
            ca_file: String::new(),
            fingerprint: String::new(),
            insecure: false,
            cluster_wide: false,
        }
    }
}

impl IncusConfiguration {
    /// Whether the agent talks to the daemon over its local unix socket,
    /// which is the case whenever no remote endpoint is named.
    pub fn is_local(&self) -> bool {
        self.endpoint.is_empty()
    }
}

/// libvirt access (`hypervisor.libvirt`).
///
/// The defaults describe the usual installation: the host's own daemon,
/// reached over its unix socket, which is what `qemu:///system` means. Who
/// may use that socket is decided by its permissions, so the agent's service
/// unit is what grants it access — there is no token and no password here.
///
/// `uri` is libvirt's own connection string, so a daemon on another machine
/// is named the way `virsh -c` names one: `qemu+ssh://root@node/system`. That
/// path authenticates over SSH with the key of the user the agent runs as.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LibvirtConfiguration {
    /// Connection string, in libvirt's own form.
    pub uri: String,
    /// Name this node is known by. The host's own hostname when empty.
    pub node: String,
    /// Storage pool a new disk is created in.
    pub pool: String,
    /// Network or bridge a new interface is attached to.
    pub network: String,
}

impl Default for LibvirtConfiguration {
    fn default() -> Self {
        Self {
            uri: "qemu:///system".into(),
            node: String::new(),
            // The two every libvirt installation starts with.
            pool: "default".into(),
            network: "default".into(),
        }
    }
}

/// Virtualizor admin API access (`hypervisor.virtualizor`).
///
/// Virtualizor is driven from its master node, which is where the agent is
/// installed and where `endpoint` points by default. The credentials are the
/// **admin** API key and password, which the master's Server Info page shows
/// — not the end-user pair, which answers on port 4083 and sees only one
/// customer's servers.
///
/// A Virtualizor master serves that API with a self-signed certificate, so a
/// fresh installation needs either its `fingerprint` pinned or `insecure` set.
/// Pin the fingerprint: the API carries a credential that opens every virtual
/// server on the node.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct VirtualizorConfiguration {
    /// Base URL of the admin API, without `/index.php`.
    pub endpoint: String,
    /// Admin API key, from the master node's Server Info page.
    pub api_key: String,
    pub api_password: String,
    /// Name this node is known by. The host's own hostname when empty.
    pub node: String,
    /// Virtualizor's own number for it. `0` is the master, and a slave has
    /// the number the Servers page gives it.
    pub server_id: u32,
    /// Virtualizor user a new virtual server is created under. `0` leaves the
    /// choice to the panel.
    pub user_id: u32,
    /// Virtualizor plan a new virtual server is created from. `0` for none.
    pub plan_id: u32,
    /// Storage a new disk lands on, by Virtualizor's `st_uuid`. Empty uses
    /// the node's primary storage.
    pub storage: String,
    /// PEM bundle the API certificate must chain to.
    pub ca_file: String,
    /// SHA-256 fingerprint of the API certificate, hex, with or without
    /// colons. Checked instead of any chain when set.
    pub fingerprint: String,
    /// Accepts any API certificate. Never use outside a lab.
    pub insecure: bool,
    /// Manages the virtual servers of every node the master knows rather than
    /// only the local one.
    pub cluster_wide: bool,
}

impl Default for VirtualizorConfiguration {
    fn default() -> Self {
        Self {
            endpoint: "https://127.0.0.1:4085".into(),
            api_key: String::new(),
            api_password: String::new(),
            node: String::new(),
            server_id: 0,
            user_id: 0,
            plan_id: 0,
            storage: String::new(),
            ca_file: String::new(),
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

        let i = &mut self.incus;
        i.endpoint = i.endpoint.trim().trim_end_matches('/').to_string();
        i.socket = i.socket.trim().to_string();
        i.node = i.node.trim().to_string();
        i.project = i.project.trim().to_string();
        if i.project.is_empty() {
            i.project = "default".into();
        }
        i.fingerprint = i.fingerprint.trim().replace([':', ' '], "").to_ascii_lowercase();

        let l = &mut self.libvirt;
        l.uri = l.uri.trim().to_string();
        l.node = l.node.trim().to_string();
        l.pool = l.pool.trim().to_string();
        l.network = l.network.trim().to_string();
        if l.uri.is_empty() {
            l.uri = "qemu:///system".into();
        }

        let v = &mut self.virtualizor;
        v.endpoint = v.endpoint.trim().trim_end_matches('/').to_string();
        v.api_key = v.api_key.trim().to_string();
        v.api_password = v.api_password.trim().to_string();
        v.node = v.node.trim().to_string();
        v.storage = v.storage.trim().to_string();
        v.fingerprint = v.fingerprint.trim().replace([':', ' '], "").to_ascii_lowercase();
        // The one Virtualizor listens on, so that naming the host is enough.
        if !v.endpoint.is_empty() && !v.endpoint.contains("://") {
            v.endpoint = format!("https://{}", v.endpoint);
        }
    }

    /// Checks the settings of the driver that is actually in use.
    ///
    /// Only that one: a node driving Incus has every reason to leave the
    /// Proxmox block at defaults it will never read, and refusing to start
    /// over a setting that does nothing would be nonsense.
    pub fn validate(&self) -> Result<()> {
        match self.driver {
            Driver::Proxmox => self.validate_proxmox()?,
            Driver::Incus => self.validate_incus()?,
            Driver::Libvirt => self.validate_libvirt()?,
            Driver::Virtualizor => self.validate_virtualizor()?,
        }
        if self.timeout == 0 {
            bail!("hypervisor.timeout must be at least 1 second");
        }
        if self.task_poll_interval < 100 {
            bail!("hypervisor.task_poll_interval must be at least 100 milliseconds");
        }
        Ok(())
    }

    fn validate_proxmox(&self) -> Result<()> {
        let p = &self.proxmox;
        if p.endpoint.is_empty() {
            bail!("hypervisor.proxmox.endpoint must not be empty");
        }
        if !(p.endpoint.starts_with("https://") || p.endpoint.starts_with("http://")) {
            bail!("hypervisor.proxmox.endpoint must start with https:// or http://");
        }
        check_fingerprint("hypervisor.proxmox", &p.fingerprint, p.insecure)?;
        if !p.token_id.is_empty() && !p.token_id.contains('!') {
            bail!("hypervisor.proxmox.token_id must have the form user@realm!tokenid");
        }
        Ok(())
    }

    fn validate_incus(&self) -> Result<()> {
        let i = &self.incus;
        if i.is_local() {
            if i.socket.is_empty() {
                bail!("hypervisor.incus needs either a socket or an endpoint");
            }
        } else {
            if !i.endpoint.starts_with("https://") {
                bail!("hypervisor.incus.endpoint must start with https://");
            }
            // A remote daemon knows the agent by its certificate alone, so
            // there is nothing to fall back on when it has nowhere to keep it.
            if i.client_certificate.is_empty() || i.client_key.is_empty() {
                bail!(
                    "hypervisor.incus.client_certificate and hypervisor.incus.client_key must be set to reach a \
                     remote daemon, which authenticates its clients by certificate"
                );
            }
        }
        check_fingerprint("hypervisor.incus", &i.fingerprint, i.insecure)
    }

    fn validate_libvirt(&self) -> Result<()> {
        let l = &self.libvirt;
        if l.uri.is_empty() {
            bail!("hypervisor.libvirt.uri must not be empty; the host's own daemon is qemu:///system");
        }
        // Every libvirt URI names a driver before the colon. Catching this
        // here is the difference between a sentence and a connection that
        // fails somewhere inside the library.
        if !l.uri.contains(':') {
            bail!(
                "hypervisor.libvirt.uri must be a libvirt connection string such as qemu:///system or \
                 qemu+ssh://root@node/system"
            );
        }
        Ok(())
    }

    fn validate_virtualizor(&self) -> Result<()> {
        let v = &self.virtualizor;
        if v.endpoint.is_empty() {
            bail!("hypervisor.virtualizor.endpoint must not be empty; the master's admin API is on port 4085");
        }
        if !(v.endpoint.starts_with("https://") || v.endpoint.starts_with("http://")) {
            bail!("hypervisor.virtualizor.endpoint must start with https:// or http://");
        }
        // There is no second way in. Without both of these every call is
        // answered with the panel's login page, which is a confusing way to
        // learn that a setting is missing.
        if v.api_key.is_empty() || v.api_password.is_empty() {
            bail!(
                "hypervisor.virtualizor.api_key and hypervisor.virtualizor.api_password must be set; both are shown \
                 on the master node's Server Info page"
            );
        }
        check_fingerprint("hypervisor.virtualizor", &v.fingerprint, v.insecure)
    }
}

/// The two things a pinned fingerprint has to be: a digest, and the only
/// opinion the configuration holds about the certificate.
fn check_fingerprint(settings: &str, fingerprint: &str, insecure: bool) -> Result<()> {
    if fingerprint.is_empty() {
        return Ok(());
    }
    if fingerprint.len() != 64 || !fingerprint.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("{settings}.fingerprint must be a SHA-256 digest, 64 hexadecimal characters");
    }
    if insecure {
        bail!("{settings}.fingerprint and {settings}.insecure contradict each other");
    }
    Ok(())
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
    fn only_the_driver_in_use_is_checked() {
        // A node driving Incus never reads the Proxmox block, so nonsense in
        // it is not worth refusing to start over.
        let mut h = HypervisorConfiguration { driver: Driver::Incus, ..Default::default() };
        h.proxmox.endpoint = String::new();
        h.proxmox.token_id = "not a token".into();
        h.normalise();
        h.validate().unwrap();

        // Its own block is checked instead.
        h.incus.socket = String::new();
        assert!(h.validate().is_err(), "an incus node with neither a socket nor an endpoint has nowhere to go");

        h.incus.endpoint = "https://incus.example.com:8443".into();
        h.validate().unwrap();
        h.incus.client_certificate = String::new();
        assert!(h.validate().is_err(), "a remote daemon knows the agent by its certificate alone");
    }

    #[test]
    fn a_libvirt_node_is_checked_against_libvirts_own_vocabulary() {
        let mut h = HypervisorConfiguration { driver: Driver::Libvirt, ..Default::default() };
        h.normalise();
        h.validate().unwrap();
        assert_eq!(h.libvirt.uri, "qemu:///system", "the host's own daemon is the default");

        // An empty setting is filled in rather than refused: a node that
        // names no daemon means its own.
        h.libvirt.uri = "   ".into();
        h.normalise();
        assert_eq!(h.libvirt.uri, "qemu:///system");
        h.validate().unwrap();

        // A host name is not a connection string, and libvirt would fail
        // somewhere deeper with nothing to say about it.
        h.libvirt.uri = "kvm-1.example.com".into();
        assert!(h.validate().is_err(), "a libvirt uri names a driver before the colon");

        h.libvirt.uri = "qemu+ssh://root@kvm-1.example.com/system".into();
        h.validate().unwrap();
    }

    #[test]
    fn a_virtualizor_node_needs_both_halves_of_its_admin_key() {
        let mut h = HypervisorConfiguration { driver: Driver::Virtualizor, ..Default::default() };
        h.normalise();
        assert!(h.validate().is_err(), "there is no second way into a Virtualizor master");

        h.virtualizor.api_key = "  key  ".into();
        h.normalise();
        assert_eq!(h.virtualizor.api_key, "key");
        assert!(h.validate().is_err(), "half of the credentials is none of them");

        h.virtualizor.api_password = "pass".into();
        h.validate().unwrap();

        // A bare host name is the master on the port it listens on.
        h.virtualizor.endpoint = "virt.example.com:4085".into();
        h.normalise();
        assert_eq!(h.virtualizor.endpoint, "https://virt.example.com:4085");
        h.validate().unwrap();

        // The certificate is pinned the same way as everywhere else.
        h.virtualizor.fingerprint = "AB:CD".into();
        h.normalise();
        assert_eq!(h.virtualizor.fingerprint, "abcd");
        assert!(h.validate().is_err(), "that is not a digest");
    }

    #[test]
    fn an_empty_project_means_the_default_one() {
        let mut h = HypervisorConfiguration { driver: Driver::Incus, ..Default::default() };
        h.incus.project = "  ".into();
        h.normalise();
        assert_eq!(h.incus.project, "default");
        assert!(h.incus.is_local(), "no endpoint means the local socket");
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
