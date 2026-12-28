//! The Proxmox VE driver.
//!
//! # How a Panel machine is matched to a Proxmox one
//!
//! Proxmox identifies a machine by a number that is only unique within a
//! cluster and is reused once a machine is deleted. The Panel identifies it by
//! a UUID. The agent keeps the two together with two marks on every machine it
//! owns — one tag, and one line in the Notes:
//!
//! ```text
//! tags:  photon
//! notes: [photon] uuid=7f1d2e1e-0000-4000-8000-000000000001
//! ```
//!
//! The tag says *who owns this guest*, the line says *which one it is*. That
//! division is for the person looking at the tree in the Proxmox web
//! interface: a tag is drawn beside every guest's name, and forty-three
//! characters of hexadecimal there is noise next to a guest called `web-01`
//! and useless to the reader, while one short word is exactly the label they
//! would have written themselves. The identifier is still one click away, in a
//! field made for text, and keeps the whole line format the Virtualizor driver
//! uses — see [`crate::hypervisor::notes`].
//!
//! The tag alone is what separates the Panel's machines from the node's own.
//! A guest that carries none belongs to whoever built it: it is never listed
//! as the Panel's, never counted in its metrics, and nothing the Panel asks
//! for can reach it. Writing the tag and the line is the whole of adopting a
//! machine, and erasing them the whole of letting it go — which is why taking
//! over a guest that has been serving for a year changes nothing about it.
//!
//! An agent upgraded from an older release finds guests carrying the whole
//! identifier in a tag, `photon-7f1d2e1e-…`. Those are still recognised,
//! everywhere the new marks are, and the next write moves each of them over.
//! Nothing has to be migrated by hand and nothing is lost by downgrading
//! except the readability.
//!
//! # One call rather than one call per machine
//!
//! Live usage comes from `/cluster/resources`, which carries CPU, memory,
//! disk and network counters for every guest at once — but not their notes,
//! which is the whole cost of moving the identifier there. So the driver keeps
//! what it has read: a guest's number maps to its UUID in [`Driver::known`],
//! filled by every listing and by every machine this agent creates or links.
//! Metrics then stay one request for the whole node, as they were, and the
//! only call that ever reads a configuration just to learn an identifier is
//! the first one after a restart.
//!
//! Full specifications still need one configuration read each, so
//! [`Hypervisor::list`] fetches them a few at a time rather than in sequence
//! or all at once.

mod client;
mod lxc;
mod model;
mod propstring;
mod qemu;
mod snippets;

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use futures_util::StreamExt;

use self::client::{Client, Params, p, segment};
use self::model::{RawConfig, raw_bool, raw_str};
use super::error::{HypervisorError, Result};
use super::notes::{self, looks_like_uuid};
use super::types::*;
use super::{
    BackupOptions, Capabilities, CloneOptions, CreateRequest, CreateSource, DeleteOptions, GuestInterface, Hypervisor,
    MigrateOptions, RestoreOptions, SnapshotOptions,
};
use crate::config;

/// How many machine configurations are read at once when listing.
///
/// The API is on loopback and answers in a millisecond or two, so the limit is
/// there to keep a node with hundreds of machines from opening hundreds of
/// sockets at once, not to spare the network.
const LIST_CONCURRENCY: usize = 8;

pub struct Driver {
    client: Client,
    /// Node this agent is installed on.
    node: String,
    /// Whether machines on other nodes of the cluster are managed too.
    cluster_wide: bool,
    /// The tag that marks a guest as the Panel's, and the prefix of the
    /// whole-identifier tag older releases wrote.
    tag_prefix: String,
    /// Reads and writes the agent's line in a guest's Notes.
    notes: notes::Notebook,
    /// Guest number to Panel identifier, for everything that works from
    /// `/cluster/resources` — which carries tags and not notes.
    ///
    /// A cache and never a source of truth: a miss costs one configuration
    /// read, an entry for a guest that has gone costs nothing, and a wrong
    /// entry cannot outlive the guest's number being reused because every
    /// path that frees a number clears it.
    known: Mutex<HashMap<u32, String>>,
}

impl Driver {
    pub fn new(cfg: &config::Config) -> anyhow::Result<Self> {
        let node = if cfg.hypervisor.proxmox.node.is_empty() {
            local_node_name()
        } else {
            cfg.hypervisor.proxmox.node.clone()
        };
        Ok(Self {
            client: Client::new(&cfg.hypervisor.proxmox)?,
            node,
            cluster_wide: cfg.hypervisor.proxmox.cluster_wide,
            tag_prefix: cfg.machines.tag_prefix.clone(),
            notes: notes::Notebook::new(&cfg.machines.tag_prefix),
            known: Mutex::new(HashMap::new()),
        })
    }

    /// `/nodes/{node}/{qemu|lxc}/{vmid}`, the prefix of almost every call.
    fn base(&self, id: &MachineId) -> String {
        format!("/nodes/{}/{}/{}", segment(&id.node), kind_path(id.kind), id.id)
    }

    /// The whole-identifier tag older releases of this agent wrote.
    ///
    /// Never written any more, and still read everywhere, so that an upgrade
    /// does not lose a single machine. See the module documentation.
    fn uuid_tag(&self, uuid: &str) -> String {
        format!("{}-{}", self.tag_prefix, uuid.to_ascii_lowercase())
    }

    /// Writes the Panel's identifier onto a machine, keeping everything an
    /// administrator put there.
    ///
    /// This is the whole of adopting a guest, and the whole of repairing a
    /// copy: Proxmox builds a machine out of another one and takes its tags
    /// and its notes along with the rest, so the copy would otherwise answer
    /// to its source's name.
    ///
    /// Only identifiers go. The tag an administrator wrote under the same
    /// prefix is theirs, and the note they wrote is theirs, and both survive.
    async fn claim(&self, id: &MachineId, source: &str) -> Result<()> {
        let current = self.config_of(id).await?;
        let kept = self.without_identifiers(&raw_str(&current, "tags").unwrap_or_default(), source);
        let written = self.notes.read(&raw_str(&current, "description").unwrap_or_default());
        let params =
            vec![p("tags", self.tags_param(&kept)), self.identity_param(&id.uuid, written.description.as_deref())];
        self.client.put::<serde_json::Value>(&format!("{}/config", self.base(id)), &params).await?;
        self.remember(id, &id.uuid);
        Ok(())
    }

    /// The tags of a machine with every mark of this agent taken out of them.
    ///
    /// That is the marker itself, the whole-identifier tag the `source`
    /// answered to, and anything else shaped like one of those — a copy
    /// inherits them all.
    fn without_identifiers(&self, tags: &str, source: &str) -> Vec<String> {
        let prefix = format!("{}-", self.tag_prefix);
        let inherited = self.uuid_tag(source);
        tags.split([';', ','])
            .map(str::trim)
            .filter(|t| !t.is_empty() && *t != inherited && *t != self.tag_prefix)
            .filter(|t| !t.strip_prefix(&prefix).is_some_and(looks_like_uuid))
            .map(str::to_string)
            .collect()
    }

    /// Whether a machine's tags say this agent owns it.
    ///
    /// The marker on its own, or the whole-identifier tag of a release that
    /// predates it.
    fn marked(&self, tags: &str) -> bool {
        tags.split([';', ',']).map(str::trim).any(|t| t == self.tag_prefix) || self.uuid_from_tags(tags).is_some()
    }

    /// Reads a Panel identifier out of a machine's tags, for a machine an
    /// older release of this agent claimed.
    ///
    /// Only a tag shaped `prefix-<uuid>` counts. An administrator is free to
    /// write `photon-staging` on their own machine, and Proxmox sorts tags
    /// alphabetically, so the first tag carrying the prefix is not
    /// necessarily an identifier — and on a guest the Panel does not own, it
    /// is never one.
    ///
    /// Taking a word for an identifier was the ruinous reading: a machine
    /// tagged `photon-prod` by its owner would be listed as the Panel's under
    /// the name `prod`, and would never be offered for import, because the
    /// agent believed somebody already owned it. The rule here is exactly the
    /// one [`Driver::without_identifiers`] erases by, so what the agent
    /// writes and what it reads back can never disagree.
    fn uuid_from_tags(&self, tags: &str) -> Option<String> {
        let prefix = format!("{}-", self.tag_prefix);
        tags.split([';', ','])
            .filter_map(|t| t.trim().strip_prefix(&prefix))
            .find(|t| looks_like_uuid(t))
            .map(str::to_string)
    }

    /// The Panel identifier a configuration carries, from wherever it is kept.
    fn identity_of(&self, cfg: &RawConfig) -> Option<String> {
        let written = self.notes.read(&raw_str(cfg, "description").unwrap_or_default()).identity.uuid;
        match written.is_empty() {
            false => Some(written),
            true => self.uuid_from_tags(&raw_str(cfg, "tags").unwrap_or_default()),
        }
    }

    /// The `description` to write for a machine that answers to `uuid`,
    /// keeping the note an administrator left on it.
    fn identity_param(&self, uuid: &str, description: Option<&str>) -> (String, String) {
        p("description", self.notes.written(uuid, description))
    }

    /// Notes that a guest number answers to an identifier.
    fn remember(&self, id: &MachineId, uuid: &str) {
        if let Some(number) = id.id.number()
            && !uuid.is_empty()
        {
            self.cache().insert(number, uuid.to_ascii_lowercase());
        }
    }

    /// What a guest number answered to the last time anything read it.
    fn recall(&self, number: u32) -> Option<String> {
        self.cache().get(&number).cloned()
    }

    /// Forgets a guest number, which Proxmox will hand to another machine.
    fn forget(&self, id: &MachineId) {
        if let Some(number) = id.id.number() {
            self.cache().remove(&number);
        }
    }

    /// A poisoned cache is still a cache: a panic while holding this lock
    /// cannot leave an identifier half-written, and refusing to serve metrics
    /// over it would be the only real damage.
    fn cache(&self) -> std::sync::MutexGuard<'_, HashMap<u32, String>> {
        self.known.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Reads the identifier of machines this agent has not seen yet.
    ///
    /// Normally does nothing at all. It earns its place after a restart, in
    /// the window between metrics starting to flow and the first full listing,
    /// and on a cluster where another node's agent linked a guest this one is
    /// also watching.
    async fn learn(&self, ids: Vec<MachineId>) {
        tracing::debug!(count = ids.len(), "reading the identifiers of machines this agent has not seen yet");
        let _: Vec<()> = futures_util::stream::iter(ids.into_iter().map(|id| async move {
            match self.config_of(&id).await {
                Ok(cfg) => {
                    if let Some(uuid) = self.identity_of(&cfg) {
                        self.remember(&id, &uuid);
                    }
                }
                Err(e) => tracing::debug!(machine = %id, error = %e, "unable to read an identifier"),
            }
        }))
        .buffer_unordered(LIST_CONCURRENCY)
        .collect()
        .await;
    }

    /// Reads a machine's configuration.
    async fn config_of(&self, id: &MachineId) -> Result<RawConfig> {
        self.client.get(&format!("{}/config", self.base(id))).await
    }

    /// Every machine of the cluster, or only the local node's when
    /// `cluster_wide` is off.
    async fn resources(&self) -> Result<Vec<model::Resource>> {
        let all: Vec<model::Resource> = self.client.get("/cluster/resources?type=vm").await?;
        Ok(all
            .into_iter()
            .filter(|r| r.kind == "qemu" || r.kind == "lxc")
            .filter(|r| self.cluster_wide || r.node.as_deref() == Some(self.node.as_str()))
            .collect())
    }

    /// Whether a cluster entry is a machine the Panel owns.
    ///
    /// A guest carrying no marker is not one of them, so it is left out of
    /// everything that walks this: the listing, the metrics, the reconcile
    /// loop. [`Driver::discover`] is where those are found instead.
    ///
    /// This is the one question `/cluster/resources` can answer on its own,
    /// which is why the marker is a tag and not a line in the notes: asking
    /// *who owns this* costs one request for the whole cluster, and asking
    /// *which machine is it* then only has to be asked about the Panel's own.
    fn ours(&self, r: &model::Resource) -> bool {
        r.tags.as_deref().is_some_and(|t| self.marked(t))
    }

    /// Where a machine is, and which one it is if that is already known.
    ///
    /// The identifier comes from a whole-identifier tag if the guest carries
    /// one, and otherwise from what was read the last time: a cluster entry
    /// does not carry notes. It is empty on a guest nobody has claimed, and on
    /// one this agent has not read yet — [`Driver::learn`] settles the
    /// difference.
    fn address_of(&self, r: &model::Resource) -> Option<MachineId> {
        let number = u32::try_from(r.vmid?).ok()?;
        let uuid = r
            .tags
            .as_deref()
            .and_then(|t| self.uuid_from_tags(t))
            .or_else(|| self.ours(r).then(|| self.recall(number)).flatten())
            .unwrap_or_default();
        Some(MachineId {
            uuid,
            node: r.node.clone()?,
            id: number.into(),
            kind: if r.kind == "lxc" { MachineKind::Container } else { MachineKind::Qemu },
        })
    }

    /// Reads the configuration of each machine and builds the agent's view of
    /// it, a few at a time.
    ///
    /// A machine that disappears between the listing and its configuration is
    /// not an error: the rest are still reported.
    async fn describe(&self, found: Vec<(model::Resource, MachineId)>) -> Vec<Machine> {
        futures_util::stream::iter(found.into_iter().map(|(r, id)| async move {
            match self.config_of(&id).await {
                Ok(cfg) => Some(self.machine_from(&r, id, &cfg)),
                Err(e) => {
                    tracing::debug!(machine = %id, error = %e, "skipping a machine while listing");
                    None
                }
            }
        }))
        .buffer_unordered(LIST_CONCURRENCY)
        .filter_map(|m| async move { m })
        .collect()
        .await
    }

    /// Builds the agent's view of one machine from a cluster entry and its
    /// configuration.
    ///
    /// This is where the identifier of a machine listed from the cluster is
    /// finally read, the configuration being the first thing in hand that
    /// carries the notes.
    fn machine_from(&self, r: &model::Resource, mut id: MachineId, cfg: &RawConfig) -> Machine {
        let mut spec = match id.kind {
            MachineKind::Qemu => qemu::to_spec(cfg),
            MachineKind::Container => lxc::to_spec(cfg),
        };
        let written = self.notes.read(spec.description.as_deref().unwrap_or_default());
        if id.uuid.is_empty() {
            id.uuid = written.identity.uuid.clone();
        }
        // The agent's own line and its own tag are bookkeeping, not something
        // the Panel put there, so neither is shown back to it. Tags are hidden
        // by name rather than by prefix: one an administrator wrote that
        // happens to start the same way is theirs, and writing the spec back
        // must not drop it.
        spec.description = written.description;
        spec.tags = self.without_identifiers(&spec.tags.join(";"), &id.uuid);
        Machine {
            name: if spec.name.is_empty() { r.name.clone().unwrap_or_default() } else { spec.name.clone() },
            state: parse_state(r.status.as_deref()),
            uptime: r.uptime.unwrap_or(0),
            template: r.template.unwrap_or(false),
            lock: r.lock.clone().or_else(|| raw_str(cfg, "lock")).filter(|l| !l.is_empty()),
            tags: spec.tags.clone(),
            id,
            spec,
        }
    }

    /// Storages of a node that accept a given content type.
    async fn storages_accepting(&self, node: &str, content: &str) -> Result<Vec<Storage>> {
        Ok(self.storages(node).await?.into_iter().filter(|s| s.active && s.accepts(content)).collect())
    }

    /// Writes the tag that marks a machine as the Panel's, keeping the tags
    /// the Panel itself asked for.
    fn tags_param(&self, tags: &[String]) -> String {
        let mut all: Vec<String> = tags.iter().filter(|t| !t.is_empty()).cloned().collect();
        if !all.iter().any(|t| t == &self.tag_prefix) {
            all.push(self.tag_prefix.clone());
        }
        all.join(";")
    }

    /// The next free guest number, which is what Proxmox calls an identifier.
    async fn next_number(&self) -> Result<u32> {
        let id: String = self.client.get("/cluster/nextid").await?;
        id.trim().parse().map_err(|_| HypervisorError::Decode(format!("the hypervisor offered {id} as a free id")))
    }

    /// Starts a machine and waits only for the hypervisor to accept the
    /// request, not for the guest to finish booting.
    async fn start(&self, id: &MachineId) -> Result<()> {
        let task: Option<String> = self.client.post(&format!("{}/status/start", self.base(id)), &Params::new()).await?;
        tracing::debug!(machine = %id, task = ?task, "started");
        Ok(())
    }
}

/// Whether a refused power action was only asking for what has already
/// happened.
///
/// Proxmox refuses to stop a container that is not running and to start a
/// machine that is. Neither is a failure the Panel can act on — the machine
/// is exactly where it was asked to be — and a Panel that retries a stop
/// after a timeout would otherwise be told its own success was an error.
/// Only the two actions that name a state are forgiven: a reboot of a
/// stopped machine really is a mistake.
fn already_there(error: &HypervisorError, action: PowerAction) -> bool {
    let text = error.to_string().to_ascii_lowercase();
    match action {
        PowerAction::Stop | PowerAction::Shutdown => text.contains("not running"),
        PowerAction::Start => text.contains("already running"),
        _ => false,
    }
}

/// A machine identifier as a Proxmox guest number.
///
/// Proxmox addresses every guest by a number between 100 and 999999999, so a
/// Panel that asks for a machine called `web-01` on a Proxmox node is asking
/// for something the hypervisor cannot express, and is told so rather than
/// having a number invented for it.
fn number(id: &NativeId) -> Result<u32> {
    id.number().ok_or_else(|| HypervisorError::Invalid(format!("proxmox numbers its guests, and {id} is not a number")))
}

/// The guest number of a machine that already exists.
fn vmid(id: &MachineId) -> Result<u32> {
    number(&id.id)
}

/// A hardware address for an interface that must not reuse the one it was
/// copied with.
///
/// Proxmox hands out addresses from its own `BC:24:11` block and has no
/// endpoint that asks for one, so the agent draws the last three bytes from a
/// random identifier — the same source Proxmox itself uses — and keeps the
/// block, so an address the agent generated is indistinguishable from one the
/// node did.
fn fresh_address() -> MacAddress {
    let random = uuid::Uuid::new_v4().into_bytes();
    MacAddress([0xBC, 0x24, 0x11, random[0], random[1], random[2]])
}

/// Where a container's root filesystem belongs when a restore does not say.
///
/// Proxmox falls back to a storage it calls `local` when a container is
/// created without one named, and on a stock node that storage holds ISOs and
/// archives rather than root filesystems, so the restore is refused before it
/// starts. The volume the machine already has answers the question better;
/// `fallback` is the configured one, for a machine that has no disk to read.
fn container_storage(spec: &MachineSpec, fallback: &str) -> String {
    spec.disks
        .iter()
        .find(|d| d.bus == DiskBus::RootFs)
        .map(|d| d.storage.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback.to_string())
}

/// Names an archive the way the endpoint that restores it expects.
///
/// A virtual machine is created from `archive`. A container is created from
/// `ostemplate`, the same key a fresh one is unpacked from, with `restore` to
/// say that the image is one of its own backups and not a distribution's root
/// filesystem; sending `archive` there is refused outright.
fn restore_params(kind: MachineKind, archive: &str) -> Params {
    match kind {
        MachineKind::Qemu => vec![p("archive", archive), p("force", 1)],
        MachineKind::Container => vec![p("ostemplate", archive), p("restore", 1), p("force", 1)],
    }
}

/// Signs in to a terminal session the way `termproxy` expects.
///
/// A serial console says nothing at all until it has been told `user:ticket`.
/// The browser cannot send that line — it never sees the ticket, which is the
/// reason the console is proxied here — so the agent sends it, and swallows
/// the `OK` that comes back rather than letting it print in the terminal.
async fn terminal_login(stream: &mut ConsoleStream, endpoint: &ConsoleEndpoint) -> Result<()> {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message;

    let hello = format!("{}:{}\n", endpoint.user, endpoint.ticket);
    stream.send(Message::Text(hello.into())).await.map_err(|e| HypervisorError::Transport(e.to_string()))?;
    let answered = |text: &str| {
        if text.trim() == "OK" {
            Ok(())
        } else {
            Err(HypervisorError::Api { status: 502, message: format!("the terminal refused the session: {text}") })
        }
    };
    match stream.next().await {
        Some(Ok(Message::Text(answer))) => answered(answer.as_str()),
        Some(Ok(Message::Binary(answer))) => answered(&String::from_utf8_lossy(&answer)),
        Some(Ok(_)) => Ok(()),
        Some(Err(e)) => Err(HypervisorError::Transport(e.to_string())),
        None => Err(HypervisorError::Transport("the terminal closed the session at once".into())),
    }
}

/// Fills in the hardware address of every interface the Panel sent without
/// one, from the machine's current configuration.
///
/// An update rewrites an interface whole, and Proxmox hands out a fresh
/// address to one that arrives without. The guest would see a new card:
/// its DHCP reservation, its firewall rules and anything else keyed to the
/// address would stop matching, which is never what "set the MTU to 1400"
/// was meant to do. A Panel that does want a new address asks for one by
/// sending it.
fn keep_hardware_addresses(spec: &MachineSpec, current: &RawConfig, kind: MachineKind) -> MachineSpec {
    let mut spec = spec.clone();
    if spec.networks.iter().all(|n| n.mac.is_some()) {
        return spec;
    }
    let existing = match kind {
        MachineKind::Qemu => qemu::to_spec(current),
        MachineKind::Container => lxc::to_spec(current),
    };
    for nic in spec.networks.iter_mut().filter(|n| n.mac.is_none()) {
        nic.mac = existing.networks.iter().find(|e| e.index == nic.index).and_then(|e| e.mac);
    }
    spec
}

/// Tells the Panel that a guest cannot be asked, rather than that the node
/// broke.
///
/// Proxmox answers 500 when the machine is stopped and when the agent inside
/// it is absent, not installed or still starting. The generic mapping would
/// turn both into a bad gateway — which reads as a failing node and is worth
/// waking someone for. Nothing is failing: the machine simply cannot answer
/// right now, which is a fact about its state and belongs with the other
/// refusals the state causes.
fn cannot_be_asked(error: HypervisorError) -> HypervisorError {
    let HypervisorError::Api { message, .. } = &error else { return error };
    let lower = message.to_ascii_lowercase();
    if lower.contains("guest agent is not running") {
        return HypervisorError::Conflict("the QEMU guest agent is not running in this machine".into());
    }
    if lower.contains("is not running") {
        return HypervisorError::Conflict("this machine is not running, so its guest has nothing to report".into());
    }
    error
}

/// One container interface, as the host reads it off the veth pair.
///
/// The addresses come with their prefix length, which belongs to the
/// configuration rather than to this answer: the Panel asked which addresses
/// the guest ended up with.
fn container_interface(entry: model::ContainerInterface) -> GuestInterface {
    let address = |value: Option<String>| -> Option<std::net::IpAddr> { value?.split('/').next()?.trim().parse().ok() };
    GuestInterface {
        name: entry.name.unwrap_or_default(),
        mac: entry.hwaddr.and_then(|m| m.parse().ok()),
        addresses: [address(entry.inet), address(entry.inet6)].into_iter().flatten().collect(),
    }
}

/// `qemu` or `lxc`, the two paths every machine endpoint hangs off.
fn kind_path(kind: MachineKind) -> &'static str {
    match kind {
        MachineKind::Qemu => "qemu",
        MachineKind::Container => "lxc",
    }
}

fn parse_state(status: Option<&str>) -> MachineState {
    match status {
        Some("running") => MachineState::Running,
        Some("stopped") => MachineState::Stopped,
        Some("paused") => MachineState::Paused,
        Some("suspended") => MachineState::Suspended,
        _ => MachineState::Unknown,
    }
}

/// Node name to use when the configuration does not give one.
///
/// The agent runs on the node, and Proxmox names a node after its host name,
/// so reading it locally avoids an API call before the API is even known to
/// work. `info()` checks the guess against the cluster afterwards.
fn local_node_name() -> String {
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .and_then(|h| h.split('.').next().map(|s| s.trim().to_string()))
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "localhost".into())
}

/// Builds a [`TaskRef`] from the identifier Proxmox returns.
fn task(node: &str, upid: String) -> TaskRef {
    TaskRef { id: upid, node: node.to_string() }
}

impl Hypervisor for Driver {
    fn driver_name(&self) -> &'static str {
        "proxmox"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            kinds: &[MachineKind::Qemu, MachineKind::Container],
            consoles: &[ConsoleKind::Vnc, ConsoleKind::Spice, ConsoleKind::Serial],
            cloud_init: true,
            snapshots: true,
            live_snapshots: true,
            backups: true,
            restore: true,
            backup_server: true,
            migration: true,
            live_migration: true,
            templates: true,
            import: true,
            cpu_models: true,
            firewall: true,
            disk_move: true,
        }
    }

    fn local_node(&self) -> &str {
        &self.node
    }

    // --- node and inventory ------------------------------------------------

    async fn info(&self) -> Result<HypervisorInfo> {
        let version: model::Version = self.client.get("/version").await?;
        // A standalone node has no cluster endpoint; that is not an error.
        let status: Vec<model::ClusterStatus> = self.client.get("/cluster/status").await.unwrap_or_default();
        let cluster = status.iter().find(|e| e.kind == "cluster").map(|e| e.name.clone());
        let nodes: Vec<String> = status.iter().filter(|e| e.kind == "node").map(|e| e.name.clone()).collect();

        if !nodes.is_empty() && !nodes.contains(&self.node) {
            // The cluster marks the node answering the call, which is the one
            // the agent sits on, so the fix can be named rather than guessed.
            let local = status.iter().find(|e| e.kind == "node" && e.local == Some(true)).map(|e| e.name.as_str());
            tracing::warn!(
                configured = %self.node,
                known = ?nodes,
                detected = ?local,
                "the configured node name is not one the cluster knows; set hypervisor.proxmox.node"
            );
        }
        // An offline node answers nothing, so its machines and backups are
        // missing from every listing. Say so once rather than letting each
        // call log its own failure.
        let offline: Vec<&str> =
            status.iter().filter(|e| e.kind == "node" && e.online == Some(false)).map(|e| e.name.as_str()).collect();
        if !offline.is_empty() {
            tracing::warn!(nodes = ?offline, "some cluster nodes are offline; their machines will not be listed");
        }
        Ok(HypervisorInfo {
            driver: "proxmox".into(),
            version: match version.release {
                Some(r) if !r.is_empty() => format!("{} ({r})", version.version),
                _ => version.version,
            },
            node: self.node.clone(),
            nodes: if nodes.is_empty() { vec![self.node.clone()] } else { nodes },
            cluster,
        })
    }

    async fn nodes(&self) -> Result<Vec<String>> {
        if !self.cluster_wide {
            return Ok(vec![self.node.clone()]);
        }
        Ok(self.info().await?.nodes)
    }

    async fn node_status(&self, node: &str) -> Result<NodeStatus> {
        let s: model::NodeStatus = self.client.get(&format!("/nodes/{}/status", segment(node))).await?;
        let load = {
            let mut out = [0.0; 3];
            for (i, v) in s.loadavg.iter().take(3).enumerate() {
                out[i] = v.parse().unwrap_or(0.0);
            }
            out
        };
        Ok(NodeStatus {
            name: node.to_string(),
            uptime: s.uptime.unwrap_or(0),
            cpu: s.cpu.unwrap_or(0.0),
            cpu_count: s.cpuinfo.as_ref().and_then(|c| c.cpus).unwrap_or(0) as u32,
            cpu_model: s.cpuinfo.as_ref().and_then(|c| c.model.clone()),
            memory_used: s.memory.as_ref().and_then(|m| m.used).unwrap_or(0),
            memory_total: s.memory.as_ref().and_then(|m| m.total).unwrap_or(0),
            swap_used: s.swap.as_ref().and_then(|m| m.used).unwrap_or(0),
            swap_total: s.swap.as_ref().and_then(|m| m.total).unwrap_or(0),
            disk_used: s.rootfs.as_ref().and_then(|m| m.used).unwrap_or(0),
            disk_total: s.rootfs.as_ref().and_then(|m| m.total).unwrap_or(0),
            load,
            kernel: s.kversion,
            version: s.pveversion,
        })
    }

    async fn storages(&self, node: &str) -> Result<Vec<Storage>> {
        let list: Vec<model::StorageEntry> = self.client.get(&format!("/nodes/{}/storage", segment(node))).await?;
        Ok(list
            .into_iter()
            .map(|s| Storage {
                name: s.storage,
                kind: s.kind,
                content: s
                    .content
                    .map(|c| c.split(',').filter(|v| !v.is_empty()).map(str::to_string).collect())
                    .unwrap_or_default(),
                total: s.total.unwrap_or(0),
                used: s.used.unwrap_or(0),
                available: s.avail.unwrap_or(0),
                enabled: s.enabled.unwrap_or(true),
                active: s.active.unwrap_or(false),
                shared: s.shared.unwrap_or(false),
            })
            .collect())
    }

    async fn volumes(&self, node: &str, storage: &str, content: Option<&str>) -> Result<Vec<Volume>> {
        let mut path = format!("/nodes/{}/storage/{}/content", segment(node), segment(storage));
        if let Some(c) = content {
            path.push_str(&format!("?content={}", segment(c)));
        }
        let list: Vec<model::ContentEntry> = self.client.get(&path).await?;
        Ok(list
            .into_iter()
            .map(|v| Volume {
                content: v.content.clone().unwrap_or_default(),
                storage: storage.to_string(),
                size: v.size.unwrap_or(0),
                format: v.format,
                machine_id: v.vmid.map(|i| NativeId::from(i as u32)),
                created: v.ctime.map(|c| c as i64),
                notes: v.notes,
                protected: v.protected.unwrap_or(false),
                // No verification report means "not known", not "failed": the
                // job may simply not have run yet.
                verified: v.verification.as_ref().and_then(|r| r.state.as_deref()).map(|s| s == "ok"),
                encrypted: v.encrypted.unwrap_or(false),
                id: v.volid,
            })
            .collect())
    }

    async fn bridges(&self, node: &str) -> Result<Vec<Bridge>> {
        let list: Vec<model::NetworkEntry> =
            self.client.get(&format!("/nodes/{}/network?type=any_bridge", segment(node))).await?;
        Ok(list
            .into_iter()
            .map(|n| Bridge {
                // `cidr` is the modern field; older releases only give the
                // address and the mask separately.
                address: n.cidr.as_deref().and_then(|c| c.parse().ok()).or_else(|| {
                    match (n.address.as_deref(), n.netmask.as_deref()) {
                        (Some(a), Some(m)) => format!("{a}/{m}").parse().ok().or_else(|| a.parse().ok()),
                        (Some(a), None) => a.parse().ok(),
                        _ => None,
                    }
                }),
                gateway: n.gateway.and_then(|g| g.parse().ok()),
                ports: n.bridge_ports.map(|p| p.split_whitespace().map(str::to_string).collect()).unwrap_or_default(),
                vlan_aware: n.bridge_vlan_aware.unwrap_or(false),
                comment: n.comments.filter(|c| !c.trim().is_empty()),
                active: n.active.unwrap_or(false),
                name: n.iface,
            })
            .collect())
    }

    async fn cpu_models(&self, node: &str) -> Result<Vec<String>> {
        #[derive(serde::Deserialize)]
        struct Entry {
            name: String,
        }
        let list: Vec<Entry> = self.client.get(&format!("/nodes/{}/capabilities/qemu/cpu", segment(node))).await?;
        Ok(list.into_iter().map(|e| e.name).collect())
    }

    async fn next_id(&self) -> Result<NativeId> {
        Ok(NativeId::from(self.next_number().await?))
    }

    // --- machines ----------------------------------------------------------

    /// Finds a machine by Panel identifier, without trusting the caller's idea
    /// of where it lives.
    ///
    /// The Panel sends a UUID; the node and the number it maps to can change
    /// under the agent's feet when a machine is migrated. Resolving through
    /// the cluster's own view keeps a migrated machine reachable.
    ///
    /// An agent that has just started knows no identifiers yet, so a machine
    /// that is not found among those it does know is looked for the expensive
    /// way, one configuration read per guest the Panel owns. That happens once
    /// per guest for the lifetime of the agent, and is what lets one that lost
    /// its local index rebuild it from the hypervisor rather than orphaning
    /// everything it used to manage.
    async fn resolve(&self, uuid: &str) -> Result<MachineId> {
        let mine: Vec<MachineId> =
            self.resources().await?.into_iter().filter(|r| self.ours(r)).filter_map(|r| self.address_of(&r)).collect();
        if let Some(id) = mine.iter().find(|id| id.uuid.eq_ignore_ascii_case(uuid)) {
            return Ok(MachineId { uuid: uuid.to_string(), ..id.clone() });
        }
        let unread: Vec<MachineId> = mine.into_iter().filter(|id| id.uuid.is_empty()).collect();
        if !unread.is_empty() {
            self.learn(unread.clone()).await;
            for id in unread {
                if let Some(found) = id.id.number().and_then(|n| self.recall(n))
                    && found.eq_ignore_ascii_case(uuid)
                {
                    return Ok(MachineId { uuid: uuid.to_string(), ..id });
                }
            }
        }
        Err(HypervisorError::not_found("machine", uuid))
    }

    async fn list(&self) -> Result<Vec<Machine>> {
        let found = self
            .resources()
            .await?
            .into_iter()
            .filter(|r| self.ours(r))
            .filter_map(|r| self.address_of(&r).map(|id| (r, id)))
            .collect::<Vec<_>>();
        let mut out = Vec::with_capacity(found.len());
        for machine in self.describe(found).await {
            // Marked, but with no identifier anywhere on it. Somebody wrote
            // the agent's tag by hand, or deleted the line under it. Claiming
            // it would be deciding on their behalf which machine it is, so it
            // is reported and left exactly as it is.
            if machine.id.uuid.is_empty() {
                tracing::warn!(
                    machine = %machine.id,
                    "this guest carries the agent's tag but names no machine in its notes; \
                     link it from the Panel, or remove the tag"
                );
                continue;
            }
            self.remember(&machine.id, &machine.id.uuid);
            out.push(machine);
        }
        Ok(out)
    }

    /// Every guest of the node that answers to no Panel identifier.
    ///
    /// Nothing is held back: templates are offered — a model built by hand is
    /// exactly what a Panel wants to clone from — and so is a machine the
    /// hypervisor has locked for an operation of its own, with the lock shown.
    /// An administrator looking for a guest they can see in Proxmox and not
    /// here would have no way of telling why.
    async fn discover(&self) -> Result<Vec<Machine>> {
        let found = self
            .resources()
            .await?
            .into_iter()
            .filter(|r| !self.ours(r))
            .filter_map(|r| self.address_of(&r).map(|id| (r, id)))
            .collect::<Vec<_>>();
        let mut found = self.describe(found).await;
        // Offered with no identifier even where a line in the notes still
        // names one. That line is left over — from a machine that was
        // released, or from a tag somebody deleted by hand — and linking the
        // guest again is what decides who it answers to.
        for machine in &mut found {
            machine.id.uuid.clear();
        }
        Ok(found)
    }

    async fn get(&self, id: &MachineId) -> Result<Machine> {
        let cfg = self.config_of(id).await?;
        // Read from the machine's own status rather than from the cluster
        // view: `pvestatd` refreshes that view every few seconds, which is
        // long enough for a machine read straight after a power action to
        // still be reported as it was before.
        let mut r: model::Resource = self.client.get(&format!("{}/status/current", self.base(id))).await?;
        r.kind = kind_path(id.kind).to_string();
        r.node = Some(id.node.clone());
        r.vmid = id.id.number().map(u64::from);
        // The configuration is authoritative for all three, and a container's
        // status does not report them at all.
        r.template = raw_bool(&cfg, "template");
        r.tags = raw_str(&cfg, "tags");
        r.lock = raw_str(&cfg, "lock");
        let mut machine = self.machine_from(&r, id.clone(), &cfg);
        // The raw cloud-init documents are files beside the configuration,
        // and a specification read without them would take them away when it
        // was written back.
        if let Some(custom) = raw_str(&cfg, "cicustom").filter(|c| !c.is_empty()) {
            let documents = snippets::read(&custom, &self.client).await;
            if documents.any() {
                let ci = machine.spec.cloud_init.get_or_insert_with(Default::default);
                ci.user_data = documents.user;
                ci.vendor_data = documents.vendor;
                ci.network_data = documents.network;
            }
        }
        self.remember(&machine.id, &machine.id.uuid);
        Ok(machine)
    }

    /// Adopting is claiming a machine that had no identifier: the same single
    /// write a copy gets, on a guest nobody claimed.
    async fn adopt(&self, id: &MachineId, uuid: &str) -> Result<()> {
        self.claim(&MachineId { uuid: uuid.to_string(), ..id.clone() }, uuid).await
    }

    /// Erases both of the agent's marks, keeping every tag and every word the
    /// machine carries besides.
    ///
    /// The machine keeps running, keeps its disks and keeps its name. All that
    /// changes is that this agent stops answering for it.
    async fn release(&self, id: &MachineId) -> Result<()> {
        let current = self.config_of(id).await?;
        let kept = self.without_identifiers(&raw_str(&current, "tags").unwrap_or_default(), &id.uuid);
        let written = self.notes.read(&raw_str(&current, "description").unwrap_or_default());
        let params = vec![p("tags", kept.join(";")), p("description", written.description.unwrap_or_default())];
        self.client.put::<serde_json::Value>(&format!("{}/config", self.base(id)), &params).await?;
        self.forget(id);
        Ok(())
    }

    async fn create(&self, req: &CreateRequest) -> Result<(MachineId, TaskRef)> {
        let cfg = config::get();
        let node = req.node.clone().unwrap_or_else(|| self.node.clone());
        let vmid = match &req.id {
            Some(given) => number(given)?,
            None => self.next_number().await?,
        };
        let id = MachineId { uuid: req.uuid.clone(), node: node.clone(), id: vmid.into(), kind: req.kind };

        // A clone is its own endpoint on the source machine, not a creation.
        if let CreateSource::Clone { from, full, storage, snapshot } = &req.source {
            let opts = CloneOptions {
                uuid: req.uuid.clone(),
                id: Some(vmid.into()),
                name: Some(req.spec.name.clone()).filter(|n| !n.is_empty()),
                full: *full,
                storage: storage.clone(),
                snapshot: snapshot.clone(),
                target_node: Some(node),
                description: req.spec.description.clone(),
            };
            let (id, task) = self.clone_machine(from, &opts).await?;
            // The copy inherits the source's configuration, and the request
            // only says what should differ from it: anything the request left
            // at its default keeps what was copied.
            self.wait_for(&task).await?;
            let copied = self.get(&id).await?.spec;
            self.reconfigure(&id, &req.spec.over(&copied)).await?;
            if req.start {
                self.start(&id).await?;
            }
            return Ok((id, task));
        }

        // An archive already holds a machine's whole configuration. Writing
        // the request alongside it would let the fields it never named — a
        // default core count, a default amount of memory — overwrite what was
        // backed up, so nothing of it is sent here and it is folded onto the
        // restored machine once the archive is unpacked.
        let restoring = matches!(req.source, CreateSource::Restore { .. });
        let mut params = match req.kind {
            _ if restoring => Params::new(),
            MachineKind::Qemu => {
                let seed = (req.spec.cloud_init.is_some()).then(|| cfg.machines.cloudinit_storage.clone());
                let mut params = qemu::spec_params(&req.spec, vmid, seed.as_deref());
                if let Some(ci) = &req.spec.cloud_init
                    && let Some(custom) = snippets::write(&node, &req.uuid, ci, &self.client).await?
                {
                    params.push(p("cicustom", custom));
                }
                params
            }
            MachineKind::Container => lxc::spec_params(&req.spec, true),
        };
        params.push(p("vmid", vmid));
        if !restoring {
            params.push(p("tags", self.tags_param(&req.spec.tags)));
            // The description the specification asked for, with the agent's
            // line written above it.
            params.retain(|(k, _)| k != "description");
            params.push(self.identity_param(&req.uuid, req.spec.description.as_deref()));
        }

        match &req.source {
            CreateSource::Restore { backup, storage } => {
                params.extend(restore_params(req.kind, backup));
                // Two machines on one bridge cannot answer to the same
                // hardware address. Proxmox gives a restored virtual machine
                // fresh ones when asked; a container's are rewritten below.
                if req.kind == MachineKind::Qemu {
                    params.push(p("unique", 1));
                }
                match storage {
                    Some(s) => params.push(p("storage", s)),
                    None if req.kind == MachineKind::Container => {
                        params.push(p("storage", container_storage(&req.spec, &cfg.machines.storage)));
                    }
                    None => {}
                }
            }
            CreateSource::Image { volume } => {
                // A container is unpacked from a template image.
                params.retain(|(k, _)| k != "ostemplate");
                params.push(p("ostemplate", volume));
            }
            CreateSource::Blank | CreateSource::Clone { .. } => {}
        }

        let upid: String =
            self.client.post(&format!("/nodes/{}/{}", segment(&node), kind_path(req.kind)), &params).await?;
        let t = task(&node, upid);
        self.remember(&id, &req.uuid);
        tracing::info!(machine = %id, task = %t.id, "creating a machine");

        if restoring {
            self.wait_for(&t).await?;
            let restored = self.get(&id).await?.spec;
            let mut wanted = req.spec.over(&restored);
            // An archive carries the marks of the machine it was taken from.
            // The restored machine is not that machine and must not answer to
            // its name; its notes are already read clean by `get`, and its
            // tags are stripped here, before `reconfigure` writes this
            // machine's own.
            wanted.tags = self.without_identifiers(&wanted.tags.join(";"), &req.uuid);
            if req.kind == MachineKind::Container {
                for nic in &mut wanted.networks {
                    nic.mac = Some(fresh_address());
                }
            }
            self.reconfigure(&id, &wanted).await?;
        }
        if req.start {
            self.wait_for(&t).await?;
            self.start(&id).await?;
        }
        Ok((id, t))
    }

    async fn reconfigure(&self, id: &MachineId, spec: &MachineSpec) -> Result<()> {
        let cfg = config::get();
        let current = self.config_of(id).await?;
        let spec = &keep_hardware_addresses(spec, &current, id.kind);
        let (mut params, mut removed) = match id.kind {
            MachineKind::Qemu => {
                // A machine that already carries a cloud-init drive keeps the
                // one it has. Writing the slot again allocates a second
                // volume and moves the drive to whatever storage the
                // configuration names today, which no update asked for.
                let seed = (spec.cloud_init.is_some() && !qemu::has_cloudinit_drive(&current))
                    .then(|| cfg.machines.cloudinit_storage.clone());
                let params = qemu::spec_params(spec, vmid(id)?, seed.as_deref());
                let removed = qemu::removed_keys(&current, &params);
                (params, removed)
            }
            MachineKind::Container => {
                let params = lxc::spec_params(spec, false);
                let removed = lxc::removed_keys(&current, &params);
                (params, removed)
            }
        };
        // Raw cloud-init documents are files on the node, not configuration
        // keys, so `spec_params` cannot produce them: they are rewritten here
        // and the reference to them dropped when the spec no longer has any.
        if id.kind == MachineKind::Qemu {
            let custom = match &spec.cloud_init {
                Some(ci) => snippets::write(&id.node, &id.uuid, ci, &self.client).await?,
                None => None,
            };
            match custom {
                Some(value) => params.push(p("cicustom", value)),
                None => {
                    snippets::remove(&id.node, &id.uuid, &self.client).await;
                    if current.contains_key("cicustom") {
                        removed.push("cicustom".into());
                    }
                }
            }
        }
        // Never drop either of the marks that tie the machine to the Panel.
        // Both fields are rewritten whole by an update, so the agent's tag and
        // the agent's line have to be put back into them every time.
        params.retain(|(k, _)| k != "tags" && k != "description");
        params.push(p("tags", self.tags_param(&spec.tags)));
        params.push(self.identity_param(&id.uuid, spec.description.as_deref()));
        if !removed.is_empty() {
            params.push(p("delete", removed.join(",")));
        }
        // An existing volume is never reallocated by an update: only the slots
        // the machine already has are rewritten, and Proxmox refuses a slot
        // that would change storage.
        self.client.put::<serde_json::Value>(&format!("{}/config", self.base(id)), &params).await?;
        Ok(())
    }

    async fn delete(&self, id: &MachineId, opts: &DeleteOptions) -> Result<TaskRef> {
        let machine = self.get(id).await?;
        if machine.spec.protection && !opts.force {
            return Err(HypervisorError::Conflict(format!(
                "the machine {} is protected; clear protection before deleting it",
                id.uuid
            )));
        }
        if machine.state.is_running() {
            return Err(HypervisorError::Conflict(format!("the machine {} is running", id.uuid)));
        }
        let mut params = Params::new();
        if opts.purge {
            params.push(p("purge", 1));
        }
        if opts.destroy_unreferenced {
            params.push(p("destroy-unreferenced-disks", 1));
        }
        if opts.force {
            params.push(p("skiplock", 1));
        }
        let upid: String = self.client.delete(&self.base(id), &params).await?;
        // The cloud-init documents sit on a snippet storage, outside the
        // machine's configuration, so Proxmox leaves them behind.
        if id.kind == MachineKind::Qemu {
            snippets::remove(&id.node, &id.uuid, &self.client).await;
        }
        // Proxmox hands a freed number to the next machine created, which
        // would otherwise inherit this one's identifier from the cache.
        self.forget(id);
        tracing::info!(machine = %id, "deleting a machine");
        Ok(task(&id.node, upid))
    }

    async fn clone_machine(&self, id: &MachineId, opts: &CloneOptions) -> Result<(MachineId, TaskRef)> {
        let newid = match &opts.id {
            Some(given) => number(given)?,
            None => self.next_number().await?,
        };
        let target_node = opts.target_node.clone().unwrap_or_else(|| id.node.clone());
        let mut params = vec![p("newid", newid), p("full", u8::from(opts.full))];
        if let Some(name) = &opts.name {
            // A container's name is its host name, here as elsewhere.
            params.push(p(if id.kind == MachineKind::Container { "hostname" } else { "name" }, name));
        }
        if let Some(storage) = &opts.storage {
            params.push(p("storage", storage));
        }
        if let Some(snapshot) = &opts.snapshot {
            params.push(p("snapname", snapshot));
        }
        if let Some(description) = &opts.description {
            params.push(p("description", description));
        }
        if target_node != id.node {
            params.push(p("target", &target_node));
        }
        let upid: String = self.client.post(&format!("{}/clone", self.base(id)), &params).await?;
        let copy = MachineId { uuid: opts.uuid.clone(), node: target_node.clone(), id: newid.into(), kind: id.kind };
        tracing::info!(source = %id, copy = %copy, full = opts.full, "cloning a machine");
        let task = task(&target_node, upid);

        // Proxmox copies the source's tags and its notes, the marks tying it
        // to its Panel identifier included: the copy would answer to its
        // source's uuid and to none of its own, and resolving that uuid would
        // find two machines. Rewritten as soon as the copy exists.
        self.wait_for(&task).await?;
        self.claim(&copy, &id.uuid).await?;
        Ok((copy, task))
    }

    async fn make_template(&self, id: &MachineId) -> Result<TaskRef> {
        // Proxmox answers this one with no task on some releases, and a UPID
        // on others.
        let upid: Option<String> = self.client.post(&format!("{}/template", self.base(id)), &Params::new()).await?;
        Ok(task(&id.node, upid.unwrap_or_default()))
    }

    async fn resize_disk(&self, id: &MachineId, slot: &str, size: u64) -> Result<TaskRef> {
        let current = self.config_of(id).await?;
        if let Some(existing) = qemu::disk_size(&current, slot)
            && size < existing
        {
            return Err(HypervisorError::Invalid(format!(
                "{slot} is already {} and a disk cannot be shrunk",
                crate::utils::human_bytes(existing)
            )));
        }
        let params = vec![p("disk", slot), p("size", propstring::format_size(size))];
        let upid: Option<String> = self.client.put(&format!("{}/resize", self.base(id)), &params).await?;
        Ok(task(&id.node, upid.unwrap_or_default()))
    }

    async fn move_disk(&self, id: &MachineId, slot: &str, storage: &str, delete_source: bool) -> Result<TaskRef> {
        let (path, disk_key) = match id.kind {
            MachineKind::Qemu => ("move_disk", "disk"),
            MachineKind::Container => ("move_volume", "volume"),
        };
        let mut params = vec![p(disk_key, slot), p("storage", storage)];
        if delete_source {
            params.push(p("delete", 1));
        }
        let upid: String = self.client.post(&format!("{}/{path}", self.base(id)), &params).await?;
        Ok(task(&id.node, upid))
    }

    async fn migrate(&self, id: &MachineId, opts: &MigrateOptions) -> Result<TaskRef> {
        let mut params = vec![p("target", &opts.target_node)];
        if opts.online {
            // The two hypervisor kinds spell a live move differently.
            params.push(match id.kind {
                MachineKind::Qemu => p("online", 1),
                MachineKind::Container => p("restart", 1),
            });
        }
        if opts.with_local_disks && id.kind == MachineKind::Qemu {
            params.push(p("with-local-disks", 1));
        }
        if let Some(storage) = &opts.target_storage {
            params.push(p("targetstorage", storage));
        }
        let upid: String = self.client.post(&format!("{}/migrate", self.base(id)), &params).await?;
        tracing::info!(machine = %id, target = %opts.target_node, online = opts.online, "migrating a machine");
        Ok(task(&id.node, upid))
    }

    async fn power(&self, id: &MachineId, action: PowerAction, timeout: Option<u64>) -> Result<Option<TaskRef>> {
        use PowerAction::*;
        // A container has no reset button: there is no firmware to restart.
        if action == Reset && id.kind == MachineKind::Container {
            return Err(HypervisorError::Unsupported("resetting a container"));
        }
        let verb = match action {
            Start => "start",
            Shutdown => "shutdown",
            Stop => "stop",
            Reboot => "reboot",
            Reset => "reset",
            Pause => "suspend",
            Resume => "resume",
            Suspend => "suspend",
        };
        let mut params = Params::new();
        // Only the two that wait for the guest accept a deadline.
        if matches!(action, Shutdown | Reboot)
            && let Some(t) = timeout
        {
            params.push(p("timeout", t));
        }
        // Proxmox suspends to memory by default and to disk when asked.
        if action == Suspend && id.kind == MachineKind::Qemu {
            params.push(p("todisk", 1));
        }
        let upid: Option<String> = match self.client.post(&format!("{}/status/{verb}", self.base(id)), &params).await {
            Ok(upid) => upid,
            Err(e) if already_there(&e, action) => {
                tracing::debug!(machine = %id, action = action.as_str(), "the machine is already where it was asked to be");
                return Ok(None);
            }
            Err(e) => return Err(e),
        };
        tracing::info!(machine = %id, action = action.as_str(), "power action");
        Ok(upid.filter(|u| !u.is_empty()).map(|u| task(&id.node, u)))
    }

    // --- metrics -----------------------------------------------------------

    /// Live usage of every machine the Panel owns, in one request.
    ///
    /// Runs every few seconds for the lifetime of the node, so it reads no
    /// configuration: the marker tag says which guests to report on, and
    /// [`Driver::known`] says which machine each of them is. Only a guest this
    /// agent has never read is looked up, and only once — in practice that is
    /// the first call after a restart and nothing else.
    async fn stats(&self) -> Result<Vec<MachineStats>> {
        let mine: Vec<(model::Resource, MachineId)> = self
            .resources()
            .await?
            .into_iter()
            .filter(|r| self.ours(r))
            .filter_map(|r| self.address_of(&r).map(|id| (r, id)))
            .collect();
        let unread: Vec<MachineId> =
            mine.iter().filter(|(_, id)| id.uuid.is_empty()).map(|(_, id)| id.clone()).collect();
        if !unread.is_empty() {
            self.learn(unread).await;
        }
        Ok(mine
            .into_iter()
            .filter_map(|(r, mut id)| {
                if id.uuid.is_empty() {
                    id.uuid = id.id.number().and_then(|n| self.recall(n))?;
                }
                Some(MachineStats {
                    uuid: id.uuid.clone(),
                    id: id.id,
                    node: id.node.clone(),
                    state: parse_state(r.status.as_deref()),
                    cpu: r.cpu.unwrap_or(0.0),
                    cpu_count: r.maxcpu.unwrap_or(0.0) as u32,
                    memory: r.mem.unwrap_or(0),
                    memory_total: r.maxmem.unwrap_or(0),
                    disk: r.disk.unwrap_or(0),
                    disk_total: r.maxdisk.unwrap_or(0),
                    network_in: r.netin.unwrap_or(0),
                    network_out: r.netout.unwrap_or(0),
                    disk_read: r.diskread.unwrap_or(0),
                    disk_write: r.diskwrite.unwrap_or(0),
                    uptime: r.uptime.unwrap_or(0),
                })
            })
            .collect())
    }

    // --- snapshots ---------------------------------------------------------

    async fn snapshots(&self, id: &MachineId) -> Result<Vec<Snapshot>> {
        let list: Vec<model::SnapshotEntry> = self.client.get(&format!("{}/snapshot", self.base(id))).await?;
        Ok(list
            .into_iter()
            .map(|s| Snapshot {
                // `current` is the synthetic entry standing for the live
                // machine; it is listed so the tree has a root, but it can
                // neither be deleted nor rolled back to.
                is_current: s.name == "current",
                description: model::text(s.description),
                created: s.snaptime.unwrap_or(0) as i64,
                with_memory: s.vmstate.unwrap_or(false),
                parent: s.parent,
                name: s.name,
            })
            .collect())
    }

    async fn snapshot_create(&self, id: &MachineId, name: &str, opts: &SnapshotOptions) -> Result<TaskRef> {
        let mut params = vec![p("snapname", name)];
        if let Some(d) = &opts.description {
            params.push(p("description", d));
        }
        // Only a virtual machine can have its memory captured.
        if opts.with_memory && id.kind == MachineKind::Qemu {
            params.push(p("vmstate", 1));
        }
        let upid: String = self.client.post(&format!("{}/snapshot", self.base(id)), &params).await?;
        Ok(task(&id.node, upid))
    }

    async fn snapshot_delete(&self, id: &MachineId, name: &str) -> Result<TaskRef> {
        let upid: String =
            self.client.delete(&format!("{}/snapshot/{}", self.base(id), segment(name)), &Params::new()).await?;
        Ok(task(&id.node, upid))
    }

    async fn snapshot_rollback(&self, id: &MachineId, name: &str) -> Result<TaskRef> {
        let upid: String =
            self.client.post(&format!("{}/snapshot/{}/rollback", self.base(id), segment(name)), &Params::new()).await?;
        tracing::info!(machine = %id, snapshot = name, "rolling back");
        Ok(task(&id.node, upid))
    }

    // --- backups -----------------------------------------------------------

    async fn backups(&self, machine: Option<&NativeId>) -> Result<Vec<Backup>> {
        let mut out = Vec::new();
        for node in self.nodes().await? {
            for storage in self.storages_accepting(&node, "backup").await? {
                let volumes = match self.volumes(&node, &storage.name, Some("backup")).await {
                    Ok(v) => v,
                    // One unreachable storage must not hide the archives on
                    // every other one.
                    Err(e) => {
                        tracing::warn!(storage = %storage.name, error = %e, "unable to list backups");
                        continue;
                    }
                };
                for v in volumes {
                    let Some(vmid) = v.machine_id else { continue };
                    if machine.is_some_and(|m| *m != vmid) {
                        continue;
                    }
                    out.push(Backup {
                        machine_id: vmid,
                        kind: if v.id.contains("lxc") || v.id.contains("-ct-") {
                            MachineKind::Container
                        } else {
                            MachineKind::Qemu
                        },
                        created: v.created.unwrap_or(0),
                        size: v.size,
                        format: v.format.clone(),
                        notes: v.notes.clone(),
                        protected: v.protected,
                        verified: v.verified,
                        encrypted: v.encrypted,
                        storage: storage.name.clone(),
                        id: v.id,
                    });
                }
            }
            if !self.cluster_wide {
                break;
            }
        }
        out.sort_by_key(|b| std::cmp::Reverse(b.created));
        Ok(out)
    }

    async fn backup_create(&self, id: &MachineId, opts: &BackupOptions) -> Result<TaskRef> {
        let cfg = config::get();
        let storage = opts.storage.clone().unwrap_or_else(|| cfg.backups.storage.clone());
        let mut params = vec![
            p("vmid", &id.id),
            p("storage", &storage),
            p("mode", opts.mode.clone().unwrap_or_else(|| cfg.backups.mode.clone())),
            // The agent manages retention itself; vzdump must not delete
            // archives behind its back.
            p("remove", 0),
        ];
        // A backup server stores its own format and refuses a compression
        // option entirely.
        let to_backup_server = self
            .storages(&id.node)
            .await
            .ok()
            .and_then(|list| list.into_iter().find(|s| s.name == storage))
            .is_some_and(|s| s.is_backup_server());
        if !to_backup_server {
            params.push(p("compress", opts.compression.clone().unwrap_or_else(|| cfg.backups.compression.clone())));
        }
        if let Some(notes) = &opts.notes {
            params.push(p("notes-template", notes));
        }
        if opts.protected {
            params.push(p("protected", 1));
        }
        let limit = opts.bandwidth_limit.unwrap_or(cfg.backups.bandwidth_limit);
        if limit > 0 {
            params.push(p("bwlimit", limit));
        }
        let upid: String = self.client.post(&format!("/nodes/{}/vzdump", segment(&id.node)), &params).await?;
        tracing::info!(machine = %id, storage = %storage, "backing up");
        Ok(task(&id.node, upid))
    }

    async fn backup_delete(&self, backup: &Backup) -> Result<()> {
        if backup.protected {
            return Err(HypervisorError::Conflict(format!("the backup {} is protected", backup.id)));
        }
        let path = format!(
            "/nodes/{}/storage/{}/content/{}",
            segment(&self.node),
            segment(&backup.storage),
            segment(&backup.id)
        );
        self.client.delete::<serde_json::Value>(&path, &Params::new()).await?;
        Ok(())
    }

    async fn backup_restore(&self, id: &MachineId, opts: &RestoreOptions) -> Result<TaskRef> {
        if !opts.overwrite {
            return Err(HypervisorError::Conflict(
                "restoring onto an existing machine replaces its disks; pass overwrite to confirm".into(),
            ));
        }
        let machine = self.get(id).await?;
        if machine.state.is_running() {
            return Err(HypervisorError::Conflict(format!("the machine {} must be stopped to restore it", id.uuid)));
        }
        let mut params = restore_params(id.kind, &opts.backup);
        params.push(p("vmid", &id.id));
        // An archive holds the tags and the notes of the machine it was taken
        // from, which may well be another machine entirely. Both are written
        // over as the archive is unpacked, so this machine never answers,
        // even for a moment, to a name that is not its own.
        params.push(p("tags", self.tags_param(&machine.tags)));
        params.push(self.identity_param(&id.uuid, machine.spec.description.as_deref()));
        match &opts.storage {
            Some(storage) => params.push(p("storage", storage)),
            None if id.kind == MachineKind::Container => {
                let fallback = config::get().machines.storage.clone();
                params.push(p("storage", container_storage(&machine.spec, &fallback)));
            }
            None => {}
        }
        // Keeping the current interfaces matters when the archive came from
        // another node, whose bridges and addresses are not this node's.
        if opts.keep_networks {
            for nic in &machine.spec.networks {
                params.push((
                    nic.slot(),
                    match id.kind {
                        MachineKind::Qemu => qemu_nic_param(nic),
                        MachineKind::Container => lxc_nic_param(nic),
                    },
                ));
            }
        }
        let upid: String =
            self.client.post(&format!("/nodes/{}/{}", segment(&id.node), kind_path(id.kind)), &params).await?;
        tracing::info!(machine = %id, archive = %opts.backup, "restoring");
        let t = task(&id.node, upid);
        if opts.start {
            self.wait_for(&t).await?;
            self.start(id).await?;
        }
        Ok(t)
    }

    async fn backup_protect(&self, backup: &Backup, protected: bool) -> Result<()> {
        let path = format!(
            "/nodes/{}/storage/{}/content/{}",
            segment(&self.node),
            segment(&backup.storage),
            segment(&backup.id)
        );
        self.client.put::<serde_json::Value>(&path, &vec![p("protected", u8::from(protected))]).await?;
        Ok(())
    }

    // --- console -----------------------------------------------------------

    async fn console(&self, id: &MachineId, kind: ConsoleKind) -> Result<ConsoleEndpoint> {
        let endpoint = config::get().hypervisor.proxmox.endpoint.clone();
        match kind {
            ConsoleKind::Spice => {
                if id.kind == MachineKind::Container {
                    return Err(HypervisorError::Unsupported("SPICE on a container"));
                }
                let proxy: model::SpiceProxy =
                    self.client.post(&format!("{}/spiceproxy", self.base(id)), &Params::new()).await?;
                Ok(ConsoleEndpoint {
                    kind,
                    node: id.node.clone(),
                    url: proxy.host.clone().unwrap_or_else(|| endpoint.clone()),
                    ticket: String::new(),
                    user: String::new(),
                    port: proxy.tls_port.unwrap_or(0) as u16,
                    password: proxy.password,
                })
            }
            // VNC and a serial terminal differ only in which endpoint opens
            // the session; both are then read over the same websocket.
            ConsoleKind::Vnc | ConsoleKind::Serial => {
                let (path, params) = match kind {
                    ConsoleKind::Serial => (format!("{}/termproxy", self.base(id)), Params::new()),
                    _ => (format!("{}/vncproxy", self.base(id)), vec![p("websocket", 1)]),
                };
                let proxy: model::VncProxy = self.client.post(&path, &params).await?;
                let url = format!(
                    "{}/api2/json/nodes/{}/{}/{}/vncwebsocket?port={}&vncticket={}",
                    endpoint,
                    segment(&id.node),
                    kind_path(id.kind),
                    id.id,
                    proxy.port,
                    segment(&proxy.ticket)
                );
                Ok(ConsoleEndpoint {
                    kind,
                    node: id.node.clone(),
                    url,
                    user: proxy.user.unwrap_or_default(),
                    ticket: proxy.ticket,
                    port: proxy.port as u16,
                    password: None,
                })
            }
        }
    }

    async fn console_connect(&self, endpoint: &ConsoleEndpoint) -> Result<ConsoleStream> {
        // SPICE is not a websocket at all: the client is given a connection
        // file and talks to the proxy directly, so there is nothing here to
        // pump bytes through.
        if endpoint.kind == ConsoleKind::Spice {
            return Err(HypervisorError::Unsupported("proxying a SPICE console"));
        }
        let mut stream = self.client.websocket(&endpoint.url).await?;
        if endpoint.kind == ConsoleKind::Serial {
            terminal_login(&mut stream, endpoint).await?;
        }
        Ok(stream)
    }

    // --- tasks -------------------------------------------------------------

    async fn task_status(&self, t: &TaskRef) -> Result<TaskStatus> {
        // Proxmox answers some calls with no task at all, because the work is
        // over by then: turning a container into a template is one. There is
        // nothing to poll and nothing went wrong.
        if t.id.is_empty() {
            return Ok(TaskStatus::finished(t.clone()));
        }
        let s: model::TaskStatus =
            self.client.get(&format!("/nodes/{}/tasks/{}/status", segment(&t.node), segment(&t.id))).await?;
        Ok(TaskStatus {
            task: t.clone(),
            kind: s.kind.unwrap_or_default(),
            running: s.status.as_deref() == Some("running"),
            exit_status: s.exitstatus,
            started: s.starttime.unwrap_or(0) as i64,
            ended: s.endtime.map(|e| e as i64),
        })
    }

    async fn task_log(&self, t: &TaskRef, start: u64, limit: u64) -> Result<Vec<String>> {
        let lines: Vec<model::TaskLogLine> = self
            .client
            .get(&format!("/nodes/{}/tasks/{}/log?start={start}&limit={limit}", segment(&t.node), segment(&t.id)))
            .await?;
        Ok(lines.into_iter().filter_map(|l| l.t).collect())
    }

    async fn task_stop(&self, t: &TaskRef) -> Result<()> {
        self.client
            .delete::<serde_json::Value>(
                &format!("/nodes/{}/tasks/{}", segment(&t.node), segment(&t.id)),
                &Params::new(),
            )
            .await?;
        Ok(())
    }

    // --- guest agent -------------------------------------------------------

    async fn guest_interfaces(&self, id: &MachineId) -> Result<Vec<GuestInterface>> {
        // A container has no guest agent, but it does not need one: its
        // interfaces are veth pairs the host holds the other end of, and
        // Proxmox reads the addresses off them itself.
        if id.kind == MachineKind::Container {
            // A container that is not running has no veth pair for the host
            // to read, and Proxmox says so with a null rather than an error:
            // that is an empty list, not an answer that failed to parse.
            let found: Option<Vec<model::ContainerInterface>> =
                self.client.get(&format!("{}/interfaces", self.base(id))).await?;
            return Ok(found.unwrap_or_default().into_iter().map(container_interface).collect());
        }
        let path = format!("{}/agent/network-get-interfaces", self.base(id));
        let answer: model::GuestInterfaces = self.client.get(&path).await.map_err(cannot_be_asked)?;
        Ok(answer
            .result
            .into_iter()
            .map(|i| GuestInterface {
                name: i.name.unwrap_or_default(),
                mac: i.hardware_address.and_then(|m| m.parse().ok()),
                addresses: i.ip_addresses.into_iter().filter_map(|a| a.address?.parse().ok()).collect(),
            })
            .collect())
    }
}

impl Driver {
    /// Waits for a task, used internally where a step depends on the previous
    /// one having finished (starting a machine right after creating it).
    async fn wait_for(&self, t: &TaskRef) -> Result<()> {
        let cfg = config::get();
        let interval = Duration::from_millis(cfg.hypervisor.task_poll_interval);
        let budget = Duration::from_secs(cfg.hypervisor.task_timeout);
        let started = std::time::Instant::now();
        loop {
            let status = self.task_status(t).await?;
            if !status.running {
                return match status.failure() {
                    Some(reason) => Err(HypervisorError::task(&t.id, reason)),
                    None => Ok(()),
                };
            }
            if started.elapsed() >= budget {
                return Err(HypervisorError::TaskTimeout { id: t.id.clone(), waited: started.elapsed() });
            }
            tokio::time::sleep(interval).await;
        }
    }
}

/// Re-renders one interface for a restore that keeps the current networking.
fn qemu_nic_param(nic: &NicSpec) -> String {
    let spec = MachineSpec { networks: vec![nic.clone()], ..Default::default() };
    qemu::spec_params(&spec, 0, None).into_iter().find(|(k, _)| k == &nic.slot()).map(|(_, v)| v).unwrap_or_default()
}

fn lxc_nic_param(nic: &NicSpec) -> String {
    let spec = MachineSpec { networks: vec![nic.clone()], ..Default::default() };
    lxc::spec_params(&spec, false).into_iter().find(|(k, _)| k == &nic.slot()).map(|(_, v)| v).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn driver() -> Driver {
        let mut cfg = config::Config::default();
        cfg.hypervisor.proxmox.token_id = "root@pam!photon".into();
        cfg.hypervisor.proxmox.token_secret = "secret".into();
        cfg.hypervisor.proxmox.node = "pve1".into();
        Driver::new(&cfg).expect("a driver with a token builds")
    }

    #[test]
    fn paths_name_the_right_endpoint_for_each_kind() {
        let d = driver();
        let vm = MachineId { uuid: "u".into(), node: "pve1".into(), id: 101.into(), kind: MachineKind::Qemu };
        let ct = MachineId { uuid: "u".into(), node: "pve1".into(), id: 200.into(), kind: MachineKind::Container };
        assert_eq!(d.base(&vm), "/nodes/pve1/qemu/101");
        assert_eq!(d.base(&ct), "/nodes/pve1/lxc/200");
    }

    const UUID: &str = "7f1d2e1e-0000-4000-8000-000000000001";

    #[test]
    fn a_machine_is_marked_with_one_short_tag_and_named_in_its_notes() {
        let d = driver();
        // What the tree beside a guest's name shows is the word, and nothing
        // else: the point of keeping the identifier out of it.
        assert_eq!(d.tags_param(&["web".into(), "prod".into()]), "web;prod;photon");
        assert_eq!(d.tags_param(&[]), "photon");
        assert_eq!(d.tags_param(&["photon".into()]), "photon", "and never written twice");

        let (key, value) = d.identity_param(UUID, Some("the public web server"));
        assert_eq!(key, "description");
        assert_eq!(value, format!("[photon] uuid={UUID}\nthe public web server"));
    }

    /// A configuration, as the hypervisor answers with one.
    fn config(value: serde_json::Value) -> RawConfig {
        serde_json::from_value(value).expect("a machine configuration")
    }

    #[test]
    fn an_identifier_is_read_from_the_notes_and_from_an_older_agents_tag() {
        let d = driver();
        let written = config(serde_json::json!({"tags": "photon;web", "description": format!("[photon] uuid={UUID}")}));
        assert_eq!(d.identity_of(&written).as_deref(), Some(UUID));

        // What an agent that predates the notes wrote is still an answer.
        let legacy = config(serde_json::json!({"tags": format!("web;photon-{UUID}")}));
        assert_eq!(d.identity_of(&legacy).as_deref(), Some(UUID));
        assert!(d.marked(&format!("web;photon-{UUID}")), "and still says the machine is the panel's");

        // A guest nobody claimed names nobody, however it is tagged.
        assert_eq!(d.identity_of(&config(serde_json::json!({"tags": "mail;production"}))), None);
        assert!(!d.marked("mail;production"));
    }

    #[test]
    fn a_tag_an_administrator_wrote_is_not_taken_for_an_identifier() {
        let d = driver();
        // Proxmox sorts tags, so one an administrator wrote can come first
        // and still carry the prefix.
        assert_eq!(d.uuid_from_tags(&format!("photon-staging;photon-{UUID};web")).as_deref(), Some(UUID));

        // And on its own it is not an identifier at all. Reading it as one
        // would hand the Panel a machine called `staging` that it never
        // created, and hide that machine from the import it belongs in.
        assert_eq!(d.uuid_from_tags("photon-staging;web"), None);
        assert!(!d.marked("photon-staging;web"), "nor does it make the guest the panel's");
    }

    /// A `/cluster/resources` entry, as the hypervisor writes it.
    fn resource(value: serde_json::Value) -> model::Resource {
        serde_json::from_value(value).expect("a cluster resource entry")
    }

    #[test]
    fn a_guest_that_carries_no_marker_is_not_one_of_the_panels() {
        let d = driver();
        let ours = resource(serde_json::json!({"type": "qemu", "node": "pve1", "vmid": 110, "tags": "photon;web"}));
        let legacy = resource(
            serde_json::json!({"type": "qemu", "node": "pve1", "vmid": 111, "tags": format!("photon-{UUID}")}),
        );
        let theirs =
            resource(serde_json::json!({"type": "lxc", "node": "pve1", "vmid": 100, "tags": "mail;production"}));

        assert!(d.ours(&ours) && d.ours(&legacy));
        assert!(!d.ours(&theirs), "a guest the node's owner built is not the panel's to list");

        // A cluster entry carries no notes, so a marked guest is placed before
        // it is named: the identifier arrives with its configuration.
        assert_eq!(d.address_of(&ours).expect("a place").uuid, "");
        // Unless an older agent wrote it where one call can reach it.
        assert_eq!(d.address_of(&legacy).expect("a place").uuid, UUID);

        // An unclaimed guest can still be addressed, which is what makes it
        // importable: the Panel is shown where it is, with no identifier.
        let address = d.address_of(&theirs).expect("an unclaimed guest still has a place");
        assert_eq!(address.id, 100.into());
        assert_eq!(address.kind, MachineKind::Container);
        assert_eq!(address.uuid, "");
    }

    #[test]
    fn what_has_been_read_once_does_not_have_to_be_read_again() {
        let d = driver();
        let ours = resource(serde_json::json!({"type": "qemu", "node": "pve1", "vmid": 110, "tags": "photon;web"}));
        let theirs = resource(serde_json::json!({"type": "qemu", "node": "pve1", "vmid": 120, "tags": "mail"}));
        let id = d.address_of(&ours).expect("a place");

        d.remember(&id, UUID);
        assert_eq!(d.address_of(&ours).expect("a place").uuid, UUID, "metrics name it without reading anything");

        // The same number on a guest that is not the panel's is never
        // answered for out of the cache: releasing one and claiming another
        // must not quietly hand the second the first one's name.
        d.remember(&MachineId { id: 120.into(), ..id.clone() }, UUID);
        assert_eq!(d.address_of(&theirs).expect("a place").uuid, "");

        // And a number Proxmox is free to hand to another machine is dropped
        // with the machine that held it.
        d.forget(&id);
        assert_eq!(d.address_of(&ours).expect("a place").uuid, "");
    }

    #[test]
    fn importing_a_guest_adds_one_tag_and_one_line_and_releasing_takes_back_both() {
        let d = driver();
        // What an administrator wrote on their own machine survives both ways,
        // including a tag of theirs that happens to carry the same prefix.
        let tags = "mail;photon-production";
        let note = "billed to account 4412";

        let adopted = d.tags_param(&d.without_identifiers(tags, UUID));
        assert_eq!(adopted, "mail;photon-production;photon");
        assert!(d.marked(&adopted), "the machine answers to the panel");
        let described = d.identity_param(UUID, Some(note)).1;

        let kept = config(serde_json::json!({"tags": adopted, "description": described}));
        assert_eq!(d.identity_of(&kept).as_deref(), Some(UUID));

        let released = d.without_identifiers(&adopted, UUID).join(";");
        let unwritten = d.notes.read(&described).description.unwrap_or_default();
        assert_eq!(released, tags, "releasing leaves the tags as they were");
        assert_eq!(unwritten, note, "and the note as it was");
        assert_eq!(
            d.identity_of(&config(serde_json::json!({"tags": released, "description": unwritten}))),
            None,
            "so the guest answers to nobody and can be linked again"
        );
    }

    #[test]
    fn a_copy_loses_the_identifiers_it_inherited_and_keeps_the_rest() {
        let d = driver();
        let stray = "7f1d2e1e-0000-4000-8000-000000000009";
        let tags = format!("photon-staging;photon;photon-{UUID};photon-{stray};web");
        // The marker goes, the source's own tag goes, and so does anything
        // else shaped like an identifier; what an administrator wrote stays.
        let kept = d.without_identifiers(&tags, UUID);
        assert_eq!(kept, vec!["photon-staging".to_string(), "web".to_string()]);
        // And the copy ends up marked once, answering to its own name alone.
        assert_eq!(d.tags_param(&kept), "photon-staging;web;photon");
    }

    #[test]
    fn neither_of_the_agents_marks_is_shown_back_to_the_panel() {
        let d = driver();
        let r = resource(serde_json::json!({"type": "qemu", "node": "pve1", "vmid": 110, "status": "running"}));
        let cfg = config(serde_json::json!({
            "name": "web-01",
            "tags": format!("photon;web;photon-{UUID}"),
            "description": format!("[photon] uuid={UUID}\nbilled to account 4412"),
        }));

        let machine = d.machine_from(&r, d.address_of(&r).expect("a place"), &cfg);
        // The identifier is read off the configuration, since the cluster
        // entry could not carry it.
        assert_eq!(machine.id.uuid, UUID);
        // And what comes back is what a person put there, with the agent's
        // bookkeeping taken out of both fields — so writing the spec back
        // cannot duplicate it, and cannot drop their note.
        assert_eq!(machine.tags, ["web"]);
        assert_eq!(machine.spec.tags, ["web"]);
        assert_eq!(machine.spec.description.as_deref(), Some("billed to account 4412"));
    }

    #[test]
    fn asking_for_what_has_already_happened_is_not_a_failure() {
        let stopped = HypervisorError::Api { status: 500, message: "CT 106 not running".into() };
        assert!(already_there(&stopped, PowerAction::Stop));
        assert!(already_there(&stopped, PowerAction::Shutdown));
        // Rebooting a machine that is not running is a mistake worth hearing.
        assert!(!already_there(&stopped, PowerAction::Reboot));

        let running = HypervisorError::Api { status: 500, message: "VM 104 already running".into() };
        assert!(already_there(&running, PowerAction::Start));
        assert!(!already_there(&running, PowerAction::Stop));

        // Anything else is still an error.
        let broken = HypervisorError::Api { status: 500, message: "storage 'local-lvm' is not online".into() };
        assert!(!already_there(&broken, PowerAction::Start) && !already_there(&broken, PowerAction::Stop));
    }

    #[test]
    fn a_restored_container_goes_back_where_its_root_filesystem_was() {
        let spec = MachineSpec {
            disks: vec![
                DiskSpec { bus: DiskBus::RootFs, storage: "photon-tmp".into(), ..Default::default() },
                DiskSpec { bus: DiskBus::Mount, index: 0, storage: "local-lvm".into(), ..Default::default() },
            ],
            ..Default::default()
        };
        assert_eq!(container_storage(&spec, "local-lvm"), "photon-tmp");
        // With nothing to read, the configured storage decides — never the
        // one Proxmox would have picked.
        assert_eq!(container_storage(&MachineSpec::default(), "local-lvm"), "local-lvm");
    }

    #[test]
    fn a_container_is_restored_through_the_key_it_was_unpacked_from() {
        let archive = "local:backup/vzdump-lxc-106-2026_12_26-19_48_00.tar.zst";
        let vm = restore_params(MachineKind::Qemu, archive);
        assert!(vm.iter().any(|(k, v)| k == "archive" && v == archive));
        assert!(!vm.iter().any(|(k, _)| k == "restore"));

        let ct = restore_params(MachineKind::Container, archive);
        assert!(ct.iter().any(|(k, v)| k == "ostemplate" && v == archive));
        assert!(ct.iter().any(|(k, v)| k == "restore" && v == "1"));
        assert!(!ct.iter().any(|(k, _)| k == "archive"), "lxc refuses a parameter it has no schema for");
    }

    #[test]
    fn an_update_that_leaves_out_an_address_keeps_the_one_the_guest_knows() {
        let mut current = RawConfig::new();
        current.insert("net0".into(), serde_json::json!("model=virtio,macaddr=BC:24:11:EA:C8:38,bridge=vmbr0"));
        current.insert("net1".into(), serde_json::json!("model=e1000,macaddr=BC:24:11:4F:E7:34,bridge=vmbr0"));
        let spec = MachineSpec {
            networks: vec![
                NicSpec { index: 0, bridge: "vmbr0".into(), mtu: Some(1400), ..Default::default() },
                NicSpec {
                    index: 1,
                    bridge: "vmbr0".into(),
                    mac: "BC:24:11:00:00:09".parse().ok(),
                    ..Default::default()
                },
                NicSpec { index: 2, bridge: "vmbr0".into(), ..Default::default() },
            ],
            ..Default::default()
        };

        let kept = keep_hardware_addresses(&spec, &current, MachineKind::Qemu);
        assert_eq!(kept.networks[0].mac.map(|m| m.to_string()).as_deref(), Some("BC:24:11:EA:C8:38"));
        // One the Panel chose itself is left alone,
        assert_eq!(kept.networks[1].mac.map(|m| m.to_string()).as_deref(), Some("BC:24:11:00:00:09"));
        // and an interface that is new still gets its address from Proxmox.
        assert!(kept.networks[2].mac.is_none());
    }

    #[test]
    fn a_containers_addresses_are_read_without_their_prefix_length() {
        let read = container_interface(model::ContainerInterface {
            name: Some("eth0".into()),
            hwaddr: Some("BC:24:11:39:E0:C3".into()),
            inet: Some("192.168.23.50/24".into()),
            inet6: Some("fe80::be24:11ff:fe39:e0c3/64".into()),
        });
        assert_eq!(read.name, "eth0");
        assert!(read.mac.is_some());
        assert_eq!(
            read.addresses.iter().map(ToString::to_string).collect::<Vec<_>>(),
            ["192.168.23.50", "fe80::be24:11ff:fe39:e0c3"]
        );

        // An interface that has not come up yet is still worth listing.
        let bare = container_interface(model::ContainerInterface {
            name: Some("eth1".into()),
            hwaddr: None,
            inet: None,
            inet6: None,
        });
        assert_eq!(bare.name, "eth1");
        assert!(bare.addresses.is_empty());
    }

    #[test]
    fn a_description_loses_the_newline_proxmox_keeps_at_the_end() {
        assert_eq!(model::text(Some("a note\n".into())).as_deref(), Some("a note"));
        assert_eq!(model::text(Some("two\nlines\n".into())).as_deref(), Some("two\nlines"));
        assert_eq!(model::text(Some("\n".into())), None);
        assert_eq!(model::text(None), None);
    }

    #[test]
    fn states_that_are_not_modelled_are_not_guessed_at() {
        assert_eq!(parse_state(Some("running")), MachineState::Running);
        assert_eq!(parse_state(Some("stopped")), MachineState::Stopped);
        assert_eq!(parse_state(Some("something-new")), MachineState::Unknown);
        assert_eq!(parse_state(None), MachineState::Unknown);
    }

    #[test]
    fn kind_paths_match_the_api() {
        assert_eq!(kind_path(MachineKind::Qemu), "qemu");
        assert_eq!(kind_path(MachineKind::Container), "lxc");
    }

    #[test]
    fn a_machine_that_cannot_answer_is_not_a_failing_node() {
        let absent = HypervisorError::Api { status: 500, message: "QEMU guest agent is not running".into() };
        assert_eq!(cannot_be_asked(absent).status(), 409);

        let stopped = HypervisorError::Api { status: 500, message: "VM 900 is not running".into() };
        assert_eq!(cannot_be_asked(stopped).status(), 409);

        // Anything else the node has to say about the call is left as it was.
        let broken = HypervisorError::Api { status: 500, message: "unable to open /dev/vfio".into() };
        assert_eq!(cannot_be_asked(broken).status(), 502);
    }

    #[test]
    fn every_console_protocol_is_advertised() {
        let caps = driver().capabilities();
        assert!(caps.consoles.contains(&ConsoleKind::Vnc));
        assert!(caps.consoles.contains(&ConsoleKind::Spice));
        assert!(caps.consoles.contains(&ConsoleKind::Serial));
        assert!(caps.kinds.contains(&MachineKind::Container));
        assert!(caps.cloud_init && caps.live_snapshots && caps.backup_server);
    }
}
