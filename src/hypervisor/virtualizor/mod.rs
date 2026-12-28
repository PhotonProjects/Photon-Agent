//! The Virtualizor driver.
//!
//! Virtualizor is a commercial VPS panel that drives KVM, Xen, LXC, OpenVZ and
//! Proxmox from one master node, over an HTTP API on port 4085. Unlike the
//! other three drivers, the thing being driven is itself a control panel: it
//! has users, plans, IP pools and a billing shape, and this agent uses none of
//! that. It asks Virtualizor for the virtual servers and leaves the rest of
//! the panel to whoever runs it.
//!
//! # How a Panel machine is matched to a Virtualizor one
//!
//! Virtualizor numbers its virtual servers, and a `vpsid` is unique for as
//! long as the server exists. The Panel identifies a machine by a UUID, and
//! Virtualizor has nowhere to put one: no tags, no labels, no key/value store.
//!
//! What it does have is the administrator's **notes** field, which the panel
//! only ever stores and shows, and never interprets. That is where the Panel's
//! identity goes, on one line the agent owns — see [`spec`]. A server carrying
//! no such line belongs to whoever built it, and nothing the Panel asks for
//! can reach it until it is adopted.
//!
//! The cost of this is one read. `act=vs` lists every server, and whether that
//! listing carries the notes depends on the release; when it does not, the
//! identity of each server is read from `act=managevps`, a few at a time.
//! [`model::Record::has`] tells the two cases apart exactly, so neither is
//! guessed at.
//!
//! # What Virtualizor does not do
//!
//! Told to the Panel through [`Capabilities`] rather than discovered by
//! failing:
//!
//! - **No snapshots.** Virtualizor backs a server up; it has no point in time
//!   to return one to.
//! - **No templates.** `act=clone` copies any virtual server, so there is
//!   nothing to turn into a model first. Its own "templates" are operating
//!   system images, which this driver reports as volumes.
//! - **No migration.** Virtualizor's own migration asks for the source node's
//!   root password on every call. An agent that held node root passwords would
//!   be a worse thing to compromise than the panel it talks to, so this driver
//!   does not hold them, and says so instead of asking for them.
//! - **No cloud-init.** A guest is seeded with an operating system template
//!   and a root password. That password is the one part of a cloud-init
//!   document this driver can honour, and it honours it on both creation and
//!   reconfiguration.
//! - **One console.** VNC, on the port the hypervisor itself listens on. There
//!   is no SPICE and no serial line in the API.

mod client;
mod model;
mod spec;

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use futures_util::StreamExt as _;
use serde_json::Value;

use self::client::{Client, Params, p};
use self::model::Record;
use self::spec::{Identity, Notes};
use super::error::{HypervisorError, Result};
use super::host;
use super::notes;
use super::types::*;
use super::{
    BackupOptions, Capabilities, CloneOptions, CreateRequest, CreateSource, DeleteOptions, GuestInterface, Hypervisor,
    MigrateOptions, RestoreOptions, SnapshotOptions,
};
use crate::config;

/// How many virtual servers one page of a listing asks for.
///
/// Virtualizor pages its listings and will not hand over everything at once,
/// so a node with more servers than this is read in several calls.
const PAGE: u32 = 200;

/// How many pages are read before the driver stops asking.
///
/// A ceiling rather than a limit anyone should reach: forty thousand virtual
/// servers on one master is not a node, it is a misconfiguration, and looping
/// forever on an endpoint that keeps answering is worse than stopping.
const PAGES: u32 = 200;

/// How many identities are read at once when the listing will not carry them.
const IDENTITY_READS: usize = 8;

/// How long the list of servers is reused before it is read again.
const SERVERS_FOR: Duration = Duration::from_secs(60);

/// How long a guest is given to shut itself down when nobody said.
///
/// Short on purpose, and much shorter than a task's budget: a guest that has
/// not stopped in five minutes is one that is not going to, and the Panel is
/// better told that than left holding a request for a day.
const SHUTDOWN_GRACE: u64 = 300;

/// One of the nodes a Virtualizor master drives.
#[derive(Clone)]
struct Server {
    /// Virtualizor's own number for it, `0` being the master.
    serid: u32,
    name: String,
    /// What the Servers page says about it, which is all this agent can learn
    /// about a node it is not installed on.
    record: Record,
}

/// One virtual server, as this driver needs to see it.
struct Entry {
    id: NativeId,
    /// Virtualizor's own number for the server it runs on, `0` being the
    /// master.
    serid: u32,
    vps: Record,
    notes: Notes,
}

pub struct Driver {
    client: Client,
    /// Name the server this agent is attached to is known by.
    node: String,
    /// Virtualizor's own number for it.
    server: u32,
    /// Whether virtual servers on the master's other nodes are managed too.
    cluster_wide: bool,
    /// Virtualizor user a new virtual server is created under, and the plan
    /// it is created from. Both are the panel's own bookkeeping, which this
    /// agent does not manage and only has to name.
    user: u32,
    plan: u32,
    /// Storage a new disk lands on, by Virtualizor's `st_uuid`. Empty leaves
    /// the choice to the panel's primary storage.
    storage: String,
    /// Reads and writes the agent's line in a virtual server's notes.
    notes: notes::Notebook,
    /// The names of the master's nodes, and when they were read.
    servers: tokio::sync::Mutex<Option<(Instant, Vec<Server>)>>,
    /// Last reading of the host's own processors, for the node status
    /// Virtualizor does not report.
    host_usage: Mutex<Option<host::Sample>>,
}

impl Driver {
    pub fn new(cfg: &config::Config) -> anyhow::Result<Self> {
        let v = &cfg.hypervisor.virtualizor;
        Ok(Self {
            client: Client::new(v)?,
            node: if v.node.is_empty() { host::name() } else { v.node.clone() },
            server: v.server_id,
            cluster_wide: v.cluster_wide,
            user: v.user_id,
            plan: v.plan_id,
            storage: v.storage.clone(),
            notes: notes::Notebook::new(&cfg.machines.tag_prefix),
            servers: tokio::sync::Mutex::new(None),
            host_usage: Mutex::new(None),
        })
    }

    /// Whether this agent is responsible for a virtual server.
    fn ours(&self, serid: u32) -> bool {
        self.cluster_wide || serid == self.server
    }

    /// The master's nodes, read at most once a minute.
    ///
    /// Every listing needs them, to say which node a machine is on. Reading
    /// them on every call would double the cost of the inventory for an answer
    /// that changes when somebody adds a server to the cluster.
    async fn servers(&self) -> Vec<Server> {
        let mut cached = self.servers.lock().await;
        if let Some((read, servers)) = cached.as_ref()
            && read.elapsed() < SERVERS_FOR
        {
            return servers.clone();
        }
        let answer = match self.client.get("servers", &Params::new()).await {
            Ok(answer) => answer,
            Err(e) => {
                tracing::debug!(error = %e, "unable to read the master's nodes");
                // The node this agent is attached to is one that certainly
                // exists, and is the only one most installations have.
                return vec![Server { serid: self.server, name: self.node.clone(), record: Record::default() }];
            }
        };
        let servers: Vec<Server> = keyed(&answer, &["servers", "server"], "ip")
            .into_iter()
            .map(|(key, record)| {
                let serid = match record.named("serid") {
                    Some(id) => id.parse().unwrap_or(0),
                    None => key.parse().unwrap_or(0),
                };
                let name = record
                    .named("server_name")
                    .or_else(|| record.named("servername"))
                    .or_else(|| record.named("name"))
                    .or_else(|| record.named("hostname"))
                    .unwrap_or_else(|| format!("server-{serid}"));
                Server { serid, name, record }
            })
            .collect();
        let servers = match servers.is_empty() {
            true => vec![Server { serid: self.server, name: self.node.clone(), record: Record::default() }],
            false => servers,
        };
        *cached = Some((Instant::now(), servers.clone()));
        servers
    }

    /// The name of the node a virtual server runs on.
    async fn node_of(&self, serid: u32) -> String {
        if serid == self.server {
            return self.node.clone();
        }
        self.servers()
            .await
            .into_iter()
            .find(|server| server.serid == serid)
            .map(|server| server.name)
            .unwrap_or_else(|| format!("server-{serid}"))
    }

    /// Every virtual server the master knows, one page at a time.
    ///
    /// Each record is kept once. A release that takes no notice of `page`
    /// answers every call with the same whole listing, which would otherwise
    /// be read `PAGES` times and counted that many times over; keeping the
    /// identifiers already seen turns that into one wasted call.
    async fn listed(&self) -> Result<Vec<(NativeId, Record)>> {
        let mut out: Vec<(NativeId, Record)> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for page in 1..=PAGES {
            let answer = self.client.get("vs", &vec![p("page", page), p("reslen", PAGE)]).await?;
            let records = keyed(&answer, &["vs", "vps"], "vpsid");
            let count = records.len();
            let mut added = 0;
            for (key, vps) in records {
                let number = vps.named("vpsid").unwrap_or(key);
                if seen.insert(number.clone()) {
                    out.push((NativeId::from(number), vps));
                    added += 1;
                }
            }
            if added == 0 || (count as u32) < PAGE {
                break;
            }
        }
        Ok(out)
    }

    /// Every virtual server this agent is responsible for, with the Panel's
    /// view of it.
    async fn inventory(&self) -> Result<Vec<Entry>> {
        let listed = self.listed().await?;
        let mut known = Vec::with_capacity(listed.len());
        let mut unread = Vec::new();
        for (id, vps) in listed {
            let serid = vps.number("serid") as u32;
            if !self.ours(serid) {
                continue;
            }
            // Whether the listing carries the notes at all is a question about
            // the field, not about its contents: a server with an empty note
            // has no identity, and one whose note was never listed may well
            // have one.
            let written = vps.has("notes").then(|| self.notes.read(&vps.text("notes")));
            let entry = Entry { id, serid, notes: written.clone().unwrap_or_default(), vps };
            match written {
                Some(_) => known.push(entry),
                None => unread.push(entry),
            }
        }

        if !unread.is_empty() {
            tracing::debug!(count = unread.len(), "this Virtualizor does not list notes; reading them one by one");
            let read: Vec<Entry> = futures_util::stream::iter(unread)
                .map(|mut entry| async move {
                    match self.read(&entry.id).await {
                        Ok((vps, notes)) => {
                            entry.vps = vps;
                            entry.notes = notes;
                        }
                        Err(e) => tracing::debug!(id = %entry.id, error = %e, "unable to read a virtual server"),
                    }
                    entry
                })
                .buffer_unordered(IDENTITY_READS)
                .collect()
                .await;
            known.extend(read);
        }
        Ok(known)
    }

    /// Reads one virtual server in full, which is the only call that answers
    /// with its disks, its addresses and its notes.
    async fn read(&self, id: &NativeId) -> Result<(Record, Notes)> {
        let answer = self.client.get("managevps", &vec![p("vpsid", id)]).await?;
        let vps = Record::of(answer.get("vs_info").unwrap_or(&Value::Null))
            .ok_or_else(|| HypervisorError::not_found("machine", id))?;
        let notes = self.notes.read(&vps.text("notes"));
        Ok((vps, notes))
    }

    /// Changes a virtual server.
    ///
    /// `act=managevps` applies the parameters a call names and leaves the rest
    /// of the configuration alone — `vpsid` is the only one it insists on —
    /// which is why [`spec::changes`] only ever sends what the Panel actually
    /// asked for. Sending a full form would overwrite, with this agent's idea
    /// of a default, every setting an administrator had tuned by hand.
    async fn manage(&self, id: &NativeId, mut form: Params) -> Result<Value> {
        if form.is_empty() {
            return Ok(Value::Null);
        }
        form.push(p("vpsid", id));
        // The flag that tells the panel this is a change and not a read.
        form.push(p("editvps", 1));
        self.client.post("managevps", &vec![p("vpsid", id)], &form).await
    }

    /// Writes the Panel's view of a machine onto its notes.
    async fn write_notes(&self, id: &NativeId, notes: &Notes) -> Result<()> {
        self.manage(id, vec![p("notes", self.notes.render(notes))]).await?;
        Ok(())
    }

    /// Live usage and state of the named virtual servers, in one call.
    async fn statuses(&self, ids: &[String]) -> HashMap<String, Record> {
        if ids.is_empty() {
            return HashMap::new();
        }
        let answer = match self.client.get("vs", &vec![p("vs_status", ids.join(","))]).await {
            Ok(answer) => answer,
            Err(e) => {
                // A listing is still worth answering without the live part,
                // and this call is the one that touches every hypervisor.
                tracing::debug!(error = %e, "unable to read the state of the virtual servers");
                return HashMap::new();
            }
        };
        keyed(&answer, &["status", "vs_status", "vs"], "status").into_iter().collect()
    }

    /// Turns a virtual server into the model the rest of the agent works with.
    async fn machine_of(&self, entry: &Entry, status: Option<&Record>) -> Machine {
        let kind = spec::kind_of(&entry.vps.text("virt"));
        Machine {
            id: MachineId {
                uuid: entry.notes.identity.uuid.clone(),
                node: self.node_of(entry.serid).await,
                id: entry.id.clone(),
                kind,
            },
            name: entry.vps.text("hostname"),
            state: status.map(spec::state_of).unwrap_or(MachineState::Unknown),
            // Virtualizor records when a virtual server was created and when
            // it was last edited, but never when it last started.
            uptime: 0,
            template: false,
            // Suspension is the only hold Virtualizor puts on a server that
            // the API will tell you about, and it refuses most changes while
            // it lasts.
            lock: entry.vps.flag("suspended").then(|| "suspended".to_string()),
            tags: entry.notes.identity.tags.clone(),
            spec: spec::read(&entry.vps, &entry.notes),
        }
    }

    /// Finds one virtual server the Panel owns.
    async fn entry(&self, id: &MachineId) -> Result<Entry> {
        let (vps, notes) = self.read(&id.id).await?;
        let serid = vps.number("serid") as u32;
        Ok(Entry { id: id.id.clone(), serid, vps, notes })
    }

    /// Every `vpsid` the master knows right now, for telling what an operation
    /// created.
    async fn taken(&self) -> Result<HashSet<String>> {
        Ok(self.listed().await?.into_iter().map(|(id, _)| id.to_string()).collect())
    }

    /// The virtual server an operation created, which Virtualizor reports
    /// nowhere.
    ///
    /// A clone and a restore both answer with a task and nothing else, so the
    /// only way to learn the copy's number is to look at what was there before
    /// and what is there after. The task has to have finished first, which is
    /// why both of those operations wait rather than handing the Panel a task
    /// to follow.
    async fn appeared(&self, before: &HashSet<String>) -> Result<NativeId> {
        let after = self.taken().await?;
        after
            .difference(before)
            // The smallest, so that two operations racing each other at least
            // take their copies in the order they started them.
            .min_by_key(|id| id.parse::<u64>().unwrap_or(u64::MAX))
            .map(|id| NativeId::from(id.clone()))
            .ok_or_else(|| HypervisorError::Api {
                status: 502,
                message: "the copy finished but no new virtual server appeared on the master".into(),
            })
    }

    /// Copies a virtual server, and waits, because the copy has no number
    /// until it exists.
    async fn copy(&self, from: &NativeId, opts: &CloneOptions) -> Result<NativeId> {
        let before = self.taken().await?;
        let target = match opts.target_node.as_deref() {
            Some(node) => self.serid_of(node).await?,
            None => self.server,
        };
        let mut form = vec![p("vpsid[]", from), p("from_server", self.server), p("to_server", target)];
        if let Some(storage) = opts.storage.as_deref().filter(|s| !s.is_empty()) {
            form.push(p("storage[]", storage));
        }
        // A copy that kept the original's addresses would be two machines
        // answering to one of them.
        form.push(p("preserve_ip", 0));
        let answer = self.client.post("clone", &Params::new(), &form).await?;
        if let Some(task) = self.started(&answer) {
            self.await_task(&task).await?;
        }
        self.appeared(&before).await
    }

    /// Virtualizor's own number for a node, by name.
    async fn serid_of(&self, node: &str) -> Result<u32> {
        if node == self.node {
            return Ok(self.server);
        }
        self.servers()
            .await
            .into_iter()
            .find(|server| server.name == node)
            .map(|server| server.serid)
            .ok_or_else(|| HypervisorError::not_found("node", node))
    }

    /// The task an answer started, when it started one.
    fn started(&self, answer: &Value) -> Option<TaskRef> {
        let record = Record::of(answer)?;
        let actid = record
            .named("actid")
            .or_else(|| Record::of(record.get("done")?).and_then(|d| d.named("actid")))
            .filter(|id| id != "0")?;
        Some(TaskRef { id: actid, node: self.node.clone() })
    }

    /// Waits for a task, used where a step depends on the previous one having
    /// finished.
    async fn await_task(&self, task: &TaskRef) -> Result<()> {
        let cfg = config::get();
        let interval = Duration::from_millis(cfg.hypervisor.task_poll_interval);
        let budget = Duration::from_secs(cfg.hypervisor.task_timeout);
        let started = Instant::now();
        loop {
            let status = self.task_status(task).await?;
            if !status.running {
                return match status.failure() {
                    Some(reason) => Err(HypervisorError::task(&task.id, reason)),
                    None => Ok(()),
                };
            }
            if started.elapsed() >= budget {
                return Err(HypervisorError::TaskTimeout { id: task.id.clone(), waited: started.elapsed() });
            }
            tokio::time::sleep(interval).await;
        }
    }

    /// Waits for a machine to reach a state, for the one action that returns
    /// before the guest has caught up.
    async fn settle(&self, id: &NativeId, wanted: MachineState, timeout: Option<u64>) -> Result<()> {
        let cfg = config::get();
        let interval = Duration::from_millis(cfg.hypervisor.task_poll_interval);
        let budget = Duration::from_secs(timeout.unwrap_or(SHUTDOWN_GRACE));
        let started = Instant::now();
        let asked = [id.to_string()];
        loop {
            let statuses = self.statuses(&asked).await;
            if statuses.values().next().map(spec::state_of) == Some(wanted) {
                return Ok(());
            }
            if started.elapsed() >= budget {
                return Err(HypervisorError::TaskTimeout { id: id.to_string(), waited: started.elapsed() });
            }
            tokio::time::sleep(interval).await;
        }
    }
}

/// The records of a collection, under whichever name this release filed them.
///
/// Virtualizor renames the field a listing arrives in between releases and
/// between endpoints, and a few answers are the collection itself with a title
/// beside it. `marker` is a field every record of the collection carries, used
/// to tell the records from the title when there is no name to go by.
fn keyed(answer: &Value, names: &[&str], marker: &str) -> Vec<(String, Record)> {
    if let Some(found) = names.iter().find_map(|name| answer.get(*name)) {
        return model::entries(Some(found));
    }
    model::entries(Some(answer)).into_iter().filter(|(_, record)| record.has(marker)).collect()
}

/// A reference to work that is already over.
///
/// Most of what Virtualizor does over this API it does before it answers:
/// starting a server, editing one, deleting one. The Panel still asks for a
/// task to follow, so those hand back one that has already finished rather
/// than inventing a queue nothing feeds.
fn done(node: &str, what: &str) -> TaskRef {
    TaskRef { id: format!("{what}:{}", uuid::Uuid::new_v4()), node: node.to_string() }
}

/// Whether a reference is one of those, rather than a task Virtualizor is
/// actually running.
fn is_synthetic(task: &TaskRef) -> bool {
    task.id.contains(':') || task.id.parse::<u64>().is_err()
}

/// The two characters an archive identifier cannot carry as themselves: the
/// one that separates its parts, and the one that escapes them.
const OPAQUE: &percent_encoding::AsciiSet = &percent_encoding::CONTROLS.add(b'|').add(b'%');

/// The archive identifier the Panel carries.
///
/// Virtualizor needs five things to put an archive back: which server it came
/// from, which backup server holds it, the day it was taken, the directory it
/// is in and the file itself. None of them is an identifier on its own, so the
/// Panel is handed all five.
///
/// Two of them are paths, and a path may contain any byte but a slash and a
/// nul — a separator alone would be a separator a file name could carry. Each
/// part is escaped, so the identifier splits back into exactly what went into
/// it however the backup directory was named.
fn backup_id(parts: [&str; 5]) -> String {
    parts
        .iter()
        .map(|part| percent_encoding::utf8_percent_encode(part, OPAQUE).to_string())
        .collect::<Vec<_>>()
        .join("|")
}

/// Splits one back apart.
fn split_backup(id: &str) -> Result<[String; 5]> {
    let parts: Vec<String> =
        id.split('|').map(|part| percent_encoding::percent_decode_str(part).decode_utf8_lossy().into_owned()).collect();
    parts.try_into().map_err(|_| HypervisorError::Invalid(format!("{id} does not name a Virtualizor archive")))
}

/// A day as Virtualizor writes it, `20200313`, as a moment in time.
fn day(date: &str) -> i64 {
    let digits: String = date.chars().filter(char::is_ascii_digit).take(8).collect();
    if digits.len() != 8 {
        return 0;
    }
    let year: i32 = digits[0..4].parse().unwrap_or(0);
    let month: u32 = digits[4..6].parse().unwrap_or(0);
    let on: u32 = digits[6..8].parse().unwrap_or(0);
    chrono::NaiveDate::from_ymd_opt(year, month, on)
        .and_then(|d| d.and_hms_opt(0, 0, 0))
        .map(|t| t.and_utc().timestamp())
        .unwrap_or(0)
}

/// Every archive in an answer from `act=vpsrestore`.
///
/// Virtualizor files them either flat, one record per file, or grouped by the
/// day they were taken. Both are walked, because which one you get depends on
/// whether the call named a date.
fn archives(records: &[(String, Record)], vps: &NativeId, kind: MachineKind, dir: &str, depth: u8) -> Vec<Backup> {
    let mut out = Vec::new();
    for (key, record) in records {
        let file = record.named("file").or_else(|| record.named("filepath")).or_else(|| record.named("filename"));
        let Some(file) = file else {
            if depth == 0 {
                // A group, keyed by the day its archives were taken.
                let inner = model::entries(Some(record.get("files").unwrap_or(&Value::Null)));
                let inner = if inner.is_empty() { model::entries(record.get("list")) } else { inner };
                out.extend(archives(&inner, vps, kind, dir, 1));
            }
            continue;
        };
        let directory = record.named("dir").unwrap_or_else(|| dir.to_string());
        let date = record.named("date").unwrap_or_else(|| key.clone());
        let server = record.named("bid").unwrap_or_else(|| "0".into());
        // The file name carries the day when the record does not, which is
        // how a flat listing of one directory arrives.
        let date = if day(&date) > 0 { date } else { file.clone() };
        out.push(Backup {
            id: backup_id([vps.as_str(), &server, &date, &directory, &file]),
            storage: if server == "0" { "local".into() } else { format!("backup-server-{server}") },
            machine_id: vps.clone(),
            kind,
            created: day(&date),
            size: record.number("size"),
            format: None,
            notes: None,
            // Virtualizor keeps an archive for as long as its backup plan
            // says and has no flag to exempt one.
            protected: false,
            verified: None,
            encrypted: false,
        });
    }
    out
}

impl Hypervisor for Driver {
    fn driver_name(&self) -> &'static str {
        "virtualizor"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            kinds: &[MachineKind::Qemu, MachineKind::Container],
            // One, on the port the hypervisor itself listens on.
            consoles: &[ConsoleKind::Vnc],
            // A guest is seeded with an operating system template and a root
            // password; the rest of a cloud-init document is dropped.
            cloud_init: false,
            snapshots: false,
            live_snapshots: false,
            backups: true,
            restore: true,
            backup_server: false,
            // Virtualizor's migration asks for the source node's root
            // password, which this agent does not hold.
            migration: false,
            live_migration: false,
            // `act=clone` copies any virtual server, so there is nothing to
            // turn into a model first.
            templates: false,
            import: true,
            cpu_models: false,
            firewall: false,
            disk_move: false,
        }
    }

    fn local_node(&self) -> &str {
        &self.node
    }

    // --- node and inventory ------------------------------------------------

    async fn info(&self) -> Result<HypervisorInfo> {
        let answer = self.client.get("serverinfo", &Params::new()).await?;
        let info = Record::of(answer.get("info").unwrap_or(&Value::Null)).unwrap_or_default();
        let version = match (info.named("version"), info.named("patch")) {
            (Some(version), Some(patch)) => format!("{version}.{patch}"),
            (Some(version), None) => version,
            _ => String::new(),
        };
        let nodes = self.nodes().await.unwrap_or_else(|_| vec![self.node.clone()]);
        Ok(HypervisorInfo {
            driver: "virtualizor".into(),
            version,
            node: self.node.clone(),
            cluster: (nodes.len() > 1).then(|| "virtualizor".to_string()),
            nodes,
        })
    }

    async fn nodes(&self) -> Result<Vec<String>> {
        Ok(self.servers().await.into_iter().map(|server| server.name).collect())
    }

    async fn node_status(&self, node: &str) -> Result<NodeStatus> {
        let record = self
            .servers()
            .await
            .into_iter()
            .find(|server| server.name == node)
            .map(|server| server.record)
            .unwrap_or_default();

        // The agent is installed on a node, so for that one the answer is a
        // file read away and is the truth rather than a panel's summary.
        if node == self.node {
            let (cpu, sample) = host::cpu_usage(self.host_usage.lock().ok().and_then(|g| *g));
            if let Ok(mut guard) = self.host_usage.lock() {
                *guard = sample;
            }
            let answer = self.client.get("serverinfo", &Params::new()).await.unwrap_or(Value::Null);
            let info = Record::of(answer.get("info").unwrap_or(&Value::Null)).unwrap_or_default();
            let (swap_used, swap_total) = host::swap();
            let (disk_used, disk_total) = host::root_filesystem();
            let (memory_used, memory_total) = host::memory();
            return Ok(NodeStatus {
                name: node.to_string(),
                uptime: host::uptime(),
                cpu,
                cpu_count: host::processors(),
                cpu_model: record.named("cpu_model"),
                memory_used,
                memory_total,
                swap_used,
                swap_total,
                disk_used,
                disk_total,
                load: host::load(),
                kernel: info.named("kernel"),
                version: info.named("version"),
            });
        }

        // Another node of the master, which this agent can only quote.
        Ok(NodeStatus {
            name: node.to_string(),
            cpu_model: record.named("cpu_model"),
            memory_used: model::from_mib(record.decimal("ram_used")),
            memory_total: model::from_mib(record.decimal("ram")),
            disk_used: model::from_gib(record.decimal("space_used")),
            disk_total: model::from_gib(record.decimal("space")),
            ..NodeStatus::default()
        })
    }

    async fn storages(&self, _node: &str) -> Result<Vec<Storage>> {
        let answer = self.client.get("storage", &Params::new()).await?;
        Ok(keyed(&answer, &["storage", "storages"], "st_uuid")
            .into_iter()
            .map(|(key, storage)| {
                let total = model::from_gib(storage.decimal("size"));
                let free = model::from_gib(storage.decimal("free"));
                let kind = storage.text("type");
                Storage {
                    name: storage.named("st_uuid").unwrap_or(key),
                    shared: matches!(kind.as_str(), "ceph" | "nfs" | "glusterfs"),
                    kind,
                    // A Virtualizor storage holds the disks of its virtual
                    // servers and nothing else; images and archives live on
                    // the panel's own paths.
                    content: vec!["images".into(), "rootdir".into()],
                    total,
                    used: total.saturating_sub(free),
                    available: free,
                    enabled: true,
                    active: true,
                }
            })
            .collect())
    }

    async fn volumes(&self, _node: &str, storage: &str, content: Option<&str>) -> Result<Vec<Volume>> {
        // What a Panel asks for when it wants something to build a machine
        // from is an operating system template, which Virtualizor keys by the
        // `osid` a creation names.
        let (act, content, names, marker) = match content {
            Some("iso") => ("iso", "iso", &["isos", "iso"][..], "size"),
            Some("vztmpl" | "images") | None => ("ostemplates", "vztmpl", &["ostemplates", "oses", "os"][..], "name"),
            // An archive belongs to the virtual server it was taken from, and
            // is listed through that server rather than through a storage.
            _ => return Ok(Vec::new()),
        };
        let answer = self.client.get(act, &vec![p("reslen", PAGE)]).await?;
        Ok(keyed(&answer, names, marker)
            .into_iter()
            .map(|(key, template)| Volume {
                id: template.named("osid").or_else(|| template.named("isoid")).unwrap_or(key),
                storage: storage.to_string(),
                content: content.to_string(),
                size: template.number("size"),
                format: template.named("type").or_else(|| template.named("fstype")),
                machine_id: None,
                created: None,
                notes: template.named("name").or_else(|| template.named("filename")),
                protected: false,
                verified: None,
                encrypted: false,
            })
            .collect())
    }

    async fn bridges(&self, _node: &str) -> Result<Vec<Bridge>> {
        // Virtualizor does not list the host's bridges. What it has is IP
        // pools, each of which names the bridge its addresses are reachable
        // on, so the bridges worth offering are exactly the ones a pool uses.
        let answer = self.client.get("ippool", &vec![p("reslen", PAGE)]).await?;
        let mut seen: HashMap<String, Bridge> = HashMap::new();
        for (_, pool) in keyed(&answer, &["ippools", "ippool"], "gateway") {
            let Some(name) = pool.named("bridge") else { continue };
            let gateway = pool.named("gateway").and_then(|g| g.parse().ok());
            seen.entry(name.clone()).or_insert(Bridge {
                name,
                active: true,
                address: None,
                gateway,
                ports: Vec::new(),
                vlan_aware: pool.flag("vlan") || pool.number("vlan") > 0,
                comment: pool.named("ippool_name").or_else(|| pool.named("ipp_name")),
            });
        }
        let mut out: Vec<Bridge> = seen.into_values().collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    async fn cpu_models(&self, _node: &str) -> Result<Vec<String>> {
        // Virtualizor sets a guest's processor mode but publishes no list of
        // the models a node would accept.
        Ok(Vec::new())
    }

    async fn next_id(&self) -> Result<NativeId> {
        // Advisory: Virtualizor numbers a virtual server itself when it
        // creates one, and ignores a number the request names.
        let taken = self.taken().await?;
        let highest = taken.iter().filter_map(|id| id.parse::<u32>().ok()).max().unwrap_or(0);
        Ok(NativeId::from(highest + 1))
    }

    // --- machines ----------------------------------------------------------

    async fn list(&self) -> Result<Vec<Machine>> {
        let entries: Vec<Entry> =
            self.inventory().await?.into_iter().filter(|e| !e.notes.identity.uuid.is_empty()).collect();
        let ids: Vec<String> = entries.iter().map(|e| e.id.to_string()).collect();
        let statuses = self.statuses(&ids).await;
        let mut out = Vec::with_capacity(entries.len());
        for entry in &entries {
            out.push(self.machine_of(entry, statuses.get(entry.id.as_str())).await);
        }
        Ok(out)
    }

    async fn discover(&self) -> Result<Vec<Machine>> {
        let entries: Vec<Entry> =
            self.inventory().await?.into_iter().filter(|e| e.notes.identity.uuid.is_empty()).collect();
        let ids: Vec<String> = entries.iter().map(|e| e.id.to_string()).collect();
        let statuses = self.statuses(&ids).await;
        let mut out = Vec::with_capacity(entries.len());
        for entry in &entries {
            out.push(self.machine_of(entry, statuses.get(entry.id.as_str())).await);
        }
        Ok(out)
    }

    async fn resolve(&self, uuid: &str) -> Result<MachineId> {
        let entry = self
            .inventory()
            .await?
            .into_iter()
            .find(|e| e.notes.identity.uuid == uuid)
            .ok_or_else(|| HypervisorError::not_found("machine", uuid))?;
        Ok(MachineId {
            uuid: uuid.to_string(),
            node: self.node_of(entry.serid).await,
            id: entry.id,
            kind: spec::kind_of(&entry.vps.text("virt")),
        })
    }

    async fn get(&self, id: &MachineId) -> Result<Machine> {
        let entry = self.entry(id).await?;
        let statuses = self.statuses(&[entry.id.to_string()]).await;
        let mut machine = self.machine_of(&entry, statuses.get(entry.id.as_str())).await;
        // The caller already knows which machine it asked for, and one that
        // has just been adopted may still answer without the identifier if
        // the read raced the write.
        if machine.id.uuid.is_empty() {
            machine.id.uuid = id.uuid.clone();
        }
        Ok(machine)
    }

    async fn adopt(&self, id: &MachineId, uuid: &str) -> Result<()> {
        let (_, mut notes) = self.read(&id.id).await?;
        notes.identity.uuid = uuid.to_string();
        self.write_notes(&id.id, &notes).await
    }

    async fn release(&self, id: &MachineId) -> Result<()> {
        let (_, mut notes) = self.read(&id.id).await?;
        notes.identity = Identity::default();
        self.write_notes(&id.id, &notes).await
    }

    async fn create(&self, req: &CreateRequest) -> Result<(MachineId, TaskRef)> {
        let node = req.node.clone().unwrap_or_else(|| self.node.clone());
        let serid = self.serid_of(&node).await?;
        let kind = req.kind;

        // A copy and a restore both build the machine first and configure it
        // afterwards: neither tells Virtualizor what the result should look
        // like, and both answer with nothing but a task.
        let native = match &req.source {
            CreateSource::Clone { from, storage, snapshot, .. } => {
                if snapshot.is_some() {
                    return Err(HypervisorError::Unsupported(
                        "cloning one point in time: Virtualizor copies a virtual server as it stands and has no \
                         snapshots to copy from",
                    ));
                }
                let opts = CloneOptions {
                    uuid: req.uuid.clone(),
                    id: None,
                    name: None,
                    full: true,
                    storage: storage.clone(),
                    snapshot: None,
                    target_node: Some(node.clone()),
                    description: None,
                };
                self.copy(&from.id, &opts).await?
            }
            CreateSource::Restore { backup, .. } => {
                let [vps, server, date, directory, file] = split_backup(backup)?;
                let before = self.taken().await?;
                let form = vec![
                    p("vpsid", &vps),
                    p("bid", &server),
                    p("dir", &directory),
                    p("date", &date),
                    p("file", &file),
                    p("newvps", 1),
                    p("newserid", serid),
                ];
                let answer = self.client.post("vpsrestore", &Params::new(), &form).await?;
                if let Some(task) = self.started(&answer) {
                    self.await_task(&task).await?;
                }
                self.appeared(&before).await?
            }
            CreateSource::Blank | CreateSource::Image { .. } => {
                let template = match &req.source {
                    CreateSource::Image { volume } => Some(volume.clone()),
                    _ => req.spec.os.template.clone(),
                };
                let Some(template) = template.filter(|t| !t.is_empty()) else {
                    return Err(HypervisorError::Invalid(
                        "a Virtualizor guest is installed from an operating system template; name one as the \
                         source, or in os.template"
                            .into(),
                    ));
                };
                let virt = self
                    .servers()
                    .await
                    .into_iter()
                    .find(|server| server.serid == serid)
                    .and_then(|server| server.record.named("virt"))
                    .filter(|virt| spec::kind_of(virt) == kind)
                    .unwrap_or_else(|| spec::virt_for(kind).to_string());

                let before = self.taken().await?;
                let mut form = vec![
                    p("addvs", 1),
                    p("serid", serid),
                    p("virt", virt),
                    p("osid", template),
                    p("hostname", if req.spec.name.is_empty() { "photon" } else { req.spec.name.as_str() }),
                    // Virtualizor insists on one, and nobody is told this one:
                    // the Panel sets the password it wants with a
                    // reconfiguration, which is the call that can report back.
                    p("rootpass", password()),
                    p("ram", req.spec.memory.size.max(1)),
                    p("cores", req.spec.cpu.total()),
                    // Every guest gets a console, because a guest that cannot
                    // be reached when its network is broken is a guest that
                    // has to be rebuilt.
                    p("vnc", 1),
                    p("vncpass", password()),
                ];
                if self.user > 0 {
                    form.push(p("uid", self.user));
                }
                if self.plan > 0 {
                    form.push(p("plid", self.plan));
                }
                if let Some(disk) = req.spec.disks.first().filter(|d| d.size > 0) {
                    form.push(p("space[0]", model::to_gib(disk.size)));
                    let storage = disk.storage.as_str();
                    let storage = if storage.is_empty() { self.storage.as_str() } else { storage };
                    if !storage.is_empty() {
                        form.push(p("stid", storage));
                        form.push(p("st_uuid", storage));
                    }
                }
                if let Some(swap) = req.spec.memory.swap {
                    form.push(p("swapram", swap));
                }
                if let Some(password) =
                    req.spec.cloud_init.as_ref().and_then(|c| c.password.as_deref()).filter(|p| !p.is_empty())
                {
                    form.retain(|(key, _)| key.as_str() != "rootpass");
                    form.push(p("rootpass", password));
                }
                // One address, from the pool the panel picks. A guest with no
                // address at all is one nobody can reach, and Virtualizor has
                // no concept of attaching an interface without one.
                form.push(p("num_ips", 1));

                let answer = self.client.post("addvs", &Params::new(), &form).await?;
                // Virtualizor builds a virtual server through its own queue,
                // and nothing can be read off one that is still being built.
                if let Some(task) = self.started(&answer) {
                    self.await_task(&task).await?;
                }
                let info = Record::of(answer.get("vs_info").or_else(|| answer.get("vpsinfo")).unwrap_or(&Value::Null));
                let created = info
                    .and_then(|info| info.named("vpsid"))
                    .or_else(|| Record::of(&answer).and_then(|a| a.named("vpsid")));
                match created {
                    Some(vpsid) => NativeId::from(vpsid),
                    // Older releases answer a creation without the number they
                    // gave it, the same way a clone does.
                    None => self.appeared(&before).await?,
                }
            }
        };

        let id = MachineId { uuid: req.uuid.clone(), node, id: native, kind };

        // The machine exists; now it is the Panel's, and looks like what was
        // asked for. A copy and a restore arrive configured, so the request is
        // folded onto what they brought rather than written over it.
        let (vps, current) = self.read(&id.id).await?;
        let base = spec::read(&vps, &current);
        let wanted = req.spec.over(&base);
        let notes = Notes {
            identity: Identity {
                uuid: req.uuid.clone(),
                tags: wanted.tags.iter().map(|t| spec::sanitise_tag(t)).filter(|t| !t.is_empty()).collect(),
                protected: wanted.protection,
            },
            description: wanted.description.clone(),
        };
        let mut form = spec::changes(&wanted);
        form.push(p("notes", self.notes.render(&notes)));
        self.manage(&id.id, form).await?;

        if req.start {
            self.power(&id, PowerAction::Start, None).await?;
        }
        let task = done(&id.node, "create");
        Ok((id, task))
    }

    async fn reconfigure(&self, id: &MachineId, spec: &MachineSpec) -> Result<()> {
        let (_, current) = self.read(&id.id).await?;
        let notes = Notes {
            identity: Identity {
                // Reconfiguring never changes who owns a machine.
                uuid: current.identity.uuid.clone(),
                tags: spec.tags.iter().map(|t| spec::sanitise_tag(t)).filter(|t| !t.is_empty()).collect(),
                protected: spec.protection,
            },
            description: spec.description.clone(),
        };
        let mut form = spec::changes(spec);
        form.push(p("notes", self.notes.render(&notes)));
        self.manage(&id.id, form).await?;
        Ok(())
    }

    async fn delete(&self, id: &MachineId, opts: &DeleteOptions) -> Result<TaskRef> {
        // Virtualizor has no protection of its own, so this is the only thing
        // standing between the Panel and a machine it was told to keep.
        let (_, notes) = self.read(&id.id).await?;
        if notes.identity.protected && !opts.force {
            return Err(HypervisorError::Conflict(format!(
                "the machine {} is protected; clear its protection before deleting it",
                id.id
            )));
        }
        let answer = self.client.get("vs", &vec![p("delete", &id.id)]).await?;
        Ok(self.started(&answer).unwrap_or_else(|| done(&id.node, "delete")))
    }

    async fn clone_machine(&self, id: &MachineId, opts: &CloneOptions) -> Result<(MachineId, TaskRef)> {
        let native = self.copy(&id.id, opts).await?;
        let node = opts.target_node.clone().unwrap_or_else(|| id.node.clone());
        let copy = MachineId { uuid: opts.uuid.clone(), node, id: native, kind: id.kind };

        let (_, mut notes) = self.read(&copy.id).await?;
        notes.identity = Identity { uuid: opts.uuid.clone(), tags: Vec::new(), protected: false };
        notes.description = opts.description.clone().or(notes.description);
        let mut form = vec![p("notes", self.notes.render(&notes))];
        if let Some(name) = opts.name.as_deref().filter(|n| !n.is_empty()) {
            form.push(p("hostname", name));
        }
        self.manage(&copy.id, form).await?;
        let task = done(&copy.node, "clone");
        Ok((copy, task))
    }

    async fn make_template(&self, _id: &MachineId) -> Result<TaskRef> {
        Err(HypervisorError::Unsupported(
            "turning a machine into a model: Virtualizor copies any virtual server directly, so there is nothing to \
             turn into one",
        ))
    }

    async fn resize_disk(&self, id: &MachineId, slot: &str, size: u64) -> Result<TaskRef> {
        let (vps, notes) = self.read(&id.id).await?;
        let current = spec::read(&vps, &notes);
        let position = current
            .disks
            .iter()
            .position(|disk| disk.slot() == slot)
            .ok_or_else(|| HypervisorError::not_found("disk", slot))?;
        let was = current.disks[position].size;
        if size < was {
            return Err(HypervisorError::Invalid(format!(
                "a disk can only grow: {slot} is {} GiB and was asked to become {} GiB",
                model::to_gib(was),
                model::to_gib(size)
            )));
        }
        let mut form = vec![p(format!("space[{position}]"), model::to_gib(size))];
        if let Some(volume) = current.disks[position].volume.as_deref() {
            form.push(p("disk_uuid", volume));
        }
        self.manage(&id.id, form).await?;
        Ok(done(&id.node, "resize"))
    }

    async fn move_disk(&self, _id: &MachineId, _slot: &str, _storage: &str, _delete_source: bool) -> Result<TaskRef> {
        Err(HypervisorError::Unsupported(
            "moving one disk between storages: Virtualizor moves a whole virtual server, through a copy to another \
             node",
        ))
    }

    async fn migrate(&self, _id: &MachineId, _opts: &MigrateOptions) -> Result<TaskRef> {
        Err(HypervisorError::Unsupported(
            "migration: Virtualizor's own asks for the source node's root password on every call, and this agent \
             does not hold node root passwords. Copy the machine to the other node instead",
        ))
    }

    async fn power(&self, id: &MachineId, action: PowerAction, timeout: Option<u64>) -> Result<Option<TaskRef>> {
        let act = match action {
            PowerAction::Start => "start",
            // Virtualizor's `stop` asks the guest; its `poweroff` cuts the
            // power. The model above means the same two things by those names.
            PowerAction::Shutdown => "stop",
            PowerAction::Stop => "poweroff",
            PowerAction::Reboot | PowerAction::Reset => "restart",
            PowerAction::Pause | PowerAction::Resume | PowerAction::Suspend => {
                return Err(HypervisorError::Unsupported(
                    "freezing or suspending a guest: Virtualizor starts, stops and restarts one, and offers nothing \
                     in between",
                ));
            }
        };
        self.client.get("vs", &vec![p("action", act), p("vpsid", &id.id)]).await?;
        // Only the polite shutdown returns before the guest has caught up.
        if action == PowerAction::Shutdown {
            self.settle(&id.id, MachineState::Stopped, timeout).await?;
        }
        Ok(Some(done(&id.node, "power")))
    }

    // --- metrics -----------------------------------------------------------

    async fn stats(&self) -> Result<Vec<MachineStats>> {
        let entries: Vec<Entry> =
            self.inventory().await?.into_iter().filter(|e| !e.notes.identity.uuid.is_empty()).collect();
        let ids: Vec<String> = entries.iter().map(|e| e.id.to_string()).collect();
        let statuses = self.statuses(&ids).await;

        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            let status = statuses.get(entry.id.as_str()).cloned().unwrap_or_default();
            let cores = entry.vps.number("cores").max(1) as u32;
            out.push(MachineStats {
                uuid: entry.notes.identity.uuid.clone(),
                node: self.node_of(entry.serid).await,
                id: entry.id,
                state: spec::state_of(&status),
                // Virtualizor reports a guest's processor use as a percentage
                // of everything it was given.
                cpu: (status.decimal("used_cpu") / 100.0).clamp(0.0, 1.0),
                cpu_count: cores,
                memory: model::from_mib(status.decimal("used_ram")),
                memory_total: model::from_mib(status.decimal("ram").max(entry.vps.decimal("ram"))),
                disk: model::from_gib(status.decimal("used_disk")),
                disk_total: model::from_gib(status.decimal("disk").max(entry.vps.decimal("space"))),
                // These two are counters of the bytes a guest has moved since
                // its bandwidth period began, not since it started.
                network_in: status.number("net_in"),
                network_out: status.number("net_out"),
                disk_read: status.number("io_read"),
                disk_write: status.number("io_write"),
                uptime: 0,
            });
        }
        Ok(out)
    }

    // --- snapshots ---------------------------------------------------------

    async fn snapshots(&self, _id: &MachineId) -> Result<Vec<Snapshot>> {
        // Not an error: a machine with no snapshots has none, and the Panel
        // asks every machine it shows.
        Ok(Vec::new())
    }

    async fn snapshot_create(&self, _id: &MachineId, _name: &str, _opts: &SnapshotOptions) -> Result<TaskRef> {
        Err(HypervisorError::Unsupported(
            "snapshots: Virtualizor backs a virtual server up to an archive, and has no point in time to return one \
             to",
        ))
    }

    async fn snapshot_delete(&self, _id: &MachineId, _name: &str) -> Result<TaskRef> {
        Err(HypervisorError::Unsupported("snapshots"))
    }

    async fn snapshot_rollback(&self, _id: &MachineId, _name: &str) -> Result<TaskRef> {
        Err(HypervisorError::Unsupported("snapshots"))
    }

    // --- backups -----------------------------------------------------------

    async fn backups(&self, machine: Option<&NativeId>) -> Result<Vec<Backup>> {
        // Virtualizor files its archives under the virtual server they were
        // taken from, with no catalogue across all of them, so asking for
        // every archive on the node is a walk of the whole inventory.
        let Some(machine) = machine else { return Ok(Vec::new()) };
        let answer = self.client.post("vpsrestore", &vec![p("op", "get_vps")], &vec![p("vpsid", machine)]).await?;
        let record = Record::of(&answer).unwrap_or_default();
        let directory = record.text("dir");
        let kind = match self.read(machine).await {
            Ok((vps, _)) => spec::kind_of(&vps.text("virt")),
            Err(_) => MachineKind::Qemu,
        };
        let listed = keyed(&answer, &["backup_list", "backups"], "filepath");
        Ok(archives(&listed, machine, kind, &directory, 0))
    }

    async fn backup_create(&self, id: &MachineId, _opts: &BackupOptions) -> Result<TaskRef> {
        // Virtualizor decides where an archive lands and how it is compressed
        // through the backup plan the virtual server belongs to; a call can
        // only ask for one now.
        let answer = self.client.post("managevps", &vec![p("cbackup", 1)], &vec![p("vpsid", &id.id)]).await?;
        Ok(self.started(&answer).unwrap_or_else(|| done(&id.node, "backup")))
    }

    async fn backup_delete(&self, backup: &Backup) -> Result<()> {
        let [_, server, _, directory, file] = split_backup(&backup.id)?;
        let form = vec![p("delete", file), p("dir", directory), p("bid", server)];
        self.client.post("vpsrestore", &Params::new(), &form).await?;
        Ok(())
    }

    async fn backup_restore(&self, id: &MachineId, opts: &RestoreOptions) -> Result<TaskRef> {
        let [_, server, date, directory, file] = split_backup(&opts.backup)?;
        // Virtualizor puts an archive back over the virtual server's current
        // disks and has no other way to do it, so the Panel has to have said
        // that is what it meant.
        if !opts.overwrite {
            return Err(HypervisorError::Conflict(
                "restoring replaces the machine's current disks; ask again with overwrite".into(),
            ));
        }
        let form = vec![
            p("vpsid", &id.id),
            p("bid", server),
            p("dir", directory),
            p("date", date),
            p("file", file),
            p("newvps", 0),
        ];
        let answer = self.client.post("vpsrestore", &Params::new(), &form).await?;
        let task = self.started(&answer).unwrap_or_else(|| done(&id.node, "restore"));
        if opts.start {
            self.await_task(&task).await?;
            self.power(id, PowerAction::Start, None).await?;
        }
        Ok(task)
    }

    async fn backup_protect(&self, _backup: &Backup, _protected: bool) -> Result<()> {
        Err(HypervisorError::Unsupported(
            "protecting an archive: Virtualizor keeps one for as long as its backup plan says, and has no flag to \
             exempt one",
        ))
    }

    // --- console -----------------------------------------------------------

    async fn console(&self, id: &MachineId, kind: ConsoleKind) -> Result<ConsoleEndpoint> {
        if kind != ConsoleKind::Vnc {
            return Err(HypervisorError::Unsupported(
                "a console other than VNC: Virtualizor exposes the hypervisor's own VNC port and nothing else",
            ));
        }
        let answer = self.client.get("vnc", &vec![p("novnc", &id.id)]).await?;
        let info = Record::of(answer.get("info").unwrap_or(&answer))
            .ok_or_else(|| HypervisorError::Decode("Virtualizor described a console with no fields".into()))?;
        let host = info
            .named("vnc_hostname")
            .or_else(|| info.named("hostname"))
            .or_else(|| info.named("ip"))
            .ok_or_else(|| HypervisorError::Conflict("this machine has no console to open".into()))?;
        let port: u16 = info.number("port") as u16;
        if port == 0 {
            return Err(HypervisorError::Conflict(
                "this machine has no console port; turn VNC on for it in Virtualizor".into(),
            ));
        }
        Ok(ConsoleEndpoint {
            kind,
            node: id.node.clone(),
            // A bare address, because there is no websocket and no ticket:
            // only this driver reads it, and it dials a port.
            url: format!("{host}:{port}"),
            ticket: String::new(),
            user: String::new(),
            port,
            password: info.named("password").or_else(|| info.named("vnc_passwd")),
        })
    }

    async fn console_connect(&self, endpoint: &ConsoleEndpoint) -> Result<ConsoleStream> {
        let stream = tokio::net::TcpStream::connect(&endpoint.url)
            .await
            .map_err(|e| HypervisorError::Transport(format!("unable to reach the console at {}: {e}", endpoint.url)))?;
        // No framing to negotiate: the port speaks VNC, and the agent is a
        // pipe for it.
        Ok(ConsoleStream::raw(Transport::Plain(stream)))
    }

    // --- tasks -------------------------------------------------------------

    async fn task_status(&self, task: &TaskRef) -> Result<TaskStatus> {
        if is_synthetic(task) {
            return Ok(TaskStatus::finished(task.clone()));
        }
        let answer = self.client.get("tasks", &vec![p("actid", &task.id)]).await?;
        let found = keyed(&answer, &["tasks", "task"], "actid")
            .into_iter()
            .map(|(_, record)| record)
            .find(|record| record.text("actid") == task.id)
            .ok_or_else(|| HypervisorError::not_found("task", &task.id))?;

        // 1 in progress, 2 done, 3 updated and still going, anything negative
        // failed.
        let status = found.signed("status");
        let running = matches!(status, 1 | 3);
        Ok(TaskStatus {
            task: task.clone(),
            kind: found.text("action"),
            running,
            exit_status: match () {
                _ if running => None,
                _ if status == 2 => Some("OK".into()),
                _ => Some(
                    found
                        .named("internal_status")
                        .or_else(|| found.named("error"))
                        .unwrap_or_else(|| format!("the task ended with status {status}")),
                ),
            },
            started: found.signed("started").max(found.signed("time")),
            ended: Some(found.signed("ended")).filter(|t| *t > 0),
        })
    }

    async fn task_log(&self, task: &TaskRef, start: u64, limit: u64) -> Result<Vec<String>> {
        if is_synthetic(task) {
            return Ok(Vec::new());
        }
        let answer = self.client.post("tasks", &Params::new(), &vec![p("show_logs", &task.id)]).await?;
        let data = Record::of(answer.get("logs_data").unwrap_or(&answer)).unwrap_or_default();
        let lines: Vec<String> = model::entries(data.get("logs").or_else(|| answer.get("logs")))
            .into_iter()
            .map(|(key, record)| match record.named("desc").or_else(|| record.named("log")) {
                Some(text) => text,
                None => key,
            })
            .collect();
        Ok(lines.into_iter().skip(start as usize).take(limit.max(1) as usize).collect())
    }

    async fn task_stop(&self, _task: &TaskRef) -> Result<()> {
        Err(HypervisorError::Unsupported(
            "stopping a task: Virtualizor runs its queue to the end and offers no way to call one back",
        ))
    }

    // --- guest agent -------------------------------------------------------

    async fn guest_interfaces(&self, id: &MachineId) -> Result<Vec<GuestInterface>> {
        // Not a guest agent: Virtualizor assigns a guest's addresses itself
        // and writes them into the guest's own configuration, so what it
        // knows is what the guest ended up with. That is the question the
        // Panel is asking, and the only answer available here.
        let (vps, _) = self.read(&id.id).await?;
        let addresses: Vec<std::net::IpAddr> = vps
            .strings("ips")
            .iter()
            .chain(vps.strings("ipv6").iter())
            .filter_map(|address| address.parse().ok())
            .collect();
        if addresses.is_empty() {
            return Err(HypervisorError::Conflict("Virtualizor has no address recorded for this machine".into()));
        }
        Ok(vec![GuestInterface { name: "net0".into(), mac: vps.named("mac").and_then(|m| m.parse().ok()), addresses }])
    }
}

/// A password nobody has to remember.
///
/// Virtualizor insists on a root password and a VNC password when a virtual
/// server is created, and the Panel has not necessarily chosen either. One is
/// generated so that the guest is never built with a weak one, and the Panel
/// sets the password it wants afterwards, with a call that can report back.
fn password() -> String {
    // A v4 UUID is 122 bits from the same source the rest of the agent's
    // secrets come from, which is far more than a root password needs.
    uuid::Uuid::new_v4().simple().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_collection_is_found_under_whichever_name_it_arrived_with() {
        let named = json!({"title": "Virtual Servers", "vs": {"37": {"vpsid": "37"}}});
        assert_eq!(keyed(&named, &["vs"], "vpsid").len(), 1);

        // An answer that is the collection, with its own housekeeping beside
        // it, which is what the status call sends back.
        let bare = json!({"timenow": 1710000000, "time_taken": "0.12",
                          "37": {"status": 1}, "41": {"status": 0}});
        let found = keyed(&bare, &["status"], "status");
        assert_eq!(found.len(), 2, "the title and the timing are not virtual servers");
        assert!(found.iter().all(|(key, _)| key == "37" || key == "41"));

        assert!(keyed(&json!({"vs": []}), &["vs"], "vpsid").is_empty());
    }

    #[test]
    fn an_archive_identifier_round_trips() {
        let id = backup_id(["37", "0", "20200313", "/var/virtualizor/backup", "37.img"]);
        let [vps, server, date, directory, file] = split_backup(&id).expect("five parts");
        assert_eq!((vps.as_str(), server.as_str(), date.as_str()), ("37", "0", "20200313"));
        assert_eq!(directory, "/var/virtualizor/backup");
        assert_eq!(file, "37.img");
        // A directory or a file with the separator in its own name survives,
        // because each part is escaped before it is joined.
        let odd = backup_id(["37", "0", "20200313", "/var/back|up", "a%b|c.img"]);
        let [_, _, _, directory, file] = split_backup(&odd).expect("five parts");
        assert_eq!(directory, "/var/back|up");
        assert_eq!(file, "a%b|c.img");
        assert!(split_backup("nonsense").is_err());
    }

    #[test]
    fn a_day_is_read_the_way_virtualizor_writes_one() {
        let taken = day("20200313");
        assert!(taken > 0);
        assert_eq!(chrono::DateTime::from_timestamp(taken, 0).unwrap().format("%Y-%m-%d").to_string(), "2020-03-13");
        // What a file name looks like, with the day inside it.
        assert_eq!(day("20200313.img"), taken);
        assert_eq!(day("not a date"), 0);
        assert_eq!(day("20209999"), 0, "a month that does not exist is not a day");
    }

    #[test]
    fn archives_are_read_flat_and_grouped() {
        let vps = NativeId::from(37u32);
        // One directory's worth, listed file by file.
        let flat = json!({"1": {"bkid": "1", "vpsid": "37", "filepath": "20200313.img", "size": 1024}});
        let found = archives(&model::entries(Some(&flat)), &vps, MachineKind::Qemu, "/backup", 0);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].size, 1024);
        assert_eq!(found[0].machine_id, vps);
        assert!(found[0].created > 0, "the day is in the file name");
        assert!(found[0].id.starts_with("37|"));

        // The same thing grouped by the day it was taken.
        let grouped = json!({"20200313": {"files": [{"file": "37.img", "size": 2048, "date": "20200313"}]}});
        let found = archives(&model::entries(Some(&grouped)), &vps, MachineKind::Qemu, "/backup", 0);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].size, 2048);
        assert_eq!(found[0].created, day("20200313"));
    }

    #[test]
    fn work_that_is_already_over_is_told_from_a_task_to_follow() {
        assert!(is_synthetic(&done("master", "power")));
        assert!(!is_synthetic(&TaskRef { id: "1241".into(), node: "master".into() }));
        // Nothing to follow is nothing to follow.
        assert!(is_synthetic(&TaskRef { id: String::new(), node: "master".into() }));
    }

    #[test]
    fn a_generated_password_is_not_one_anybody_would_guess() {
        let a = password();
        assert_eq!(a.len(), 32);
        assert_ne!(a, password());
    }
}
