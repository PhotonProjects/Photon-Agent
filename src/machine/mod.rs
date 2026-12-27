//! The machine manager.
//!
//! Everything that acts on a machine goes through here rather than straight
//! to the driver, because three things have to happen around every operation
//! and none of them belong in a hypervisor driver:
//!
//! - **Resolution.** The Panel knows a machine by its UUID; the hypervisor
//!   knows it by a node and a number. The index maps one to the other so an
//!   ordinary call does not scan the cluster.
//! - **Serialisation.** Two operations on the same machine run one after the
//!   other. Hypervisors refuse concurrent changes with a lock error, which
//!   would surface as a random failure for whichever user asked second.
//! - **Consequences.** Addresses have to be bound and released, state changes
//!   pushed to the Panel, and what happened written to the audit log.

pub mod import;
pub mod sync;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};

use crate::hypervisor::{
    Backend, Backup, BackupOptions, CloneOptions, ConsoleEndpoint, ConsoleKind, CreateRequest, DeleteOptions,
    GuestInterface, HypervisorError, Machine, MachineId, MachineSpec, MachineState, MachineStats, MigrateOptions,
    NativeId, PowerAction, RestoreOptions, Result, Snapshot, SnapshotOptions, TaskRef,
};
use crate::network::Network;
use crate::remote::{Activity, BackupReport, Client, ProvisionReport, StateChange};

/// Who asked for an operation.
///
/// Carried through so the Panel's audit log says which user did what, and
/// from where, instead of attributing everything to the node.
#[derive(Debug, Clone, Default)]
pub struct Actor {
    pub user: Option<String>,
    pub ip: Option<String>,
}

impl Actor {
    /// The agent acting on its own, with nobody to attribute it to.
    pub fn system() -> Self {
        Self::default()
    }

    pub fn user(user: impl Into<String>) -> Self {
        Self { user: Some(user.into()), ip: None }
    }

    pub fn from(mut self, ip: Option<String>) -> Self {
        self.ip = ip;
        self
    }
}

pub struct Manager {
    hypervisor: Arc<Backend>,
    network: Arc<Network>,
    /// Absent on a node driven only through its own API.
    remote: Option<Client>,
    /// Panel identifier to where the machine actually is.
    index: RwLock<HashMap<String, MachineId>>,
    /// Last state seen, so a change can be told from a repeat.
    states: RwLock<HashMap<String, MachineState>>,
    /// One lock per machine, created the first time it is touched.
    locks: std::sync::Mutex<HashMap<String, Arc<AsyncMutex<()>>>>,
    /// Permits for backup and restore jobs, which are the only work heavy
    /// enough on a node's storage that running them all at once is worse than
    /// queueing them (`backups.max_concurrent`).
    backup_slots: tokio::sync::Semaphore,
}

impl Manager {
    pub fn new(hypervisor: Arc<Backend>, network: Arc<Network>, remote: Option<Client>) -> Self {
        Self {
            hypervisor,
            network,
            remote,
            index: RwLock::new(HashMap::new()),
            states: RwLock::new(HashMap::new()),
            locks: std::sync::Mutex::new(HashMap::new()),
            // `0` means no limit, as everywhere else in the configuration.
            backup_slots: match crate::config::get().backups.max_concurrent {
                0 => tokio::sync::Semaphore::new(tokio::sync::Semaphore::MAX_PERMITS),
                n => tokio::sync::Semaphore::new(n),
            },
        }
    }

    pub fn hypervisor(&self) -> &Backend {
        &self.hypervisor
    }

    pub fn network(&self) -> &Network {
        &self.network
    }

    pub fn remote(&self) -> Option<&Client> {
        self.remote.as_ref()
    }

    // --- identity ----------------------------------------------------------

    /// Where a machine is, from the index, refreshing it once on a miss.
    ///
    /// A miss is ordinary: a machine the Panel just created on another node,
    /// or one this agent has never seen. A second miss is not, and becomes a
    /// not-found rather than a scan on every call.
    pub async fn resolve(&self, uuid: &str) -> Result<MachineId> {
        if let Some(id) = self.cached(uuid) {
            return Ok(id);
        }
        self.refresh().await?;
        if let Some(id) = self.cached(uuid) {
            return Ok(id);
        }
        // The index maps each machine to the one identifier read back from
        // it; asking the hypervisor for this identifier instead matches the
        // tag exactly, which finds a machine the index read differently.
        self.hypervisor.resolve(uuid).await
    }

    fn cached(&self, uuid: &str) -> Option<MachineId> {
        self.index.read().ok()?.get(uuid).cloned()
    }

    /// Rereads every machine from the hypervisor, rebuilds the index and
    /// reports whatever changed state since the last pass.
    pub async fn refresh(&self) -> Result<Vec<Machine>> {
        let machines = self.hypervisor.list().await?;

        let index: HashMap<String, MachineId> = machines.iter().map(|m| (m.id.uuid.clone(), m.id.clone())).collect();
        let changes = self.record_states(&machines);
        if let Ok(mut held) = self.index.write() {
            *held = index;
        }
        // Keep only the locks of machines that still exist or are held right
        // now, so a node that churns through machines does not leak one entry
        // per machine it ever saw.
        if let Ok(mut locks) = self.locks.lock() {
            let known = self.index.read().ok();
            locks.retain(|uuid, lock| {
                Arc::strong_count(lock) > 1 || known.as_ref().is_some_and(|k| k.contains_key(uuid))
            });
        }

        for (uuid, previous, current) in changes {
            tracing::info!(machine = %uuid, from = previous.as_str(), to = current.as_str(), "machine state changed");
            self.push_state_change(&uuid, previous, current);
        }
        Ok(machines)
    }

    /// Updates the remembered states, returning what changed.
    fn record_states(&self, machines: &[Machine]) -> Vec<(String, MachineState, MachineState)> {
        let Ok(mut states) = self.states.write() else { return Vec::new() };
        let mut changes = Vec::new();
        for machine in machines {
            let previous = states.insert(machine.id.uuid.clone(), machine.state);
            match previous {
                Some(before) if before != machine.state => {
                    changes.push((machine.id.uuid.clone(), before, machine.state));
                }
                // A machine seen for the first time is not a change: at boot
                // every machine would otherwise look as though it had just
                // started.
                _ => {}
            }
        }
        let present: std::collections::HashSet<&str> = machines.iter().map(|m| m.id.uuid.as_str()).collect();
        states.retain(|uuid, _| present.contains(uuid.as_str()));
        changes
    }

    /// Every machine this agent manages, from a fresh read.
    pub async fn list(&self) -> Result<Vec<Machine>> {
        self.refresh().await
    }

    pub async fn get(&self, uuid: &str) -> Result<Machine> {
        let id = self.resolve(uuid).await?;
        match self.hypervisor.get(&id).await {
            // The machine moved or was deleted behind the agent's back; one
            // refresh tells which.
            Err(e) if e.is_not_found() => {
                self.refresh().await?;
                let id = self.cached(uuid).ok_or_else(|| HypervisorError::not_found("machine", uuid))?;
                self.hypervisor.get(&id).await
            }
            other => other,
        }
    }

    // --- serialisation -----------------------------------------------------

    /// Takes the machine's lock, waiting for whatever else holds it.
    ///
    /// The guard is owned so it can be held across the awaits of a long
    /// operation such as a backup.
    pub async fn guard(&self, uuid: &str) -> OwnedMutexGuard<()> {
        let lock = {
            let mut locks = self.locks.lock().unwrap_or_else(|e| e.into_inner());
            Arc::clone(locks.entry(uuid.to_string()).or_default())
        };
        lock.lock_owned().await
    }

    // --- lifecycle ---------------------------------------------------------

    /// Creates a machine and waits for the hypervisor to finish building it.
    ///
    /// The outcome is reported to the Panel either way: an agent that is
    /// restarted mid-creation is the one case where the Panel would otherwise
    /// wait for ever.
    pub async fn create(&self, request: &CreateRequest, actor: &Actor) -> Result<Machine> {
        let _guard = self.guard(&request.uuid).await;
        let result = self.create_inner(request).await;
        match &result {
            Ok(machine) => {
                self.report_provision(
                    &request.uuid,
                    &ProvisionReport::success(&machine.id.node, machine.id.id.clone()),
                );
                self.record(
                    Activity::new("machine.created")
                        .machine(&request.uuid)
                        .user(actor.user.clone())
                        .from(actor.ip.clone())
                        .with("kind", request.kind.as_str())
                        .with("id", machine.id.id.clone()),
                );
            }
            Err(e) => self.report_provision(&request.uuid, &ProvisionReport::failure(e)),
        }
        result
    }

    async fn create_inner(&self, request: &CreateRequest) -> Result<Machine> {
        let (id, task) = self.hypervisor.create(request).await?;
        self.hypervisor.wait_for_task(&task).await?;
        if let Ok(mut index) = self.index.write() {
            index.insert(id.uuid.clone(), id.clone());
        }
        let machine = self.hypervisor.get(&id).await?;
        self.bind_addresses(&machine);
        Ok(machine)
    }

    /// Applies a specification to an existing machine.
    pub async fn reconfigure(&self, uuid: &str, spec: &MachineSpec, actor: &Actor) -> Result<Machine> {
        let _guard = self.guard(uuid).await;
        let id = self.resolve(uuid).await?;
        self.hypervisor.reconfigure(&id, spec).await?;
        let machine = self.hypervisor.get(&id).await?;
        // Interfaces may have been added, removed or moved to another bridge.
        self.rebind_addresses(&machine);
        self.record(
            Activity::new("machine.reconfigured").machine(uuid).user(actor.user.clone()).from(actor.ip.clone()),
        );
        Ok(machine)
    }

    /// Deletes a machine and everything this agent held for it.
    pub async fn delete(&self, uuid: &str, opts: &DeleteOptions, actor: &Actor) -> Result<()> {
        let _guard = self.guard(uuid).await;
        let id = self.resolve(uuid).await?;
        let task = self.hypervisor.delete(&id, opts).await?;
        self.hypervisor.wait_for_task(&task).await?;
        self.sweep_backups(&id, opts).await;

        if let Ok(mut index) = self.index.write() {
            index.remove(uuid);
        }
        if let Ok(mut states) = self.states.write() {
            states.remove(uuid);
        }
        if let Err(e) = self.network.release_machine(uuid) {
            // The machine is gone either way; a lease file that could not be
            // written is worth a line, not a failed deletion.
            tracing::warn!(machine = %uuid, error = %e, "unable to release the addresses of a deleted machine");
        }
        self.record(Activity::new("machine.deleted").machine(uuid).user(actor.user.clone()).from(actor.ip.clone()));
        Ok(())
    }

    /// Deletes the archives of a machine that has just been deleted, when
    /// `backups.remove_on_machine_delete` says to and the request did not ask
    /// for them to be kept.
    ///
    /// A failure here is logged rather than returned: the machine is already
    /// gone, and telling the Panel the deletion failed would be worse than
    /// leaving an archive behind. A protected archive is left alone, which is
    /// what protecting it meant.
    async fn sweep_backups(&self, id: &MachineId, opts: &DeleteOptions) {
        if opts.keep_backups || !crate::config::get().backups.remove_on_machine_delete {
            return;
        }
        let archives = match self.hypervisor.backups(Some(&id.id)).await {
            Ok(archives) => archives,
            Err(e) => {
                tracing::warn!(machine = %id, error = %e, "unable to list the backups of a deleted machine");
                return;
            }
        };
        for archive in archives.iter().filter(|a| !a.protected) {
            match self.hypervisor.backup_delete(archive).await {
                Ok(()) => tracing::info!(machine = %id, backup = %archive.id, "deleted a backup with its machine"),
                Err(e) => tracing::warn!(machine = %id, backup = %archive.id, error = %e, "unable to delete a backup"),
            }
        }
    }

    /// Starts, stops, reboots or resets a machine.
    ///
    /// The graceful actions are given `machines.shutdown_timeout` seconds
    /// before the hypervisor is told to give up, so a guest that ignores the
    /// request does not leave the operation hanging for ever.
    pub async fn power(&self, uuid: &str, action: PowerAction, actor: &Actor) -> Result<Machine> {
        let _guard = self.guard(uuid).await;
        let id = self.resolve(uuid).await?;
        let timeout = Some(crate::config::get().machines.shutdown_timeout);
        if let Some(task) = self.hypervisor.power(&id, action, timeout).await?
            && let Err(e) = self.hypervisor.wait_for_task(&task).await
        {
            // Some hypervisors accept a power action they cannot carry out and
            // only fail the task: Proxmox answers a start on a running virtual
            // machine with a task identifier, then fails it with "already
            // running". The machine itself settles it — if it is already where
            // it was asked to be, the caller got what it wanted.
            let state = self.hypervisor.get(&id).await.map(|m| m.state).unwrap_or_default();
            if !action.satisfied_by(state) {
                return Err(e);
            }
            tracing::debug!(machine = %id, action = action.as_str(), "the machine was already where it was asked to be");
        }
        let machine = self.hypervisor.get(&id).await?;
        self.note_state(uuid, machine.state);
        self.record(
            Activity::new("machine.power")
                .machine(uuid)
                .user(actor.user.clone())
                .from(actor.ip.clone())
                .with("action", action.as_str())
                .with("state", machine.state.as_str()),
        );
        Ok(machine)
    }

    /// Copies a machine, giving the copy its own Panel identifier.
    pub async fn clone_machine(&self, uuid: &str, opts: &CloneOptions, actor: &Actor) -> Result<Machine> {
        let _guard = self.guard(uuid).await;
        let id = self.resolve(uuid).await?;
        let (copy, task) = self.hypervisor.clone_machine(&id, opts).await?;
        self.hypervisor.wait_for_task(&task).await?;
        if let Ok(mut index) = self.index.write() {
            index.insert(copy.uuid.clone(), copy.clone());
        }
        let machine = self.hypervisor.get(&copy).await?;
        // The copy has its own interfaces, with their own addresses.
        self.bind_addresses(&machine);
        self.record(
            Activity::new("machine.cloned")
                .machine(uuid)
                .user(actor.user.clone())
                .from(actor.ip.clone())
                .with("into", opts.uuid.clone())
                .with("full", opts.full),
        );
        Ok(machine)
    }

    /// Turns a machine into a model to clone from. It can no longer be
    /// started.
    pub async fn make_template(&self, uuid: &str, actor: &Actor) -> Result<Machine> {
        let _guard = self.guard(uuid).await;
        let id = self.resolve(uuid).await?;
        let task = self.hypervisor.make_template(&id).await?;
        self.hypervisor.wait_for_task(&task).await?;
        self.record(Activity::new("machine.templated").machine(uuid).user(actor.user.clone()).from(actor.ip.clone()));
        self.hypervisor.get(&id).await
    }

    /// Moves a machine to another node of the cluster.
    pub async fn migrate(&self, uuid: &str, opts: &MigrateOptions, actor: &Actor) -> Result<Machine> {
        let _guard = self.guard(uuid).await;
        let id = self.resolve(uuid).await?;
        let task = self.hypervisor.migrate(&id, opts).await?;
        self.hypervisor.wait_for_task(&task).await?;
        // The machine now lives somewhere else; the index must be told.
        self.refresh().await?;
        let moved = self.cached(uuid).ok_or_else(|| HypervisorError::not_found("machine", uuid))?;
        self.record(
            Activity::new("machine.migrated")
                .machine(uuid)
                .user(actor.user.clone())
                .from(actor.ip.clone())
                .with("to", opts.target_node.clone())
                .with("online", opts.online),
        );
        self.hypervisor.get(&moved).await
    }

    pub async fn resize_disk(&self, uuid: &str, slot: &str, size: u64, actor: &Actor) -> Result<()> {
        let _guard = self.guard(uuid).await;
        let id = self.resolve(uuid).await?;
        let task = self.hypervisor.resize_disk(&id, slot, size).await?;
        self.hypervisor.wait_for_task(&task).await?;
        self.record(
            Activity::new("machine.disk.resized")
                .machine(uuid)
                .user(actor.user.clone())
                .from(actor.ip.clone())
                .with("slot", slot)
                .with("size", size),
        );
        Ok(())
    }

    pub async fn move_disk(
        &self,
        uuid: &str,
        slot: &str,
        storage: &str,
        delete_source: bool,
        actor: &Actor,
    ) -> Result<()> {
        let _guard = self.guard(uuid).await;
        let id = self.resolve(uuid).await?;
        let task = self.hypervisor.move_disk(&id, slot, storage, delete_source).await?;
        self.hypervisor.wait_for_task(&task).await?;
        self.record(
            Activity::new("machine.disk.moved")
                .machine(uuid)
                .user(actor.user.clone())
                .from(actor.ip.clone())
                .with("slot", slot)
                .with("storage", storage),
        );
        Ok(())
    }

    // --- snapshots ---------------------------------------------------------

    pub async fn snapshots(&self, uuid: &str) -> Result<Vec<Snapshot>> {
        let id = self.resolve(uuid).await?;
        self.hypervisor.snapshots(&id).await
    }

    pub async fn snapshot_create(&self, uuid: &str, name: &str, opts: &SnapshotOptions, actor: &Actor) -> Result<()> {
        let _guard = self.guard(uuid).await;
        let id = self.resolve(uuid).await?;
        let task = self.hypervisor.snapshot_create(&id, name, opts).await?;
        self.hypervisor.wait_for_task(&task).await?;
        self.record(
            Activity::new("machine.snapshot.created")
                .machine(uuid)
                .user(actor.user.clone())
                .from(actor.ip.clone())
                .with("name", name)
                .with("memory", opts.with_memory),
        );
        Ok(())
    }

    pub async fn snapshot_delete(&self, uuid: &str, name: &str, actor: &Actor) -> Result<()> {
        let _guard = self.guard(uuid).await;
        let id = self.resolve(uuid).await?;
        let task = self.hypervisor.snapshot_delete(&id, name).await?;
        self.hypervisor.wait_for_task(&task).await?;
        self.record(
            Activity::new("machine.snapshot.deleted")
                .machine(uuid)
                .user(actor.user.clone())
                .from(actor.ip.clone())
                .with("name", name),
        );
        Ok(())
    }

    /// Returns a machine to a snapshot, discarding everything since.
    pub async fn snapshot_rollback(&self, uuid: &str, name: &str, actor: &Actor) -> Result<Machine> {
        let _guard = self.guard(uuid).await;
        let id = self.resolve(uuid).await?;
        let task = self.hypervisor.snapshot_rollback(&id, name).await?;
        self.hypervisor.wait_for_task(&task).await?;
        let machine = self.hypervisor.get(&id).await?;
        self.note_state(uuid, machine.state);
        // Rolling back restores the configuration the snapshot held, so the
        // interfaces may have gone back to older addresses.
        self.rebind_addresses(&machine);
        self.record(
            Activity::new("machine.snapshot.rolled-back")
                .machine(uuid)
                .user(actor.user.clone())
                .from(actor.ip.clone())
                .with("name", name),
        );
        Ok(machine)
    }

    // --- backups -----------------------------------------------------------

    /// Archives of one machine, or of every machine when `uuid` is `None`.
    pub async fn backups(&self, uuid: Option<&str>) -> Result<Vec<Backup>> {
        let machine = match uuid {
            Some(uuid) => Some(self.resolve(uuid).await?.id),
            None => None,
        };
        self.hypervisor.backups(machine.as_ref()).await
    }

    /// Takes a backup and tells the Panel how it went.
    pub async fn backup_create(&self, uuid: &str, opts: &BackupOptions, actor: &Actor) -> Result<TaskRef> {
        let _guard = self.guard(uuid).await;
        let _slot = self.backup_slot().await;
        let id = self.resolve(uuid).await?;
        let task = self.hypervisor.backup_create(&id, opts).await?;
        let result = self.hypervisor.wait_for_task(&task).await;

        match &result {
            Ok(_) => {
                // The archive is whatever the storage now holds most recently
                // for this machine; the hypervisor names it, not the agent.
                let archive = self.latest_backup(&id.id).await;
                self.report_backup(
                    uuid,
                    &archive
                        .as_ref()
                        .map(|b| BackupReport::success(&b.id, b.size))
                        .unwrap_or_else(|| BackupReport::success("", 0)),
                );
                self.record(
                    Activity::new("machine.backup.created")
                        .machine(uuid)
                        .user(actor.user.clone())
                        .from(actor.ip.clone())
                        .with("storage", opts.storage.clone().unwrap_or_default()),
                );
            }
            Err(e) => self.report_backup(uuid, &BackupReport::failure(e)),
        }
        result.map(|_| task)
    }

    /// Waits for a free backup slot. The permit is held for as long as the
    /// job runs, so `backups.max_concurrent` bounds what the node's storage
    /// is asked to do at once rather than how many requests arrive.
    async fn backup_slot(&self) -> tokio::sync::SemaphorePermit<'_> {
        if self.backup_slots.available_permits() == 0 {
            tracing::debug!("waiting for a free backup slot");
        }
        self.backup_slots.acquire().await.expect("the backup semaphore is never closed")
    }

    async fn latest_backup(&self, machine: &NativeId) -> Option<Backup> {
        self.hypervisor.backups(Some(machine)).await.ok()?.into_iter().max_by_key(|b| b.created)
    }

    pub async fn backup_delete(&self, backup: &Backup, actor: &Actor) -> Result<()> {
        self.hypervisor.backup_delete(backup).await?;
        self.record(
            Activity::new("machine.backup.deleted")
                .user(actor.user.clone())
                .from(actor.ip.clone())
                .with("backup", backup.id.clone()),
        );
        Ok(())
    }

    pub async fn backup_protect(&self, backup: &Backup, protected: bool) -> Result<()> {
        self.hypervisor.backup_protect(backup, protected).await
    }

    /// Restores an archive over an existing machine.
    pub async fn backup_restore(&self, uuid: &str, opts: &RestoreOptions, actor: &Actor) -> Result<Machine> {
        let _guard = self.guard(uuid).await;
        let _slot = self.backup_slot().await;
        let id = self.resolve(uuid).await?;
        let task = self.hypervisor.backup_restore(&id, opts).await?;
        let result = self.hypervisor.wait_for_task(&task).await;
        let error = result.as_ref().err().map(|e| e.to_string()).unwrap_or_default();
        if let Some(client) = self.remote.clone() {
            let backup = opts.backup.clone();
            let successful = result.is_ok();
            tokio::spawn(async move {
                if let Err(e) = client.report_restore(&backup, successful, &error).await {
                    tracing::warn!(error = %e, "unable to report a restoration to the panel");
                }
            });
        }
        result?;

        let machine = self.hypervisor.get(&id).await?;
        self.rebind_addresses(&machine);
        self.record(
            Activity::new("machine.backup.restored")
                .machine(uuid)
                .user(actor.user.clone())
                .from(actor.ip.clone())
                .with("backup", opts.backup.clone()),
        );
        Ok(machine)
    }

    // --- console, metrics, guest -------------------------------------------

    /// Opens a console on the hypervisor.
    ///
    /// The endpoint it returns carries a short-lived credential and is meant
    /// for the agent's own proxy, never for a browser.
    pub async fn console(&self, uuid: &str, kind: ConsoleKind) -> Result<ConsoleEndpoint> {
        let id = self.resolve(uuid).await?;
        self.hypervisor.console(&id, kind).await
    }

    pub async fn stats(&self) -> Result<Vec<MachineStats>> {
        self.hypervisor.stats().await
    }

    pub async fn guest_interfaces(&self, uuid: &str) -> Result<Vec<GuestInterface>> {
        let id = self.resolve(uuid).await?;
        self.hypervisor.guest_interfaces(&id).await
    }

    // --- addresses ---------------------------------------------------------

    /// Records the addresses a machine's interfaces hold.
    ///
    /// Only bridges an address pool covers are touched. An interface on a
    /// bridge the agent was given no pool for is the operator's business, and
    /// gets no binding and no complaint.
    fn bind_addresses(&self, machine: &Machine) {
        for nic in &machine.spec.networks {
            let Some(mac) = nic.mac else { continue };
            if self.network.config().pools_for(&nic.bridge).next().is_none() {
                continue;
            }
            let wanted = static_address(machine, nic.index);
            // An address chosen outside every pool of the bridge is left
            // alone: it was not this agent's to hand out.
            if let Some(address) = wanted
                && !self.network.config().pools_for(&nic.bridge).any(|p| p.contains(address))
            {
                continue;
            }
            match self.network.allocate_on_bridge(&nic.bridge, mac, Some(&machine.id.uuid), wanted) {
                Ok(binding) => {
                    tracing::debug!(machine = %machine.id.uuid, %mac, address = %binding.address, "bound an address")
                }
                Err(e) => {
                    tracing::warn!(machine = %machine.id.uuid, %mac, bridge = %nic.bridge, error = %format!("{e:#}"), "unable to bind an address")
                }
            }
        }
    }

    /// Rebinds after a change that may have moved or removed interfaces.
    ///
    /// Releasing first is what makes an interface that was deleted, or moved
    /// to another bridge, give its address back instead of holding it for
    /// ever.
    fn rebind_addresses(&self, machine: &Machine) {
        if let Err(e) = self.network.release_machine(&machine.id.uuid) {
            tracing::warn!(machine = %machine.id.uuid, error = %e, "unable to release addresses before rebinding");
            return;
        }
        self.bind_addresses(machine);
    }

    // --- reporting ---------------------------------------------------------

    fn note_state(&self, uuid: &str, state: MachineState) {
        let previous = self.states.write().ok().and_then(|mut s| s.insert(uuid.to_string(), state));
        if let Some(before) = previous
            && before != state
        {
            self.push_state_change(uuid, before, state);
        }
    }

    /// Tells the Panel a machine changed state, without making the caller
    /// wait for it.
    fn push_state_change(&self, uuid: &str, previous: MachineState, current: MachineState) {
        let Some(client) = self.remote.clone() else { return };
        let uuid = uuid.to_string();
        tokio::spawn(async move {
            if let Err(e) = client.push_state_change(&uuid, &StateChange { previous, current }).await {
                tracing::debug!(machine = %uuid, error = %e, "unable to push a state change to the panel");
            }
        });
    }

    fn report_provision(&self, uuid: &str, report: &ProvisionReport) {
        let Some(client) = self.remote.clone() else { return };
        let (uuid, report) = (uuid.to_string(), report.clone());
        tokio::spawn(async move {
            if let Err(e) = client.report_provision(&uuid, &report).await {
                tracing::warn!(machine = %uuid, error = %e, "unable to report a provisioning to the panel");
            }
        });
    }

    fn report_backup(&self, uuid: &str, report: &BackupReport) {
        let Some(client) = self.remote.clone() else { return };
        let (uuid, report) = (uuid.to_string(), report.clone());
        tokio::spawn(async move {
            if let Err(e) = client.report_backup(&uuid, &report).await {
                tracing::warn!(machine = %uuid, error = %e, "unable to report a backup to the panel");
            }
        });
    }

    /// Writes an entry to the Panel's audit log.
    ///
    /// Sent in the background on purpose: an operation that succeeded must not
    /// be reported as failed because the Panel was slow to acknowledge the log
    /// line about it.
    fn record(&self, activity: Activity) {
        tracing::debug!(event = %activity.event, machine = activity.machine.as_deref().unwrap_or("-"), "activity");
        let Some(client) = self.remote.clone() else { return };
        tokio::spawn(async move {
            if let Err(e) = client.send_activity(std::slice::from_ref(&activity)).await {
                tracing::debug!(event = %activity.event, error = %e, "unable to send an activity entry");
            }
        });
    }
}

/// The statically configured IPv4 address of one interface, wherever it was
/// written: a virtual machine carries it in cloud-init, a container directly
/// on the interface.
fn static_address(machine: &Machine, index: u8) -> Option<IpAddr> {
    let from_cloud_init = machine
        .spec
        .cloud_init
        .as_ref()
        .and_then(|ci| ci.ip_configs.iter().find(|c| c.index == index))
        .and_then(|c| c.static_v4());
    let from_interface =
        machine.spec.networks.iter().find(|n| n.index == index).and_then(|n| n.ip.as_ref()).and_then(|c| c.static_v4());
    from_cloud_init.or(from_interface).map(IpAddr::V4)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hypervisor::{AddressMode, CloudInit, IpConfig, MachineKind, NicSpec};

    fn machine_with(networks: Vec<NicSpec>, cloud_init: Option<CloudInit>) -> Machine {
        Machine {
            id: MachineId { uuid: "m1".into(), node: "pve".into(), id: 101.into(), kind: MachineKind::Qemu },
            name: "test".into(),
            state: MachineState::Stopped,
            uptime: 0,
            template: false,
            lock: None,
            tags: vec![],
            spec: MachineSpec { networks, cloud_init, ..Default::default() },
        }
    }

    fn static_v4(index: u8, cidr: &str) -> IpConfig {
        IpConfig {
            index,
            v4: AddressMode::Static { address: cidr.parse().unwrap(), gateway: None },
            v6: AddressMode::None,
        }
    }

    #[test]
    fn a_virtual_machine_carries_its_address_in_cloud_init() {
        let machine = machine_with(
            vec![NicSpec { index: 0, bridge: "vmbr0".into(), ..Default::default() }],
            Some(CloudInit { ip_configs: vec![static_v4(0, "192.0.2.50/24")], ..Default::default() }),
        );
        assert_eq!(static_address(&machine, 0), Some("192.0.2.50".parse().unwrap()));
        assert_eq!(static_address(&machine, 1), None);
    }

    #[test]
    fn a_container_carries_it_on_the_interface_itself() {
        let machine = machine_with(
            vec![NicSpec {
                index: 0,
                bridge: "vmbr0".into(),
                ip: Some(static_v4(0, "198.51.100.7/24")),
                ..Default::default()
            }],
            None,
        );
        assert_eq!(static_address(&machine, 0), Some("198.51.100.7".parse().unwrap()));
    }

    #[test]
    fn an_interface_left_on_dhcp_asks_for_no_particular_address() {
        let machine = machine_with(
            vec![NicSpec { index: 0, bridge: "vmbr0".into(), ..Default::default() }],
            Some(CloudInit {
                ip_configs: vec![IpConfig { index: 0, v4: AddressMode::Dhcp, v6: AddressMode::None }],
                ..Default::default()
            }),
        );
        assert_eq!(static_address(&machine, 0), None);
    }
}
