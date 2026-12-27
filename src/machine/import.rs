//! Taking over a machine that already exists.
//!
//! A node is almost never empty when a Panel is pointed at it. There are
//! guests on it that predate the agent, built by hand or by whatever managed
//! the node before, and the alternative to adopting them is rebuilding them —
//! which for a machine that has been serving for a year is not an alternative
//! at all.
//!
//! So the agent links instead of rebuilding. Linking writes one tag, the
//! identifier the Panel will know the machine by, and reads everything back:
//! processor, memory, disks, interfaces, cloud-init, snapshots, archives, and
//! the addresses the guest itself reports. The Panel gets a complete machine
//! in one answer, and the guest never stops running.
//!
//! # Why nothing else is written
//!
//! The temptation is to normalise an imported machine — rename it, move its
//! disks onto the configured storage, give it the Panel's defaults. All of
//! that is destructive on a guest somebody else built, and none of it is
//! needed to manage it afterwards: the Panel can ask for any of it as an
//! ordinary reconfiguration, once a human has seen what the machine actually
//! is. Import reads; only the tag is written.
//!
//! Releasing is the same operation backwards, and is why importing is safe to
//! try: it erases the tag and leaves the machine exactly as it was found.

use serde::{Deserialize, Serialize};

use crate::hypervisor::{Backup, GuestInterface, HypervisorError, Machine, MachineKind, NativeId, Result, Snapshot};
use crate::machine::{Actor, Manager};
use crate::remote::Activity;

/// Which guest to take over, and what the Panel will call it from now on.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ImportRequest {
    /// Identifier the Panel knows the machine by. Written to the machine, and
    /// the only name the Panel ever uses for it afterwards.
    pub uuid: String,
    /// The hypervisor's own number for the guest, as `GET
    /// /api/machines/importable` reports it.
    pub id: NativeId,
    /// Node it lives on. `None` means the node this agent runs on.
    #[serde(default)]
    pub node: Option<String>,
    /// Refuses the import unless the guest is of this kind.
    ///
    /// A Panel that has shown a user "container 110" should not silently link
    /// a virtual machine, which is what it would get if 110 had been deleted
    /// and the number reused in between.
    #[serde(default)]
    pub kind: Option<MachineKind>,
}

/// Everything the Panel needs to record a machine it has just taken over.
///
/// Gathered in one answer rather than left to four more calls, because a
/// Panel that has just linked a machine needs all of it at once: the
/// specification to show, the snapshots and archives to list, and the
/// addresses the guest actually holds so its network can be reconciled with
/// what the hypervisor believes.
#[derive(Debug, Clone, Serialize)]
pub struct Import {
    pub machine: Machine,
    pub snapshots: Vec<Snapshot>,
    /// Archives already held on this node for the guest, under the number it
    /// has always had.
    pub backups: Vec<Backup>,
    /// What the guest itself reports, when a guest agent answers. Empty is an
    /// ordinary answer: most machines do not run one.
    pub interfaces: Vec<GuestInterface>,
}

impl Manager {
    /// Guests on the hypervisor that belong to no Panel.
    pub async fn importable(&self) -> Result<Vec<Machine>> {
        self.hypervisor().discover().await
    }

    /// Links an existing guest to a Panel identifier and reads it back whole.
    pub async fn import(&self, request: &ImportRequest, actor: &Actor) -> Result<Import> {
        let _guard = self.guard(&request.uuid).await;
        // A uuid that already names a machine on this node would otherwise
        // leave two guests answering to it, and the loser would be whichever
        // the next listing happened to read second.
        if let Ok(existing) = self.hypervisor().resolve(&request.uuid).await {
            return Err(HypervisorError::Conflict(format!(
                "the identifier {} already belongs to the machine {} on this node",
                request.uuid, existing
            )));
        }

        let found = self.candidate(request).await?;
        self.hypervisor().adopt(&found.id, &request.uuid).await?;
        // Read the identifier back out of the hypervisor rather than assuming
        // the write took: a tag Proxmox rejected would otherwise leave the
        // Panel believing it owns a machine that answers to nobody.
        let id = self.hypervisor().resolve(&request.uuid).await.map_err(|_| HypervisorError::Api {
            status: 500,
            message: format!("the machine {} did not keep the identifier it was given", found.id),
        })?;

        if let Ok(mut index) = self.index.write() {
            index.insert(id.uuid.clone(), id.clone());
        }
        let machine = self.hypervisor().get(&id).await?;
        // The addresses it already holds are now this agent's to account for,
        // so nothing it hands out later collides with them.
        self.bind_addresses(&machine);

        let (snapshots, backups, interfaces) = tokio::join!(
            self.hypervisor().snapshots(&id),
            self.hypervisor().backups(Some(&id.id)),
            self.hypervisor().guest_interfaces(&id),
        );
        self.record(
            Activity::new("machine.imported")
                .machine(&request.uuid)
                .user(actor.user.clone())
                .from(actor.ip.clone())
                .with("kind", id.kind.as_str())
                .with("node", id.node.clone())
                .with("id", id.id.clone()),
        );
        tracing::info!(machine = %id, name = %machine.name, "took over a machine that already existed");

        Ok(Import {
            machine,
            // None of these are worth failing an import that has already
            // happened: the machine is linked either way, and the Panel can
            // ask again for whatever a momentary failure cost it.
            snapshots: optional("snapshots", &id.uuid, snapshots),
            backups: optional("backups", &id.uuid, backups),
            interfaces: optional("interfaces", &id.uuid, interfaces),
        })
    }

    /// The guest a request names, from among those no Panel owns.
    async fn candidate(&self, request: &ImportRequest) -> Result<Machine> {
        if let Some(found) = self.importable().await?.into_iter().find(|m| names(request, m)) {
            return match wrong_kind(request, &found) {
                Some(refusal) => Err(refusal),
                None => Ok(found),
            };
        }

        // Not importable either because it is already linked — worth saying
        // which Panel machine it is — or because it is not there at all.
        match self.hypervisor().list().await?.into_iter().find(|m| names(request, m)) {
            Some(taken) => Err(HypervisorError::Conflict(format!(
                "the machine {} is already linked, as {}",
                taken.id, taken.id.uuid
            ))),
            None => Err(HypervisorError::not_found("machine", &request.id)),
        }
    }

    /// Stops managing a machine without touching the machine itself.
    ///
    /// Everything the agent held for it goes: the identifier on the guest, the
    /// index entry, and the addresses bound in its name. The guest keeps
    /// running, and can be imported again later — by this Panel or another.
    pub async fn release(&self, uuid: &str, actor: &Actor) -> Result<Machine> {
        let _guard = self.guard(uuid).await;
        let id = self.resolve(uuid).await?;
        // Read it before it stops being ours, so the answer describes what was
        // let go rather than what is left.
        let machine = self.hypervisor().get(&id).await?;
        self.hypervisor().release(&id).await?;

        if let Ok(mut index) = self.index.write() {
            index.remove(uuid);
        }
        if let Ok(mut states) = self.states.write() {
            states.remove(uuid);
        }
        if let Err(e) = self.network().release_machine(uuid) {
            tracing::warn!(machine = %uuid, error = %e, "unable to release the addresses of a released machine");
        }
        self.record(
            Activity::new("machine.released")
                .machine(uuid)
                .user(actor.user.clone())
                .from(actor.ip.clone())
                .with("id", id.id.clone()),
        );
        tracing::info!(machine = %id, "stopped managing a machine, leaving it as it was");
        Ok(machine)
    }
}

/// Whether a request names this machine.
///
/// A number alone is enough on a single node and ambiguous across a cluster,
/// where two nodes may both have a guest 110. Naming the node narrows it;
/// leaving it out accepts whichever node answers, which is what a Panel
/// driving one node at a time means.
fn names(request: &ImportRequest, machine: &Machine) -> bool {
    machine.id.id == request.id && request.node.as_deref().is_none_or(|node| node == machine.id.node)
}

/// The refusal a request's `kind` earns when the guest is not of that kind.
fn wrong_kind(request: &ImportRequest, machine: &Machine) -> Option<HypervisorError> {
    let asked = request.kind?;
    (asked != machine.id.kind).then(|| {
        HypervisorError::Conflict(format!(
            "the machine {} is a {}, not a {}",
            machine.id,
            machine.id.kind.as_str(),
            asked.as_str()
        ))
    })
}

/// Keeps what was read and notes what was not, for the parts of an import
/// that are nice to have rather than necessary.
fn optional<T>(what: &str, machine: &str, result: Result<Vec<T>>) -> Vec<T> {
    match result {
        Ok(values) => values,
        Err(e) => {
            tracing::debug!(%machine, error = %e, "unable to read the {what} of an imported machine");
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hypervisor::{MachineId, MachineSpec, MachineState};

    fn machine(node: &str, id: u32, kind: MachineKind) -> Machine {
        Machine {
            id: MachineId { uuid: String::new(), node: node.into(), id: id.into(), kind },
            name: "mail".into(),
            state: MachineState::Running,
            uptime: 86_400,
            template: false,
            lock: None,
            tags: vec!["production".into()],
            spec: MachineSpec::default(),
        }
    }

    fn request(id: u32, node: Option<&str>) -> ImportRequest {
        ImportRequest { uuid: "m1".into(), id: id.into(), node: node.map(str::to_string), kind: None }
    }

    #[test]
    fn a_request_without_a_node_takes_whichever_node_has_the_guest() {
        let found = machine("pve2", 110, MachineKind::Qemu);
        assert!(names(&request(110, None), &found));
        assert!(names(&request(110, Some("pve2")), &found));
        assert!(!names(&request(110, Some("pve1")), &found), "a cluster can have a 110 on every node");
        assert!(!names(&request(111, None), &found));
    }

    #[test]
    fn an_import_can_insist_on_the_kind_it_was_shown() {
        // The guard is for a number that was reused: the Panel showed a
        // container 110, and by the time somebody clicked, 110 was a virtual
        // machine. A request that names no kind takes what is there.
        let found = machine("pve1", 110, MachineKind::Qemu);
        assert!(wrong_kind(&request(110, None), &found).is_none());

        let asked = ImportRequest { kind: Some(MachineKind::Qemu), ..request(110, None) };
        assert!(wrong_kind(&asked, &found).is_none());

        let asked = ImportRequest { kind: Some(MachineKind::Container), ..request(110, None) };
        let refusal = wrong_kind(&asked, &found).expect("a kind that does not match is refused");
        assert_eq!(refusal.status(), 409);
        assert_eq!(refusal.to_string(), "the machine pve1/qemu:110 is a qemu, not a container");
    }
}
