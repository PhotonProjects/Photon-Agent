//! Keeping the Panel and the hypervisor from drifting apart.
//!
//! The agent reconciles in one direction only: it brings machines to the
//! state the Panel asked for, and it tells the Panel what it sees. It never
//! creates or deletes a machine on its own.
//!
//! That restraint is deliberate. A sync loop that creates what it believes is
//! missing will, the first time the Panel answers an empty list through a
//! misconfigured proxy, decide every machine on the node is missing. Creating
//! and deleting stay explicit calls, where a mistake is one machine rather
//! than all of them.

use std::sync::Arc;
use std::time::Duration;

use crate::hypervisor::{Machine, MachineState, PowerAction};
use crate::machine::{Actor, Manager};
use crate::remote::{DEFAULT_PAGE_SIZE, NodeReport, RawMachineData};

/// How long a failed pass waits before the next one, instead of hammering a
/// Panel or a hypervisor that is having a bad minute.
const FAILURE_BACKOFF: Duration = Duration::from_secs(15);

/// Runs once at startup.
///
/// Telling the Panel what this node is comes first: until it knows the
/// storages, bridges and processor models that exist here, it cannot offer a
/// usable form for creating anything.
pub async fn boot(manager: Arc<Manager>) {
    if let Err(e) = manager.refresh().await {
        tracing::warn!(error = %e, "unable to read the machines of the hypervisor at startup");
    }
    let Some(client) = manager.remote().cloned() else {
        tracing::info!("no panel is configured; this node is driven through its own API only");
        return;
    };
    // Operations interrupted by a restart never reported their outcome, and
    // the Panel would show them as in progress for ever.
    if let Err(e) = client.reset_machine_states().await {
        tracing::warn!(error = %e, "unable to clear the states of interrupted operations");
    }
    match node_report(&manager).await {
        Ok(report) => {
            if let Err(e) = client.report_node(&report).await {
                tracing::warn!(error = %e, "unable to describe this node to the panel");
            } else {
                tracing::info!(
                    storages = report.storages.len(),
                    bridges = report.bridges.len(),
                    "described this node to the panel"
                );
            }
        }
        Err(e) => tracing::warn!(error = %e, "unable to collect what this node offers"),
    }
}

/// Reconciles for as long as the agent runs.
pub async fn run(manager: Arc<Manager>, interval: Duration) {
    let interval = interval.max(Duration::from_secs(5));
    loop {
        let failed = pass(&manager).await.is_err();
        tokio::time::sleep(if failed { interval.max(FAILURE_BACKOFF) } else { interval }).await;
    }
}

/// One reconciliation.
async fn pass(manager: &Arc<Manager>) -> anyhow::Result<()> {
    // Reading the hypervisor also refreshes the index and pushes whatever
    // changed state since the last pass.
    let machines = manager.refresh().await?;

    let Some(client) = manager.remote() else { return Ok(()) };
    let wanted = client.machines(DEFAULT_PAGE_SIZE).await?;
    tracing::debug!(panel = wanted.len(), hypervisor = machines.len(), "reconciling");

    for definition in &wanted {
        let Some(machine) = machines.iter().find(|m| m.id.uuid == definition.uuid) else {
            // The Panel knows a machine this node does not have. Creating it
            // is an explicit call, not something a loop decides.
            tracing::debug!(machine = %definition.uuid, "the panel knows a machine this node does not have");
            continue;
        };
        if let Err(e) = apply(manager, definition, machine).await {
            tracing::warn!(machine = %definition.uuid, error = %e, "unable to bring a machine to the state the panel asked for");
        }
    }

    for machine in &machines {
        if !wanted.iter().any(|d| d.uuid == machine.id.uuid) {
            // Never deleted automatically: a Panel that cannot see its own
            // database would otherwise take the node with it.
            tracing::debug!(machine = %machine.id.uuid, id = %machine.id.id, "this node has a machine the panel does not know");
        }
    }
    Ok(())
}

/// Brings one machine to what the Panel asked for.
async fn apply(manager: &Arc<Manager>, definition: &RawMachineData, machine: &Machine) -> anyhow::Result<()> {
    let Some(action) = decide(definition, machine) else { return Ok(()) };
    tracing::info!(
        machine = %definition.uuid,
        state = machine.state.as_str(),
        action = action.as_str(),
        "applying what the panel asked for"
    );
    manager.power(&definition.uuid, action, &Actor::system()).await?;
    Ok(())
}

/// What, if anything, to do to a machine.
///
/// Separate from [`apply`] because this is the whole of the decision, and a
/// decision about power is worth being able to read — and test — without a
/// hypervisor behind it.
fn decide(definition: &RawMachineData, machine: &Machine) -> Option<PowerAction> {
    // A template cannot run, whatever anyone wants, and a machine the
    // hypervisor is holding for an operation of its own is not to be touched.
    if machine.template || machine.lock.is_some() {
        return None;
    }
    // Suspension wins over everything: a machine whose owner stopped paying
    // must not be running, whatever else was asked for it. It is stopped
    // outright rather than asked politely — a guest that ignores a shutdown
    // request would otherwise stay up.
    if definition.suspended {
        return (machine.state == MachineState::Running).then_some(PowerAction::Stop);
    }
    match (machine.state, definition.desired_state?) {
        (MachineState::Running, MachineState::Stopped) => Some(PowerAction::Shutdown),
        (MachineState::Stopped, MachineState::Running) => Some(PowerAction::Start),
        // Either already right, or a state nobody can ask a machine to enter
        // directly, such as paused or unknown.
        _ => None,
    }
}

/// Collects everything the Panel needs to know about this node.
pub async fn node_report(manager: &Arc<Manager>) -> anyhow::Result<NodeReport> {
    let hypervisor = manager.hypervisor();
    let node = hypervisor.local_node().to_string();
    let info = hypervisor.info().await?;
    let status = hypervisor.node_status(&node).await?;
    // A node with no storage or no bridge is a misconfiguration, not a reason
    // to report nothing at all: the Panel is better off knowing the node
    // exists and is short of something.
    let storages = hypervisor.storages(&node).await.unwrap_or_else(|e| {
        tracing::warn!(error = %e, "unable to list the storages of this node");
        Vec::new()
    });
    let bridges = hypervisor.bridges(&node).await.unwrap_or_else(|e| {
        tracing::warn!(error = %e, "unable to list the bridges of this node");
        Vec::new()
    });
    let cpu_models = hypervisor.cpu_models(&node).await.unwrap_or_default();

    Ok(NodeReport {
        uuid: crate::config::get().uuid.clone(),
        version: crate::VERSION.to_string(),
        driver: hypervisor.driver_name(),
        nodes: info.nodes.clone(),
        hypervisor: info,
        capabilities: hypervisor.capabilities(),
        status,
        storages,
        bridges,
        cpu_models,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hypervisor::{MachineId, MachineKind, MachineSpec};
    use crate::remote::RawMachineData;

    fn machine(state: MachineState) -> Machine {
        Machine {
            id: MachineId { uuid: "m1".into(), node: "pve".into(), id: 101.into(), kind: MachineKind::Qemu },
            name: "test".into(),
            state,
            uptime: 0,
            template: false,
            lock: None,
            tags: vec![],
            spec: MachineSpec::default(),
        }
    }

    fn definition(desired: Option<MachineState>, suspended: bool) -> RawMachineData {
        RawMachineData {
            uuid: "m1".into(),
            name: "test".into(),
            kind: MachineKind::Qemu,
            node: String::new(),
            id: Some(101.into()),
            desired_state: desired,
            suspended,
            spec: MachineSpec::default(),
            source: Default::default(),
        }
    }

    #[test]
    fn a_machine_the_panel_wants_running_is_started() {
        let d = definition(Some(MachineState::Running), false);
        assert_eq!(decide(&d, &machine(MachineState::Stopped)), Some(PowerAction::Start));
        assert_eq!(decide(&d, &machine(MachineState::Running)), None, "nothing to do");
    }

    #[test]
    fn a_machine_the_panel_wants_stopped_is_asked_politely_first() {
        let d = definition(Some(MachineState::Stopped), false);
        assert_eq!(decide(&d, &machine(MachineState::Running)), Some(PowerAction::Shutdown));
    }

    #[test]
    fn a_suspended_machine_is_stopped_whatever_else_was_asked() {
        let d = definition(Some(MachineState::Running), true);
        assert_eq!(decide(&d, &machine(MachineState::Running)), Some(PowerAction::Stop));
        assert_eq!(decide(&d, &machine(MachineState::Stopped)), None);
    }

    #[test]
    fn a_machine_with_no_desired_state_is_left_alone() {
        let d = definition(None, false);
        assert_eq!(decide(&d, &machine(MachineState::Stopped)), None);
        assert_eq!(decide(&d, &machine(MachineState::Running)), None);
    }

    #[test]
    fn a_template_or_a_locked_machine_is_never_touched() {
        let d = definition(Some(MachineState::Running), false);
        let mut m = machine(MachineState::Stopped);
        m.template = true;
        assert_eq!(decide(&d, &m), None);

        let mut m = machine(MachineState::Stopped);
        m.lock = Some("backup".into());
        assert_eq!(decide(&d, &m), None);
    }
}
