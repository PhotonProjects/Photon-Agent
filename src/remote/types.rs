//! What the Panel sends this node, and what this node reports back.
//!
//! Everything here is deliberately forgiving: a Panel newer than the agent
//! will send fields it does not know, and one older will leave fields out. A
//! missing field takes its default rather than failing the whole listing,
//! because a node that cannot parse one machine must not stop managing the
//! others.

use serde::{Deserialize, Serialize};

use crate::hypervisor::{
    Bridge, Capabilities, CreateSource, HypervisorInfo, MachineKind, MachineSpec, MachineState, NativeId, NodeStatus,
    Storage,
};

/// One page of a Panel listing.
#[derive(Debug, Clone, Deserialize)]
pub struct Paginated<T> {
    pub data: Vec<T>,
    #[serde(default)]
    pub meta: PageMeta,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct PageMeta {
    pub current_page: u32,
    pub last_page: u32,
    pub per_page: u32,
    pub total: u64,
}

impl Default for PageMeta {
    /// A Panel that sends no pagination block sent everything it had.
    fn default() -> Self {
        Self { current_page: 1, last_page: 1, per_page: 0, total: 0 }
    }
}

/// The Panel's error document.
#[derive(Debug, Clone, Deserialize)]
pub struct PanelErrors {
    pub errors: Vec<PanelErrorEntry>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PanelErrorEntry {
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub detail: String,
}

/// A machine as the Panel defines it.
///
/// This is intent, not observation: it says what the machine should be, which
/// the agent compares against what the hypervisor actually reports.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawMachineData {
    pub uuid: String,
    #[serde(default)]
    pub name: String,
    pub kind: MachineKind,
    /// Node the Panel placed it on. Empty means the node this agent runs on.
    #[serde(default)]
    pub node: String,
    /// Numeric identifier, once the machine exists.
    #[serde(default)]
    pub id: Option<NativeId>,
    /// State the Panel expects the machine to be in. `None` leaves it alone,
    /// which is what a machine a user is driving by hand needs.
    #[serde(default)]
    pub desired_state: Option<MachineState>,
    /// A suspended machine is kept but must not run, whatever its owner asks.
    #[serde(default)]
    pub suspended: bool,
    #[serde(default)]
    pub spec: MachineSpec,
    /// What to build the machine from when it does not exist yet.
    #[serde(default)]
    pub source: CreateSource,
}

/// What this node is and what it can do.
///
/// Sent once the agent is up and whenever the inventory changes, so the Panel
/// can offer the storages, bridges and processor models that actually exist
/// here instead of a list someone typed in by hand.
#[derive(Debug, Clone, Serialize)]
pub struct NodeReport {
    pub uuid: String,
    /// Agent version, so the Panel can warn about a node left behind.
    pub version: String,
    pub driver: &'static str,
    pub hypervisor: HypervisorInfo,
    pub capabilities: Capabilities,
    pub status: NodeStatus,
    pub nodes: Vec<String>,
    pub storages: Vec<Storage>,
    pub bridges: Vec<Bridge>,
    pub cpu_models: Vec<String>,
}

/// The outcome of creating a machine.
#[derive(Debug, Clone, Serialize)]
pub struct ProvisionReport {
    pub successful: bool,
    /// Identifier the hypervisor gave it, which the Panel stores so a later
    /// call does not have to search for the machine.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<NativeId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    /// Why it failed, in the words the hypervisor used.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

impl ProvisionReport {
    pub fn success(node: &str, id: NativeId) -> Self {
        Self { successful: true, id: Some(id), node: Some(node.to_string()), error: String::new() }
    }

    pub fn failure(error: impl std::fmt::Display) -> Self {
        Self { successful: false, id: None, node: None, error: error.to_string() }
    }
}

/// The outcome of a backup.
#[derive(Debug, Clone, Serialize)]
pub struct BackupReport {
    pub successful: bool,
    /// Where the archive ended up, as the hypervisor names it.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub volume: String,
    pub size: u64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

impl BackupReport {
    pub fn success(volume: &str, size: u64) -> Self {
        Self { successful: true, volume: volume.to_string(), size, error: String::new() }
    }

    pub fn failure(error: impl std::fmt::Display) -> Self {
        Self { successful: false, volume: String::new(), size: 0, error: error.to_string() }
    }
}

/// A machine changing state, pushed as it happens rather than waiting for the
/// Panel to ask.
#[derive(Debug, Clone, Serialize)]
pub struct StateChange {
    pub previous: MachineState,
    pub current: MachineState,
}

/// Something worth recording in the Panel's audit log.
#[derive(Debug, Clone, Serialize)]
pub struct Activity {
    /// Dotted event name, as the Panel's own log uses: `machine.power.start`.
    pub event: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
    /// Who asked for it, when a user did. Absent for what the agent did on
    /// its own.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    /// RFC 3339, in UTC.
    pub timestamp: String,
    #[serde(skip_serializing_if = "serde_json::Map::is_empty")]
    pub metadata: serde_json::Map<String, serde_json::Value>,
}

impl Activity {
    pub fn new(event: impl Into<String>) -> Self {
        Self {
            event: event.into(),
            machine: None,
            user: None,
            ip: None,
            timestamp: chrono::Utc::now().to_rfc3339(),
            metadata: serde_json::Map::new(),
        }
    }

    pub fn machine(mut self, uuid: impl Into<String>) -> Self {
        self.machine = Some(uuid.into());
        self
    }

    pub fn user(mut self, user: Option<String>) -> Self {
        self.user = user;
        self
    }

    pub fn from(mut self, ip: Option<String>) -> Self {
        self.ip = ip;
        self
    }

    pub fn with(mut self, key: &str, value: impl Into<serde_json::Value>) -> Self {
        self.metadata.insert(key.to_string(), value.into());
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_machine_the_panel_barely_describes_still_parses() {
        let raw = r#"{"uuid": "abc", "kind": "qemu"}"#;
        let m: RawMachineData = serde_json::from_str(raw).unwrap();
        assert_eq!(m.uuid, "abc");
        assert_eq!(m.kind, MachineKind::Qemu);
        assert!(m.node.is_empty());
        assert!(matches!(m.source, CreateSource::Blank));
        assert_eq!(m.desired_state, None, "a machine with no desired state is left alone");
    }

    #[test]
    fn fields_a_newer_panel_adds_are_ignored_rather_than_fatal() {
        let raw = r#"{"uuid": "abc", "kind": "container", "something_new": {"a": 1}}"#;
        assert!(serde_json::from_str::<RawMachineData>(raw).is_ok());
    }

    #[test]
    fn a_source_says_which_shape_it_is() {
        let raw = r#"{"uuid":"a","kind":"qemu","source":{"type":"clone","from":{"uuid":"b","node":"pve","id":101,"kind":"qemu"},"full":true}}"#;
        let m: RawMachineData = serde_json::from_str(raw).unwrap();
        match m.source {
            CreateSource::Clone { from, full, .. } => {
                assert_eq!(from.id, 101.into(), "a number the panel sent is still a number here");
                assert!(full);
            }
            other => panic!("expected a clone, got {other:?}"),
        }
    }

    #[test]
    fn a_listing_without_pagination_is_taken_as_one_page() {
        let page: Paginated<RawMachineData> = serde_json::from_str(r#"{"data": []}"#).unwrap();
        assert_eq!(page.meta.last_page, 1);
    }

    #[test]
    fn a_report_leaves_out_what_it_has_nothing_to_say_about() {
        let body = serde_json::to_string(&ProvisionReport::success("pve", 120.into())).unwrap();
        assert!(!body.contains("error"), "{body}");
        let body = serde_json::to_string(&ProvisionReport::failure("storage is full")).unwrap();
        assert!(body.contains("storage is full"));
        assert!(!body.contains("\"id\""), "{body}");
    }

    #[test]
    fn an_activity_carries_only_what_was_set() {
        let a = Activity::new("machine.power.start").machine("abc").with("action", "start");
        let body = serde_json::to_value(&a).unwrap();
        assert_eq!(body["event"], "machine.power.start");
        assert_eq!(body["metadata"]["action"], "start");
        assert!(body.get("user").is_none());
        assert!(body["timestamp"].as_str().unwrap().contains('T'));
    }
}
