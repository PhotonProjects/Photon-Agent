//! Live metrics for the node and its machines.
//!
//! One task collects, everybody else reads. A browser watching a dashboard, a
//! second browser watching the same dashboard and the Panel polling the API
//! all see the same snapshot, taken once — rather than each of them causing
//! its own round trip to the hypervisor every few seconds.
//!
//! What is kept is deliberately small: the latest snapshot of everything, and
//! a short history of the node alone. Per-machine history belongs in the
//! Panel's own storage, which is where a graph older than ten minutes has to
//! come from anyway; keeping it here would cost memory proportional to the
//! number of machines on the node, for data that is thrown away on restart.

use std::collections::VecDeque;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use serde::Serialize;
use tokio::sync::broadcast;

use crate::hypervisor::{MachineStats, NodeStatus};
use crate::machine::Manager;

/// Snapshots kept of the node itself: ten minutes at the default interval.
const HISTORY: usize = 120;
/// Snapshots a slow reader may fall behind by before it is dropped.
const CHANNEL_DEPTH: usize = 16;

/// Everything measured in one pass.
#[derive(Debug, Clone, Serialize)]
pub struct Snapshot {
    /// Unix seconds.
    pub timestamp: i64,
    pub node: NodeStatus,
    pub machines: Vec<MachineStats>,
}

/// One moment of the node's own usage, for a graph.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct NodeSample {
    pub timestamp: i64,
    pub cpu: f64,
    pub memory_used: u64,
    pub load: f64,
}

/// What has been measured, without what measures it.
///
/// Separate from [`Collector`] so that everything readers depend on — the
/// latest snapshot, the history, the stream — can be exercised without a
/// hypervisor behind it.
#[derive(Debug)]
struct Store {
    latest: RwLock<Option<Arc<Snapshot>>>,
    history: RwLock<VecDeque<NodeSample>>,
    updates: broadcast::Sender<Arc<Snapshot>>,
}

impl Default for Store {
    fn default() -> Self {
        let (updates, _) = broadcast::channel(CHANNEL_DEPTH);
        Self { latest: RwLock::new(None), history: RwLock::new(VecDeque::with_capacity(HISTORY)), updates }
    }
}

impl Store {
    fn put(&self, snapshot: Snapshot) {
        let sample = NodeSample {
            timestamp: snapshot.timestamp,
            cpu: snapshot.node.cpu,
            memory_used: snapshot.node.memory_used,
            load: snapshot.node.load[0],
        };
        if let Ok(mut history) = self.history.write() {
            if history.len() == HISTORY {
                history.pop_front();
            }
            history.push_back(sample);
        }
        let snapshot = Arc::new(snapshot);
        if let Ok(mut latest) = self.latest.write() {
            *latest = Some(Arc::clone(&snapshot));
        }
        // An error here only means nobody is listening, which is the usual
        // case on a node whose dashboard is closed.
        let _ = self.updates.send(snapshot);
    }

    fn latest(&self) -> Option<Arc<Snapshot>> {
        self.latest.read().ok()?.clone()
    }

    fn history(&self) -> Vec<NodeSample> {
        self.history.read().map(|h| h.iter().copied().collect()).unwrap_or_default()
    }
}

pub struct Collector {
    manager: Arc<Manager>,
    store: Store,
}

impl Collector {
    pub fn new(manager: Arc<Manager>) -> Arc<Self> {
        Arc::new(Self { manager, store: Store::default() })
    }

    /// The most recent snapshot, or `None` before the first pass finishes.
    pub fn latest(&self) -> Option<Arc<Snapshot>> {
        self.store.latest()
    }

    /// Usage of one machine, as of the last pass.
    pub fn machine(&self, uuid: &str) -> Option<MachineStats> {
        self.latest()?.machines.iter().find(|m| m.uuid == uuid).cloned()
    }

    /// The node's recent history, oldest first.
    pub fn history(&self) -> Vec<NodeSample> {
        self.store.history()
    }

    /// A stream of snapshots as they are taken.
    ///
    /// A reader too slow to keep up is dropped by the channel rather than
    /// allowed to hold snapshots in memory; for live metrics the newest value
    /// is the only one worth having anyway.
    pub fn subscribe(&self) -> broadcast::Receiver<Arc<Snapshot>> {
        self.store.updates.subscribe()
    }

    /// Collects for as long as the agent runs.
    pub async fn run(self: Arc<Self>, interval: Duration) {
        let interval = interval.max(Duration::from_secs(1));
        let mut ticker = tokio::time::interval(interval);
        // A pass that takes longer than the interval must not be followed by a
        // burst of catch-up passes against a hypervisor that is already slow.
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            match self.collect().await {
                Ok(snapshot) => self.store.put(snapshot),
                Err(e) => tracing::warn!(error = %e, "unable to collect metrics"),
            }
        }
    }

    async fn collect(&self) -> crate::hypervisor::Result<Snapshot> {
        let hypervisor = self.manager.hypervisor();
        let node = hypervisor.node_status(hypervisor.local_node()).await?;
        let machines = self.manager.stats().await?;
        Ok(Snapshot { timestamp: chrono::Utc::now().timestamp(), node, machines })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(at: i64, cpu: f64) -> Snapshot {
        Snapshot {
            timestamp: at,
            node: NodeStatus { cpu, memory_used: 1024, load: [cpu, 0.0, 0.0], ..Default::default() },
            machines: vec![MachineStats { uuid: "m1".into(), cpu, ..Default::default() }],
        }
    }

    #[test]
    fn the_history_keeps_the_most_recent_samples_and_no_more() {
        let store = Store::default();
        for i in 0..(HISTORY as i64 + 10) {
            store.put(snapshot(i, 0.5));
        }
        let history = store.history();
        assert_eq!(history.len(), HISTORY, "the history is bounded");
        assert_eq!(history[0].timestamp, 10, "the oldest samples were dropped");
        assert_eq!(history[HISTORY - 1].timestamp, HISTORY as i64 + 9);
    }

    #[test]
    fn the_latest_snapshot_is_what_a_reader_gets() {
        let store = Store::default();
        assert!(store.latest().is_none(), "nothing has been collected yet");
        store.put(snapshot(1, 0.25));
        store.put(snapshot(2, 0.75));
        let latest = store.latest().unwrap();
        assert_eq!(latest.timestamp, 2);
        assert_eq!(latest.machines[0].cpu, 0.75);
    }

    #[tokio::test]
    async fn a_subscriber_is_woken_by_each_pass() {
        let store = Store::default();
        let mut stream = store.updates.subscribe();
        store.put(snapshot(7, 0.1));
        let received = stream.recv().await.unwrap();
        assert_eq!(received.timestamp, 7);
    }

    #[tokio::test]
    async fn a_reader_that_falls_behind_is_dropped_rather_than_buffered() {
        let store = Store::default();
        let mut stream = store.updates.subscribe();
        for i in 0..(CHANNEL_DEPTH as i64 + 5) {
            store.put(snapshot(i, 0.1));
        }
        // The channel tells the reader it missed values instead of holding
        // every snapshot in memory until it catches up.
        assert!(matches!(stream.recv().await, Err(broadcast::error::RecvError::Lagged(_))));
        assert_eq!(stream.recv().await.unwrap().timestamp, 5);
    }
}
