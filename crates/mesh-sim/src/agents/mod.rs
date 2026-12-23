//! Byte-only `NodeAgent` implementations and adapters for `SimEther`.
//!
//! All three simulated protocols (`ManagedFlooding`, `MeshCore`, `AnchorBeaconed`)
//! communicate exclusively through `meshanthrope_core::agent::{NodeAgent, NodeInput, NodeOutput}`
//! and raw `<= 237 B` wire frames.

pub mod anchor_adapter;
pub mod flooding_agent;
pub mod meshcore_agent;
pub mod meshtastic_agent;
pub mod meshtastic_channel;
pub mod meshtastic_tunnel;
pub(crate) mod workload_passive;

use meshanthrope_core::{
    agent::{NodeAgent, OutputSink, TxId},
    regulatory::TxLegalError,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RadioAdmission {
    Accepted,
    Rejected(TxLegalError),
    InvalidFrame,
    BeyondSimulation,
}

/// Read-only post-hoc snapshot of a node's internal record store for Parquet reporting.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NodeBrainSnapshot {
    pub record_store_live: u32,
    pub record_store_arena_used: u32,
    pub record_store_inserts: u32,
    pub record_store_supersedes: u32,
    pub record_store_tombstones: u32,
    pub record_store_stale_rejects: u32,
    pub record_store_evictions_cap: u32,
    pub record_store_evictions_arena: u32,
}

/// Simulator lifecycle extension over `meshanthrope_core::agent::NodeAgent` for initial
/// boot-time timer/radio setup at `t = 0`.
pub trait SimProtocolAgent: NodeAgent + Send {
    fn bootstrap(&mut self, now_ms: u64, out: &mut dyn OutputSink);

    fn participates_in_workload(&self) -> bool {
        true
    }

    fn channel_utilization(&mut self, _percent: u8) {}

    /// The host reports admission separately from the later on-air completion.
    fn radio_admission(
        &mut self,
        _now_ms: u64,
        _tx_id: TxId,
        _result: RadioAdmission,
        _out: &mut dyn OutputSink,
    ) {
    }

    /// Read-only post-hoc inspection of internal cache/store counters for trace export.
    fn inspect_brain(&self) -> NodeBrainSnapshot {
        NodeBrainSnapshot::default()
    }
}

pub use anchor_adapter::AnchorBeaconedSimAgent;
pub use flooding_agent::ManagedFloodingAgent;
pub use meshcore_agent::MeshCoreAgent;
pub use meshtastic_agent::ExperimentalMeshtasticAgent;
