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
}

pub use anchor_adapter::AnchorBeaconedSimAgent;
pub use flooding_agent::ManagedFloodingAgent;
pub use meshcore_agent::MeshCoreAgent;
pub use meshtastic_agent::ExperimentalMeshtasticAgent;
