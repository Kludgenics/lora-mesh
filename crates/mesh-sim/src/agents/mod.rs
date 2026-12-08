//! Byte-only `NodeAgent` implementations and adapters for `SimEther`.
//!
//! All three simulated protocols (`ManagedFlooding`, `MeshCore`, `AnchorBeaconed`)
//! communicate exclusively through `meshanthrope_core::agent::{NodeAgent, NodeInput, NodeOutput}`
//! and raw `<= 237 B` wire frames.

pub mod anchor_adapter;
pub mod flooding_agent;
pub mod meshcore_agent;

use meshanthrope_core::agent::{NodeAgent, OutputSink};

/// Simulator lifecycle extension over `meshanthrope_core::agent::NodeAgent` for initial
/// boot-time timer/radio setup at `t = 0`.
pub trait SimProtocolAgent: NodeAgent {
    fn bootstrap(&mut self, now_ms: u64, out: &mut dyn OutputSink);
}

pub use anchor_adapter::AnchorBeaconedSimAgent;
pub use flooding_agent::ManagedFloodingAgent;
pub use meshcore_agent::MeshCoreAgent;
