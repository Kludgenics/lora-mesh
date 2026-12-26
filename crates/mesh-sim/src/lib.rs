//! Terrain-aware discrete-event LoRa RF simulator library.
//!
//! Spec: `docs/08-rf-physics-and-regulations.md`, `docs/10-prior-art-simulation-and-optuna.md`
//! Formal: `formal/quint/lora_reconcile.qnt`, `crates/mesh-sim/tests/quint_sim_conformance.rs`

pub mod agents;
pub mod causal_sleep;
pub mod cohorts;
pub mod loss_diagnostics;
pub mod parquet_report;
pub mod protocols;
pub mod radio;
pub mod repair_observer;
pub mod scoped_scoring;
pub mod server;
pub mod sim_device;
pub mod sim_ether;
pub mod terrain;
pub mod trace_replay;
pub mod workload;
