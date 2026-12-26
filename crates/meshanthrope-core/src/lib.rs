#![no_std]
#![forbid(unsafe_code)]

//! Meshanthrope Pure `#![no_std]` Core Protocol, Identity, Power & Regulatory Compliance Crate.
//!
//! Zero `std`, zero `alloc`, and `#![forbid(unsafe_code)]`. Single source of truth shared between
//! embedded MCU firmware (`nRF52840`, `ESP32-S3`) and `mesh-sim`.
//!
//! Spec: `docs/README.md`, `docs/07-sram-budgets-and-memory-safety.md`
//! Formal: `formal/alloy/*.als`, `formal/quint/lora_reconcile.qnt`, `kani_proofs.rs`

pub mod agent;
pub mod boards;
pub mod codec;
pub mod conformance;
pub mod crypto;
pub mod discovery;
pub mod dtn;
pub mod iblt;
pub mod identity;
pub mod mailbox;
pub mod mission_sleep;
pub mod persistence;
pub mod power;
pub mod rateless_iblt;
pub mod reconcile;
pub mod records;
pub mod regulatory;
pub mod rlnc;
pub mod rtc_margin;
pub mod sram;
pub mod state_plane;
pub mod toa;
pub mod ulp;
pub mod wire_intent;

#[cfg(kani)]
mod kani_proofs;
