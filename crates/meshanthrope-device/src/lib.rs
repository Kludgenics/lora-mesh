#![no_std]
#![forbid(unsafe_code)]

//! Board-agnostic `#![no_std]`, zero-heap, `#![forbid(unsafe_code)]` device runtime invariants
//! for Meshanthrope (`Proto -> Device -> Family -> Board` architecture).
//!
//! Adapted from `~/Play/rodie`'s `od-device` (`OD-192` dormancy, `OD-193` hardware crypto)
//! and OpenDisplay's config-driven peripheral model. See `docs/23-firmware-architecture-power-and-hw-crypto.md`.
//!
//! Depends on `meshanthrope-core` and `meshanthrope-crypto` with `default-features = false`,
//! ensuring zero direct software `aes` (`0.8`) or `sha2` (`0.10`) cipher crates enter firmware graphs.

pub mod battery;
pub mod cadence;
pub mod claim_window;
pub mod clocks;
pub mod config;
pub mod crypto;
pub mod dormant;
pub mod lease;
pub mod radio_bridge;
pub mod retention;
pub mod sleep_controller;
pub mod sleep_lock;
pub mod storage;
pub mod tlv;
pub mod wake_hooks;

#[cfg(kani)]
mod kani_proofs;
