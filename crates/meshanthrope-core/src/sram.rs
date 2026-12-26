//! Compile-Time Feature-Scoped SRAM Budgets (`#![no_std]`, Zero Heap, Zero `unsafe`).
//!
//! Separates `LeafProtocolFootprint<W, M>` (excludes anchor-only `JoinAdmissionTable`) from
//! `AnchorProtocolFootprint<W, M, P>` and enforces hard `const _: () = assert!(...)` caps
//! against `nRF52840` (`256 KB`) and `ESP32-S3` (`512 KB`) ceilings across feature sets.
//!
//! Spec: `docs/07-sram-budgets-and-memory-safety.md` §1.2
//! Formal: `kani_proofs.rs` (`proof_sram_budgets_and_ulp_wake_boundary`)

use core::mem::size_of;

use crate::agent::AnchorBeaconedAgent;
#[cfg(feature = "ext3")]
use crate::crypto::KemHandshakeBuffer;
use crate::crypto::{AeadCipher, CryptoError};
use crate::discovery::{ConfigEpochFsm, JoinAdmissionTable, RendezvousState};
use crate::dtn::{AirtimeBucket, DtnPriorityQueue};
use crate::identity::{CryptoHash, CryptoVerifier};
use crate::mailbox::MailboxSlot;
use crate::persistence::{ColdState, RtcRetainedState, WarmState};
use crate::power::SleepLockTable;
use crate::reconcile::{MmrLog, NegentropyStore};
use crate::records::ScopedRecordStore;
#[cfg(feature = "ext1")]
use crate::regulatory::PhyLeaseState;

struct SramHashStub;

impl CryptoHash for SramHashStub {
    fn sha256(&self, _data: &[u8]) -> [u8; 32] {
        [0u8; 32]
    }
}

impl CryptoVerifier for SramHashStub {
    fn verify_ed25519(&self, _pubkey: &[u8; 32], _message: &[u8], _signature: &[u8; 64]) -> bool {
        false
    }
}

impl AeadCipher for SramHashStub {
    fn encrypt_in_place_detached(
        &self,
        _key: &[u8; 32],
        _nonce12: &[u8; 12],
        _aad: &[u8],
        _buffer: &mut [u8],
    ) -> Result<[u8; 16], CryptoError> {
        Ok([0u8; 16])
    }

    fn decrypt_in_place_detached(
        &self,
        _key: &[u8; 32],
        _nonce12: &[u8; 12],
        _aad: &[u8],
        _buffer: &mut [u8],
        _tag: &[u8; 16],
    ) -> Result<(), CryptoError> {
        Err(CryptoError::AuthenticationFailed)
    }

    fn decrypt_in_place_truncated_4b(
        &self,
        _key: &[u8; 32],
        _nonce12: &[u8; 12],
        _aad: &[u8],
        _buffer: &mut [u8],
        _tag4: &[u8; 4],
    ) -> Result<(), CryptoError> {
        Err(CryptoError::AuthenticationFailed)
    }
}

pub const NRF52840_LEAF_BASE_CAP_BYTES: usize = 16_384; // 16 KB (--no-default-features, W=256, M=16)
pub const NRF52840_LEAF_AGENT_RECORD_CAP_BYTES: usize = 20_480; // 20 KB (AnchorBeaconedAgent<16> + ScopedRecordStore + crypto)
pub const NRF52840_CORE_RECON_CAP_BYTES: usize = 24_576; // 24 KB (MmrLog<512> + NegentropyStore<512>)
pub const NRF52840_LEAF_FULL_CAP_BYTES: usize = 28_672; // 28 KB (W=512, M=32, ext1+ext2+ext3)
pub const NRF52840_ANCHOR_CAP_BYTES: usize = 36_864; // 36 KB (W=512, M=64, P=64)
pub const ESP32S3_ANCHOR_CAP_BYTES: usize = 73_728; // 72 KB (W=1024, M=128, P=64)
/// Total ESP32-S3 RTC Fast/Slow RAM capacity (`8 KiB`).
pub const ESP32_RTC_TOTAL_RAM_BYTES: usize = 8_192;
/// Hard compile-time budget for [`RtcRetainedState`] (`4 KiB`, leaving `>= 4 KiB` for ROM/ULP/bootloader).
pub const ESP32_RTC_BUDGET_BYTES: usize = 4_096;

#[cfg(feature = "ext2")]
#[derive(Clone, Copy, Debug)]
pub struct DesyncTdmaTable {
    pub neighbor_phases_ms: [u32; 12],
    pub neighbor_count: u8,
    pub local_phase_ms: u32,
}

/// Static protocol state footprint for a Tier-2 Leaf Node (excludes anchor `JoinAdmissionTable`).
pub struct LeafProtocolFootprint<const W: usize, const M: usize> {
    pub mmr: MmrLog<W>,
    pub neg: NegentropyStore<W>,
    pub mailboxes: [Option<MailboxSlot>; M],
    pub cold: ColdState,
    pub warm: WarmState,
    pub sleep_locks: SleepLockTable<8>,
    pub rendezvous: RendezvousState,
    pub config_fsm: ConfigEpochFsm,
    pub airtime: AirtimeBucket,
    pub dtn_queue: DtnPriorityQueue<16>,
    #[cfg(feature = "ext1")]
    pub phy_lease: PhyLeaseState,
    #[cfg(feature = "ext2")]
    pub tdma: DesyncTdmaTable,
    #[cfg(feature = "ext3")]
    pub kem_buf: KemHandshakeBuffer,
}

/// Static protocol state footprint for a Tier-1 Anchor Repeater (includes `JoinAdmissionTable<P>`).
pub struct AnchorProtocolFootprint<const W: usize, const M: usize, const P: usize> {
    pub leaf_core: LeafProtocolFootprint<W, M>,
    pub join_admission: JoinAdmissionTable<P>,
}

// Hard compile-time SRAM budget assertions (fail `cargo check` immediately on struct bloat)
const _: () = assert!(
    size_of::<MmrLog<512>>() + size_of::<NegentropyStore<512>>() <= NRF52840_CORE_RECON_CAP_BYTES
);
const _: () = assert!(size_of::<LeafProtocolFootprint<256, 16>>() <= NRF52840_LEAF_BASE_CAP_BYTES);
const _: () = assert!(size_of::<LeafProtocolFootprint<512, 32>>() <= NRF52840_LEAF_FULL_CAP_BYTES);
const _: () =
    assert!(size_of::<AnchorProtocolFootprint<512, 64, 64>>() <= NRF52840_ANCHOR_CAP_BYTES);
const _: () =
    assert!(size_of::<AnchorProtocolFootprint<1024, 128, 64>>() <= ESP32S3_ANCHOR_CAP_BYTES);
const _: () = assert!(
    size_of::<AnchorBeaconedAgent<16, SramHashStub>>() <= NRF52840_LEAF_AGENT_RECORD_CAP_BYTES
);
const _: () = assert!(size_of::<ScopedRecordStore<32, 2_048>>() <= 4_608);
const _: () = assert!(size_of::<ScopedRecordStore<128, 16_384>>() <= 26_624);
const _: () = assert!(size_of::<RtcRetainedState>() <= ESP32_RTC_BUDGET_BYTES);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn print_and_verify_static_sram_footprints() {
        assert!(
            size_of::<MmrLog<512>>() + size_of::<NegentropyStore<512>>()
                <= NRF52840_CORE_RECON_CAP_BYTES
        );
        assert!(size_of::<LeafProtocolFootprint<256, 16>>() <= NRF52840_LEAF_BASE_CAP_BYTES);
        assert!(size_of::<LeafProtocolFootprint<512, 32>>() <= NRF52840_LEAF_FULL_CAP_BYTES);
        assert!(size_of::<AnchorProtocolFootprint<512, 64, 64>>() <= NRF52840_ANCHOR_CAP_BYTES);
        assert!(size_of::<AnchorProtocolFootprint<1024, 128, 64>>() <= ESP32S3_ANCHOR_CAP_BYTES);
        assert!(
            size_of::<AnchorBeaconedAgent<16, SramHashStub>>()
                <= NRF52840_LEAF_AGENT_RECORD_CAP_BYTES
        );
        assert!(size_of::<ScopedRecordStore<32, 2_048>>() <= 4_608);
        assert!(size_of::<ScopedRecordStore<128, 16_384>>() <= 26_624);
        assert!(size_of::<RtcRetainedState>() <= ESP32_RTC_BUDGET_BYTES);
    }
}
