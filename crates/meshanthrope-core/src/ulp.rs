//! ULP Coprocessor Offload vs. Main-Core Wake Boundary (`#![no_std]`, zero heap).
//!
//! Models what tasks stay in ULP / RTC / SX1262 hardware (CAD polling, `24 B` beacon header
//! fingerprint matching against `16 B` RTC cache, drift tracking) vs. what requires waking
//! the main CPU core (`Active`).
//!
//! Spec: `docs/06-power-sleep-locks-amnesia-ulp-and-boards.md` §1.5
//! Formal: `kani_proofs.rs` (`proof_sram_budgets_and_ulp_wake_boundary`)

use crate::codec::BeaconFrame;
use crate::mailbox::RecipientBloom64;

/// 16-byte RTC-retained state footprint checked by the ESP32-S3 ULP / low-power wake domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RtcBeaconCache {
    pub cell_id: u32,
    pub last_beacon_seq: u16,
    pub drift_accum_ms: u16,
    pub cached_state_fp: u64,
}

impl RtcBeaconCache {
    pub const EMPTY: Self = Self {
        cell_id: 0,
        last_beacon_seq: 0,
        drift_accum_ms: 0,
        cached_state_fp: 0,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum UlpWakeReason {
    CellMismatch = 0,
    StateFingerprintChanged = 1,
    MailboxBloomHit = 2,
    DriftGuardExceeded = 3,
    EpochMismatch = 4,
    InvalidBeaconMac = 5,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UlpWakeDecision {
    /// ULP updates RTC timestamp/drift counter and returns radio to sleep with ZERO main-core wake.
    StayInLowPower,
    /// Requires waking the main core (`PowerState::Active`) for MMR/Negentropy/Crypto/UI work.
    WakeMainCore(UlpWakeReason),
}

/// Pure, deterministic ULP vs. main-core wake decision over a received `24 B` / `32 B` beacon.
pub fn evaluate_ulp_beacon_check(
    cache: &mut RtcBeaconCache,
    beacon: &BeaconFrame,
    expected_epoch: u16,
    local_recipient_tag: Option<u64>,
    drift_ms: u32,
    max_guard_ms: u32,
) -> UlpWakeDecision {
    evaluate_ulp_beacon_check_inner(
        cache,
        beacon,
        expected_epoch,
        local_recipient_tag,
        drift_ms,
        max_guard_ms,
    )
}

/// Authenticated ULP beacon check verifying `BeaconFrame.mac_trunc` when `cell_key` is provided.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_ulp_beacon_check_authenticated(
    cache: &mut RtcBeaconCache,
    beacon: &BeaconFrame,
    expected_epoch: u16,
    local_recipient_tag: Option<u64>,
    cell_key: Option<&[u8; 32]>,
    drift_ms: u32,
    max_guard_ms: u32,
    hasher: &impl crate::identity::CryptoHash,
) -> UlpWakeDecision {
    if let Some(key) = cell_key {
        if !beacon.verify_mac(key, hasher) {
            return UlpWakeDecision::WakeMainCore(UlpWakeReason::InvalidBeaconMac);
        }
    }
    evaluate_ulp_beacon_check_inner(
        cache,
        beacon,
        expected_epoch,
        local_recipient_tag,
        drift_ms,
        max_guard_ms,
    )
}

fn evaluate_ulp_beacon_check_inner(
    cache: &mut RtcBeaconCache,
    beacon: &BeaconFrame,
    expected_epoch: u16,
    local_recipient_tag: Option<u64>,
    drift_ms: u32,
    max_guard_ms: u32,
) -> UlpWakeDecision {
    if drift_ms > max_guard_ms {
        return UlpWakeDecision::WakeMainCore(UlpWakeReason::DriftGuardExceeded);
    }
    if beacon.cell_id != cache.cell_id {
        return UlpWakeDecision::WakeMainCore(UlpWakeReason::CellMismatch);
    }
    if beacon.epoch != 0 && beacon.epoch != expected_epoch {
        return UlpWakeDecision::WakeMainCore(UlpWakeReason::EpochMismatch);
    }
    if let (Some(bloom_bits), Some(tag)) = (beacon.ext_mailbox_bloom, local_recipient_tag) {
        if RecipientBloom64(bloom_bits).may_contain(tag) {
            return UlpWakeDecision::WakeMainCore(UlpWakeReason::MailboxBloomHit);
        }
    }
    if beacon.cell_state_fp != cache.cached_state_fp {
        return UlpWakeDecision::WakeMainCore(UlpWakeReason::StateFingerprintChanged);
    }
    // Identical state_fp and no Bloom hit -> ULP handles silently with zero main-core wake
    cache.last_beacon_seq = beacon.beacon_seq;
    cache.drift_accum_ms = if drift_ms > u16::MAX as u32 {
        u16::MAX
    } else {
        drift_ms as u16
    };
    UlpWakeDecision::StayInLowPower
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ulp_stays_asleep_on_fp_match_and_wakes_on_delta_or_bloom() {
        let mut cache = RtcBeaconCache {
            cell_id: 3,
            last_beacon_seq: 10,
            drift_accum_ms: 4,
            cached_state_fp: 0xDEAD_BEEF_1234_5678,
        };
        let mut b = BeaconFrame {
            ver_flags: 0x10,
            cell_id: 3,
            beacon_seq: 11,
            epoch: 1,
            util_pct: 5,
            active_cnt: 12,
            cell_state_fp: 0xDEAD_BEEF_1234_5678,
            mac_trunc: 0xAA,
            ext_mailbox_bloom: None,
        };

        assert_eq!(
            evaluate_ulp_beacon_check(&mut cache, &b, 1, Some(42), 6, 62),
            UlpWakeDecision::StayInLowPower
        );
        assert_eq!(cache.last_beacon_seq, 11);

        // Bloom hit wakes main core
        let mut bloom = RecipientBloom64::new();
        bloom.insert(42);
        b.ext_mailbox_bloom = Some(bloom.0);
        assert_eq!(
            evaluate_ulp_beacon_check(&mut cache, &b, 1, Some(42), 6, 62),
            UlpWakeDecision::WakeMainCore(UlpWakeReason::MailboxBloomHit)
        );

        // FP change wakes main core
        b.ext_mailbox_bloom = None;
        b.cell_state_fp ^= 1;
        assert_eq!(
            evaluate_ulp_beacon_check(&mut cache, &b, 1, Some(42), 6, 62),
            UlpWakeDecision::WakeMainCore(UlpWakeReason::StateFingerprintChanged)
        );
    }
}
