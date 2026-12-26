//! Fence-separated torn-write-safe RTC retention slot framing (re-exported from [`miser::retention`]),
//! [`RtcMarginRetention`] bridging `meshanthrope_core::rtc_margin::RtcMarginEstimator`, and
//! zero-stack-scratch [`RtcStorable`] implementations for Meshanthrope's RTC-retained blocks
//! (`RtcRegulatoryLedgerSlot`, `RtcNonceGuardSlot`, `RtcWorkingCellSlot`) carved via [`RtcAllocator`].

use meshanthrope_core::crypto::RebootNonceGuard;
use meshanthrope_core::dtn::AirtimeBucket;
use meshanthrope_core::persistence::{RtcRegulatoryLedger, TtlLeaseMeta, WorkingCellLease};
use meshanthrope_core::rtc_margin::{RtcMarginEstimator, RtcPolicy, RTC_MARGIN_PAYLOAD_WORDS};

pub use miser::retention::{
    checksum_init, checksum_slot, checksum_step, encode_header, encode_header_with_magic,
    RetentionError, RtcAllocator, RtcBlockTag, RtcRetentionSlot, RtcSlotHandle, RtcStorable,
    RtcWordBank, RtcWordStorage, RTC_MARGIN_RETENTION_WORDS, RTC_RETENTION_MAGIC,
};

/// Client-domain [`RtcBlockTag`] for [`RtcRegulatoryLedgerSlot`] (`0x10`).
pub const TAG_REGULATORY_LEDGER: RtcBlockTag = RtcBlockTag(0x10);
/// Client-domain [`RtcBlockTag`] for [`RtcNonceGuardSlot`] (`0x11`).
pub const TAG_NONCE_GUARD: RtcBlockTag = RtcBlockTag(0x11);
/// Client-domain [`RtcBlockTag`] for [`RtcWorkingCellSlot`] (`0x12`).
pub const TAG_WORKING_CELL: RtcBlockTag = RtcBlockTag(0x12);

const MARGIN_RETENTION_VERSION: u8 = 2;

/// Zero-stack-scratch [`RtcStorable`] wrapper for [`RtcRegulatoryLedger`] (`66` payload words = `264 B`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RtcRegulatoryLedgerSlot(pub RtcRegulatoryLedger);

impl RtcStorable for RtcRegulatoryLedgerSlot {
    const TAG: RtcBlockTag = TAG_REGULATORY_LEDGER;
    const VERSION: u8 = 1;
    const PAYLOAD_WORDS: usize = 66;

    fn payload_word(&self, idx: usize) -> u32 {
        let l = &self.0;
        match idx {
            0 => l.saved_at_ms as u32,
            1 => (l.saved_at_ms >> 32) as u32,
            2..=9 => l.eu_used_airtime_us[idx - 2],
            10..=59 => l.us_dwell_used_us[idx - 10],
            60 => l.fhss_hop_cursor,
            61 => l.dtn_bucket.tokens_ms,
            62 => l.dtn_bucket.capacity_ms,
            63 => l.dtn_bucket.p0_reserve_ms,
            64 => l.last_dtn_refill_ms as u32,
            65 => (l.last_dtn_refill_ms >> 32) as u32,
            _ => 0,
        }
    }

    fn decode_from_words(read_word: impl Fn(usize) -> u32) -> Result<Self, RetentionError> {
        let saved_at_ms = (read_word(0) as u64) | ((read_word(1) as u64) << 32);
        let mut eu_used_airtime_us = [0u32; 8];
        let mut i = 0;
        while i < 8 {
            eu_used_airtime_us[i] = read_word(2 + i);
            i += 1;
        }
        let mut us_dwell_used_us = [0u32; 50];
        let mut ch = 0;
        while ch < 50 {
            us_dwell_used_us[ch] = read_word(10 + ch);
            ch += 1;
        }
        let fhss_hop_cursor = read_word(60);
        let tokens_ms = read_word(61);
        let capacity_ms = read_word(62);
        let p0_reserve_ms = read_word(63);
        if tokens_ms > capacity_ms || p0_reserve_ms > capacity_ms {
            return Err(RetentionError::InvalidPayload);
        }
        let last_dtn_refill_ms = (read_word(64) as u64) | ((read_word(65) as u64) << 32);
        Ok(Self(RtcRegulatoryLedger {
            saved_at_ms,
            eu_used_airtime_us,
            us_dwell_used_us,
            fhss_hop_cursor,
            dtn_bucket: AirtimeBucket {
                tokens_ms,
                capacity_ms,
                p0_reserve_ms,
            },
            last_dtn_refill_ms,
        }))
    }
}

/// Zero-stack-scratch [`RtcStorable`] wrapper for [`RebootNonceGuard`] (`2` payload words = `8 B`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RtcNonceGuardSlot(pub RebootNonceGuard);

impl RtcStorable for RtcNonceGuardSlot {
    const TAG: RtcBlockTag = TAG_NONCE_GUARD;
    const VERSION: u8 = 1;
    const PAYLOAD_WORDS: usize = 2;

    fn payload_word(&self, idx: usize) -> u32 {
        match idx {
            0 => self.0.reboot_epoch,
            1 => self.0.msg_counter,
            _ => 0,
        }
    }

    fn decode_from_words(read_word: impl Fn(usize) -> u32) -> Result<Self, RetentionError> {
        let reboot_epoch = read_word(0);
        if reboot_epoch == 0 {
            return Err(RetentionError::InvalidPayload);
        }
        Ok(Self(RebootNonceGuard {
            reboot_epoch,
            msg_counter: read_word(1),
        }))
    }
}

/// Zero-stack-scratch [`RtcStorable`] wrapper for [`WorkingCellLease`] (`6` payload words = `24 B`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RtcWorkingCellSlot(pub WorkingCellLease);

impl RtcStorable for RtcWorkingCellSlot {
    const TAG: RtcBlockTag = TAG_WORKING_CELL;
    const VERSION: u8 = 1;
    const PAYLOAD_WORDS: usize = 6;

    fn payload_word(&self, idx: usize) -> u32 {
        match idx {
            0 => self.0.cell_id,
            1 => self.0.working_freq_hz,
            2 => self.0.epoch as u32,
            3 => self.0.meta.issued_at_s as u32,
            4 => (self.0.meta.issued_at_s >> 32) as u32,
            5 => self.0.meta.ttl_s,
            _ => 0,
        }
    }

    fn decode_from_words(read_word: impl Fn(usize) -> u32) -> Result<Self, RetentionError> {
        let epoch_word = read_word(2);
        if epoch_word > u16::MAX as u32 {
            return Err(RetentionError::InvalidPayload);
        }
        let ttl_s = read_word(5);
        if ttl_s == 0 {
            return Err(RetentionError::InvalidPayload);
        }
        let issued_at_s = (read_word(3) as u64) | ((read_word(4) as u64) << 32);
        Ok(Self(WorkingCellLease {
            cell_id: read_word(0),
            working_freq_hz: read_word(1),
            epoch: epoch_word as u16,
            meta: TtlLeaseMeta { issued_at_s, ttl_s },
        }))
    }
}

/// 84-byte (`[u32; 21]`) torn-write-safe RTC retention wrapper for [`RtcMarginEstimator`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RtcMarginRetention;

impl RtcMarginRetention {
    pub fn save_to<S: RtcWordStorage<RTC_MARGIN_RETENTION_WORDS>>(
        storage: &mut S,
        estimator: &RtcMarginEstimator,
    ) -> bool {
        let payload = estimator.encode_retention_payload();
        RtcRetentionSlot::<RTC_MARGIN_PAYLOAD_WORDS>::save_to(
            storage,
            RtcBlockTag::MARGIN_HISTOGRAM,
            MARGIN_RETENTION_VERSION,
            &payload,
        )
    }

    pub fn load_from<S: RtcWordStorage<RTC_MARGIN_RETENTION_WORDS>>(
        storage: &S,
        expected_policy: RtcPolicy,
    ) -> Result<RtcMarginEstimator, RetentionError> {
        let payload = RtcRetentionSlot::<RTC_MARGIN_PAYLOAD_WORDS>::load_from(
            storage,
            RtcBlockTag::MARGIN_HISTOGRAM,
            MARGIN_RETENTION_VERSION,
        )?;
        RtcMarginEstimator::decode_retention_payload(&payload, expected_policy)
            .ok_or(RetentionError::InvalidPayload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshanthrope_core::rtc_margin::{Confidence, Coverage, DEFAULT_OBSERVE_MAX_GAP_MS};

    #[test]
    fn commit_protocol_rejects_every_torn_prefix_and_matches_miser_rtc_margin_words() {
        const N: usize = 3;
        let old = [0x1111_2222, 0x3333_4444, 0x5555_6666];
        let new = [0xAAAA_BBBB, 0xCCCC_DDDD, 0xEEEE_FFFF];

        for cut in 1..=(N + 2) {
            let mut ram = [0u32; N + 2];
            assert!(RtcRetentionSlot::<N>::encode_to_slice(
                RtcBlockTag::CLOCK_PLAN,
                1,
                &old,
                &mut ram
            ));
            let mut step = 0usize;
            RtcRetentionSlot::<N>::write_committed(
                RtcBlockTag::CLOCK_PLAN,
                1,
                &new,
                |idx, val| {
                    if step < cut {
                        ram[idx] = val;
                    }
                    step += 1;
                },
                || {},
            );
            assert_eq!(
                RtcRetentionSlot::<N>::validate(&ram, RtcBlockTag::CLOCK_PLAN, 1),
                Err(RetentionError::EmptyOrTorn),
                "torn write at cut={cut} must fail closed"
            );
        }

        let policy = RtcPolicy {
            coverage: Coverage::P99,
            confidence: Confidence::C95,
        };
        let miser_policy = miser::rtc_margin::RtcPolicy {
            coverage: miser::rtc_margin::Coverage::P99,
            confidence: miser::rtc_margin::Confidence::C95,
        };
        let mut core_est = RtcMarginEstimator::new(policy);
        let mut miser_est = miser::rtc_margin::RtcMarginEstimator::new(miser_policy);
        let mut p = 1_000_000u32;
        for i in 1..=6u32 {
            let next = if i % 2 == 0 { p + 500 } else { p - 450 };
            let _ = core_est.observe_at(i * 25_000, p, next, DEFAULT_OBSERVE_MAX_GAP_MS);
            let _ = miser_est.observe_at(i * 25_000, p, next, DEFAULT_OBSERVE_MAX_GAP_MS);
            p = next;
        }
        assert_eq!(core_est.effective_ppm(), miser_est.effective_ppm());

        let mut words = [0u32; RTC_MARGIN_RETENTION_WORDS];
        let mut miser_words = [0u32; RTC_MARGIN_RETENTION_WORDS];
        assert!(RtcMarginRetention::save_to(&mut words, &core_est));
        assert!(miser::retention::RtcMarginRetention::save_to(
            &mut miser_words,
            &miser_est
        ));
        assert_eq!(words, miser_words);

        let restored = RtcMarginRetention::load_from(&words, policy).unwrap();
        assert_eq!(restored.effective_ppm(), core_est.effective_ppm());

        words[3] ^= 1;
        assert_eq!(
            RtcMarginRetention::load_from(&words, policy),
            Err(RetentionError::ChecksumMismatch)
        );
    }

    #[test]
    fn core_codec_checksum_matches_miser_checksum_slot_bit_for_bit() {
        let words = [0x1234_5678u32, 0x9ABC_DEF0, 0x0000_0007, 0xCAFE_BABE];
        for header in [0u32, 1, 0x0103_0101, 0xDEAD_BEEF, u32::MAX] {
            assert_eq!(
                meshanthrope_core::codec::checksum_words_miser_compat(header, &words),
                checksum_slot(header, &words),
            );
        }
    }

    #[test]
    fn rtc_allocator_carves_non_overlapping_storable_handles_on_shared_bank() {
        let mut bank = [0u32; 128];
        let mut alloc = RtcAllocator::<RTC_RETENTION_MAGIC>::for_bank(&bank);
        let h_reg = alloc.carve::<RtcRegulatoryLedgerSlot>().unwrap();
        let h_nonce = alloc.carve::<RtcNonceGuardSlot>().unwrap();
        let h_cell = alloc.carve::<RtcWorkingCellSlot>().unwrap();
        assert_eq!(alloc.used_words(), (66 + 2) + (2 + 2) + (6 + 2));

        let mut ledger = RtcRegulatoryLedger::EMPTY;
        ledger.saved_at_ms = 123_456;
        ledger.eu_used_airtime_us[4] = 88_000;
        ledger.us_dwell_used_us[12] = 150_000;
        ledger.fhss_hop_cursor = 7;
        let nonce = RebootNonceGuard {
            reboot_epoch: 5,
            msg_counter: 99,
        };
        let cell = WorkingCellLease {
            cell_id: 42,
            working_freq_hz: 869_525_000,
            epoch: 3,
            meta: TtlLeaseMeta {
                issued_at_s: 1_000,
                ttl_s: 3_600,
            },
        };

        assert!(h_reg
            .stash(&mut bank, &RtcRegulatoryLedgerSlot(ledger))
            .is_ok());
        assert!(h_nonce.stash(&mut bank, &RtcNonceGuardSlot(nonce)).is_ok());
        assert!(h_cell.stash(&mut bank, &RtcWorkingCellSlot(cell)).is_ok());

        assert_eq!(h_reg.restore(&bank), Ok(RtcRegulatoryLedgerSlot(ledger)));
        assert_eq!(h_nonce.restore(&bank), Ok(RtcNonceGuardSlot(nonce)));
        assert_eq!(h_cell.restore(&bank), Ok(RtcWorkingCellSlot(cell)));

        // Corrupting one handle does not affect the others and fails closed on checksum.
        bank[h_nonce.base_word() as usize + 1] ^= 1;
        assert_eq!(
            h_nonce.restore(&bank),
            Err(RetentionError::ChecksumMismatch)
        );
        assert_eq!(h_reg.restore(&bank), Ok(RtcRegulatoryLedgerSlot(ledger)));
        assert_eq!(h_cell.restore(&bank), Ok(RtcWorkingCellSlot(cell)));
    }
}
