//! Fence-separated torn-write-safe RTC retention slot framing (re-exported from [`miser::retention`])
//! and [`RtcMarginRetention`] bridging `meshanthrope_core::rtc_margin::RtcMarginEstimator`.

use meshanthrope_core::rtc_margin::{RtcMarginEstimator, RtcPolicy, RTC_MARGIN_PAYLOAD_WORDS};

pub use miser::retention::{
    checksum_slot, encode_header, encode_header_with_magic, RetentionError, RtcBlockTag,
    RtcRetentionSlot, RtcWordStorage, RTC_MARGIN_RETENTION_WORDS, RTC_RETENTION_MAGIC,
};

const MARGIN_RETENTION_VERSION: u8 = 2;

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
            RtcBlockTag::MarginHistogram,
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
            RtcBlockTag::MarginHistogram,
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
                RtcBlockTag::ClockPlan,
                1,
                &old,
                &mut ram
            ));
            let mut step = 0usize;
            RtcRetentionSlot::<N>::write_committed(
                RtcBlockTag::ClockPlan,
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
                RtcRetentionSlot::<N>::validate(&ram, RtcBlockTag::ClockPlan, 1),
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
}
