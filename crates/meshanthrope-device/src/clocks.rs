//! Sleep-clock discovery, tagged-state RC calibration, and active CPU clock-speed tiers
//! re-exported from [`miser::clocks`], bridged to `meshanthrope_core` [`BoardTarget`] & [`ClockSource`].

use meshanthrope_core::boards::BoardTarget;
use meshanthrope_core::rtc_margin::{ClockSource, DEFAULT_OBSERVE_MAX_GAP_MS};

pub use miser::clocks::{
    clamp_sleep_clock_ppm, plan_sleep_clocks, BleIdleAction, BleIdlePolicy, BleSleepClockChoice,
    BoardClocks, CpuClockProfile, LowFreqClockDiscovery, RtcClockRetention, RtcSlowClockChoice,
    SleepClockPlan, SleepClockState, XtalProbeOutcome, MAX_SLEEP_CLOCK_PPM, MIN_SLEEP_CLOCK_PPM,
    RC_CAL_HOOK_ID, RTC_CLOCK_PAYLOAD_WORDS, RTC_CLOCK_RETENTION_WORDS,
};

/// Default RC-oscillator calibration hook period (`60 s`) for RC-only boards.
///
/// Must remain `<= meshanthrope_core::rtc_margin::DEFAULT_OBSERVE_MAX_GAP_MS` (`65 s`)
/// so `RtcMarginEstimator::observe_at` never resets to `UncalibratedRc` (`70,000 ppm`)
/// across long `70–85 s` beacon intervals (`MA-56`).
pub const RC_CAL_INTERVAL_MS: u32 = 60_000;

const _: () = assert!(RC_CAL_INTERVAL_MS <= DEFAULT_OBSERVE_MAX_GAP_MS);

/// `meshanthrope-core` [`BoardTarget`] extension on [`CpuClockProfile`].
pub trait CpuClockBoardExt {
    fn active_mcu_tenths_ma(self, board: BoardTarget) -> u16;
}

impl CpuClockBoardExt for CpuClockProfile {
    fn active_mcu_tenths_ma(self, board: BoardTarget) -> u16 {
        let p = board.profile();
        match self {
            Self::LowMhz => p.mcu_active_low_mhz_tenths_ma,
            Self::HighMhz => p.mcu_active_high_mhz_tenths_ma,
        }
    }
}

/// `meshanthrope-core` [`BoardTarget`] constructor extension on [`BoardClocks`].
pub trait BoardClocksTargetExt {
    fn for_board(board: BoardTarget) -> Self;
}

impl BoardClocksTargetExt for BoardClocks {
    fn for_board(board: BoardTarget) -> Self {
        Self::from_has_ext_xtal32k(board.profile().has_ext_xtal32k, 30)
    }
}

/// `meshanthrope-core` [`ClockSource`] projection extension on [`SleepClockState`].
pub trait SleepClockCoreExt {
    fn to_core_clock_source(&self, calibrated_margin_ppm: Option<u32>) -> ClockSource;
}

impl SleepClockCoreExt for SleepClockState {
    fn to_core_clock_source(&self, calibrated_margin_ppm: Option<u32>) -> ClockSource {
        match *self {
            Self::Xtal32k { accuracy_ppm } => ClockSource::Xtal32k {
                ppm: accuracy_ppm as u32,
            },
            Self::InternalRc {
                last_cal_period_q19,
                ..
            } => match (last_cal_period_q19, calibrated_margin_ppm) {
                (Some(_), Some(margin_ppm)) => ClockSource::CalibratedRc { margin_ppm },
                _ => ClockSource::UncalibratedRc,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::retention::{RetentionError, RtcBlockTag, RtcRetentionSlot};
    use crate::wake_hooks::WakeScheduler;

    #[test]
    fn xtal_vs_rc_plan_hook_gating_and_strict_retention_validation() {
        let nrf_plan = plan_sleep_clocks(
            BoardClocks::for_board(BoardTarget::Rak4631WisBlock),
            XtalProbeOutcome::Oscillating,
        );
        assert!(nrf_plan.uses_ext_xtal32k);
        assert!(!nrf_plan.needs_rc_calibration);

        let mut sched = WakeScheduler::<4>::new(5_000, 1_000);
        let nrf_state = SleepClockState::from_plan(nrf_plan);
        assert!(!nrf_state.sync_rc_cal_hook(&mut sched, RC_CAL_INTERVAL_MS, 800));
        assert_eq!(
            nrf_state.to_core_clock_source(None),
            ClockSource::Xtal32k { ppm: 30 }
        );

        let esp_plan = plan_sleep_clocks(
            BoardClocks::for_board(BoardTarget::XiaoEsp32S3WioSx1262),
            XtalProbeOutcome::Skipped,
        );
        assert!(!esp_plan.uses_ext_xtal32k);
        assert!(esp_plan.needs_rc_calibration);
        let mut esp_state = SleepClockState::from_plan(esp_plan);
        assert!(esp_state.sync_rc_cal_hook(&mut sched, RC_CAL_INTERVAL_MS, 800));
        assert_eq!(
            esp_state.to_core_clock_source(Some(6_000)),
            ClockSource::UncalibratedRc
        );
        assert!(!esp_state.record_rc_cal(0));
        assert!(esp_state.record_rc_cal(0x0008_0000));
        assert_eq!(
            esp_state.to_core_clock_source(Some(6_000)),
            ClockSource::CalibratedRc { margin_ppm: 6_000 }
        );

        let mut words = [0u32; RTC_CLOCK_RETENTION_WORDS];
        assert!(esp_state.save_to_storage(&mut words));
        assert_eq!(
            SleepClockState::load_from_storage(&words),
            Ok(SleepClockState::InternalRc {
                accuracy_ppm: MAX_SLEEP_CLOCK_PPM,
                ble_uses_main_xtal: false,
                last_cal_period_q19: Some(0x0008_0000),
                cal_runs: 0,
            })
        );

        let mut illegal = [0u32; RTC_CLOCK_RETENTION_WORDS];
        assert!(RtcRetentionSlot::<2>::encode_to_slice(
            RtcBlockTag::CLOCK_PLAN,
            1,
            &[(1u32 << 19) | (1u32 << 17) | 30, 123],
            &mut illegal,
        ));
        assert_eq!(
            SleepClockState::restore_retention(&illegal),
            Err(RetentionError::InvalidPayload)
        );
    }
}
