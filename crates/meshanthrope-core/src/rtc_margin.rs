//! Calibrated RC Oscillator Drift Estimator (ported from Rodie `od-device/src/rtc_margin.rs`)
//! and Local-Group Timeslot Rendezvous Scheduler (`#![no_std]`, zero heap, zero `unsafe`,
//! integer-only math).
//!
//! Supports both 32.768 kHz crystals (`20–50 ppm`) and calibrated internal RC oscillators
//! (`< 1%` / `5,000–10,000 ppm` calibrated, failing closed to `70,000 ppm` / `7%` stock
//! fallback on clock glitches, outliers, or stale calibration gaps).

use crate::discovery::drift_guard_ms;

const EPOCH: u16 = 8192;
const WIDTH: u32 = 2000;
const LAST: usize = 31; // overflow bin
/// Calibrated RC floor (`5,000 ppm` = `0.5%`).
pub const RC_CALIBRATED_FLOOR_PPM: u32 = 5_000;
/// Uncalibrated stock RC fallback (`70,000 ppm` = `7.0%`).
pub const RC_STOCK_FALLBACK_PPM: u32 = 70_000;
const QUIET: u8 = 32;

/// Default continuity gap threshold for [`RtcMarginEstimator::observe_at`] (65 s).
pub const DEFAULT_OBSERVE_MAX_GAP_MS: u32 = 65_000;
/// Default refresh cadence for an installed RC calibration (25 s).
pub const CALIBRATED_GUARD_REFRESH_US: u64 = 25_000_000;
/// Hard safety expiry for an installed RC calibration (35 s).
pub const CALIBRATED_GUARD_HARD_EXPIRY_US: u64 = 35_000_000;
/// Retry interval when a staged calibration has not yet been installed by a sleep entry.
pub const CALIBRATED_GUARD_RETRY_US: u64 = 2_000_000;

/// Maximum local-group wake guard before widening to a full resync scan (5 s).
pub const MAX_LOCAL_GROUP_GUARD_MS: u32 = 5_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Coverage {
    P99,
    P999,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confidence {
    C95,
    C99,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RtcPolicy {
    pub coverage: Coverage,
    pub confidence: Confidence,
}

impl RtcPolicy {
    /// Minimum `n` for `P(Binomial(n, 1-coverage) <= k) <= 1-confidence` with `k = 0` or `1`.
    const fn thresholds(self) -> [u16; 2] {
        match (self.coverage, self.confidence) {
            (Coverage::P99, Confidence::C95) => [299, 473],
            (Coverage::P99, Confidence::C99) => [459, 662],
            (Coverage::P999, Confidence::C95) => [2995, 4742],
            (Coverage::P999, Confidence::C99) => [4603, 6636],
        }
    }
}

/// Number of `u32` payload words for RTC retention of [`RtcMarginEstimator`].
pub const RTC_MARGIN_PAYLOAD_WORDS: usize = 19;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Epoch {
    /// 32 × 2-bit saturating bin counts (`0..=3` per bin, 8 B instead of 64 B).
    /// Rank selection only skips `k in {0, 1}` outliers, so saturating at 3 is exact.
    bins: u64,
    count: u16,
    sum: i32,
    squares: u64,
}

impl Epoch {
    const fn empty() -> Self {
        Self {
            bins: 0,
            count: 0,
            sum: 0,
            squares: 0,
        }
    }

    #[inline]
    const fn bin_get(&self, i: usize) -> u8 {
        ((self.bins >> (i * 2)) & 0b11) as u8
    }

    #[inline]
    fn bin_inc(&mut self, i: usize) {
        let shift = i * 2;
        let cur = (self.bins >> shift) & 0b11;
        if cur < 3 {
            self.bins = (self.bins & !(0b11u64 << shift)) | ((cur + 1) << shift);
        }
    }
}

/// Empirical fast envelope anchored to recent calibrations, clamped between `5,000 ppm` (`0.5%`)
/// and `70,000 ppm` (`7.0%`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct FastEnvelope {
    recent: [u16; 8],
    next: usize,
    ppm: u32,
}

impl FastEnvelope {
    const fn empty() -> Self {
        Self {
            recent: [0; 8],
            next: 0,
            ppm: 0,
        }
    }

    fn push(&mut self, magnitude: u16) {
        self.recent[self.next] = magnitude;
        self.next = (self.next + 1) % self.recent.len();
        let mut peak = 0u32;
        let mut i = 0;
        while i < self.recent.len() {
            let v = self.recent[i] as u32;
            if v > peak {
                peak = v;
            }
            i += 1;
        }
        // Allow a second step of equal size plus 2,000 ppm for noise.
        let target = (2 * peak + WIDTH).clamp(RC_CALIBRATED_FLOOR_PPM, RC_STOCK_FALLBACK_PPM);
        self.ppm = target.max(self.ppm.saturating_sub(5_000));
    }
}

/// Output of [`RtcMarginEstimator`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RtcEstimate {
    /// Fast empirical alternative (`None` means use stock `70,000 ppm`).
    pub fast_ppm: Option<u32>,
    pub samples: u16,
    pub signed_sum_ppm: i64,
    pub sum_squares_ppm2: u64,
    /// Conservative order-statistic margin (`None` means fall back to stock `70,000 ppm`).
    pub margin_ppm: Option<u32>,
}

/// Ported from Rodie `od-device::rtc_margin::Estimator`: tracks calibrated RC period drift
/// across rolling epochs and fails closed to stock `70,000 ppm` on outliers or timing gaps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RtcMarginEstimator {
    policy: RtcPolicy,
    fast: FastEnvelope,
    current: Epoch,
    previous: Epoch,
    margin: u32,
    quiet: u8,
    previous_period: u32,
    previous_ms: u32,
}

impl RtcMarginEstimator {
    pub const fn new(policy: RtcPolicy) -> Self {
        Self {
            policy,
            fast: FastEnvelope::empty(),
            current: Epoch::empty(),
            previous: Epoch::empty(),
            margin: RC_STOCK_FALLBACK_PPM,
            quiet: 0,
            previous_period: 0,
            previous_ms: 0,
        }
    }

    /// Reset on clock changes, invalid calibration, gaps, or independent late alarms.
    pub fn reset(&mut self) {
        *self = Self::new(self.policy);
    }

    /// Feed once per completed RC calibration, before replacing the old period.
    pub fn observe_at(&mut self, now_ms: u32, old: u32, new: u32, max_gap_ms: u32) -> RtcEstimate {
        if self.previous_period != 0
            && (self.previous_period != old
                || !(1..=max_gap_ms).contains(&now_ms.wrapping_sub(self.previous_ms)))
        {
            self.reset();
        }
        self.previous_ms = now_ms;
        self.previous_period = new;
        self.observe(old, new)
    }

    pub fn observe(&mut self, old: u32, new: u32) -> RtcEstimate {
        if old == 0 || new == 0 {
            self.reset();
            return self.estimate();
        }
        let magnitude = (u64::from(old.abs_diff(new)) * 1_000_000).div_ceil(u64::from(old));
        let bin = magnitude.div_ceil(u64::from(WIDTH)).min(LAST as u64) as usize;
        if self.current.count == EPOCH {
            self.previous = self.current;
            self.current = Epoch::empty();
        }
        if bin == LAST {
            self.reset();
            self.current.bin_inc(LAST);
            return self.estimate();
        }
        self.fast.push(magnitude as u16);
        let epoch = &mut self.current;
        epoch.bin_inc(bin);
        epoch.count += 1;
        epoch.sum += if new < old {
            -(magnitude as i32)
        } else {
            magnitude as i32
        };
        epoch.squares += magnitude * magnitude;

        let n = epoch.count + self.previous.count;
        let [first, second] = self.policy.thresholds();
        if n >= first {
            let mut skip = u16::from(n >= second);
            let mut rank = LAST;
            let mut idx = LAST;
            while idx > 0 {
                idx -= 1;
                let count = u16::from(epoch.bin_get(idx)) + u16::from(self.previous.bin_get(idx));
                if count > skip {
                    rank = idx;
                    break;
                }
                skip -= count;
            }
            let target = ((rank.max(bin) as u32 + 1) * WIDTH).max(RC_CALIBRATED_FLOOR_PPM);
            if target >= self.margin {
                self.margin = target;
                self.quiet = 0;
            } else {
                self.quiet += 1;
                if self.quiet == QUIET {
                    self.margin = target.max(self.margin - WIDTH);
                    self.quiet = 0;
                }
            }
        }
        self.estimate()
    }

    pub const fn estimate(&self) -> RtcEstimate {
        let samples = self.current.count + self.previous.count;
        RtcEstimate {
            fast_ppm: if samples >= 4 && self.fast.ppm < RC_STOCK_FALLBACK_PPM {
                Some(self.fast.ppm)
            } else {
                None
            },
            samples,
            signed_sum_ppm: (self.current.sum as i64) + (self.previous.sum as i64),
            sum_squares_ppm2: self.current.squares.saturating_add(self.previous.squares),
            margin_ppm: if self.margin < RC_STOCK_FALLBACK_PPM {
                Some(self.margin)
            } else {
                None
            },
        }
    }

    /// Effective ppm for wake-guard sizing: prefers conservative `margin_ppm`, then `fast_ppm`,
    /// failing closed to `RC_STOCK_FALLBACK_PPM` (70,000 ppm) during warmup or after a glitch.
    pub const fn effective_ppm(&self) -> u32 {
        let est = self.estimate();
        if let Some(m) = est.margin_ppm {
            m
        } else if let Some(f) = est.fast_ppm {
            f
        } else {
            RC_STOCK_FALLBACK_PPM
        }
    }

    pub const fn policy(&self) -> RtcPolicy {
        self.policy
    }

    /// Encodes this estimator into a 19-word RTC retention payload (`OD-195` layout).
    pub fn encode_retention_payload(&self) -> [u32; RTC_MARGIN_PAYLOAD_WORDS] {
        let mut payload = [0u32; RTC_MARGIN_PAYLOAD_WORDS];
        let fast_next = (self.fast.next & 0x07) as u8;
        payload[0] = u32::from(encode_policy_bits(self.policy))
            | (u32::from(self.quiet) << 8)
            | (u32::from(fast_next) << 16);
        payload[1] = self.margin;
        payload[2] = self.fast.ppm;

        let mut i = 0usize;
        while i < 4 {
            let lo = u32::from(self.fast.recent[i * 2]);
            let hi = u32::from(self.fast.recent[i * 2 + 1]);
            payload[3 + i] = lo | (hi << 16);
            i += 1;
        }
        write_epoch(&self.current, &mut payload, 7);
        write_epoch(&self.previous, &mut payload, 13);
        payload
    }

    /// Restores an [`RtcMarginEstimator`] from a 19-word RTC retention payload, validating
    /// policy bits, bounds, and 2-bit bin count invariants, and clearing `previous_period` /
    /// `previous_ms` so the sleep gap is never treated as a drift sample.
    pub fn decode_retention_payload(
        payload: &[u32; RTC_MARGIN_PAYLOAD_WORDS],
        expected_policy: RtcPolicy,
    ) -> Option<Self> {
        let meta = payload[0];
        let policy_bits = (meta & 0xFF) as u8;
        let quiet = ((meta >> 8) & 0xFF) as u8;
        let fast_next = ((meta >> 16) & 0xFF) as usize;
        if (meta >> 24) != 0 || policy_bits != encode_policy_bits(expected_policy) || fast_next >= 8
        {
            return None;
        }
        let margin = payload[1];
        let fast_ppm = payload[2];
        if margin > RC_STOCK_FALLBACK_PPM || fast_ppm > RC_STOCK_FALLBACK_PPM {
            return None;
        }

        let mut recent = [0u16; 8];
        let mut r = 0usize;
        while r < 4 {
            let w = payload[3 + r];
            recent[r * 2] = (w & 0xFFFF) as u16;
            recent[r * 2 + 1] = (w >> 16) as u16;
            r += 1;
        }
        let current = read_epoch(payload, 7)?;
        let previous = read_epoch(payload, 13)?;

        Some(Self {
            policy: expected_policy,
            fast: FastEnvelope {
                recent,
                next: fast_next,
                ppm: fast_ppm,
            },
            current,
            previous,
            margin,
            quiet,
            previous_period: 0,
            previous_ms: 0,
        })
    }
}

const fn encode_policy_bits(policy: RtcPolicy) -> u8 {
    let cov = match policy.coverage {
        Coverage::P99 => 0u8,
        Coverage::P999 => 1u8,
    };
    let conf = match policy.confidence {
        Confidence::C95 => 0u8,
        Confidence::C99 => 1u8,
    };
    cov | (conf << 1)
}

fn write_epoch(epoch: &Epoch, dst: &mut [u32; RTC_MARGIN_PAYLOAD_WORDS], base: usize) {
    dst[base] = epoch.bins as u32;
    dst[base + 1] = (epoch.bins >> 32) as u32;
    dst[base + 2] = u32::from(epoch.count);
    dst[base + 3] = epoch.sum as u32;
    dst[base + 4] = epoch.squares as u32;
    dst[base + 5] = (epoch.squares >> 32) as u32;
}

fn read_epoch(src: &[u32; RTC_MARGIN_PAYLOAD_WORDS], base: usize) -> Option<Epoch> {
    let bins = u64::from(src[base]) | (u64::from(src[base + 1]) << 32);
    let count_word = src[base + 2];
    if count_word > u32::from(EPOCH) {
        return None;
    }
    let count = count_word as u16;
    let mut non_overflow_sum: u32 = 0;
    let mut i = 0usize;
    while i < LAST {
        non_overflow_sum += ((bins >> (i * 2)) & 0b11) as u32;
        i += 1;
    }
    if non_overflow_sum > u32::from(count) {
        return None;
    }
    let sum = src[base + 3] as i32;
    let squares = u64::from(src[base + 4]) | (u64::from(src[base + 5]) << 32);
    let max_mag = (LAST as u64) * u64::from(WIDTH);
    let max_sum = u64::from(count) * max_mag;
    let max_squares = u64::from(count) * (max_mag * max_mag);
    if u64::from(sum.unsigned_abs()) > max_sum || squares > max_squares {
        return None;
    }
    Some(Epoch {
        bins,
        count,
        sum,
        squares,
    })
}

/// Tracks installed vs. staged RC calibrations across sleep cycles (ported from Rodie).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CalibratedGuardState {
    installed_at_us: Option<u64>,
    pending_requested_us: Option<u64>,
    pending_generation: Option<u32>,
    idle_enabled: bool,
}

impl CalibratedGuardState {
    pub const fn new() -> Self {
        Self {
            installed_at_us: None,
            pending_requested_us: None,
            pending_generation: None,
            idle_enabled: false,
        }
    }

    pub fn record_staged(&mut self, now_us: u64, current_generation: u32) {
        self.pending_requested_us = Some(now_us);
        self.pending_generation = Some(current_generation);
    }

    pub fn sync(&mut self, now_us: u64, current_generation: u32, idle_guard: bool) -> Option<u64> {
        if !idle_guard {
            *self = Self::new();
            return None;
        }
        self.idle_enabled = true;
        if let Some(pending_gen) = self.pending_generation {
            if pending_gen != current_generation {
                self.installed_at_us = self.pending_requested_us;
                self.pending_generation = None;
                self.pending_requested_us = None;
            }
        }
        let installed_at = self.installed_at_us?;
        let elapsed = now_us.saturating_sub(installed_at);
        if elapsed >= CALIBRATED_GUARD_HARD_EXPIRY_US {
            self.installed_at_us = None;
            return None;
        }
        Some(CALIBRATED_GUARD_HARD_EXPIRY_US - elapsed)
    }

    pub fn needs_refresh(&self, now_us: u64) -> bool {
        if !self.idle_enabled {
            return false;
        }
        if let Some(pending_req) = self.pending_requested_us {
            return now_us.saturating_sub(pending_req) >= CALIBRATED_GUARD_RETRY_US;
        }
        match self.installed_at_us {
            None => true,
            Some(installed_at) => {
                now_us.saturating_sub(installed_at) >= CALIBRATED_GUARD_REFRESH_US
            }
        }
    }
}

/// Explicit oscillator/clock source determining wake-guard width (`AGENTS.md` §5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockSource {
    /// External 32.768 kHz crystal (`20..=50 ppm`, e.g., RAK4631 / T-Echo / XIAO nRF52840).
    Xtal32k { ppm: u32 },
    /// Calibrated internal RC oscillator driven by [`RtcMarginEstimator`] (`5,000..=70,000 ppm`).
    CalibratedRc { margin_ppm: u32 },
    /// Uncalibrated internal RC oscillator (`70,000 ppm` = `7.0%` stock fallback).
    UncalibratedRc,
}

impl ClockSource {
    pub const fn effective_ppm(self) -> u32 {
        match self {
            Self::Xtal32k { ppm } => {
                if ppm < 20 {
                    20
                } else if ppm > 100 {
                    100
                } else {
                    ppm
                }
            }
            Self::CalibratedRc { margin_ppm } => {
                if margin_ppm < RC_CALIBRATED_FLOOR_PPM {
                    RC_CALIBRATED_FLOOR_PPM
                } else if margin_ppm > RC_STOCK_FALLBACK_PPM {
                    RC_STOCK_FALLBACK_PPM
                } else {
                    margin_ppm
                }
            }
            Self::UncalibratedRc => RC_STOCK_FALLBACK_PPM,
        }
    }
}

/// Deterministic local-group wake schedule for direct peer-to-peer group sync without requiring
/// a hilltop anchor, with oscillator-aware guard bands and phase re-locking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalGroupSchedule {
    pub active: bool,
    pub scope_id: u32,
    /// Wake period in milliseconds (e.g. `30_000` ms = 30 s, `60_000` ms = 60 s).
    pub period_ms: u32,
    /// Phase offset within `[0, period_ms)` agreed by group members.
    pub slot_offset_ms: u32,
    /// Base active RX/sync window at each wake (e.g. `250` ms), widened by `2 * guard_ms`.
    pub slot_duration_ms: u32,
    /// Last timestamp (ms) when phase was locked to a group peer or hilltop beacon.
    pub last_phase_sync_ms: u64,
    /// Signed phase correction (ms) learned from the most recent group peer/beacon observation.
    pub phase_offset_correction_ms: i32,
}

impl LocalGroupSchedule {
    pub const EMPTY: Self = Self {
        active: false,
        scope_id: 0,
        period_ms: 0,
        slot_offset_ms: 0,
        slot_duration_ms: 0,
        last_phase_sync_ms: 0,
        phase_offset_correction_ms: 0,
    };

    pub const fn new(
        scope_id: u32,
        period_ms: u32,
        slot_offset_ms: u32,
        slot_duration_ms: u32,
        now_ms: u64,
    ) -> Option<Self> {
        if period_ms < 5_000 || slot_duration_ms == 0 || slot_duration_ms >= period_ms {
            return None;
        }
        Some(Self {
            active: true,
            scope_id,
            period_ms,
            slot_offset_ms: slot_offset_ms % period_ms,
            slot_duration_ms,
            last_phase_sync_ms: now_ms,
            phase_offset_correction_ms: 0,
        })
    }

    /// Compute the one-sided guard band (ms) for this schedule given `clock` and elapsed time
    /// since `last_phase_sync_ms`.
    pub const fn guard_ms(&self, clock: ClockSource, now_ms: u64) -> u32 {
        let elapsed_s = (now_ms.saturating_sub(self.last_phase_sync_ms) / 1_000) as u32;
        let min_elapsed_s = self.period_ms / 1_000;
        let eff_s = if elapsed_s > min_elapsed_s {
            elapsed_s
        } else {
            min_elapsed_s
        };
        let g = drift_guard_ms(clock.effective_ppm(), eff_s);
        if g > MAX_LOCAL_GROUP_GUARD_MS {
            MAX_LOCAL_GROUP_GUARD_MS
        } else {
            g
        }
    }

    /// Compute `(wake_at_ms, listen_until_ms)` for the next group wake slot after `now_ms`.
    /// Opens early by `guard_ms` and stays open through `slot_duration_ms + guard_ms`.
    pub const fn next_wake_window(&self, clock: ClockSource, now_ms: u64) -> (u64, u64) {
        if !self.active || self.period_ms == 0 {
            return (now_ms, now_ms);
        }
        let period = self.period_ms as u64;
        let offset = (self.slot_offset_ms as i64 + self.phase_offset_correction_ms as i64)
            .rem_euclid(period as i64) as u64;
        let rem = now_ms % period;
        let delta = if offset > rem {
            offset - rem
        } else {
            period - rem + offset
        };
        let nominal_slot = now_ms.saturating_add(delta);
        let guard = self.guard_ms(clock, nominal_slot) as u64;
        let wake_at = nominal_slot.saturating_sub(guard);
        let wake_clamped = if wake_at <= now_ms {
            now_ms.saturating_add(1)
        } else {
            wake_at
        };
        let until_ms = nominal_slot
            .saturating_add(self.slot_duration_ms as u64)
            .saturating_add(guard);
        (wake_clamped, until_ms)
    }

    /// Re-lock the local group's timeslot phase when a peer packet or beacon is observed at
    /// `observed_ms`, pulling accumulated oscillator drift back to zero.
    pub fn resync_phase(&mut self, observed_ms: u64) {
        if !self.active || self.period_ms == 0 {
            return;
        }
        let period = self.period_ms as i64;
        let observed_rem = (observed_ms % (self.period_ms as u64)) as i64;
        let mut err = observed_rem - (self.slot_offset_ms as i64);
        if err > period / 2 {
            err -= period;
        } else if err < -(period / 2) {
            err += period;
        }
        self.phase_offset_correction_ms = err.clamp(-(period / 4), period / 4) as i32;
        self.last_phase_sync_ms = observed_ms;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rodie_rtc_estimator_calibrates_under_one_percent_and_fails_closed_on_glitch() {
        let mut est = RtcMarginEstimator::new(RtcPolicy {
            coverage: Coverage::P99,
            confidence: Confidence::C95,
        });
        // Warmup starts at stock 70,000 ppm (7%)
        assert_eq!(est.effective_ppm(), RC_STOCK_FALLBACK_PPM);

        // 4 clean RC calibrations with <= 0.1% jitter -> fast_ppm drops to 5,000 ppm (0.5% < 1%!)
        for i in 1..=4u32 {
            let r = est.observe_at(i * 25_000, 1_000_000, 1_000_500, DEFAULT_OBSERVE_MAX_GAP_MS);
            if i == 4 {
                assert_eq!(r.fast_ppm, Some(RC_CALIBRATED_FLOOR_PPM));
            }
            est.previous_period = 1_000_000; // keep continuity for synthetic fixed-period test
        }
        assert!(
            est.effective_ppm() < 10_000,
            "calibrated RC must be < 1% (10,000 ppm), got {}",
            est.effective_ppm()
        );

        // Sudden 7% glitch -> fails closed back to stock 70,000 ppm
        let glitch = est.observe(1_000_000, 1_070_000);
        assert_eq!(glitch.fast_ppm, None);
        assert_eq!(glitch.margin_ppm, None);
        assert_eq!(est.effective_ppm(), RC_STOCK_FALLBACK_PPM);
    }

    #[test]
    fn local_group_schedule_scales_guard_by_clock_source_and_resyncs_phase() {
        let mut sched = LocalGroupSchedule::new(0x7F00_0042, 30_000, 5_000, 250, 0).unwrap();

        let xtal_guard = sched.guard_ms(ClockSource::Xtal32k { ppm: 30 }, 30_000);
        let rc_cal_guard = sched.guard_ms(ClockSource::CalibratedRc { margin_ppm: 6_000 }, 30_000);
        let rc_raw_guard = sched.guard_ms(ClockSource::UncalibratedRc, 30_000);

        assert!(
            xtal_guard <= 5,
            "32k XTAL guard should be <= 5ms, got {xtal_guard}"
        );
        // `drift_guard_ms` accounts for two-sided peer drift (`2 * ppm * elapsed_s + 2 ms`),
        // so 0.6% (6,000 ppm) over 30 s is ~362 ms (< 1.3% of 30 s) vs. >= 4,200 ms uncalibrated.
        assert!(
            (300..=450).contains(&rc_cal_guard),
            "0.6% calibrated RC two-sided guard over 30s should be ~362ms, got {rc_cal_guard}"
        );
        assert!(
            rc_raw_guard >= 2_000,
            "7% uncalibrated RC guard over 30s should be >= 2000ms, got {rc_raw_guard}"
        );

        // Phase resync on a peer heard 120 ms late pulls the next wake window forward by +120 ms
        sched.resync_phase(35_120);
        assert_eq!(sched.phase_offset_correction_ms, 120);
        assert_eq!(sched.last_phase_sync_ms, 35_120);
        let (wake, until) = sched.next_wake_window(ClockSource::Xtal32k { ppm: 30 }, 36_000);
        assert!(wake <= 65_120 && until >= 65_370);
    }
}
