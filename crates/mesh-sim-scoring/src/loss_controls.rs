//! Pure authoritative awake-pair loss classifier and burst thread schedule validator (`MA-44`).
//!
//! Kept dependency-minimal and `#![forbid(unsafe_code)]` inside `mesh-sim-scoring` so
//! bounded `< 30 s` (`~1 s`) Kani CBMC proofs verify the exact production classification,
//! conservation, symmetry, burst spacing, and horizon-truncation rules directly.

use crate::ratio_pct;

/// Required participant range for a bursty conversation thread (`Plan §3`).
pub const BURST_PARTICIPANTS_MIN: u8 = 3;
pub const BURST_PARTICIPANTS_MAX: u8 = 5;

/// Required turn count range per bursty conversation thread (`Plan §3`).
pub const BURST_TURNS_MIN: u8 = 3;
pub const BURST_TURNS_MAX: u8 = 6;

/// Required inter-turn spacing inside a bursty thread (`4–12 s`, `Plan §3`).
pub const BURST_TURN_GAP_MIN_MS: u64 = 4_000;
pub const BURST_TURN_GAP_MAX_MS: u64 = 12_000;

/// Required quiet interval between consecutive threads in a lane (`45–120 s`, `Plan §3`).
pub const BURST_QUIET_GAP_MIN_MS: u64 = 45_000;
pub const BURST_QUIET_GAP_MAX_MS: u64 = 120_000;

/// Strict 4-way partition of an awake receiver pair `(a, b)` observing the same transmitted record.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairLossOutcome {
    /// Both `a` and `b` were awake and received the transmission.
    BothReceived = 0,
    /// Both `a` and `b` were awake and both missed the transmission (shared loss).
    CommonMiss = 1,
    /// Both were awake; `a` received and `b` missed (complementary loss favoring `a`).
    ComplementaryAOnly = 2,
    /// Both were awake; `b` received and `a` missed (complementary loss favoring `b`).
    ComplementaryBOnly = 3,
}

impl PairLossOutcome {
    /// Swap receiver endpoints `(a, b) -> (b, a)`.
    #[inline]
    pub const fn swap(self) -> Self {
        match self {
            Self::BothReceived => Self::BothReceived,
            Self::CommonMiss => Self::CommonMiss,
            Self::ComplementaryAOnly => Self::ComplementaryBOnly,
            Self::ComplementaryBOnly => Self::ComplementaryAOnly,
        }
    }
}

/// Classify a single receiver pair `(a, b)` for one transmitted record.
///
/// Returns `None` unless **both** receivers were awake and tuned to receive the same
/// transmitted record (`awake_a && awake_b`); otherwise strictly partitions outcomes into
/// `{BothReceived, CommonMiss, ComplementaryAOnly, ComplementaryBOnly}`.
#[inline]
pub const fn classify_pair_loss(
    awake_a: bool,
    awake_b: bool,
    rx_a: bool,
    rx_b: bool,
) -> Option<PairLossOutcome> {
    if !awake_a || !awake_b {
        return None;
    }
    match (rx_a, rx_b) {
        (true, true) => Some(PairLossOutcome::BothReceived),
        (false, false) => Some(PairLossOutcome::CommonMiss),
        (true, false) => Some(PairLossOutcome::ComplementaryAOnly),
        (false, true) => Some(PairLossOutcome::ComplementaryBOnly),
    }
}

/// Conserved awake-pair loss accumulator with explicit skipped non-awake accounting.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PairLossCounts {
    pub comparable_pairs: u64,
    pub both_received: u64,
    pub common_miss: u64,
    pub complementary_a_only: u64,
    pub complementary_b_only: u64,
    pub skipped_not_both_awake: u64,
}

impl PairLossCounts {
    /// Record one receiver pair observation via [`classify_pair_loss`].
    #[inline]
    pub const fn observe(
        &mut self,
        awake_a: bool,
        awake_b: bool,
        rx_a: bool,
        rx_b: bool,
    ) -> Option<PairLossOutcome> {
        let Some(outcome) = classify_pair_loss(awake_a, awake_b, rx_a, rx_b) else {
            self.skipped_not_both_awake = self.skipped_not_both_awake.saturating_add(1);
            return None;
        };
        self.comparable_pairs = self.comparable_pairs.saturating_add(1);
        match outcome {
            PairLossOutcome::BothReceived => {
                self.both_received = self.both_received.saturating_add(1);
            }
            PairLossOutcome::CommonMiss => {
                self.common_miss = self.common_miss.saturating_add(1);
            }
            PairLossOutcome::ComplementaryAOnly => {
                self.complementary_a_only = self.complementary_a_only.saturating_add(1);
            }
            PairLossOutcome::ComplementaryBOnly => {
                self.complementary_b_only = self.complementary_b_only.saturating_add(1);
            }
        }
        Some(outcome)
    }

    /// Accumulate `count` identical pair observations classified by [`classify_pair_loss`].
    ///
    /// Allows `O(k)` prefix-sum aggregation over sorted receiver rows for a transmitted frame
    /// while keeping classification strictly owned by [`classify_pair_loss`].
    #[inline]
    pub const fn observe_many(
        &mut self,
        awake_a: bool,
        awake_b: bool,
        rx_a: bool,
        rx_b: bool,
        count: u64,
    ) -> Option<PairLossOutcome> {
        if count == 0 {
            return classify_pair_loss(awake_a, awake_b, rx_a, rx_b);
        }
        let Some(outcome) = classify_pair_loss(awake_a, awake_b, rx_a, rx_b) else {
            self.skipped_not_both_awake = self.skipped_not_both_awake.saturating_add(count);
            return None;
        };
        self.comparable_pairs = self.comparable_pairs.saturating_add(count);
        match outcome {
            PairLossOutcome::BothReceived => {
                self.both_received = self.both_received.saturating_add(count);
            }
            PairLossOutcome::CommonMiss => {
                self.common_miss = self.common_miss.saturating_add(count);
            }
            PairLossOutcome::ComplementaryAOnly => {
                self.complementary_a_only = self.complementary_a_only.saturating_add(count);
            }
            PairLossOutcome::ComplementaryBOnly => {
                self.complementary_b_only = self.complementary_b_only.saturating_add(count);
            }
        }
        Some(outcome)
    }

    /// Total complementary pairs (`complementary_a_only + complementary_b_only`).
    #[inline]
    pub const fn complementary_total(self) -> u64 {
        self.complementary_a_only
            .saturating_add(self.complementary_b_only)
    }

    /// Total missed awake pairs (`common_miss + complementary_a_only + complementary_b_only`).
    #[inline]
    pub const fn total_miss_pairs(self) -> u64 {
        self.common_miss.saturating_add(self.complementary_total())
    }

    /// Strict conservation check using widened `u128` addition so saturation cannot hide mismatch.
    #[inline]
    pub const fn is_conserved(self) -> bool {
        let sum = (self.both_received as u128)
            + (self.common_miss as u128)
            + (self.complementary_a_only as u128)
            + (self.complementary_b_only as u128);
        sum == (self.comparable_pairs as u128)
    }

    /// Return a symmetric copy with endpoints `(a, b)` swapped.
    #[inline]
    pub const fn swap_endpoints(self) -> Self {
        Self {
            comparable_pairs: self.comparable_pairs,
            both_received: self.both_received,
            common_miss: self.common_miss,
            complementary_a_only: self.complementary_b_only,
            complementary_b_only: self.complementary_a_only,
            skipped_not_both_awake: self.skipped_not_both_awake,
        }
    }

    /// Combine two pair-loss accumulators via saturating addition.
    #[inline]
    pub const fn merge(self, other: Self) -> Self {
        Self {
            comparable_pairs: self.comparable_pairs.saturating_add(other.comparable_pairs),
            both_received: self.both_received.saturating_add(other.both_received),
            common_miss: self.common_miss.saturating_add(other.common_miss),
            complementary_a_only: self
                .complementary_a_only
                .saturating_add(other.complementary_a_only),
            complementary_b_only: self
                .complementary_b_only
                .saturating_add(other.complementary_b_only),
            skipped_not_both_awake: self
                .skipped_not_both_awake
                .saturating_add(other.skipped_not_both_awake),
        }
    }

    /// Percentage of comparable awake pairs that experienced complementary loss (`[0, 100]`).
    /// Returns `None` when `comparable_pairs == 0`.
    #[inline]
    pub fn complementary_fraction_pct(self) -> Option<f64> {
        ratio_pct(self.complementary_total(), self.comparable_pairs)
    }

    /// Percentage of comparable awake pairs that experienced common miss (`[0, 100]`).
    /// Returns `None` when `comparable_pairs == 0`.
    #[inline]
    pub fn common_miss_fraction_pct(self) -> Option<f64> {
        ratio_pct(self.common_miss, self.comparable_pairs)
    }

    /// Share of missed awake pairs that were complementary rather than common (`[0, 100]`).
    /// Returns `None` when zero awake pairs missed.
    #[inline]
    pub fn complementary_of_misses_pct(self) -> Option<f64> {
        ratio_pct(self.complementary_total(), self.total_miss_pairs())
    }
}

/// Parameters defining a bursty conversation thread (`Plan §3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BurstThreadSpec {
    pub participants: u8,
    pub turns: u8,
    pub turn_gap_ms: u64,
    pub quiet_gap_ms: u64,
    pub start_ms: u64,
    pub duration_ms: u64,
}

/// Rejection reasons returned by [`validate_burst_thread_spec`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BurstSpecError {
    ParticipantsOutOfRange,
    TurnsOutOfRange,
    TurnGapOutOfRange,
    QuietGapOutOfRange,
    ZeroDuration,
    StartAtOrAfterHorizon,
}

/// Rejection reasons returned by [`check_burst_turn_gap_ms`] and [`check_burst_quiet_gap_ms`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BurstGapError {
    AtOrAfterHorizon,
    NotStrictlyMonotonic,
    GapOutOfRange,
}

/// Validate a burst thread specification against the `MA-44` / `Plan §3` bounds.
#[inline]
pub const fn validate_burst_thread_spec(spec: BurstThreadSpec) -> Result<(), BurstSpecError> {
    if spec.participants < BURST_PARTICIPANTS_MIN || spec.participants > BURST_PARTICIPANTS_MAX {
        return Err(BurstSpecError::ParticipantsOutOfRange);
    }
    if spec.turns < BURST_TURNS_MIN || spec.turns > BURST_TURNS_MAX {
        return Err(BurstSpecError::TurnsOutOfRange);
    }
    if spec.turn_gap_ms < BURST_TURN_GAP_MIN_MS || spec.turn_gap_ms > BURST_TURN_GAP_MAX_MS {
        return Err(BurstSpecError::TurnGapOutOfRange);
    }
    if spec.quiet_gap_ms < BURST_QUIET_GAP_MIN_MS || spec.quiet_gap_ms > BURST_QUIET_GAP_MAX_MS {
        return Err(BurstSpecError::QuietGapOutOfRange);
    }
    if spec.duration_ms == 0 {
        return Err(BurstSpecError::ZeroDuration);
    }
    if spec.start_ms >= spec.duration_ms {
        return Err(BurstSpecError::StartAtOrAfterHorizon);
    }
    Ok(())
}

/// Validate strict monotonicity, horizon containment (`< duration_ms`), and `4–12 s` spacing
/// between two consecutive turns in a burst thread.
#[inline]
pub const fn check_burst_turn_gap_ms(
    prev_ms: u64,
    next_ms: u64,
    duration_ms: u64,
) -> Result<u64, BurstGapError> {
    if prev_ms >= duration_ms || next_ms >= duration_ms {
        return Err(BurstGapError::AtOrAfterHorizon);
    }
    if next_ms <= prev_ms {
        return Err(BurstGapError::NotStrictlyMonotonic);
    }
    let gap_ms = next_ms - prev_ms;
    if gap_ms < BURST_TURN_GAP_MIN_MS || gap_ms > BURST_TURN_GAP_MAX_MS {
        return Err(BurstGapError::GapOutOfRange);
    }
    Ok(gap_ms)
}

/// Validate strict monotonicity, horizon containment (`< duration_ms`), and `45–120 s` quiet
/// interval between the end of one thread and the start of the next thread in the same lane.
#[inline]
pub const fn check_burst_quiet_gap_ms(
    prev_end_ms: u64,
    next_start_ms: u64,
    duration_ms: u64,
) -> Result<u64, BurstGapError> {
    if prev_end_ms >= duration_ms || next_start_ms >= duration_ms {
        return Err(BurstGapError::AtOrAfterHorizon);
    }
    if next_start_ms <= prev_end_ms {
        return Err(BurstGapError::NotStrictlyMonotonic);
    }
    let gap_ms = next_start_ms - prev_end_ms;
    if gap_ms < BURST_QUIET_GAP_MIN_MS || gap_ms > BURST_QUIET_GAP_MAX_MS {
        return Err(BurstGapError::GapOutOfRange);
    }
    Ok(gap_ms)
}

/// Compute the next turn timestamp within a burst thread, truncating cleanly at `duration_ms`.
///
/// Returns `None` if `prev_ms >= duration_ms`, if `gap_ms` is outside `4_000..=12_000`,
/// or if `prev_ms + gap_ms` overflows `u64` or reaches/exceeds `duration_ms`.
#[inline]
pub const fn schedule_burst_turn_ms(prev_ms: u64, gap_ms: u64, duration_ms: u64) -> Option<u64> {
    if prev_ms >= duration_ms || gap_ms < BURST_TURN_GAP_MIN_MS || gap_ms > BURST_TURN_GAP_MAX_MS {
        return None;
    }
    let Some(next_ms) = prev_ms.checked_add(gap_ms) else {
        return None;
    };
    if next_ms >= duration_ms {
        return None;
    }
    Some(next_ms)
}
