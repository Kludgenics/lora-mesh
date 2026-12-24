#![forbid(unsafe_code)]

//! Authoritative recipient-eligibility, scoped delivery, version-precedence freshness,
//! and right-censored `AoI95` scoring kernel for `mesh-sim` (`MA-41`).
//!
//! Extracted into a dependency-minimal simulator crate so `< 30 s` (`~1 s`) Kani CBMC
//! harnesses verify the exact production scoring math (including `f64` ratios) without
//! compiling heavy Parquet/HTTP dependencies or polluting `#![no_std]` MCU firmware crates.

use meshanthrope_apps::KIND_POSITION;
use meshanthrope_core::records::RECORD_FLAG_LATEST_WINS;

pub mod catchup;
pub mod cohorts;
pub mod loss_controls;
pub mod metrics;
pub mod repair_opportunity;
pub mod replay;

pub use catchup::{
    catchup_p95_ms, is_strictly_superseded, is_unread_unexpired_msg_target,
    is_unread_unexpired_msg_target_since, summarize_catchup_sessions, CatchUpProgress,
    CatchUpSession, CatchUpSummary, CausalSleepGate, CausalSleepState, MsgCatchUpSlot,
    SleepGateDecision, SleepTarget, StateCatchUpEvent, StateCatchUpSlot, WakeTrigger,
    ABSENCE_SCENARIO_DURATION_MS, TWO_HOUR_ABSENCE_MS,
};

pub use cohorts::{
    allocate_cohort_counts, validate_benchmark_generator_flags, validate_encoded_record_fit,
    BenchmarkGeneratorFlags, CohortAllocationError, CohortAllocationInput, CohortCounts,
    GeneratorFlagError, GeneratorMode, RecordWireFitInput, WireFitError,
    ADAPTER_ANCHOR_UPLINK_INLINE_OVERHEAD, ADAPTER_ANCHOR_UPLINK_MAX_PAYLOAD,
    ADAPTER_FLOODING_MAX_PAYLOAD, ADAPTER_MESHCORE_MAX_PAYLOAD, COHORT_PRESET_ANCHORS,
    COHORT_PRESET_CIVIC_TOTAL, COHORT_PRESET_QUIET_SENSORS, COHORT_PRESET_TACTICAL_TOTAL,
    COHORT_PRESET_TOTAL, COHORT_TACTICAL_SQUADS,
};
pub use loss_controls::{
    check_burst_quiet_gap_ms, check_burst_turn_gap_ms, classify_pair_loss, schedule_burst_turn_ms,
    validate_burst_thread_spec, BurstGapError, BurstSpecError, BurstThreadSpec, PairLossCounts,
    PairLossOutcome, BURST_PARTICIPANTS_MAX, BURST_PARTICIPANTS_MIN, BURST_QUIET_GAP_MAX_MS,
    BURST_QUIET_GAP_MIN_MS, BURST_TURNS_MAX, BURST_TURNS_MIN, BURST_TURN_GAP_MAX_MS,
    BURST_TURN_GAP_MIN_MS,
};
pub use metrics::{
    attribute_chunk_byte_window, attribute_frame_bytes, ceil_half, is_chat_deadline_event,
    median_u64_pair, rx_energy_mah_per_useful_byte, sorted_median_f64, sorted_p95_f64,
    squad_ttc50_rank, summarize_squad_ttc50, ttc50_reached_rank, worst_squad_delivery_pct,
    ChatDeadlineCounts, ChatDeadlineWindow, ChunkItemDisposition, ChunkItemSpan,
    CohortEnergyStats, RxByteAttribution, SquadTtc50Summary, CHAT_DEADLINES_MS,
    CHAT_DEADLINE_15S_MS, CHAT_DEADLINE_30S_MS, CHAT_DEADLINE_5S_MS, ENERGY_MODEL_LIMITATIONS_NOTE,
};
pub use repair_opportunity::{
    can_claim_disjoint_pair, classify_two_record_opportunity, coded_frame_len_bytes,
    estimate_two_record_xor_savings_us, DisjointMatchTracker, OpportunityClassification,
    OpportunityRejection, TwoRecordOpportunityInput, XorOverheadParams, XorSavingsEstimate,
    DEFAULT_CODED_OUTER_HEADER_BYTES, MAX_CODED_FRAME_BYTES, XOR_OVERHEAD_BASELINE,
    XOR_OVERHEAD_HIGH, XOR_OVERHEAD_LOW, XOR_OVERHEAD_SENSITIVITY_SWEEP,
};

#[cfg(kani)]
mod proofs;

/// Disposition of a candidate node with respect to a single application event.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecipientDisposition {
    /// Never part of this event's denominator (sender, repeater, spammer, passive relay,
    /// unsubscribed outsider, wrong DM target, or post-horizon/adversary event).
    Excluded = 0,
    /// Joined application leaf eligible at event creation (`candidate_join_time_ms <= tx_time_ms`).
    /// Sleeping and RF-unreachable subscribers remain `Eligible`.
    Eligible = 1,
    /// Matching application leaf that joins strictly after event creation (`> tx_time_ms`);
    /// tracked separately as pre-join backlog.
    PreJoinBacklog = 2,
}

/// Pure scalar inputs required to classify `(event, candidate)` recipient eligibility.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecipientCheckInput {
    pub origin_idx: u16,
    pub candidate_idx: u16,
    pub dest_idx: Option<u16>,
    pub tx_time_ms: u64,
    pub horizon_ms: u64,
    pub origin_is_adversary: bool,
    pub candidate_is_app_leaf: bool,
    pub candidate_is_subscribed: bool,
    pub candidate_join_time_ms: u64,
}

/// Single authoritative recipient-eligibility rule for `MA-41` (`Plan §4`).
#[inline]
pub const fn classify_recipient(inp: RecipientCheckInput) -> RecipientDisposition {
    if inp.tx_time_ms >= inp.horizon_ms
        || inp.origin_is_adversary
        || inp.candidate_idx == inp.origin_idx
        || !inp.candidate_is_app_leaf
    {
        return RecipientDisposition::Excluded;
    }

    let matches_audience = match inp.dest_idx {
        Some(dest) => inp.candidate_idx == dest,
        None => inp.candidate_is_subscribed,
    };
    if !matches_audience {
        return RecipientDisposition::Excluded;
    }

    if inp.candidate_join_time_ms <= inp.tx_time_ms {
        RecipientDisposition::Eligible
    } else {
        RecipientDisposition::PreJoinBacklog
    }
}

/// Scoring category of an event within the observation horizon.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventScoreClass {
    /// Post-horizon (`tx_time_ms >= horizon_ms`) or adversary-originated event; never scored.
    Excluded,
    /// Immutable application message (counted in both `ScopedPDR` and `ScopedMsgPDR`).
    ImmutableMessage,
    /// Latest-wins non-position state (e.g., `NODEINFO_APP`; counted in `ScopedPDR`,
    /// excluded from immutable `ScopedMsgPDR` and position-only `ScopedFresh`).
    LatestWinsNonPosition,
    /// Latest-wins position update (`KIND_POSITION` / `POSITION_APP`; counted in `ScopedPDR`
    /// and evaluated at sampling ticks for `ScopedFresh` / `AoI95`).
    LatestWinsPosition,
}

/// Pure scalar inputs required to classify an event's scoring role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventClassInput {
    pub tx_time_ms: u64,
    pub horizon_ms: u64,
    pub origin_is_adversary: bool,
    pub record_kind: Option<u8>,
    pub record_flags: u8,
    pub fallback_is_position: bool,
    pub fallback_is_nodeinfo: bool,
}

/// Classify an event into excluded, immutable message, or latest-wins state.
///
/// Explicit wire `record_kind` is authoritative whenever present (`Some(k)`): only
/// `Some(KIND_POSITION)` (or legacy unindexed `None` with `fallback_is_position && !fallback_is_nodeinfo`)
/// is scored as `LatestWinsPosition`, preventing a non-position wire record from being
/// misclassified by a stale `is_pli` / `portnum` fallback flag.
#[inline]
pub const fn classify_event(inp: EventClassInput) -> EventScoreClass {
    if inp.tx_time_ms >= inp.horizon_ms || inp.origin_is_adversary {
        return EventScoreClass::Excluded;
    }
    let is_position = match inp.record_kind {
        Some(k) => k == KIND_POSITION,
        None => inp.fallback_is_position && !inp.fallback_is_nodeinfo,
    };
    if is_position {
        return EventScoreClass::LatestWinsPosition;
    }
    let is_latest_wins = match inp.record_kind {
        Some(_) => (inp.record_flags & RECORD_FLAG_LATEST_WINS) != 0,
        None => {
            (inp.record_flags & RECORD_FLAG_LATEST_WINS) != 0
                || inp.fallback_is_nodeinfo
                || inp.fallback_is_position
        }
    };
    if is_latest_wins {
        EventScoreClass::LatestWinsNonPosition
    } else {
        EventScoreClass::ImmutableMessage
    }
}

/// Version ordering stamp for latest-wins state updates.
///
/// Total preorder over `(has_version, version, tx_time_ms, ev_order)`:
/// keyed versioned stamps strictly dominate unversioned (`None`) stamps so mixing
/// versioned and unversioned stamps can never create an intransitive cycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VersionStamp {
    pub record_version: Option<u16>,
    pub tx_time_ms: u64,
    pub ev_order: u32,
}

/// Returns `true` iff `cand` is newer than or equal to `cur` in the total preorder
/// `(record_version.is_some(), record_version.unwrap_or(0), tx_time_ms, ev_order)`.
#[inline]
pub const fn is_version_newer_or_equal(cand: VersionStamp, cur: VersionStamp) -> bool {
    match (cand.record_version, cur.record_version) {
        (Some(vc), Some(vr)) => {
            if vc != vr {
                return vc > vr;
            }
        }
        (Some(_), None) => return true,
        (None, Some(_)) => return false,
        (None, None) => {}
    }
    if cand.tx_time_ms != cur.tx_time_ms {
        cand.tx_time_ms > cur.tx_time_ms
    } else {
        cand.ev_order >= cur.ev_order
    }
}

/// Returns `true` iff a received version stamp satisfies the latest eligible version stamp.
#[inline]
pub const fn is_same_effective_version(rx: VersionStamp, latest: VersionStamp) -> bool {
    if rx.ev_order == latest.ev_order {
        return true;
    }
    match (rx.record_version, latest.record_version) {
        (Some(vr), Some(vl)) => vr >= vl,
        _ => false,
    }
}

/// Outcome of comparing a receiver's best received position against the latest eligible
/// position at sampling timestamp `tick_ms`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FreshnessOutcome {
    /// Receiver holds the latest eligible version; `age_ms = tick_ms - rx.tx_time_ms`.
    Fresh { age_ms: u64 },
    /// Receiver holds an older version; `age_ms = tick_ms - rx.tx_time_ms`.
    Stale { age_ms: u64 },
    /// Receiver holds no version yet (counted separately as missing AND tallied as stale).
    Missing,
}

/// Evaluate freshness and generation-time age at `tick_ms` for one `(receiver, key)` pair.
#[inline]
pub const fn evaluate_pair_freshness(
    tick_ms: u64,
    latest_eligible: VersionStamp,
    best_received: Option<VersionStamp>,
) -> FreshnessOutcome {
    match best_received {
        None => FreshnessOutcome::Missing,
        Some(rx) => {
            let age_ms = tick_ms.saturating_sub(rx.tx_time_ms);
            if is_same_effective_version(rx, latest_eligible) {
                FreshnessOutcome::Fresh { age_ms }
            } else {
                FreshnessOutcome::Stale { age_ms }
            }
        }
    }
}

/// Compute the 0-based sorted-array index of the right-censored 95th-percentile AoI.
///
/// Uses the exact integer identity `ceil(0.95 * N) = ceil(N - N / 20) = N - floor(N / 20)`,
/// which holds for all `N: u64` with zero intermediate overflow and zero 128-bit division.
/// Missing/unresolved observations are strictly older than any finite age, so the 95th
/// percentile is well-defined iff `rank < resolved_ages_len`; otherwise returns `None`.
#[inline]
pub const fn aoi_p95_rank_index(
    total_observations: u64,
    resolved_ages_len: usize,
) -> Option<usize> {
    if total_observations == 0 {
        return None;
    }
    let rank_1based = total_observations - (total_observations / 20);
    let rank0 = rank_1based - 1;
    if (rank0 as u128) < (resolved_ages_len as u128) {
        Some(rank0 as usize)
    } else {
        None
    }
}

/// Compute a clamped `[0.0, 100.0]` `f64` percentage, returning `None` when `den == 0`
/// (`Plan §4`: *"Report zero denominator as unavailable"*).
#[inline]
pub fn ratio_pct(num: u64, den: u64) -> Option<f64> {
    if den == 0 {
        return None;
    }
    let capped = if num > den { den } else { num };
    let pct = ((capped as f64) / (den as f64)) * 100.0;
    Some(pct.clamp(0.0, 100.0))
}

/// Test bit `(node_idx, ev_idx)` in `SimEther`'s packed `[node_idx * ev_words + (ev_idx >> 6)]`
/// unique receipt bitset.
#[inline]
pub fn bit_has(bits: &[u64], ev_words: usize, node_idx: usize, ev_idx: usize) -> bool {
    if ev_idx >> 6 >= ev_words {
        return false;
    }
    let Some(base) = node_idx.checked_mul(ev_words) else {
        return false;
    };
    let Some(word) = base.checked_add(ev_idx >> 6) else {
        return false;
    };
    word < bits.len() && ((bits[word] >> (ev_idx & 63)) & 1) != 0
}

/// Wire identity and ordering are derived together. A missing key also omits the version.
#[derive(Clone, Copy, Debug)]
pub struct PositionUpdate {
    key: Option<u32>,
    stamp: VersionStamp,
}

impl PositionUpdate {
    pub fn new(
        index: Option<&meshanthrope_core::records::RecordIndex>,
        tx_time_ms: u64,
        ev_order: u32,
    ) -> Self {
        let keyed = index.filter(|r| r.has_key());
        Self {
            key: keyed.map(|r| r.key),
            stamp: VersionStamp {
                record_version: keyed.map(|r| r.version),
                tx_time_ms,
                ev_order,
            },
        }
    }

    pub fn logical_key(self) -> Option<u32> {
        self.key
    }
}

/// One receiver and logical position key at one observation tick.
#[derive(Default, PartialEq, Eq)]
pub struct PositionSample {
    key: Option<u32>,
    required: Option<VersionStamp>,
    received: Option<VersionStamp>,
}

impl PositionSample {
    pub fn for_key(key: Option<u32>) -> Self {
        Self {
            key,
            ..Self::default()
        }
    }

    pub fn observe_update(
        &mut self,
        recipient: RecipientDisposition,
        update: PositionUpdate,
        received: bool,
    ) {
        if recipient != RecipientDisposition::Eligible || self.key != update.key {
            return;
        }
        self.observe(update.stamp, received);
    }

    fn observe(&mut self, stamp: VersionStamp, received: bool) {
        if self
            .required
            .is_none_or(|s| is_version_newer_or_equal(stamp, s))
        {
            self.required = Some(stamp);
        }
        if received
            && self
                .received
                .is_none_or(|s| is_version_newer_or_equal(stamp, s))
        {
            self.received = Some(stamp);
        }
    }

    pub fn outcome(&self, tick_ms: u64) -> Option<FreshnessOutcome> {
        self.required
            .map(|target| evaluate_pair_freshness(tick_ms, target, self.received))
    }
}

/// A timestamped receipt must be causal, within the run and visible at the tick.
pub const fn receipt_visible(tx: u64, rx: u64, tick: u64, end: u64) -> bool {
    tx <= rx && rx <= tick && rx < end
}

/// Counts over distinct event/recipient pairs, after bitset deduplication.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeliveryCounts {
    pub scoped_deliveries: u64,
    pub scoped_eligible: u64,
    pub scoped_msg_deliveries: u64,
    pub scoped_msg_eligible: u64,
    pub pre_join_backlog_deliveries: u64,
    pub pre_join_backlog_eligible: u64,
}

impl DeliveryCounts {
    pub fn observe(
        &mut self,
        class: EventScoreClass,
        recipient: RecipientDisposition,
        received: bool,
    ) {
        if class == EventScoreClass::Excluded {
            return;
        }
        let hit = u64::from(received);
        match recipient {
            RecipientDisposition::Eligible => {
                self.scoped_eligible = self.scoped_eligible.saturating_add(1);
                self.scoped_deliveries = self.scoped_deliveries.saturating_add(hit);
                if class == EventScoreClass::ImmutableMessage {
                    self.scoped_msg_eligible = self.scoped_msg_eligible.saturating_add(1);
                    self.scoped_msg_deliveries = self.scoped_msg_deliveries.saturating_add(hit);
                }
            }
            RecipientDisposition::PreJoinBacklog => {
                self.pre_join_backlog_eligible = self.pre_join_backlog_eligible.saturating_add(1);
                self.pre_join_backlog_deliveries =
                    self.pre_join_backlog_deliveries.saturating_add(hit);
            }
            RecipientDisposition::Excluded => {}
        }
    }
}
