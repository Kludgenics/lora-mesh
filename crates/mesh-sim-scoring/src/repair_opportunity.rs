//! Pure authoritative two-record XOR repair opportunity feasibility and airtime savings kernel (`MA-45`).
//!
//! Kept dependency-minimal and `#![forbid(unsafe_code)]` inside `mesh-sim-scoring` so bounded
//! `< 30 s` (`~1 s`) Kani CBMC proofs verify the exact production feasibility predicate,
//! feedback soundness (`feedback_actionable => omniscient_feasible`), MTU check (`<= 237 B`),
//! integer microsecond ToA savings math (zero floats), overhead monotonicity, and
//! disjoint-record no-double-counting tracker directly.

use meshanthrope_core::codec::{MAX_INNER_MTU, HDR_BASELINE_LEN, HDR_BCAST_SAVINGS};
use meshanthrope_core::toa::{phy_toa_us, PhyModulation};

/// Hard LoRa wire payload ceiling enforced for hypothetical coded repair frames (`237 B`).
pub const MAX_CODED_FRAME_BYTES: usize = MAX_INNER_MTU;

/// Default outer header size for a Baseline broadcast repair frame (`19 - 4 = 15 B`).
pub const DEFAULT_CODED_OUTER_HEADER_BYTES: usize = HDR_BASELINE_LEN - HDR_BCAST_SAVINGS;

/// Named overhead profile used in sensitivity sweeps comparing 2 uncoded repairs vs. 1 XOR repair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XorOverheadParams {
    pub label: &'static str,
    pub outer_header_bytes: usize,
    pub xor_meta_bytes: usize,
    pub padding_bytes: usize,
    pub feedback_overhead_us: u64,
    pub retry_overhead_us: u64,
}

/// Optimistic lower-bound coding overhead (minimal IDs, zero extra padding/feedback/retry tax).
pub const XOR_OVERHEAD_LOW: XorOverheadParams = XorOverheadParams {
    label: "low",
    outer_header_bytes: DEFAULT_CODED_OUTER_HEADER_BYTES,
    xor_meta_bytes: 8,
    padding_bytes: 0,
    feedback_overhead_us: 0,
    retry_overhead_us: 0,
};

/// Baseline coding overhead (short IDs + coding header + modest padding/feedback/retry tax).
pub const XOR_OVERHEAD_BASELINE: XorOverheadParams = XorOverheadParams {
    label: "baseline",
    outer_header_bytes: DEFAULT_CODED_OUTER_HEADER_BYTES,
    xor_meta_bytes: 12,
    padding_bytes: 2,
    feedback_overhead_us: 15_000,
    retry_overhead_us: 10_000,
};

/// Conservative upper-bound coding overhead (longer tags/headers, alignment padding, retries).
pub const XOR_OVERHEAD_HIGH: XorOverheadParams = XorOverheadParams {
    label: "high",
    outer_header_bytes: DEFAULT_CODED_OUTER_HEADER_BYTES + 4,
    xor_meta_bytes: 18,
    padding_bytes: 8,
    feedback_overhead_us: 45_000,
    retry_overhead_us: 35_000,
};

/// Standard 3-point sensitivity sweep ordered monotonically from lowest to highest overhead.
pub const XOR_OVERHEAD_SENSITIVITY_SWEEP: [XorOverheadParams; 3] = [
    XOR_OVERHEAD_LOW,
    XOR_OVERHEAD_BASELINE,
    XOR_OVERHEAD_HIGH,
];

/// Rejection reasons for a candidate two-record XOR repair pair.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpportunityRejection {
    /// Both candidate repairs reference the exact same record (`rec_a == rec_b`).
    IdenticalRecords = 0,
    /// Candidate intended receivers are identical (`rx_1 == rx_2`).
    SameReceiver = 1,
    /// At least one record was already claimed in a disjoint savings pair.
    AlreadyClaimed = 2,
    /// Sender does not hold both records at decision time.
    SenderLacksRecord = 3,
    /// Ground-truth inventory is not complementary (`rx_1` has A & lacks B; `rx_2` has B & lacks A).
    NotComplementary = 4,
    /// At least one receiver lacks authorization for one of the records, or scopes are incompatible.
    DisjointScopeOrUnauthorized = 5,
    /// Either record is already expired at `now_ms`, or `common_tx_ms` misses expiry/deadline.
    ExpiredOrPastDeadline = 6,
    /// No valid common TX opportunity exists (`!common_tx_window` or `common_tx_ms < now_ms`).
    MissingCommonTxWindow = 7,
    /// Hypothetical coded frame (outer header + XOR metadata + max payload + padding) exceeds `237 B`
    /// or overflows `usize`.
    OversizedCodedFrame = 8,
}

/// Classification of a candidate two-record XOR repair opportunity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpportunityClassification {
    /// Feasible under ground truth AND fully established by sender-observed feedback.
    FeasibleFeedbackActionable,
    /// Feasible under omniscient ground truth only (sender lacks complete confirming feedback).
    FeasibleOmniscientOnly,
    /// Infeasible for the specified reason.
    Rejected(OpportunityRejection),
}

impl OpportunityClassification {
    /// Returns `true` for both `FeasibleFeedbackActionable` and `FeasibleOmniscientOnly`.
    #[inline]
    pub const fn is_omniscient_feasible(self) -> bool {
        matches!(
            self,
            Self::FeasibleFeedbackActionable | Self::FeasibleOmniscientOnly
        )
    }

    /// Returns `true` iff the sender can act on this opportunity using observed feedback alone.
    #[inline]
    pub const fn is_feedback_actionable(self) -> bool {
        matches!(self, Self::FeasibleFeedbackActionable)
    }
}

/// Pure scalar inputs required to classify a candidate two-record XOR repair pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TwoRecordOpportunityInput {
    pub rec_a: u64,
    pub rec_b: u64,
    pub rx_1: u16,
    pub rx_2: u16,
    pub sender_has_a: bool,
    pub sender_has_b: bool,
    pub rx1_has_a: bool,
    pub rx1_has_b: bool,
    pub rx2_has_a: bool,
    pub rx2_has_b: bool,
    pub feedback_confirms_rx1_has_a: bool,
    pub feedback_rx1_has_b: bool,
    pub feedback_confirms_rx1_lacks_b: bool,
    pub feedback_confirms_rx2_has_b: bool,
    pub feedback_rx2_has_a: bool,
    pub feedback_confirms_rx2_lacks_a: bool,
    pub rx1_authorized_a: bool,
    pub rx1_authorized_b: bool,
    pub rx2_authorized_a: bool,
    pub rx2_authorized_b: bool,
    pub scope_compatible: bool,
    pub now_ms: u64,
    pub expires_a_ms: u64,
    pub expires_b_ms: u64,
    pub deadline_a_ms: u64,
    pub deadline_b_ms: u64,
    pub common_tx_window: bool,
    pub common_tx_ms: u64,
    pub payload_len_a: usize,
    pub payload_len_b: usize,
    pub outer_header_bytes: usize,
    pub xor_meta_bytes: usize,
    pub padding_bytes: usize,
    pub rec_a_already_claimed: bool,
    pub rec_b_already_claimed: bool,
}

impl TwoRecordOpportunityInput {
    /// Return a symmetric copy with `(rec_a, rx_1, A-fields)` and `(rec_b, rx_2, B-fields)` swapped.
    #[inline]
    pub const fn swap_pair(self) -> Self {
        Self {
            rec_a: self.rec_b,
            rec_b: self.rec_a,
            rx_1: self.rx_2,
            rx_2: self.rx_1,
            sender_has_a: self.sender_has_b,
            sender_has_b: self.sender_has_a,
            rx1_has_a: self.rx2_has_b,
            rx1_has_b: self.rx2_has_a,
            rx2_has_a: self.rx1_has_b,
            rx2_has_b: self.rx1_has_a,
            feedback_confirms_rx1_has_a: self.feedback_confirms_rx2_has_b,
            feedback_rx1_has_b: self.feedback_rx2_has_a,
            feedback_confirms_rx1_lacks_b: self.feedback_confirms_rx2_lacks_a,
            feedback_confirms_rx2_has_b: self.feedback_confirms_rx1_has_a,
            feedback_rx2_has_a: self.feedback_rx1_has_b,
            feedback_confirms_rx2_lacks_a: self.feedback_confirms_rx1_lacks_b,
            rx1_authorized_a: self.rx2_authorized_b,
            rx1_authorized_b: self.rx2_authorized_a,
            rx2_authorized_a: self.rx1_authorized_b,
            rx2_authorized_b: self.rx1_authorized_a,
            scope_compatible: self.scope_compatible,
            now_ms: self.now_ms,
            expires_a_ms: self.expires_b_ms,
            expires_b_ms: self.expires_a_ms,
            deadline_a_ms: self.deadline_b_ms,
            deadline_b_ms: self.deadline_a_ms,
            common_tx_window: self.common_tx_window,
            common_tx_ms: self.common_tx_ms,
            payload_len_a: self.payload_len_b,
            payload_len_b: self.payload_len_a,
            outer_header_bytes: self.outer_header_bytes,
            xor_meta_bytes: self.xor_meta_bytes,
            padding_bytes: self.padding_bytes,
            rec_a_already_claimed: self.rec_b_already_claimed,
            rec_b_already_claimed: self.rec_a_already_claimed,
        }
    }
}

/// Overflow-safe coded wire frame length: `outer_header + xor_meta + max(len_a, len_b) + padding`.
///
/// Returns `None` on arithmetic overflow.
#[inline]
pub const fn coded_frame_len_bytes(
    outer_header_bytes: usize,
    xor_meta_bytes: usize,
    padding_bytes: usize,
    payload_len_a: usize,
    payload_len_b: usize,
) -> Option<usize> {
    let xor_body = if payload_len_a >= payload_len_b {
        payload_len_a
    } else {
        payload_len_b
    };
    let Some(s1) = outer_header_bytes.checked_add(xor_meta_bytes) else {
        return None;
    };
    let Some(s2) = s1.checked_add(xor_body) else {
        return None;
    };
    s2.checked_add(padding_bytes)
}

/// Single authoritative feasibility classifier for a candidate two-record XOR repair (`MA-45`).
///
/// Ground-truth checks always run before sender feedback checks, so
/// `FeasibleFeedbackActionable => is_omniscient_feasible()` holds unconditionally even if
/// feedback is stale, missing, or contradictory.
#[inline]
pub const fn classify_two_record_opportunity(
    inp: TwoRecordOpportunityInput,
) -> OpportunityClassification {
    if inp.rec_a == inp.rec_b {
        return OpportunityClassification::Rejected(OpportunityRejection::IdenticalRecords);
    }
    if inp.rx_1 == inp.rx_2 {
        return OpportunityClassification::Rejected(OpportunityRejection::SameReceiver);
    }
    if inp.rec_a_already_claimed || inp.rec_b_already_claimed {
        return OpportunityClassification::Rejected(OpportunityRejection::AlreadyClaimed);
    }
    if !inp.sender_has_a || !inp.sender_has_b {
        return OpportunityClassification::Rejected(OpportunityRejection::SenderLacksRecord);
    }
    if !inp.rx1_has_a || inp.rx1_has_b || !inp.rx2_has_b || inp.rx2_has_a {
        return OpportunityClassification::Rejected(OpportunityRejection::NotComplementary);
    }
    if !inp.rx1_authorized_a
        || !inp.rx1_authorized_b
        || !inp.rx2_authorized_a
        || !inp.rx2_authorized_b
        || !inp.scope_compatible
    {
        return OpportunityClassification::Rejected(
            OpportunityRejection::DisjointScopeOrUnauthorized,
        );
    }
    if inp.now_ms >= inp.expires_a_ms || inp.now_ms >= inp.expires_b_ms {
        return OpportunityClassification::Rejected(OpportunityRejection::ExpiredOrPastDeadline);
    }
    if !inp.common_tx_window || inp.common_tx_ms < inp.now_ms {
        return OpportunityClassification::Rejected(OpportunityRejection::MissingCommonTxWindow);
    }
    let min_expiry = if inp.expires_a_ms <= inp.expires_b_ms {
        inp.expires_a_ms
    } else {
        inp.expires_b_ms
    };
    let min_deadline = if inp.deadline_a_ms <= inp.deadline_b_ms {
        inp.deadline_a_ms
    } else {
        inp.deadline_b_ms
    };
    if inp.common_tx_ms >= min_expiry || inp.common_tx_ms > min_deadline {
        return OpportunityClassification::Rejected(OpportunityRejection::ExpiredOrPastDeadline);
    }
    let Some(coded_len) = coded_frame_len_bytes(
        inp.outer_header_bytes,
        inp.xor_meta_bytes,
        inp.padding_bytes,
        inp.payload_len_a,
        inp.payload_len_b,
    ) else {
        return OpportunityClassification::Rejected(OpportunityRejection::OversizedCodedFrame);
    };
    if coded_len > MAX_CODED_FRAME_BYTES {
        return OpportunityClassification::Rejected(OpportunityRejection::OversizedCodedFrame);
    }

    let feedback_establishes_complement = inp.feedback_confirms_rx1_has_a
        && !inp.feedback_rx1_has_b
        && inp.feedback_confirms_rx1_lacks_b
        && inp.feedback_confirms_rx2_has_b
        && !inp.feedback_rx2_has_a
        && inp.feedback_confirms_rx2_lacks_a;

    if feedback_establishes_complement {
        OpportunityClassification::FeasibleFeedbackActionable
    } else {
        OpportunityClassification::FeasibleOmniscientOnly
    }
}

/// Pure integer microsecond airtime comparison for 2 uncoded repairs vs. 1 hypothetical XOR repair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XorSavingsEstimate {
    pub uncoded_a_us: u64,
    pub uncoded_b_us: u64,
    pub uncoded_total_us: u64,
    pub coded_frame_bytes: usize,
    pub coded_airtime_us: u64,
    pub incremental_overhead_us: u64,
    pub coded_total_us: u64,
    /// Signed net airtime savings (`uncoded_total_us - coded_total_us`); negative means coding loses.
    pub net_savings_us: i64,
    /// Integer basis points (`10_000 = 100%`) of `uncoded_total_us`, `None` when `uncoded_total_us == 0`.
    pub net_savings_bps: Option<i64>,
    /// `true` iff `net_savings_us > 0` (strictly saves airtime over 2 uncoded repairs).
    pub coded_wins: bool,
}

#[inline]
const fn clamp_i128_to_i64(v: i128) -> i64 {
    if v > i64::MAX as i128 {
        i64::MAX
    } else if v < i64::MIN as i128 {
        i64::MIN
    } else {
        v as i64
    }
}

/// Compute signed savings basis points (`10_000 = 100%`) using pure `u64` arithmetic
/// (zero `u128` software dividers). Saturates extreme negative ratios at `-1_000_000` bps.
#[inline]
const fn compute_savings_bps(uncoded_total_us: u64, coded_total_us: u64) -> Option<i64> {
    if uncoded_total_us == 0 {
        return None;
    }
    let is_neg = coded_total_us > uncoded_total_us;
    let mag = if is_neg {
        coded_total_us - uncoded_total_us
    } else {
        uncoded_total_us - coded_total_us
    };
    let overflows_cap = match uncoded_total_us.checked_mul(100) {
        Some(cap_mag) => {
            if mag >= cap_mag {
                return Some(if is_neg { -1_000_000 } else { 10_000 });
            }
            false
        }
        None => true,
    };
    // Single division site: scale right by 20 bits only when > 2^44 us (~204 days) so
    // `num * 10_000` can never overflow `u64`.
    let (num, den) = if overflows_cap || uncoded_total_us > (u64::MAX / 1_000_000) {
        (mag >> 20, uncoded_total_us >> 20)
    } else {
        (mag, uncoded_total_us)
    };
    let raw = ((num * 10_000) / den) as i64;
    let clamped = if raw > 1_000_000 { 1_000_000 } else { raw };
    Some(if is_neg { -clamped } else { clamped })
}

/// Estimate integer microsecond airtime savings of replacing 2 uncoded repairs with 1 XOR repair.
///
/// Uses [`meshanthrope_core::toa::phy_toa_us`] with zero floating-point arithmetic.
/// Returns `None` if any of `uncoded_len_a`, `uncoded_len_b`, or `coded_frame_len` exceeds
/// `MAX_CODED_FRAME_BYTES` (`237 B`).
#[inline]
pub const fn estimate_two_record_xor_savings_us(
    phy: PhyModulation,
    uncoded_len_a: usize,
    uncoded_len_b: usize,
    coded_frame_len: usize,
    feedback_overhead_us: u64,
    retry_overhead_us: u64,
) -> Option<XorSavingsEstimate> {
    if uncoded_len_a > MAX_CODED_FRAME_BYTES
        || uncoded_len_b > MAX_CODED_FRAME_BYTES
        || coded_frame_len > MAX_CODED_FRAME_BYTES
    {
        return None;
    }

    let uncoded_a_us = phy_toa_us(phy, uncoded_len_a);
    let uncoded_b_us = phy_toa_us(phy, uncoded_len_b);
    let uncoded_total_us = uncoded_a_us.saturating_add(uncoded_b_us);
    let coded_airtime_us = phy_toa_us(phy, coded_frame_len);
    let incremental_overhead_us = feedback_overhead_us.saturating_add(retry_overhead_us);
    let coded_total_us = coded_airtime_us.saturating_add(incremental_overhead_us);

    let diff_i128 = (uncoded_total_us as i128) - (coded_total_us as i128);
    let net_savings_us = clamp_i128_to_i64(diff_i128);
    let net_savings_bps = compute_savings_bps(uncoded_total_us, coded_total_us);

    Some(XorSavingsEstimate {
        uncoded_a_us,
        uncoded_b_us,
        uncoded_total_us,
        coded_frame_bytes: coded_frame_len,
        coded_airtime_us,
        incremental_overhead_us,
        coded_total_us,
        net_savings_us,
        net_savings_bps,
        coded_wins: diff_i128 > 0,
    })
}

/// Returns `true` iff `rec_a != rec_b` and neither record already appears in `claimed`.
#[inline]
pub const fn can_claim_disjoint_pair(claimed: &[u64], rec_a: u64, rec_b: u64) -> bool {
    if rec_a == rec_b {
        return false;
    }
    let mut i = 0;
    while i < claimed.len() {
        if claimed[i] == rec_a || claimed[i] == rec_b {
            return false;
        }
        i += 1;
    }
    true
}

/// Fixed-capacity disjoint-record greedy matching owner ensuring no record is ever counted
/// twice in a single savings estimate (`MA-45`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DisjointMatchTracker<const CAP: usize> {
    claimed: [u64; CAP],
    len: usize,
    pairs_claimed: usize,
}

impl<const CAP: usize> Default for DisjointMatchTracker<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> DisjointMatchTracker<CAP> {
    #[inline]
    pub const fn new() -> Self {
        Self {
            claimed: [0u64; CAP],
            len: 0,
            pairs_claimed: 0,
        }
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub const fn pairs_claimed(&self) -> usize {
        self.pairs_claimed
    }

    #[inline]
    pub const fn claimed_slice(&self) -> &[u64] {
        // Explicit subslice via split_at avoids slicing panics in const fn.
        let (head, _) = self.claimed.split_at(self.len);
        head
    }

    #[inline]
    pub const fn is_claimed(&self, rec: u64) -> bool {
        let mut i = 0;
        while i < self.len {
            if self.claimed[i] == rec {
                return true;
            }
            i += 1;
        }
        false
    }

    /// Atomically claim `(rec_a, rec_b)` iff distinct, unclaimed, and 2 slots remain.
    /// Leaves tracker state untouched on rejection.
    #[inline]
    pub const fn try_claim_pair(&mut self, rec_a: u64, rec_b: u64) -> bool {
        let Some(next_len) = self.len.checked_add(2) else {
            return false;
        };
        if next_len > CAP {
            return false;
        }
        if !can_claim_disjoint_pair(self.claimed_slice(), rec_a, rec_b) {
            return false;
        }
        self.claimed[self.len] = rec_a;
        self.claimed[self.len + 1] = rec_b;
        self.len = next_len;
        self.pairs_claimed += 1;
        true
    }

    /// Clear all claimed records and reset counters atomically.
    #[inline]
    pub const fn reset(&mut self) {
        let mut i = 0;
        while i < CAP {
            self.claimed[i] = 0;
            i += 1;
        }
        self.len = 0;
        self.pairs_claimed = 0;
    }
}
