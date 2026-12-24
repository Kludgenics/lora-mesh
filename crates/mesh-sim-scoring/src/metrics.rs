//! Pure authoritative scoped delivery-deadline, squad time-to-half (`TTC50`),
//! 5-bucket RX byte attribution, and cohort RX-energy ranking kernel (`MA-43`).
//!
//! Kept dependency-minimal and `#![forbid(unsafe_code)]` inside `mesh-sim-scoring` so
//! bounded `< 30 s` (`~1 s`) Kani CBMC harnesses verify the exact production math directly.
//! `f64` is permitted in simulator scoring per repository rules; Kani-checked paths avoid
//! `Debug` formatting and `.unwrap()`.

use meshanthrope_apps::KIND_CHAT_MSG;

use crate::{aoi_p95_rank_index, ratio_pct, EventScoreClass};

/// Standard chat deadline windows (`Plan §4`: 5 s, 15 s, and 30 s).
pub const CHAT_DEADLINE_5S_MS: u64 = 5_000;
pub const CHAT_DEADLINE_15S_MS: u64 = 15_000;
pub const CHAT_DEADLINE_30S_MS: u64 = 30_000;
pub const CHAT_DEADLINES_MS: [u64; 3] = [
    CHAT_DEADLINE_5S_MS,
    CHAT_DEADLINE_15S_MS,
    CHAT_DEADLINE_30S_MS,
];

/// Honest energy-model limitations exported alongside cohort energy summaries.
pub const ENERGY_MODEL_LIMITATIONS_NOTE: &str =
    "Legacy summary.leaf_mah_per_day integrates only successful reception intervals (total_rx_ms) and is unchanged for baseline parity. \
     rx_attempt_ms unions all physical awake reception evaluations (Received, Collision, PerLoss, HalfDuplexTx); \
     note that HalfDuplexTx overlaps TX duration and continuous_rx roles already pay continuous active RX current. \
     rx_energy_mah_per_useful_byte uses (board active_rx_ma + 1.5 mA MCU idle) * rx_attempt_h / eligible_unique_app_bytes \
     and excludes unmodeled CAD false-wake preamble tailing and regulator/flash transient currents.";

/// Returns `true` iff an event is eligible for chat deadline scoring (`5 s`, `15 s`, `30 s`).
///
/// Matches `classify_event`'s wire-authoritative rule: explicit `record_kind == Some(k)` checks
/// `k == KIND_CHAT_MSG`; legacy unindexed `record_kind == None` falls back to `"TEXT_MESSAGE_APP"`
/// or `"DM_APP"`.
#[inline]
pub fn is_chat_deadline_event(
    score_class: EventScoreClass,
    record_kind: Option<u8>,
    portnum: &str,
) -> bool {
    if score_class != EventScoreClass::ImmutableMessage {
        return false;
    }
    match record_kind {
        Some(k) => k == KIND_CHAT_MSG,
        None => matches!(portnum, "TEXT_MESSAGE_APP" | "DM_APP"),
    }
}

/// Pure scalar counters for a single chat deadline window (`deadline_ms`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChatDeadlineCounts {
    pub deadline_ms: u64,
    pub delivered_within: u64,
    pub eligible_in_window: u64,
    pub censored_pairs: u64,
    pub eligible_events: u64,
    pub censored_events: u64,
}

/// Evaluated chat deadline window including its clamped `f64` percentage (`None` when den == 0).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ChatDeadlineWindow {
    pub deadline_ms: u64,
    pub delivered_within: u64,
    pub eligible_in_window: u64,
    pub censored_pairs: u64,
    pub eligible_events: u64,
    pub censored_events: u64,
    pub pct: Option<f64>,
}

impl ChatDeadlineCounts {
    /// Create zeroed counters for `deadline_ms`.
    #[inline]
    pub const fn new(deadline_ms: u64) -> Self {
        Self {
            deadline_ms,
            delivered_within: 0,
            eligible_in_window: 0,
            censored_pairs: 0,
            eligible_events: 0,
            censored_events: 0,
        }
    }

    /// Returns `true` iff the full deadline window `[tx_time_ms, tx_time_ms + deadline_ms]`
    /// fits within `[0, horizon_ms]` without `u64` overflow.
    #[inline]
    pub const fn is_window_complete(tx_time_ms: u64, deadline_ms: u64, horizon_ms: u64) -> bool {
        if tx_time_ms >= horizon_ms {
            return false;
        }
        match tx_time_ms.checked_add(deadline_ms) {
            Some(end) => end <= horizon_ms,
            None => false,
        }
    }

    /// Account for one in-horizon chat event's window status.
    #[inline]
    pub const fn observe_event(&mut self, tx_time_ms: u64, horizon_ms: u64) {
        if tx_time_ms >= horizon_ms {
            return;
        }
        if Self::is_window_complete(tx_time_ms, self.deadline_ms, horizon_ms) {
            self.eligible_events = self.eligible_events.saturating_add(1);
        } else {
            self.censored_events = self.censored_events.saturating_add(1);
        }
    }

    /// Account for one `(chat_event, eligible_recipient)` pair.
    ///
    /// Events with `tx_time_ms >= horizon_ms` are excluded. Incomplete windows
    /// (`tx_time_ms + deadline_ms > horizon_ms` or overflow) are excluded from the
    /// denominator and tallied in `censored_pairs`.
    #[inline]
    pub const fn observe_pair(
        &mut self,
        tx_time_ms: u64,
        horizon_ms: u64,
        rx_time_ms: Option<u64>,
    ) {
        if tx_time_ms >= horizon_ms {
            return;
        }
        if !Self::is_window_complete(tx_time_ms, self.deadline_ms, horizon_ms) {
            self.censored_pairs = self.censored_pairs.saturating_add(1);
            return;
        }
        self.eligible_in_window = self.eligible_in_window.saturating_add(1);
        if let Some(rx) = rx_time_ms {
            if rx >= tx_time_ms && rx < horizon_ms && (rx - tx_time_ms) <= self.deadline_ms {
                self.delivered_within = self.delivered_within.saturating_add(1);
            }
        }
    }

    /// Clamped `[0.0, 100.0]` delivery percentage, or `None` when `eligible_in_window == 0`.
    #[inline]
    pub fn pct(&self) -> Option<f64> {
        ratio_pct(self.delivered_within, self.eligible_in_window)
    }

    /// Materialize a [`ChatDeadlineWindow`] snapshot.
    #[inline]
    pub fn to_window(&self) -> ChatDeadlineWindow {
        ChatDeadlineWindow {
            deadline_ms: self.deadline_ms,
            delivered_within: self.delivered_within,
            eligible_in_window: self.eligible_in_window,
            censored_pairs: self.censored_pairs,
            eligible_events: self.eligible_events,
            censored_events: self.censored_events,
            pct: self.pct(),
        }
    }
}

/// Overflow-free `ceil(eligible / 2)` threshold for squad time-to-half (`TTC50`).
#[inline]
pub const fn ceil_half(eligible: u64) -> u64 {
    (eligible / 2) + (eligible & 1)
}

/// Return the 0-based index into a sorted latency slice of the message's `TTC50` sample
/// (`ceil(eligible / 2) - 1`), or `None` if `eligible == 0` or fewer than half received it.
#[inline]
pub const fn ttc50_reached_rank(eligible: u64, delivered: u64) -> Option<u64> {
    if eligible == 0 {
        return None;
    }
    let threshold = ceil_half(eligible);
    if delivered >= threshold {
        Some(threshold - 1)
    } else {
        None
    }
}

/// Return the 0-based upper-middle order-statistic index for a right-censored median over
/// `total_messages` where only `resolved_messages` are finite (and `total - resolved` are `+inf`).
///
/// Returns `None` when `total_messages == 0` or when unresolved/censored messages prevent
/// determining the exact median (`resolved_messages <= total_messages / 2`).
#[inline]
pub const fn squad_ttc50_rank(total_messages: u64, resolved_messages: usize) -> Option<usize> {
    if total_messages == 0 {
        return None;
    }
    let hi_idx = total_messages / 2;
    if (hi_idx as u128) < (resolved_messages as u128) {
        Some(hi_idx as usize)
    } else {
        None
    }
}

/// Overflow-free integer midpoint `(a + b) / 2` rounded down (for `a <= b`).
#[inline]
pub const fn median_u64_pair(a: u64, b: u64) -> u64 {
    if a <= b {
        a + (b - a) / 2
    } else {
        b + (a - b) / 2
    }
}

/// Per-squad `TTC50` and delivery summary (`Plan §4`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SquadTtc50Summary {
    pub total_messages: u64,
    pub resolved_messages: u64,
    pub censored_messages: u64,
    pub median_ttc50_ms: Option<u64>,
    pub never_half_fraction: Option<f64>,
    pub delivery_pairs: u64,
    pub eligible_pairs: u64,
    pub delivery_pct: Option<f64>,
}

/// Summarize a squad's per-message `TTC50` latencies (sorts `resolved_ttc50_ms` in place).
pub fn summarize_squad_ttc50(
    resolved_ttc50_ms: &mut [u64],
    total_messages: u64,
    delivery_pairs: u64,
    eligible_pairs: u64,
) -> SquadTtc50Summary {
    let resolved_len = resolved_ttc50_ms.len();
    let resolved_u64 = (resolved_len as u64).min(total_messages);
    let censored_messages = total_messages.saturating_sub(resolved_u64);
    let median_ttc50_ms = squad_ttc50_rank(total_messages, resolved_len).map(|hi_idx| {
        if resolved_len <= 16 {
            let mut i = 1usize;
            while i < resolved_len {
                let key = resolved_ttc50_ms[i];
                let mut j = i;
                while j > 0 && resolved_ttc50_ms[j - 1] > key {
                    resolved_ttc50_ms[j] = resolved_ttc50_ms[j - 1];
                    j -= 1;
                }
                resolved_ttc50_ms[j] = key;
                i += 1;
            }
        } else {
            resolved_ttc50_ms.sort_unstable();
        }
        if (total_messages & 1) == 1 {
            resolved_ttc50_ms[hi_idx]
        } else {
            median_u64_pair(resolved_ttc50_ms[hi_idx - 1], resolved_ttc50_ms[hi_idx])
        }
    });
    let never_half_fraction = if total_messages == 0 {
        None
    } else {
        Some(((censored_messages as f64) / (total_messages as f64)).clamp(0.0, 1.0))
    };
    let delivery_pct = ratio_pct(delivery_pairs, eligible_pairs);
    SquadTtc50Summary {
        total_messages,
        resolved_messages: resolved_u64,
        censored_messages,
        median_ttc50_ms,
        never_half_fraction,
        delivery_pairs,
        eligible_pairs,
        delivery_pct,
    }
}

/// Compute the worst (minimum) delivery percentage across squads with non-zero eligible pairs.
pub fn worst_squad_delivery_pct(summaries: &[SquadTtc50Summary]) -> Option<f64> {
    let mut worst: Option<f64> = None;
    for s in summaries {
        if let Some(pct) = s.delivery_pct {
            worst = Some(match worst {
                Some(cur) if cur <= pct => cur,
                _ => pct,
            });
        }
    }
    worst
}

/// Strict 5-bucket physical RX byte attribution with forwarding utility tracked separately.
///
/// Conservation identities:
/// - `total_rx_data_bytes = relevant_app_bytes + irrelevant_app_bytes + mixed_frame_overhead_bytes + unknown_bytes`
/// - `total_all_rx_bytes = total_rx_data_bytes + control_bytes`
/// - `wasted_rx_pct = irrelevant_app_bytes / total_rx_data_bytes * 100.0` (`None` when `total_rx_data_bytes == 0`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RxByteAttribution {
    pub relevant_app_bytes: u64,
    pub irrelevant_app_bytes: u64,
    pub mixed_frame_overhead_bytes: u64,
    pub control_bytes: u64,
    pub unknown_bytes: u64,
    /// Relay/forward frame transmissions performed by this node (separate from RX byte conservation).
    pub forwarding_relays: u64,
}

impl RxByteAttribution {
    /// Sum of the 4 data-plane RX byte buckets (excluding `control_bytes`).
    #[inline]
    pub const fn total_rx_data_bytes(self) -> u64 {
        self.relevant_app_bytes
            .saturating_add(self.irrelevant_app_bytes)
            .saturating_add(self.mixed_frame_overhead_bytes)
            .saturating_add(self.unknown_bytes)
    }

    /// Sum of all 5 RX byte buckets (data + control).
    #[inline]
    pub const fn total_all_rx_bytes(self) -> u64 {
        self.total_rx_data_bytes()
            .saturating_add(self.control_bytes)
    }

    /// Fraction of received data bytes unrelated to the receiver's application interests (`[0, 100]`).
    #[inline]
    pub fn wasted_rx_pct(self) -> Option<f64> {
        ratio_pct(self.irrelevant_app_bytes, self.total_rx_data_bytes())
    }

    /// Returns `true` iff all 5 RX byte buckets sum exactly to `observed_all_rx_bytes`.
    #[inline]
    pub const fn is_conserved(self, observed_all_rx_bytes: u64) -> bool {
        self.total_all_rx_bytes() == observed_all_rx_bytes
    }

    /// Combine two attribution counters without altering either operand's bucket conservation.
    #[inline]
    pub const fn merge(self, other: Self) -> Self {
        Self {
            relevant_app_bytes: self
                .relevant_app_bytes
                .saturating_add(other.relevant_app_bytes),
            irrelevant_app_bytes: self
                .irrelevant_app_bytes
                .saturating_add(other.irrelevant_app_bytes),
            mixed_frame_overhead_bytes: self
                .mixed_frame_overhead_bytes
                .saturating_add(other.mixed_frame_overhead_bytes),
            control_bytes: self.control_bytes.saturating_add(other.control_bytes),
            unknown_bytes: self.unknown_bytes.saturating_add(other.unknown_bytes),
            forwarding_relays: self
                .forwarding_relays
                .saturating_add(other.forwarding_relays),
        }
    }

    /// Short human-readable classification label for frame-level Parquet inspection.
    #[inline]
    pub const fn category_label(self) -> &'static str {
        if self.control_bytes > 0 && self.total_rx_data_bytes() == 0 {
            "control"
        } else if self.unknown_bytes > 0
            && self.relevant_app_bytes == 0
            && self.irrelevant_app_bytes == 0
        {
            "unknown"
        } else if self.relevant_app_bytes > 0 && self.irrelevant_app_bytes > 0 {
            "mixed"
        } else if self.irrelevant_app_bytes > 0 && self.unknown_bytes == 0 {
            "irrelevant"
        } else if self.relevant_app_bytes > 0 && self.unknown_bytes == 0 {
            "relevant"
        } else {
            "mixed"
        }
    }
}

/// Conservatively partition one received frame of `frame_bytes` across the 5 RX byte buckets.
///
/// Control frames allocate all bytes to `control_bytes`. Data frames with unparseable items or
/// overflowing item-byte sums (`rel + irrel + unk > frame_bytes`) fail closed into `unknown_bytes`.
#[inline]
pub const fn attribute_frame_bytes(
    frame_bytes: u64,
    relevant_items_bytes: u64,
    irrelevant_items_bytes: u64,
    unknown_items_bytes: u64,
    is_control: bool,
) -> RxByteAttribution {
    if is_control {
        return RxByteAttribution {
            relevant_app_bytes: 0,
            irrelevant_app_bytes: 0,
            mixed_frame_overhead_bytes: 0,
            control_bytes: frame_bytes,
            unknown_bytes: 0,
            forwarding_relays: 0,
        };
    }
    let Some(rel_plus_irrel) = relevant_items_bytes.checked_add(irrelevant_items_bytes) else {
        return RxByteAttribution {
            relevant_app_bytes: 0,
            irrelevant_app_bytes: 0,
            mixed_frame_overhead_bytes: 0,
            control_bytes: 0,
            unknown_bytes: frame_bytes,
            forwarding_relays: 0,
        };
    };
    let Some(item_sum) = rel_plus_irrel.checked_add(unknown_items_bytes) else {
        return RxByteAttribution {
            relevant_app_bytes: 0,
            irrelevant_app_bytes: 0,
            mixed_frame_overhead_bytes: 0,
            control_bytes: 0,
            unknown_bytes: frame_bytes,
            forwarding_relays: 0,
        };
    };
    if item_sum == 0 || item_sum > frame_bytes {
        return RxByteAttribution {
            relevant_app_bytes: 0,
            irrelevant_app_bytes: 0,
            mixed_frame_overhead_bytes: 0,
            control_bytes: 0,
            unknown_bytes: frame_bytes,
            forwarding_relays: 0,
        };
    }
    RxByteAttribution {
        relevant_app_bytes: relevant_items_bytes,
        irrelevant_app_bytes: irrelevant_items_bytes,
        mixed_frame_overhead_bytes: frame_bytes - item_sum,
        control_bytes: 0,
        unknown_bytes: unknown_items_bytes,
        forwarding_relays: 0,
    }
}

/// Disposition of one item byte span inside a reassembled multi-chunk `DataBundle`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChunkItemDisposition {
    Relevant = 0,
    Irrelevant = 1,
    Unknown = 2,
}

/// Half-open byte interval `[start, end)` for one item inside a reassembled `DataBundle` payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChunkItemSpan {
    pub start: u16,
    pub end: u16,
    pub disposition: ChunkItemDisposition,
}

/// Attribute a single transmitted/received chunk slice `[chunk_start, chunk_end)` inside a
/// reassembled `DataBundle` payload `raw` of length `raw_total_len` across the 5 conserved RX
/// byte buckets.
///
/// Fails closed to `unknown_bytes = frame_bytes` on invalid chunk bounds, empty `spans`,
/// out-of-range/empty spans, or overlapping/unsorted spans. If `spans` are valid and non-empty
/// but the chunk only overlaps the bundle preamble (zero item bytes), attributes `frame_bytes`
/// to `mixed_frame_overhead_bytes`.
pub fn attribute_chunk_byte_window(
    frame_bytes: u64,
    chunk_start: u16,
    chunk_end: u16,
    raw_total_len: u16,
    spans: &[ChunkItemSpan],
) -> RxByteAttribution {
    if chunk_start >= chunk_end
        || chunk_end > raw_total_len
        || u64::from(chunk_end - chunk_start) > frame_bytes
        || spans.is_empty()
    {
        return attribute_frame_bytes(frame_bytes, 0, 0, 0, false);
    }

    let mut rel = 0u64;
    let mut irrel = 0u64;
    let mut unk = 0u64;
    let mut prev_end = 0u16;
    let mut i = 0usize;
    while i < spans.len() {
        let s = spans[i];
        if s.start >= s.end || s.end > raw_total_len || s.start < prev_end {
            return attribute_frame_bytes(frame_bytes, 0, 0, 0, false);
        }
        prev_end = s.end;
        let lo = if chunk_start > s.start {
            chunk_start
        } else {
            s.start
        };
        let hi = if chunk_end < s.end { chunk_end } else { s.end };
        if hi > lo {
            let ov = u64::from(hi - lo);
            match s.disposition {
                ChunkItemDisposition::Relevant => rel = rel.saturating_add(ov),
                ChunkItemDisposition::Irrelevant => irrel = irrel.saturating_add(ov),
                ChunkItemDisposition::Unknown => unk = unk.saturating_add(ov),
            }
        }
        i += 1;
    }

    if rel == 0 && irrel == 0 && unk == 0 {
        return RxByteAttribution {
            relevant_app_bytes: 0,
            irrelevant_app_bytes: 0,
            mixed_frame_overhead_bytes: frame_bytes,
            control_bytes: 0,
            unknown_bytes: 0,
            forwarding_relays: 0,
        };
    }

    attribute_frame_bytes(frame_bytes, rel, irrel, unk, false)
}

/// Exact integer-rank median of a sorted non-empty `f64` slice (`None` when empty).
#[inline]
pub fn sorted_median_f64(sorted: &[f64]) -> Option<f64> {
    let n = sorted.len();
    if n == 0 {
        return None;
    }
    if (n & 1) == 1 {
        Some(sorted[n / 2])
    } else {
        Some(sorted[(n / 2) - 1] + (sorted[n / 2] - sorted[(n / 2) - 1]) * 0.5)
    }
}

/// Exact integer-rank 95th percentile (`ceil(0.95 * N) - 1`) of a sorted `f64` slice.
#[inline]
pub fn sorted_p95_f64(sorted: &[f64]) -> Option<f64> {
    aoi_p95_rank_index(sorted.len() as u64, sorted.len()).map(|idx| sorted[idx])
}

/// RX energy (mAh) per useful unique application byte (`None` when denominator is zero or invalid).
#[inline]
pub fn rx_energy_mah_per_useful_byte(
    rx_energy_mah: f64,
    useful_unique_app_bytes: u64,
) -> Option<f64> {
    if useful_unique_app_bytes == 0 || !rx_energy_mah.is_finite() || rx_energy_mah < 0.0 {
        return None;
    }
    Some(rx_energy_mah / (useful_unique_app_bytes as f64))
}

/// Per-cohort modeled energy and RX attempt cost summary (`Plan §4`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CohortEnergyStats {
    pub node_count: u64,
    pub median_leaf_mah_per_day: Option<f64>,
    pub p95_leaf_mah_per_day: Option<f64>,
    pub observation_duration_ms: u64,
    pub total_rx_attempt_ms: u64,
    pub failed_rx_attempt_ms: u64,
    pub total_rx_energy_mah: f64,
    pub useful_unique_app_bytes: u64,
    pub rx_energy_mah_per_useful_byte: Option<f64>,
}
