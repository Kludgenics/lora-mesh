//! Authoritative single-owner cursor, handoff watermark, SACK intersection,
//! coalescing window, and `[Option<TrackedAnchor>; MAX_TRACKED_ANCHORS]` state machine (`MA-61` Slice 5a).
//!
//! Pure `#![no_std]`, zero heap, zero floats, `#![forbid(unsafe_code)]`, zero `_ =>` wildcards.
//! Synchronized with `formal/quint/cross_anchor_handoff.qnt` and `crates/meshanthrope-core/tests/cross_anchor_handoff_itf_conformance.rs`.

use crate::agent::join::{
    allow_tracked_anchor_authenticated_advert_update, allow_tracked_anchor_role_update,
    select_tracked_anchor_eviction_victim, ActiveUplinkProtection, TrackedAnchorSlotView,
};
use crate::agent::timers::{evaluate_cursor_sync_timeout, CursorTimeoutDecision};
use crate::agent::TxId;
use crate::iblt::ScopeMask64;
use crate::rlnc::{SackWindow, RLNC_MAX_K};

/// Maximum tracked anchors held by one node.
pub const MAX_TRACKED_ANCHORS: usize = 16;

/// Maximum distinct leaf requests tracked in one [`CoalesceWindow`].
pub const COALESCE_WINDOW_CAP: usize = 6;

/// Maximum out-of-order batch ranges buffered per tracked anchor before contiguous advancement.
pub const MAX_PENDING_BATCHES_PER_ANCHOR: usize = 4;

/// Half-open `(start_seq, end_seq]` batch range waiting behind an earlier RF hole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingBatchRange {
    pub start_seq: u32,
    pub end_seq: u32,
}

/// Signal-to-noise ratio in quarter-dB fixed-point units (`snr_db * 4`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct SnrQuarterDb(pub i16);

impl SnrQuarterDb {
    pub fn mean(self, other: Self) -> Self {
        Self(((i32::from(self.0) + i32::from(other.0)) / 2) as i16)
    }
}

/// Planned SACK-driven GF(256) IDNC Coded Repair codeword: `k` (`2..=RLNC_MAX_K`) anchor
/// sequences whose linear combination instantly heals `beneficiaries.count_ones() >= 2`
/// distinct leaves in the coalescing window (each beneficiary has `k - 1` of the `k` sequences
/// and is missing exactly `1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodedRepairPlan {
    pub base_seq: u32,
    pub k: u8,
    pub seqs: [u32; RLNC_MAX_K],
    pub seq_deltas: [u8; RLNC_MAX_K],
    /// Bitmask of leaves in `CoalesceWindow` that instantly decode 1 missing sequence.
    pub beneficiaries: u8,
}

/// Bounded `#![no_std]` coalescing window of `SyncCursorReq` cursors + SACK bitmaps + subscribed scopes.
///
/// Instead of blindly broadcasting from `min_seq` (which lets a single lagging straggler
/// starve dozens of live leaves), `select_max_info_gain_base` chooses the starting cursor
/// maximizing total newly delivered `(leaf, item)` pairs across all requesting leaves in
/// the window (tie-breaking toward fresher live sequences), and `plan_coded_repair` finds
/// instantly-decodable GF(256) combinations whenever leaves hold complementary SACK holes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoalesceWindow {
    seqs: [u32; COALESCE_WINDOW_CAP],
    sacks: [u64; COALESCE_WINDOW_CAP],
    scopes: [ScopeMask64; COALESCE_WINDOW_CAP],
    len: u8,
    scope_mask: ScopeMask64,
    min_handoff_base: Option<u32>,
}

/// Typed cursor request entry recorded into [`CoalesceWindow`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoalesceRequest {
    pub seq: u32,
    pub scope_mask: ScopeMask64,
    pub sack_bitmap: u64,
}

impl CoalesceRequest {
    /// Construct an unfiltered cursor request with an empty SACK bitmap.
    #[inline]
    pub const fn simple(seq: u32) -> Self {
        Self {
            seq,
            scope_mask: ScopeMask64::ALL,
            sack_bitmap: 0,
        }
    }
}

impl CoalesceWindow {
    pub const EMPTY: Self = Self {
        seqs: [0; COALESCE_WINDOW_CAP],
        sacks: [0; COALESCE_WINDOW_CAP],
        scopes: [ScopeMask64::ALL; COALESCE_WINDOW_CAP],
        len: 0,
        scope_mask: ScopeMask64::EMPTY,
        min_handoff_base: None,
    };

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub const fn len(&self) -> usize {
        self.len as usize
    }

    pub fn clear(&mut self) {
        self.len = 0;
        self.scope_mask = ScopeMask64::EMPTY;
        self.min_handoff_base = None;
    }

    /// Record that a watermarked cross-anchor handoff request resolved to `eff_base_seq`.
    pub fn record_handoff_base(&mut self, eff_base_seq: u32) {
        self.min_handoff_base = Some(match self.min_handoff_base {
            Some(cur) if cur < eff_base_seq => cur,
            Some(_) | None => eff_base_seq,
        });
    }

    /// Returns `true` iff this window contains at least one watermarked cross-anchor handoff
    /// request AND `chosen_base_seq` is `<=` EVERY recorded handoff floor (so snapping a
    /// waiting leaf's `cur = 0` to `chosen_base_seq` cannot skip any post-watermark record).
    #[inline]
    pub const fn is_handoff_safe_for_base(&self, chosen_base_seq: u32) -> bool {
        match self.min_handoff_base {
            Some(min_base) => chosen_base_seq <= min_base,
            None => false,
        }
    }

    pub const fn scope_mask(&self) -> ScopeMask64 {
        if self.scope_mask.is_empty() {
            ScopeMask64::ALL
        } else {
            self.scope_mask
        }
    }

    /// Record a requested cursor together with `ScopeMask64` and 64-bit SACK bitmap.
    /// If full, replaces the oldest (smallest) entry when the incoming cursor is newer so
    /// live requests are never crowded out by old stragglers.
    pub fn record(&mut self, req: CoalesceRequest) {
        let CoalesceRequest {
            seq,
            scope_mask,
            sack_bitmap,
        } = req;
        self.scope_mask = self.scope_mask.union(scope_mask);
        let eff_scope = if scope_mask.is_empty() {
            ScopeMask64::ALL
        } else {
            scope_mask
        };
        if (self.len as usize) < COALESCE_WINDOW_CAP {
            let idx = self.len as usize;
            self.seqs[idx] = seq;
            self.sacks[idx] = sack_bitmap;
            self.scopes[idx] = eff_scope;
            self.len += 1;
            return;
        }
        let mut min_idx = 0usize;
        let mut i = 1usize;
        while i < COALESCE_WINDOW_CAP {
            if self.seqs[i] < self.seqs[min_idx] {
                min_idx = i;
            }
            i += 1;
        }
        if seq > self.seqs[min_idx] {
            self.seqs[min_idx] = seq;
            self.sacks[min_idx] = sack_bitmap;
            self.scopes[min_idx] = eff_scope;
        }
    }

    /// Returns `true` iff recorded leaf `idx` already holds anchor sequence `seq`.
    #[inline]
    pub const fn leaf_has_seq(&self, idx: usize, seq: u32) -> bool {
        if idx >= self.len as usize || idx >= COALESCE_WINDOW_CAP {
            return false;
        }
        let base = self.seqs[idx];
        if seq <= base {
            return true;
        }
        let delta = seq - base;
        if delta > 64 {
            return false;
        }
        (self.sacks[idx] & (1u64 << (delta - 1))) != 0
    }

    /// Aligned 64-bit mask of sequences in `(base + 1)..=(base + 64)` that leaf `idx` holds.
    #[inline]
    pub const fn leaf_has_mask_from(&self, idx: usize, base: u32) -> u64 {
        if idx >= self.len as usize || idx >= COALESCE_WINDOW_CAP {
            return 0;
        }
        let s = self.seqs[idx];
        if s >= base {
            let adv = s - base;
            if adv >= 64 {
                u64::MAX
            } else {
                let prefix = if adv == 0 { 0 } else { (1u64 << adv) - 1 };
                prefix | (self.sacks[idx] << adv)
            }
        } else {
            let lag = base - s;
            if lag >= 64 {
                0
            } else {
                self.sacks[idx] >> lag
            }
        }
    }

    /// Plan an instantly-decodable GF(256) Coded Repair codeword (`2 <= k <= RLNC_MAX_K`)
    /// from the recorded `(seq, sack, scope)` leaves using `O(1)` aligned 64-bit mask
    /// intersections (no 64-step sequence scan).
    ///
    /// Returns `Some(plan)` ONLY when at least 2 distinct leaves hold complementary SACK holes
    /// such that every leaf in `plan.beneficiaries` has `k - 1` of the `k` sequences and is
    /// missing **exactly 1** (guaranteeing 1 coded TX heals `>= 2` leaves immediately).
    pub fn plan_coded_repair<F>(
        &self,
        oldest_seq: u32,
        head_seq: u32,
        cand_scope: F,
    ) -> Option<CodedRepairPlan>
    where
        F: Fn(u32) -> Option<u32>,
    {
        let n = (self.len as usize).min(COALESCE_WINDOW_CAP);
        if n < 2 || head_seq <= oldest_seq {
            return None;
        }
        let mut any_sack = false;
        let mut min_in_win = u32::MAX;
        let mut i = 0usize;
        while i < n {
            if self.sacks[i] != 0 {
                any_sack = true;
            }
            if self.seqs[i] >= oldest_seq && self.seqs[i] < head_seq && self.seqs[i] < min_in_win {
                min_in_win = self.seqs[i];
            }
            i += 1;
        }
        if !any_sack || min_in_win == u32::MAX {
            return None;
        }

        let span = head_seq - min_in_win;
        let window_mask: u64 = if span >= 64 {
            u64::MAX
        } else {
            (1u64 << span) - 1
        };
        let mut has_masks = [0u64; COALESCE_WINDOW_CAP];
        let mut idx = 0usize;
        while idx < n {
            has_masks[idx] = self.leaf_has_mask_from(idx, min_in_win) & window_mask;
            idx += 1;
        }

        let mut a = 0usize;
        while a < n {
            let mut b = a + 1;
            while b < n {
                let mut a_only = has_masks[a] & !has_masks[b];
                let mut b_only = has_masks[b] & !has_masks[a];
                if a_only != 0 && b_only != 0 {
                    let mut seq_a = 0u32;
                    while a_only != 0 {
                        let bit = a_only.trailing_zeros();
                        a_only &= a_only - 1;
                        let cand = min_in_win + 1 + bit;
                        if let Some(sc) = cand_scope(cand) {
                            if sc == 0 || self.scopes[b].contains(sc) {
                                seq_a = cand;
                                break;
                            }
                        }
                    }
                    let mut seq_b = 0u32;
                    while b_only != 0 {
                        let bit = b_only.trailing_zeros();
                        b_only &= b_only - 1;
                        let cand = min_in_win + 1 + bit;
                        if let Some(sc) = cand_scope(cand) {
                            if sc == 0 || self.scopes[a].contains(sc) {
                                seq_b = cand;
                                break;
                            }
                        }
                    }
                    if seq_a != 0 && seq_b != 0 {
                        let (s0, s1) = if seq_a < seq_b {
                            (seq_a, seq_b)
                        } else {
                            (seq_b, seq_a)
                        };
                        let delta_s1 = s1 - s0;
                        if delta_s1 <= u8::MAX as u32 {
                            let bit0 = 1u64 << (s0 - min_in_win - 1);
                            let bit1 = 1u64 << (s1 - min_in_win - 1);
                            let mut ben = (1u8 << a) | (1u8 << b);
                            let mut other = 0usize;
                            while other < n {
                                if other != a && other != b {
                                    let h0 = (has_masks[other] & bit0) != 0;
                                    let h1 = (has_masks[other] & bit1) != 0;
                                    if h0 ^ h1 {
                                        ben |= 1u8 << other;
                                    }
                                }
                                other += 1;
                            }
                            let base_seq = s0.saturating_sub(1);
                            return Some(CodedRepairPlan {
                                base_seq,
                                k: 2,
                                seqs: [s0, s1, 0, 0],
                                seq_deltas: [0, delta_s1 as u8, 0, 0],
                                beneficiaries: ben,
                            });
                        }
                    }
                }
                b += 1;
            }
            a += 1;
        }
        None
    }

    /// Advance recorded SACK windows for every leaf in `plan.beneficiaries` after broadcasting
    /// `plan`, returning `true` iff at least one leaf in this window still needs items `< head_seq`.
    pub fn apply_coded_repair(&mut self, plan: &CodedRepairPlan, head_seq: u32) -> bool {
        let n = (self.len as usize).min(COALESCE_WINDOW_CAP);
        let k = (plan.k as usize).min(RLNC_MAX_K);
        let mut any_remaining = false;
        let mut i = 0usize;
        while i < n {
            if (plan.beneficiaries & (1u8 << i)) != 0 {
                let mut sw = SackWindow::new(self.seqs[i]);
                let old_bits = self.sacks[i];
                let mut bit = 0u32;
                while bit < 64 {
                    if (old_bits & (1u64 << bit)) != 0 {
                        sw.record_seq(self.seqs[i].saturating_add(1).saturating_add(bit));
                    }
                    bit += 1;
                }
                let mut j = 0usize;
                while j < k {
                    sw.record_seq(plan.seqs[j]);
                    j += 1;
                }
                self.seqs[i] = sw.cursor();
                self.sacks[i] = sw.sack_bits();
            }
            if self.seqs[i] < head_seq {
                any_remaining = true;
            }
            i += 1;
        }
        any_remaining
    }

    /// Expected contiguous cursor-advancing information gain (total newly delivered leaf-items
    /// that actually advance each leaf's contiguous cursor) if the anchor broadcasts
    /// `[cand_base, min(head_seq, cand_base + burst_cap)]` to all leaves in this window.
    pub const fn info_gain_for_base(
        &self,
        cand_base: u32,
        oldest_seq: u32,
        head_seq: u32,
        burst_cap: u32,
    ) -> u64 {
        if cand_base >= head_seq || burst_cap == 0 {
            return 0;
        }
        let end_seq = match cand_base.checked_add(burst_cap) {
            Some(e) if e < head_seq => e,
            Some(_) | None => head_seq,
        };
        let mut gain = 0u64;
        let mut i = 0usize;
        let n = self.len as usize;
        while i < n && i < self.seqs.len() {
            let req = if self.seqs[i] < oldest_seq {
                oldest_seq
            } else {
                self.seqs[i]
            };
            if req >= cand_base && end_seq > req {
                gain += (end_seq - req) as u64;
            }
            i += 1;
        }
        gain
    }

    /// Pick the starting cursor maximizing information gain across all recorded requests.
    pub const fn select_max_info_gain_base(
        &self,
        oldest_seq: u32,
        head_seq: u32,
        burst_cap: u32,
    ) -> Option<u32> {
        let n = self.len as usize;
        if n == 0 || burst_cap == 0 {
            return None;
        }
        let mut any_in_window = false;
        let mut max_evicted: Option<u32> = None;
        let mut i = 0usize;
        while i < n && i < self.seqs.len() {
            let s = self.seqs[i];
            if s < head_seq {
                if s >= oldest_seq {
                    any_in_window = true;
                } else {
                    max_evicted = match max_evicted {
                        None => Some(s),
                        Some(m) if s > m => Some(s),
                        Some(m) => Some(m),
                    };
                }
            }
            i += 1;
        }
        if !any_in_window {
            return max_evicted;
        }

        let mut best_base = 0u32;
        let mut best_gain = 0u64;
        let mut found = false;
        let mut j = 0usize;
        while j < n && j < self.seqs.len() {
            let s = self.seqs[j];
            if s >= oldest_seq && s < head_seq {
                let g = self.info_gain_for_base(s, oldest_seq, head_seq, burst_cap);
                if !found || g > best_gain || (g == best_gain && s > best_base) {
                    best_base = s;
                    best_gain = g;
                    found = true;
                }
            }
            j += 1;
        }
        if found {
            Some(best_base)
        } else {
            None
        }
    }
}

/// Resolve the effective starting cursor and per-chunk `is_sparse_fallback` flag for
/// a `CursorReply` chunk given the requested `base` and the MMR ring's `oldest_base`.
pub const fn resolve_cursor_reply_base(base: u32, oldest_base: u32) -> (u32, bool) {
    if base < oldest_base {
        (oldest_base, true)
    } else {
        (base, false)
    }
}

/// Authoritative coalescing policy for `SyncCursorReq` cursors within an anchor's
/// `pending_coalesce` window.
pub const fn coalesce_cursor_seq(existing_min: u32, incoming_seq: u32, oldest_seq: u32) -> u32 {
    let existing_in_window = existing_min >= oldest_seq;
    let incoming_in_window = incoming_seq >= oldest_seq;
    match (existing_in_window, incoming_in_window) {
        (true, true) => {
            if incoming_seq < existing_min {
                incoming_seq
            } else {
                existing_min
            }
        }
        (true, false) => existing_min,
        (false, true) => incoming_seq,
        (false, false) => {
            if incoming_seq > existing_min {
                incoming_seq
            } else {
                existing_min
            }
        }
    }
}

/// Per-anchor synchronization, SACK, EWMA, and cursor handoff state.
///
/// Stored inside `CursorHandoffOwner` as `[Option<TrackedAnchor>; MAX_TRACKED_ANCHORS]`
/// (zero `occupied: bool` sidecar field; presence is encoded in `Option`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrackedAnchor {
    pub cell_id: u32,
    pub peer_uid: u32,
    pub is_micro_anchor: bool,
    pub is_concentrator: bool,
    pub last_beacon_had_post_bcast: bool,
    pub last_snr_db_x4: SnrQuarterDb,
    pub last_heard_ms: u64,
    pub last_beacon_seq: u16,
    pub last_beacon_at_ms: u64,
    pub next_beacon_at_ms: u64,
    pub last_beacon_fp: u64,
    pub last_known_head_seq: u32,
    pub sack: SackWindow,
    pub pending_batches: [Option<PendingBatchRange>; MAX_PENDING_BATCHES_PER_ANCHOR],
    pub uplink_ewma_permille: u16,
    pub alligator_cooldown_until_ms: u64,
    pub pending_cursor_tx: Option<TxId>,
    pub pending_cursor_start_seq: u32,
    pub pending_cursor_target_seq: u32,
    pub sync_retry_count: u8,
    pub handoff_watermark_active: bool,
    pub got_batch_for_pending_tx: bool,
}

impl TrackedAnchor {
    pub const fn new(cell_id: u32, peer_uid: u32, is_micro_anchor: bool) -> Self {
        Self {
            cell_id,
            peer_uid: if peer_uid != 0 { peer_uid } else { cell_id },
            is_micro_anchor,
            is_concentrator: false,
            last_beacon_had_post_bcast: false,
            last_snr_db_x4: SnrQuarterDb(i16::MIN),
            last_heard_ms: 0,
            last_beacon_seq: 0,
            last_beacon_at_ms: 0,
            next_beacon_at_ms: 0,
            last_beacon_fp: 0,
            last_known_head_seq: 0,
            sack: SackWindow::EMPTY,
            pending_batches: [None; MAX_PENDING_BATCHES_PER_ANCHOR],
            uplink_ewma_permille: 750,
            alligator_cooldown_until_ms: 0,
            pending_cursor_tx: None,
            pending_cursor_start_seq: 0,
            pending_cursor_target_seq: 0,
            sync_retry_count: 0,
            handoff_watermark_active: false,
            got_batch_for_pending_tx: false,
        }
    }

    #[inline]
    pub const fn leaf_cursor(&self) -> u32 {
        self.sack.cursor()
    }

    #[inline]
    pub const fn sack_bits(&self) -> u64 {
        self.sack.sack_bits()
    }

    pub fn has_beacon_or_cursor(&self) -> bool {
        let mut has_batch = false;
        let mut i = 0usize;
        while i < MAX_PENDING_BATCHES_PER_ANCHOR {
            if self.pending_batches[i].is_some() {
                has_batch = true;
                break;
            }
            i += 1;
        }
        self.last_beacon_at_ms > 0
            || self.last_beacon_seq > 0
            || self.sack.cursor() > 0
            || self.sack.sack_bits() != 0
            || self.pending_cursor_tx.is_some()
            || has_batch
    }

    /// Ingest a `CursorReply` `DataBundle` batch `(base_seq, batch_end_seq]` directly onto this
    /// already-role-verified `TrackedAnchor` slot.
    #[allow(clippy::too_many_arguments)]
    /// Returns `true` if any buffered out-of-order batch still lies ahead of `sack.cursor()`.
    #[inline]
    pub fn has_pending_gap(&self) -> bool {
        let known = self.sack.cursor();
        let mut pb = 0usize;
        while pb < MAX_PENDING_BATCHES_PER_ANCHOR {
            if let Some(range) = self.pending_batches[pb] {
                if range.end_seq > known {
                    return true;
                }
            }
            pb += 1;
        }
        false
    }

    #[allow(clippy::too_many_arguments)]
    pub fn ingest_batch(
        &mut self,
        base_seq: u32,
        batch_end_seq: u32,
        at_head: bool,
        is_handoff_safe: bool,
        is_sparse_fallback: bool,
        is_target_or_broadcast: bool,
        is_primary_or_upstream: bool,
    ) -> BundleBatchIngestOutcome {
        let prev_cur = self.sack.cursor();
        let mut history_gap: Option<HistoryGapNotice> = None;

        if prev_cur == 0 && self.handoff_watermark_active && is_handoff_safe && base_seq > 0 {
            self.sack.snap_cursor_to(base_seq);
            self.handoff_watermark_active = false;
        } else if is_sparse_fallback && base_seq > prev_cur {
            history_gap = Some(HistoryGapNotice {
                cell_id: self.cell_id,
                skipped_from_seq: prev_cur,
                skipped_to_seq: base_seq,
            });
            self.sack.snap_cursor_to(base_seq);
        }

        let inserted_new_batch =
            CursorHandoffOwner::insert_pending_batch(self, base_seq, batch_end_seq);
        CursorHandoffOwner::reconcile_sack_and_batches(self);

        let new_cur = self.sack.cursor();
        let cursor_advanced = new_cur > prev_cur;
        let target_seq = self.pending_cursor_target_seq;
        let reached_head_now = at_head && new_cur >= batch_end_seq && !self.has_pending_gap();
        let reached_target_now = target_seq > 0 && new_cur >= target_seq;
        let mut reached_target_or_head = false;
        let mut cleared_pending_cursor_tx = false;
        let mut reward_ewma = false;

        if is_target_or_broadcast && (reached_head_now || reached_target_now) {
            reached_target_or_head = true;
            if self.pending_cursor_tx.take().is_some() {
                cleared_pending_cursor_tx = true;
                self.got_batch_for_pending_tx = false;
                self.sync_retry_count = 0;
                reward_ewma = true;
            }
        } else if is_target_or_broadcast
            && (cursor_advanced || inserted_new_batch)
            && self.pending_cursor_tx.is_some()
        {
            self.got_batch_for_pending_tx = true;
            reward_ewma = true;
        }

        let mut ulp_cache_fp_to_update = None;
        if reached_head_now {
            if new_cur > self.last_known_head_seq {
                self.last_known_head_seq = new_cur;
            }
            self.handoff_watermark_active = false;
            if is_primary_or_upstream && self.last_beacon_fp != 0 {
                ulp_cache_fp_to_update = Some(self.last_beacon_fp);
            }
        }

        if reward_ewma {
            CursorHandoffOwner::reward_slot_ewma(self);
        }

        BundleBatchIngestOutcome {
            role_consistent: true,
            cursor_advanced,
            reached_target_or_head,
            cleared_pending_cursor_tx,
            reward_ewma,
            history_gap,
            ulp_cache_fp_to_update,
            new_cursor: new_cur,
        }
    }

    /// Apply decoded GF(256) `CodedRepairBundle` sequence deltas directly onto this
    /// already-role-verified `TrackedAnchor` slot.
    pub fn apply_coded_repair(
        &mut self,
        base_seq: u32,
        seq_deltas: &[u8],
        k: usize,
    ) -> CodedRepairIngestOutcome {
        let prev_cur = self.sack.cursor();
        let bounded_k = k.min(RLNC_MAX_K).min(seq_deltas.len());
        let mut j = 0usize;
        while j < bounded_k {
            let seq = base_seq
                .saturating_add(1)
                .saturating_add(seq_deltas[j] as u32);
            self.sack.record_seq(seq);
            j += 1;
        }
        CursorHandoffOwner::reconcile_sack_and_batches(self);
        let final_cur = self.sack.cursor();
        let target_seq = self.pending_cursor_target_seq;
        let mut cleared_pending_cursor_tx = false;
        let mut reward_ewma = false;
        if target_seq > 0 && final_cur >= target_seq && self.pending_cursor_tx.take().is_some() {
            self.got_batch_for_pending_tx = false;
            self.sync_retry_count = 0;
            CursorHandoffOwner::reward_slot_ewma(self);
            cleared_pending_cursor_tx = true;
            reward_ewma = true;
        } else if final_cur > prev_cur && self.pending_cursor_tx.is_some() {
            self.got_batch_for_pending_tx = true;
            CursorHandoffOwner::reward_slot_ewma(self);
            reward_ewma = true;
        }
        CodedRepairIngestOutcome {
            role_consistent: true,
            cleared_pending_cursor_tx,
            reward_ewma,
            new_cursor: final_cur,
        }
    }

    /// Record single-step uplink `LinkAck` head advancement (`head_seq == cursor + 1`) directly
    /// on this `TrackedAnchor` slot, shifting `SackWindow` and pruning `pending_batches`.
    pub fn record_link_ack(&mut self, head_seq: u32) {
        if head_seq > self.last_known_head_seq {
            self.last_known_head_seq = head_seq;
        }
        if head_seq == self.sack.cursor().saturating_add(1) {
            self.sack.record_seq(head_seq);
            CursorHandoffOwner::reconcile_sack_and_batches(self);
        }
    }

    pub fn apply_upsert_update(
        &mut self,
        peer_uid: u32,
        is_ma: bool,
        prot: ActiveUplinkProtection,
        from_discovery_or_join: bool,
        authenticated_advert: bool,
    ) {
        let existing = self.slot_view();
        let (allow_uid, allow_ma) = if authenticated_advert {
            allow_tracked_anchor_authenticated_advert_update(existing, prot, peer_uid, is_ma)
        } else {
            allow_tracked_anchor_role_update(
                existing,
                prot,
                peer_uid,
                is_ma,
                from_discovery_or_join,
            )
        };
        if allow_uid && peer_uid != 0 {
            self.peer_uid = peer_uid;
        }
        if allow_ma {
            self.is_micro_anchor = is_ma;
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn on_cursor_timeout(
        &mut self,
        request_tx: TxId,
        attempt: u8,
        retry_limit: u8,
        is_always_on: bool,
        has_hilltop_fallback: bool,
        now_ms: u64,
        cooldown_ms: u64,
    ) -> Option<CursorTimeoutOutcome> {
        if self.pending_cursor_tx != Some(request_tx) {
            return None;
        }
        self.pending_cursor_tx = None;
        let got_batch_this_tx = self.got_batch_for_pending_tx;
        self.got_batch_for_pending_tx = false;
        let is_ma = self.is_micro_anchor;
        let known = self.sack.cursor();
        let start = self.pending_cursor_start_seq;
        let target = self.pending_cursor_target_seq;
        let seen_head = self.last_known_head_seq;
        let has_buffered_batches = self.has_pending_gap();
        if is_ma && seen_head <= known && known > 0 {
            return Some(CursorTimeoutOutcome {
                peer_uid: self.peer_uid,
                decision: CursorTimeoutDecision::AlreadyCaughtUp,
                penalized_ewma: false,
                trigger_failover: false,
                has_buffered_batches,
                updated_target_seq: target,
            });
        }
        let raw_decision = evaluate_cursor_sync_timeout(
            known,
            start,
            target,
            is_ma,
            is_always_on,
            attempt,
            retry_limit,
        );
        let decision = match raw_decision {
            CursorTimeoutDecision::PenalizeAndRetry { next_attempt }
                if has_buffered_batches
                    && (!has_hilltop_fallback || (got_batch_this_tx && attempt == 0)) =>
            {
                CursorTimeoutDecision::ContinueCatchup { next_attempt }
            }
            CursorTimeoutDecision::AlreadyCaughtUp
            | CursorTimeoutDecision::ContinueCatchup { .. }
            | CursorTimeoutDecision::PenalizeAndRetry { .. }
            | CursorTimeoutDecision::PenalizeAndGiveUp => raw_decision,
        };
        let mut penalized_ewma = false;
        let mut trigger_failover = false;
        let mut updated_target_seq = target;
        match decision {
            CursorTimeoutDecision::AlreadyCaughtUp => {}
            CursorTimeoutDecision::ContinueCatchup { next_attempt } => {
                self.sync_retry_count = next_attempt;
                let latest_target = if seen_head > 0 { seen_head } else { target };
                self.pending_cursor_target_seq = latest_target;
                updated_target_seq = latest_target;
            }
            CursorTimeoutDecision::PenalizeAndRetry { next_attempt } => {
                penalized_ewma = true;
                trigger_failover =
                    CursorHandoffOwner::penalize_slot_ewma(self, now_ms, cooldown_ms, true);
                self.sync_retry_count = next_attempt;
                let latest_target = if seen_head > 0 { seen_head } else { target };
                self.pending_cursor_target_seq = latest_target;
                updated_target_seq = latest_target;
            }
            CursorTimeoutDecision::PenalizeAndGiveUp => {
                penalized_ewma = true;
                trigger_failover =
                    CursorHandoffOwner::penalize_slot_ewma(self, now_ms, cooldown_ms, true);
            }
        }
        Some(CursorTimeoutOutcome {
            peer_uid: self.peer_uid,
            decision,
            penalized_ewma,
            trigger_failover,
            has_buffered_batches,
            updated_target_seq,
        })
    }

    /// Evaluate a coalesced `StateSync` `at_head` reply against this role-verified anchor slot.
    /// Clears `pending_cursor_tx` and rewards uplink EWMA ONLY when zero buffered gaps remain
    /// and the leaf's contiguous cursor has reached its target or `last_known_head_seq`.
    pub fn on_state_sync_at_head(
        &mut self,
        is_primary_or_upstream: bool,
    ) -> StateSyncAtHeadOutcome {
        let cur = self.sack.cursor();
        let caught_up = !self.has_pending_gap()
            && (self.pending_cursor_target_seq == 0
                || cur >= self.pending_cursor_target_seq
                || cur >= self.last_known_head_seq);
        if !caught_up {
            return StateSyncAtHeadOutcome {
                role_consistent: true,
                caught_up: false,
                cleared_pending_cursor_tx: false,
                reward_ewma: false,
                ulp_cache_fp_to_update: None,
            };
        }
        let mut cleared_pending_cursor_tx = false;
        let mut reward_ewma = false;
        if self.pending_cursor_tx.take().is_some() {
            self.got_batch_for_pending_tx = false;
            self.sync_retry_count = 0;
            CursorHandoffOwner::reward_slot_ewma(self);
            cleared_pending_cursor_tx = true;
            reward_ewma = true;
        }
        let ulp_cache_fp_to_update =
            (is_primary_or_upstream && self.last_beacon_fp != 0 && cur >= self.last_known_head_seq)
                .then_some(self.last_beacon_fp);
        StateSyncAtHeadOutcome {
            role_consistent: true,
            caught_up: true,
            cleared_pending_cursor_tx,
            reward_ewma,
            ulp_cache_fp_to_update,
        }
    }

    pub fn slot_view(&self) -> TrackedAnchorSlotView {
        TrackedAnchorSlotView {
            occupied: true,
            cell_id: self.cell_id,
            peer_uid: self.peer_uid,
            is_micro_anchor: self.is_micro_anchor,
            has_beacon_or_cursor: self.has_beacon_or_cursor(),
            has_pending_cursor_tx: self.pending_cursor_tx.is_some(),
            last_heard_ms: self.last_heard_ms,
        }
    }
}

/// History gap notification emitted when an anchor pruned history older than a leaf's cursor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HistoryGapNotice {
    pub cell_id: u32,
    pub skipped_from_seq: u32,
    pub skipped_to_seq: u32,
}

/// Authoritative outcome of ingesting one `CursorReply` `DataBundle` batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BundleBatchIngestOutcome {
    pub role_consistent: bool,
    pub cursor_advanced: bool,
    pub reached_target_or_head: bool,
    pub cleared_pending_cursor_tx: bool,
    pub reward_ewma: bool,
    pub history_gap: Option<HistoryGapNotice>,
    pub ulp_cache_fp_to_update: Option<u64>,
    pub new_cursor: u32,
}

impl BundleBatchIngestOutcome {
    const REJECTED: Self = Self {
        role_consistent: false,
        cursor_advanced: false,
        reached_target_or_head: false,
        cleared_pending_cursor_tx: false,
        reward_ewma: false,
        history_gap: None,
        ulp_cache_fp_to_update: None,
        new_cursor: 0,
    };
}

/// Authoritative outcome of applying a decoded GF(256) `CodedRepairBundle`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodedRepairIngestOutcome {
    pub role_consistent: bool,
    pub cleared_pending_cursor_tx: bool,
    pub reward_ewma: bool,
    pub new_cursor: u32,
}

impl CodedRepairIngestOutcome {
    const REJECTED: Self = Self {
        role_consistent: false,
        cleared_pending_cursor_tx: false,
        reward_ewma: false,
        new_cursor: 0,
    };
}

/// Authoritative outcome of receiving a coalesced `StateSync` `at_head` `DataBundle`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateSyncAtHeadOutcome {
    pub role_consistent: bool,
    pub caught_up: bool,
    pub cleared_pending_cursor_tx: bool,
    pub reward_ewma: bool,
    pub ulp_cache_fp_to_update: Option<u64>,
}

impl StateSyncAtHeadOutcome {
    const REJECTED: Self = Self {
        role_consistent: false,
        caught_up: false,
        cleared_pending_cursor_tx: false,
        reward_ewma: false,
        ulp_cache_fp_to_update: None,
    };
}

/// Authoritative outcome of evaluating `TimerId::CursorSyncTimeout` on a tracked anchor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CursorTimeoutOutcome {
    pub peer_uid: u32,
    pub decision: CursorTimeoutDecision,
    pub penalized_ewma: bool,
    pub trigger_failover: bool,
    pub has_buffered_batches: bool,
    pub updated_target_seq: u32,
}

/// Policy governing whether alligator-cooldown override is permitted when
/// switching anchors on beacon RX.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnchorSwitchPolicy {
    MicroUpstream,
    LeafPrimary,
}

/// Tell-Don't-Ask health summary for micro-anchor pull suppression.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HilltopSuppressionHealth {
    pub has_healthy_hilltop: bool,
    pub has_recent_hilltop_beacon: bool,
}

/// Tell-Don't-Ask snapshot returned by [`CursorHandoffOwner::record_beacon_rx`].
#[derive(Clone, Copy, Debug)]
pub struct BeaconAnchorSnapshot {
    pub up_ewma: u16,
    pub peer_uid: u32,
    pub known_seq: u32,
    pub cd_until_ms: u64,
}

/// Single-owner FSM managing `[Option<TrackedAnchor>; MAX_TRACKED_ANCHORS]`,
/// `CoalesceWindow` + `FLAG_BUNDLE_HANDOFF_SAFE` certification, SACK intersection,
/// contiguous cursor advancement, EWMA health scoring, and alligator failover.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CursorHandoffOwner {
    anchors: [Option<TrackedAnchor>; MAX_TRACKED_ANCHORS],
    pending_coalesce: CoalesceWindow,
}

impl CursorHandoffOwner {
    pub const fn new() -> Self {
        Self {
            anchors: [None; MAX_TRACKED_ANCHORS],
            pending_coalesce: CoalesceWindow::EMPTY,
        }
    }

    pub fn reset(&mut self) {
        self.anchors = [None; MAX_TRACKED_ANCHORS];
        self.pending_coalesce.clear();
    }

    pub fn clear_volatile_on_cold_boot(&mut self) {
        self.pending_coalesce.clear();
        let mut i = 0usize;
        while i < MAX_TRACKED_ANCHORS {
            if let Some(anchor) = &mut self.anchors[i] {
                anchor.pending_cursor_tx = None;
                anchor.pending_cursor_start_seq = 0;
                anchor.pending_cursor_target_seq = 0;
                anchor.sync_retry_count = 0;
                anchor.sack = SackWindow::new(anchor.sack.cursor());
                anchor.pending_batches = [None; MAX_PENDING_BATCHES_PER_ANCHOR];
                anchor.handoff_watermark_active = false;
                anchor.got_batch_for_pending_tx = false;
            }
            i += 1;
        }
    }

    // -----------------------------------------------------------------
    // Coalescing & Handoff-Safe Certification
    // -----------------------------------------------------------------

    #[inline]
    pub const fn is_coalesce_empty(&self) -> bool {
        self.pending_coalesce.is_empty()
    }

    #[inline]
    pub const fn coalesce_window(&self) -> &CoalesceWindow {
        &self.pending_coalesce
    }

    /// Record an inbound `SyncCursorReq` into the coalescing window, certifying
    /// `min_handoff_base` whenever `since_ts_ms > 0 && req.seq > 0`.
    /// Returns `true` iff the window was previously empty.
    pub fn record_coalesce_pull(&mut self, req: CoalesceRequest, since_ts_ms: u32) -> bool {
        let was_empty = self.pending_coalesce.is_empty();
        self.pending_coalesce.record(req);
        if since_ts_ms > 0 && req.seq > 0 {
            self.pending_coalesce.record_handoff_base(req.seq);
        }
        was_empty
    }

    pub fn has_pending_coalesce(&self) -> bool {
        !self.pending_coalesce.is_empty()
    }

    pub fn take_coalesce_window(&mut self) -> CoalesceWindow {
        let win = self.pending_coalesce;
        self.pending_coalesce.clear();
        win
    }

    pub fn restore_coalesce_window(&mut self, win: CoalesceWindow) {
        self.pending_coalesce = win;
    }

    #[inline]
    pub const fn is_handoff_safe_for_base(&self, base_seq: u32) -> bool {
        self.pending_coalesce.is_handoff_safe_for_base(base_seq)
    }

    // -----------------------------------------------------------------
    // Anchor Slot Lookup & Upsert (Option-backed, Zero `occupied: bool`)
    // -----------------------------------------------------------------

    #[inline]
    pub fn slot(&self, idx: usize) -> Option<&TrackedAnchor> {
        if idx < MAX_TRACKED_ANCHORS {
            self.anchors[idx].as_ref()
        } else {
            None
        }
    }

    #[inline]
    pub fn slot_mut(&mut self, idx: usize) -> Option<&mut TrackedAnchor> {
        if idx < MAX_TRACKED_ANCHORS {
            self.anchors[idx].as_mut()
        } else {
            None
        }
    }

    pub fn find_idx_by_cell(&self, cell_id: u32) -> Option<usize> {
        let mut i = 0usize;
        while i < MAX_TRACKED_ANCHORS {
            if let Some(a) = &self.anchors[i] {
                if a.cell_id == cell_id {
                    return Some(i);
                }
            }
            i += 1;
        }
        None
    }

    pub fn find_idx_by_uid(&self, uid: u32) -> Option<usize> {
        let mut i = 0usize;
        while i < MAX_TRACKED_ANCHORS {
            if let Some(a) = &self.anchors[i] {
                if a.peer_uid == uid || a.cell_id == uid {
                    return Some(i);
                }
            }
            i += 1;
        }
        None
    }

    /// Tell-Don't-Ask lookup returning `(cell_id, is_concentrator)` for a tracked anchor UID.
    pub fn anchor_cell_and_concentrator_by_uid(&self, uid: u32) -> Option<(u32, bool)> {
        let idx = self.find_idx_by_uid(uid)?;
        let a = self.anchors[idx].as_ref()?;
        Some((a.cell_id, a.is_concentrator))
    }

    /// Tell-Don't-Ask check: returns `true` iff `uid` is tracked as any anchor peer.
    pub fn is_tracked_peer_uid(&self, uid: u32) -> bool {
        self.find_idx_by_uid(uid).is_some()
    }

    /// Tell-Don't-Ask check: returns `true` iff `uid` is tracked as a non-micro hilltop anchor.
    pub fn is_tracked_hilltop_uid(&self, uid: u32) -> bool {
        self.find_idx_by_uid(uid)
            .and_then(|idx| self.anchors[idx].as_ref())
            .is_some_and(|a| !a.is_micro_anchor)
    }

    /// Tell-Don't-Ask lookup returning the tracked `peer_uid` for `cell_id`.
    pub fn peer_uid_for_cell(&self, cell_id: u32) -> Option<u32> {
        let mut i = 0usize;
        while i < MAX_TRACKED_ANCHORS {
            if let Some(a) = self.anchors[i].as_ref() {
                if a.cell_id == cell_id {
                    return Some(a.peer_uid);
                }
            }
            i += 1;
        }
        None
    }

    /// Snapshot of tracked anchor metrics returned by [`Self::record_beacon_rx`].
    pub fn record_beacon_rx(
        &mut self,
        beacon: &crate::codec::BeaconFrame,
        snr_db_x4: i16,
        now_ms: u64,
        bcn_interval_ms: u64,
        prot: ActiveUplinkProtection,
    ) -> Option<BeaconAnchorSnapshot> {
        let a_idx = self.upsert_anchor(beacon.cell_id, 0, false, prot, true, false, false)?;
        let anchor = self.anchors[a_idx].as_mut()?;
        anchor.last_snr_db_x4 = SnrQuarterDb(snr_db_x4);
        anchor.last_heard_ms = now_ms;
        anchor.last_beacon_seq = beacon.beacon_seq;
        anchor.last_beacon_at_ms = now_ms;
        if (beacon.ver_flags & crate::agent::FLAG_BEACON_CONCENTRATOR) != 0 {
            anchor.is_concentrator = true;
        }
        anchor.next_beacon_at_ms = now_ms.saturating_add(bcn_interval_ms);
        anchor.last_beacon_fp = beacon.cell_state_fp;
        if beacon.active_cnt > 0 {
            let cnt32 = beacon.active_cnt as u32;
            if cnt32 > anchor.last_known_head_seq {
                anchor.last_known_head_seq = cnt32;
            }
        }
        Some(BeaconAnchorSnapshot {
            up_ewma: anchor.uplink_ewma_permille,
            peer_uid: anchor.peer_uid,
            known_seq: anchor.leaf_cursor(),
            cd_until_ms: anchor.alligator_cooldown_until_ms,
        })
    }

    /// Tell-Don't-Ask bidirectional anchor hysteresis comparison for `on_rx_beacon`.
    pub fn should_switch_anchor(
        &self,
        cur_cid: u32,
        new_snr_x4: i16,
        new_snap: BeaconAnchorSnapshot,
        now_ms: u64,
        hyst_x4: i16,
        policy: AnchorSwitchPolicy,
    ) -> bool {
        let Some(c_idx) = self.find_idx_by_cell(cur_cid) else {
            return true;
        };
        let Some(cur_a) = self.anchors[c_idx].as_ref() else {
            return true;
        };
        let score = Self::anchor_score_x4(SnrQuarterDb(new_snr_x4), new_snap.up_ewma);
        let cur_ewma = cur_a.uplink_ewma_permille;
        let cur_sc = Self::anchor_score_x4(cur_a.last_snr_db_x4, cur_ewma);
        let check_cooldown = matches!(policy, AnchorSwitchPolicy::LeafPrimary);
        let cd_switch = check_cooldown
            && cur_a.alligator_cooldown_until_ms > now_ms
            && new_snap.cd_until_ms <= now_ms;
        cd_switch
            || (cur_ewma < 350 && new_snap.up_ewma > cur_ewma + 150)
            || score >= cur_sc + (hyst_x4 as i32)
    }

    /// Tell-Don't-Ask hilltop health query for micro-anchor pull suppression.
    pub fn hilltop_health_for_suppression(
        &self,
        best_anchor_cid: Option<u32>,
        has_active_or_terminal_wake: bool,
        now_ms: u64,
        bcn_interval_ms: u64,
    ) -> HilltopSuppressionHealth {
        let Some(cid) = best_anchor_cid else {
            return HilltopSuppressionHealth {
                has_healthy_hilltop: false,
                has_recent_hilltop_beacon: false,
            };
        };
        let Some(anchor) = self.find_idx_by_cell(cid).and_then(|idx| self.slot(idx)) else {
            return HilltopSuppressionHealth {
                has_healthy_hilltop: false,
                has_recent_hilltop_beacon: false,
            };
        };
        let has_healthy_hilltop = crate::discovery::is_hilltop_sync_healthy(
            has_active_or_terminal_wake,
            anchor.last_heard_ms,
            now_ms,
            bcn_interval_ms,
            anchor.uplink_ewma_permille,
            anchor.alligator_cooldown_until_ms,
        );
        let has_recent_hilltop_beacon = anchor.last_heard_ms > 0
            && now_ms.saturating_sub(anchor.last_heard_ms) <= bcn_interval_ms.saturating_mul(3);
        HilltopSuppressionHealth {
            has_healthy_hilltop,
            has_recent_hilltop_beacon,
        }
    }

    /// Tell-Don't-Ask target lookup for a `MicroAnchorPull` timer firing.
    pub fn micro_pull_target_by_cell(&self, cell_id: u32) -> Option<(usize, u32)> {
        let idx = self.find_idx_by_cell(cell_id)?;
        let anchor = self.slot(idx)?;
        let target = anchor
            .last_known_head_seq
            .max(anchor.leaf_cursor().saturating_add(1));
        Some((idx, target))
    }

    /// Tell-Don't-Ask update of post-beacon broadcast flag and optional cursor sync target.
    pub fn mark_beacon_post_bcast_and_sync_target(
        &mut self,
        cell_id: u32,
        has_post_bcast: bool,
        sync_target: Option<u32>,
    ) {
        let Some(idx) = self.find_idx_by_cell(cell_id) else {
            return;
        };
        let Some(anchor) = self.anchors[idx].as_mut() else {
            return;
        };
        anchor.last_beacon_had_post_bcast = has_post_bcast;
        if let Some(target_seq) = sync_target {
            anchor.pending_cursor_target_seq = target_seq;
            anchor.sync_retry_count = 0;
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_anchor(
        &mut self,
        cell_id: u32,
        peer_uid: u32,
        is_ma: bool,
        prot: ActiveUplinkProtection,
        allow_evict_beacon_backed: bool,
        from_discovery_or_join: bool,
        authenticated_advert: bool,
    ) -> Option<usize> {
        let mut i = 0usize;
        while i < MAX_TRACKED_ANCHORS {
            if let Some(a) = &mut self.anchors[i] {
                if a.cell_id == cell_id {
                    a.apply_upsert_update(
                        peer_uid,
                        is_ma,
                        prot,
                        from_discovery_or_join,
                        authenticated_advert,
                    );
                    return Some(i);
                }
            }
            i += 1;
        }
        let mut j = 0usize;
        while j < MAX_TRACKED_ANCHORS {
            if self.anchors[j].is_none() {
                self.anchors[j] = Some(TrackedAnchor::new(cell_id, peer_uid, is_ma));
                return Some(j);
            }
            j += 1;
        }
        let mut views = [TrackedAnchorSlotView {
            occupied: false,
            cell_id: 0,
            peer_uid: 0,
            is_micro_anchor: false,
            has_beacon_or_cursor: false,
            has_pending_cursor_tx: false,
            last_heard_ms: 0,
        }; MAX_TRACKED_ANCHORS];
        let mut k = 0usize;
        while k < MAX_TRACKED_ANCHORS {
            if let Some(a) = &self.anchors[k] {
                views[k] = a.slot_view();
            }
            k += 1;
        }
        if let Some(idx) =
            select_tracked_anchor_eviction_victim(&views, prot, allow_evict_beacon_backed)
        {
            self.anchors[idx] = Some(TrackedAnchor::new(cell_id, peer_uid, is_ma));
            Some(idx)
        } else {
            None
        }
    }

    /// Check whether an existing slot for `cell_id` is compatible with an incoming
    /// `DataBundle` / `CodedRepairBundle` (`src_node != 0`, matching `is_micro_anchor`, and
    /// consistent `peer_uid` on protected/beacon-backed slots). Returns `true` if no slot
    /// exists yet or if the existing slot matches cleanly.
    pub fn is_bundle_role_consistent_for_existing(
        &self,
        cell_id: u32,
        src_node: u32,
        is_micro_pull: bool,
        prot: ActiveUplinkProtection,
    ) -> bool {
        if src_node == 0 {
            return false;
        }
        let Some(idx) = self.find_idx_by_cell(cell_id) else {
            return true;
        };
        let Some(slot) = &self.anchors[idx] else {
            return true;
        };
        Self::slot_matches_bundle_sender(slot, src_node, is_micro_pull, prot)
    }

    fn slot_matches_bundle_sender(
        slot: &TrackedAnchor,
        src_node: u32,
        is_micro_pull: bool,
        prot: ActiveUplinkProtection,
    ) -> bool {
        if src_node == 0 || slot.is_micro_anchor != is_micro_pull {
            return false;
        }
        let view = slot.slot_view();
        let protected = crate::agent::join::is_protected_anchor(view, prot);
        !((protected || view.has_beacon_or_cursor)
            && slot.peer_uid != 0
            && slot.peer_uid != slot.cell_id
            && slot.peer_uid != src_node)
    }

    /// Upsert an anchor slot for an inbound `DataBundle` / `CodedRepairBundle`, enforcing
    /// post-upsert role and sender-UID consistency so spoofed/mismatched-role bundles
    /// cannot corrupt protected or beacon-backed slots.
    pub fn upsert_anchor_for_bundle(
        &mut self,
        cell_id: u32,
        src_node: u32,
        is_micro_pull: bool,
        prot: ActiveUplinkProtection,
    ) -> Option<usize> {
        if src_node == 0 {
            return None;
        }
        let idx = self.upsert_anchor(cell_id, src_node, is_micro_pull, prot, true, false, false)?;
        let slot = self.anchors[idx].as_ref()?;
        if !Self::slot_matches_bundle_sender(slot, src_node, is_micro_pull, prot) {
            return None;
        }
        Some(idx)
    }

    /// Record liveness metadata from a `DataBundle` (SNR, `last_heard_ms`), enforcing
    /// post-upsert role consistency (`is_micro_anchor == is_micro_pull`, `src_node != 0`).
    /// Never clears `pending_cursor_tx` before bundle reassembly & contiguous gap checking.
    #[allow(clippy::too_many_arguments)]
    pub fn record_bundle_liveness(
        &mut self,
        cell_id: u32,
        src_node: u32,
        is_micro_pull: bool,
        snr_db_x4: i16,
        now_ms: u64,
        prot: ActiveUplinkProtection,
    ) -> Option<usize> {
        let idx = self.upsert_anchor_for_bundle(cell_id, src_node, is_micro_pull, prot)?;
        if let Some(a) = &mut self.anchors[idx] {
            a.last_snr_db_x4 = SnrQuarterDb(snr_db_x4);
            a.last_heard_ms = now_ms;
        }
        Some(idx)
    }

    /// Upsert an anchor slot from `SignedDiscoveryAdvert` or `JoinAck`, returning `Some(idx)`
    /// ONLY if post-upsert role (`is_micro_anchor == is_ma`) and `peer_uid` checks pass.
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_advert_or_join_ack(
        &mut self,
        cell_id: u32,
        src_node: u32,
        is_ma: bool,
        allow_evict_beacon_backed: bool,
        authenticated_advert: bool,
        prot: ActiveUplinkProtection,
    ) -> Option<usize> {
        if src_node == 0 {
            return None;
        }
        let idx = self.upsert_anchor(
            cell_id,
            src_node,
            is_ma,
            prot,
            allow_evict_beacon_backed,
            true,
            authenticated_advert,
        )?;
        let slot = self.anchors[idx].as_ref()?;
        let trusted =
            slot.is_micro_anchor == is_ma && (slot.peer_uid == 0 || slot.peer_uid == src_node);
        if !trusted {
            return None;
        }
        Some(idx)
    }

    /// Update liveness, SNR, optional `head_seq`, and optional `next_beacon_at_ms` for an
    /// anchor slot inserted by `upsert_advert_or_join_ack`; returns `(last_known_head_seq, leaf_cursor)`.
    pub fn record_advert_or_join_ack_liveness(
        &mut self,
        idx: usize,
        snr_db_x4: i16,
        now_ms: u64,
        head_seq: Option<u32>,
        next_beacon_at_ms: Option<u64>,
    ) -> Option<(u32, u32)> {
        let anchor = self.anchors.get_mut(idx)?.as_mut()?;
        anchor.last_snr_db_x4 = SnrQuarterDb(snr_db_x4);
        anchor.last_heard_ms = now_ms;
        if let Some(h) = head_seq {
            if h > anchor.last_known_head_seq {
                anchor.last_known_head_seq = h;
            }
        }
        if let Some(next_bcn) = next_beacon_at_ms {
            anchor.next_beacon_at_ms = next_bcn;
        }
        Some((anchor.last_known_head_seq, anchor.leaf_cursor()))
    }

    /// Tell-Don't-Ask lookup of `last_heard_ms` for a tracked `cell_id`.
    pub fn last_heard_ms_by_cell(&self, cell_id: u32) -> Option<u64> {
        self.anchors.iter().find_map(|slot| {
            let anchor = slot.as_ref()?;
            (anchor.cell_id == cell_id).then_some(anchor.last_heard_ms)
        })
    }

    /// Record the target sequence for a pending initial cursor sync on anchor slot `idx`.
    pub fn set_pending_cursor_target_by_cell(&mut self, cell_id: u32, target_seq: u32) {
        let mut i = 0usize;
        while i < MAX_TRACKED_ANCHORS {
            if let Some(anchor) = self.anchors[i].as_mut() {
                if anchor.cell_id == cell_id {
                    anchor.pending_cursor_target_seq = target_seq;
                    return;
                }
            }
            i += 1;
        }
    }

    // -----------------------------------------------------------------
    // Shared SACK + PendingBatch Reconciliation & Batch Ingestion
    // -----------------------------------------------------------------

    fn reconcile_sack_and_batches(anchor: &mut TrackedAnchor) {
        let mut round = 0usize;
        while round < MAX_PENDING_BATCHES_PER_ANCHOR {
            let cur = anchor.sack.cursor();
            let mut best_end: Option<u32> = None;
            let mut b = 0usize;
            while b < MAX_PENDING_BATCHES_PER_ANCHOR {
                if let Some(range) = anchor.pending_batches[b] {
                    if range.end_seq > cur && range.start_seq <= cur {
                        best_end = Some(match best_end {
                            Some(m) if m > range.end_seq => m,
                            Some(_) | None => range.end_seq,
                        });
                    }
                }
                b += 1;
            }
            if let Some(nxt) = best_end {
                anchor.sack.record_range(cur, nxt);
            } else {
                break;
            }
            round += 1;
        }

        let mut sb = 0usize;
        while sb < MAX_PENDING_BATCHES_PER_ANCHOR {
            if let Some(range) = anchor.pending_batches[sb] {
                if range.end_seq <= anchor.sack.cursor() {
                    anchor.pending_batches[sb] = None;
                } else {
                    anchor.sack.record_range(range.start_seq, range.end_seq);
                }
            }
            sb += 1;
        }

        let final_cur = anchor.sack.cursor();
        let mut c = 0usize;
        while c < MAX_PENDING_BATCHES_PER_ANCHOR {
            if let Some(range) = anchor.pending_batches[c] {
                if range.end_seq <= final_cur {
                    anchor.pending_batches[c] = None;
                }
            }
            c += 1;
        }
    }

    fn insert_pending_batch(anchor: &mut TrackedAnchor, start_seq: u32, end_seq: u32) -> bool {
        let cur = anchor.sack.cursor();
        if end_seq <= cur || start_seq >= end_seq {
            return false;
        }
        let mut i = 0usize;
        while i < MAX_PENDING_BATCHES_PER_ANCHOR {
            if let Some(r) = anchor.pending_batches[i] {
                if r.start_seq <= start_seq && r.end_seq >= end_seq {
                    return false;
                }
            }
            i += 1;
        }
        let mut p = 0usize;
        while p < MAX_PENDING_BATCHES_PER_ANCHOR {
            if anchor.pending_batches[p].is_none() {
                anchor.pending_batches[p] = Some(PendingBatchRange { start_seq, end_seq });
                return true;
            }
            p += 1;
        }
        // Replace entry with largest start_seq so earliest contiguous batch is never evicted.
        let mut max_p = 0usize;
        let mut max_start = anchor.pending_batches[0].map_or(0, |r| r.start_seq);
        let mut q = 1usize;
        while q < MAX_PENDING_BATCHES_PER_ANCHOR {
            let qs = anchor.pending_batches[q].map_or(0, |r| r.start_seq);
            if qs > max_start {
                max_start = qs;
                max_p = q;
            }
            q += 1;
        }
        if start_seq < max_start {
            anchor.pending_batches[max_p] = Some(PendingBatchRange { start_seq, end_seq });
            return true;
        }
        false
    }

    /// Ingest a decoded `CursorReply` `DataBundle` batch `(base_seq, batch_end_seq]`:
    /// - Enforces post-upsert role & sender-UID consistency (`is_micro_anchor == is_micro_pull`).
    /// - Applies watermarked cross-anchor handoff snap ONLY when `handoff_watermark_active && is_handoff_safe`.
    /// - Emits `HistoryGapNotice` ONLY on explicit `is_sparse_fallback` (`base_seq > cur`).
    /// - Advances `TrackedAnchor::sack` (`SackWindow`) strictly contiguously across `pending_batches`.
    /// - Clears `pending_cursor_tx` ONLY when `(at_head && new_cur >= batch_end_seq) || (target_seq > 0 && new_cur >= target_seq)`,
    ///   so an `at_head` bundle arriving behind an unhealed RF gap NEVER silences gap recovery.
    #[allow(clippy::too_many_arguments)]
    pub fn ingest_bundle_batch(
        &mut self,
        cell_id: u32,
        src_node: u32,
        is_micro_pull: bool,
        base_seq: u32,
        batch_end_seq: u32,
        at_head: bool,
        is_handoff_safe: bool,
        is_sparse_fallback: bool,
        is_target_or_broadcast: bool,
        is_primary_or_upstream: bool,
        prot: ActiveUplinkProtection,
    ) -> BundleBatchIngestOutcome {
        let Some(a_idx) = self.upsert_anchor_for_bundle(cell_id, src_node, is_micro_pull, prot)
        else {
            return BundleBatchIngestOutcome::REJECTED;
        };
        let Some(anchor) = &mut self.anchors[a_idx] else {
            return BundleBatchIngestOutcome::REJECTED;
        };
        anchor.ingest_batch(
            base_seq,
            batch_end_seq,
            at_head,
            is_handoff_safe,
            is_sparse_fallback,
            is_target_or_broadcast,
            is_primary_or_upstream,
        )
    }

    /// Handle a coalesced `StateSync` `at_head` `DataBundle` (emitted when `head <= base_seq`),
    /// enforcing post-upsert role/UID consistency and clearing `pending_cursor_tx` iff caught up
    /// with zero buffered gaps.
    pub fn on_state_sync_at_head(
        &mut self,
        cell_id: u32,
        src_node: u32,
        is_micro_pull: bool,
        is_primary_or_upstream: bool,
        prot: ActiveUplinkProtection,
    ) -> StateSyncAtHeadOutcome {
        let Some(a_idx) = self.upsert_anchor_for_bundle(cell_id, src_node, is_micro_pull, prot)
        else {
            return StateSyncAtHeadOutcome::REJECTED;
        };
        let Some(anchor) = &mut self.anchors[a_idx] else {
            return StateSyncAtHeadOutcome::REJECTED;
        };
        anchor.on_state_sync_at_head(is_primary_or_upstream)
    }

    /// Apply decoded GF(256) `CodedRepairBundle` sequence deltas to the matching anchor's
    /// `SackWindow` and `pending_batches`, enforcing post-upsert role consistency.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_coded_repair_seqs(
        &mut self,
        cell_id: u32,
        src_node: u32,
        is_micro_pull: bool,
        base_seq: u32,
        seq_deltas: &[u8],
        k: usize,
        prot: ActiveUplinkProtection,
    ) -> CodedRepairIngestOutcome {
        let Some(a_idx) = self.upsert_anchor_for_bundle(cell_id, src_node, is_micro_pull, prot)
        else {
            return CodedRepairIngestOutcome::REJECTED;
        };
        let Some(anchor) = &mut self.anchors[a_idx] else {
            return CodedRepairIngestOutcome::REJECTED;
        };
        anchor.apply_coded_repair(base_seq, seq_deltas, k)
    }

    /// Record single-step uplink `LinkAck` head advancement (`head_seq == cursor + 1`),
    /// shifting `SackWindow` and pruning `pending_batches` via `reconcile_sack_and_batches`.
    pub fn record_link_ack_progress(&mut self, a_idx: usize, head_seq: u32) {
        if let Some(anchor) = self.slot_mut(a_idx) {
            anchor.record_link_ack(head_seq);
        }
    }

    // -----------------------------------------------------------------
    // Cursor Sync Request / Timeout / EWMA / Failover
    // -----------------------------------------------------------------

    pub fn arm_handoff_watermark(&mut self, anchor_idx: usize) {
        if let Some(anchor) = self.slot_mut(anchor_idx) {
            anchor.handoff_watermark_active = true;
        }
    }

    pub fn on_cursor_sync_tx_committed(
        &mut self,
        cell_id: u32,
        tx_id: TxId,
        known_seq: u32,
        target_seq: u32,
    ) -> (u64, bool, u64) {
        let Some(idx) = self.find_idx_by_cell(cell_id) else {
            return (0, false, 0);
        };
        let Some(anchor) = self.slot_mut(idx) else {
            return (0, false, 0);
        };
        anchor.pending_cursor_tx = Some(tx_id);
        anchor.got_batch_for_pending_tx = false;
        anchor.pending_cursor_start_seq = known_seq;
        anchor.pending_cursor_target_seq = target_seq;
        (
            anchor.last_beacon_at_ms,
            anchor.last_beacon_had_post_bcast,
            anchor.next_beacon_at_ms,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn on_cursor_sync_timeout(
        &mut self,
        cell_id: u32,
        request_tx: TxId,
        attempt: u8,
        retry_limit: u8,
        is_always_on: bool,
        now_ms: u64,
        cooldown_ms: u64,
    ) -> Option<CursorTimeoutOutcome> {
        let idx = self.find_idx_by_cell(cell_id)?;
        let has_hilltop_fallback = self
            .select_healthy_hilltop_fallback(cell_id, now_ms)
            .is_some();
        let anchor = self.anchors[idx].as_mut()?;
        anchor.on_cursor_timeout(
            request_tx,
            attempt,
            retry_limit,
            is_always_on,
            has_hilltop_fallback,
            now_ms,
            cooldown_ms,
        )
    }

    pub const fn anchor_score_x4(SnrQuarterDb(snr_db_x4): SnrQuarterDb, ewma_permille: u16) -> i32 {
        let ewma_diff = (ewma_permille as i32) - 500;
        (snr_db_x4 as i32) + ((48 * ewma_diff) / 1_000)
    }

    fn penalize_slot_ewma(
        anchor: &mut TrackedAnchor,
        now_ms: u64,
        cooldown_ms: u64,
        halve: bool,
    ) -> bool {
        let cur = anchor.uplink_ewma_permille as u32;
        let next = if halve {
            (cur / 2).max(50)
        } else {
            ((cur * 7) / 10).max(50)
        } as u16;
        anchor.uplink_ewma_permille = next;
        if next < 350 {
            anchor.alligator_cooldown_until_ms = now_ms.saturating_add(cooldown_ms);
            true
        } else {
            false
        }
    }

    fn reward_slot_ewma(anchor: &mut TrackedAnchor) {
        let cur = anchor.uplink_ewma_permille as u32;
        let next = ((cur * 7 + 3_000) / 10).min(1_000) as u16;
        anchor.uplink_ewma_permille = next;
        if next >= 350 {
            anchor.alligator_cooldown_until_ms = 0;
        }
    }

    /// Penalize `cell_id`'s uplink EWMA and return `true` if it crossed below `350`
    /// into alligator cooldown (requiring caller failover).
    pub fn penalize_uplink_ewma(
        &mut self,
        cell_id: u32,
        now_ms: u64,
        cooldown_ms: u64,
        halve: bool,
    ) -> bool {
        if let Some(idx) = self.find_idx_by_cell(cell_id) {
            if let Some(anchor) = &mut self.anchors[idx] {
                return Self::penalize_slot_ewma(anchor, now_ms, cooldown_ms, halve);
            }
        }
        false
    }

    pub fn reward_uplink_ewma(&mut self, cell_id: u32) {
        if let Some(idx) = self.find_idx_by_cell(cell_id) {
            if let Some(anchor) = &mut self.anchors[idx] {
                Self::reward_slot_ewma(anchor);
            }
        }
    }

    pub fn select_healthy_hilltop_fallback(
        &self,
        failed_cell_id: u32,
        now_ms: u64,
    ) -> Option<(u32, u32)> {
        let mut best_cand: Option<(u32, u32, i32)> = None;
        let mut i = 0usize;
        while i < MAX_TRACKED_ANCHORS {
            if let Some(a) = &self.anchors[i] {
                if !a.is_micro_anchor
                    && a.cell_id != failed_cell_id
                    && a.alligator_cooldown_until_ms <= now_ms
                    && a.uplink_ewma_permille >= 350
                {
                    let sc = Self::anchor_score_x4(a.last_snr_db_x4, a.uplink_ewma_permille);
                    if best_cand.is_none_or(|(_, _, bsc)| sc > bsc) {
                        best_cand = Some((a.cell_id, a.peer_uid, sc));
                    }
                }
            }
            i += 1;
        }
        best_cand.map(|(cid, uid, _)| (cid, uid))
    }

    pub fn best_healthy_anchor_uid(
        &self,
        best_anchor_cid: Option<u32>,
        best_micro_cid: Option<u32>,
        now_ms: u64,
    ) -> u32 {
        if let Some(cid) = best_anchor_cid {
            if let Some(idx) = self.find_idx_by_cell(cid) {
                if let Some(a) = &self.anchors[idx] {
                    if a.alligator_cooldown_until_ms <= now_ms && a.uplink_ewma_permille >= 350 {
                        return a.peer_uid;
                    }
                }
            }
        }
        let mut best_hilltop: Option<(u32, i32)> = None;
        let mut i = 0usize;
        while i < MAX_TRACKED_ANCHORS {
            if let Some(a) = &self.anchors[i] {
                if !a.is_micro_anchor
                    && a.alligator_cooldown_until_ms <= now_ms
                    && a.uplink_ewma_permille >= 350
                {
                    let sc = Self::anchor_score_x4(a.last_snr_db_x4, a.uplink_ewma_permille);
                    if best_hilltop.is_none_or(|(_, bsc)| sc > bsc) {
                        best_hilltop = Some((a.peer_uid, sc));
                    }
                }
            }
            i += 1;
        }
        if let Some((uid, _)) = best_hilltop {
            return uid;
        }
        if let Some(mcid) = best_micro_cid {
            if let Some(idx) = self.find_idx_by_cell(mcid) {
                if let Some(a) = &self.anchors[idx] {
                    return a.peer_uid;
                }
            }
        }
        u32::MAX
    }

    pub fn best_ferry_hilltop_uid(&self, now_ms: u64, min_snr_x4: i16) -> Option<u32> {
        let mut best: Option<(u32, i16)> = None;
        let mut i = 0usize;
        while i < MAX_TRACKED_ANCHORS {
            if let Some(a) = &self.anchors[i] {
                if !a.is_micro_anchor
                    && now_ms.saturating_sub(a.last_heard_ms) <= 60_000
                    && a.last_snr_db_x4.0 >= min_snr_x4
                    && best.is_none_or(|(_, bs)| a.last_snr_db_x4.0 > bs)
                {
                    best = Some((a.peer_uid, a.last_snr_db_x4.0));
                }
            }
            i += 1;
        }
        best.map(|(uid, _)| uid)
    }

    // -----------------------------------------------------------------
    // Read-Only Queries
    // -----------------------------------------------------------------

    pub fn leaf_cursor(&self, peer_cell_id: u32) -> u32 {
        self.find_idx_by_cell(peer_cell_id)
            .and_then(|i| self.slot(i))
            .map_or(0, |a| a.sack.cursor())
    }

    pub fn max_leaf_cursor(&self) -> u32 {
        let mut best = 0u32;
        let mut i = 0usize;
        while i < MAX_TRACKED_ANCHORS {
            if let Some(a) = &self.anchors[i] {
                let c = a.sack.cursor();
                if c > best {
                    best = c;
                }
            }
            i += 1;
        }
        best
    }

    pub fn pending_gap_count(&self) -> usize {
        let mut count = 0usize;
        let mut i = 0usize;
        while i < MAX_TRACKED_ANCHORS {
            if let Some(a) = &self.anchors[i] {
                let cur = a.sack.cursor();
                let mut b = 0usize;
                while b < MAX_PENDING_BATCHES_PER_ANCHOR {
                    if let Some(range) = a.pending_batches[b] {
                        if range.end_seq > cur && range.start_seq > cur {
                            count += 1;
                        }
                    }
                    b += 1;
                }
            }
            i += 1;
        }
        count
    }

    pub fn alligator_cooldown_until_ms(&self, peer_cell_id: u32) -> u64 {
        self.find_idx_by_cell(peer_cell_id)
            .and_then(|i| self.slot(i))
            .map_or(0, |a| a.alligator_cooldown_until_ms)
    }

    pub fn max_alligator_cooldown_until_ms(&self) -> u64 {
        let mut max_cd = 0u64;
        let mut i = 0usize;
        while i < MAX_TRACKED_ANCHORS {
            if let Some(a) = &self.anchors[i] {
                if a.alligator_cooldown_until_ms > max_cd {
                    max_cd = a.alligator_cooldown_until_ms;
                }
            }
            i += 1;
        }
        max_cd
    }

    pub fn uplink_ewma_permille(&self, peer_cell_id: u32) -> u16 {
        self.find_idx_by_cell(peer_cell_id)
            .and_then(|i| self.slot(i))
            .map_or(750, |a| a.uplink_ewma_permille)
    }

    /// Tell-Don't-Ask lookup of `(cell_id, is_concentrator)` for a tracked anchor `uid`.
    pub fn link_ack_target_by_uid(&self, uid: u32) -> Option<(u32, bool)> {
        self.anchors.iter().find_map(|slot| {
            let anchor = slot.as_ref()?;
            (anchor.peer_uid == uid).then_some((anchor.cell_id, anchor.is_concentrator))
        })
    }

    /// Record `LINK_ACK` `head_seq` progress for the anchor matching `uid` without leaking slot indices.
    pub fn record_link_ack_progress_by_uid(&mut self, uid: u32, head_seq: u32) {
        if let Some(idx) = self.find_idx_by_uid(uid) {
            self.record_link_ack_progress(idx, head_seq);
        }
    }

    /// Tell-Don't-Ask proactive sync arming for a sleepy leaf after a missed beacon.
    /// Returns `Some(target_seq)` and clears `sync_retry_count` iff `cell_id` is tracked and
    /// not inside alligator cooldown.
    pub fn proactive_sync_target(&mut self, cell_id: u32, now_ms: u64) -> Option<u32> {
        let idx = self.find_idx_by_cell(cell_id)?;
        let anchor = self.anchors[idx].as_mut()?;
        if anchor.alligator_cooldown_until_ms > now_ms {
            return None;
        }
        let target = anchor
            .last_known_head_seq
            .max(anchor.leaf_cursor().saturating_add(1));
        anchor.pending_cursor_target_seq = target;
        anchor.sync_retry_count = 0;
        Some(target)
    }

    /// Update `last_known_head_seq` on a MicroAnchor's upstream cell when matching `sender_uid`
    /// and return `true` iff `head_seq > leaf_cursor()`.
    pub fn micro_upstream_needs_sync(
        &mut self,
        up_cid: u32,
        sender_uid: u32,
        head_seq: u32,
    ) -> bool {
        let Some(idx) = self.find_idx_by_cell(up_cid) else {
            return false;
        };
        let Some(anchor) = self.anchors[idx].as_mut() else {
            return false;
        };
        if anchor.peer_uid != sender_uid && anchor.cell_id != sender_uid {
            return false;
        }
        if head_seq > anchor.last_known_head_seq {
            anchor.last_known_head_seq = head_seq;
        }
        head_seq > anchor.leaf_cursor()
    }

    pub fn max_sync_retry_count(&self) -> u8 {
        let mut max_att = 0u8;
        let mut i = 0usize;
        while i < MAX_TRACKED_ANCHORS {
            if let Some(a) = &self.anchors[i] {
                if a.sync_retry_count > max_att {
                    max_att = a.sync_retry_count;
                }
            }
            i += 1;
        }
        max_att
    }

    pub fn has_any_pending_cursor_tx(&self) -> bool {
        let mut i = 0usize;
        while i < MAX_TRACKED_ANCHORS {
            if let Some(a) = &self.anchors[i] {
                if a.pending_cursor_tx.is_some() {
                    return true;
                }
            }
            i += 1;
        }
        false
    }

    pub fn has_tracked_hilltop_schedule(&self) -> bool {
        let mut i = 0usize;
        while i < MAX_TRACKED_ANCHORS {
            if let Some(a) = &self.anchors[i] {
                if !a.is_micro_anchor && a.next_beacon_at_ms > 0 {
                    return true;
                }
            }
            i += 1;
        }
        false
    }

    pub fn next_slotted_beacon_target(
        &self,
        best_anchor_cid: Option<u32>,
        min_t: u64,
        spaced_floor: u64,
        interval_ms: u64,
    ) -> (Option<u64>, Option<u64>) {
        let mut best_anchor_next: Option<u64> = None;
        let mut earliest_spaced: Option<u64> = None;
        let mut i = 0usize;
        while i < MAX_TRACKED_ANCHORS {
            if let Some(a) = &self.anchors[i] {
                if !a.is_micro_anchor && a.next_beacon_at_ms > 0 {
                    let raw_t = a.next_beacon_at_ms;
                    let t = if raw_t <= min_t {
                        let steps = ((min_t - raw_t) / interval_ms).saturating_add(1);
                        raw_t.saturating_add(steps.saturating_mul(interval_ms))
                    } else {
                        raw_t
                    };
                    if best_anchor_cid == Some(a.cell_id) && best_anchor_next.is_none_or(|b| t < b)
                    {
                        best_anchor_next = Some(t);
                    }
                    let t_spaced = if t < spaced_floor {
                        let steps = ((spaced_floor - t) / interval_ms).saturating_add(1);
                        t.saturating_add(steps.saturating_mul(interval_ms))
                    } else {
                        t
                    };
                    if earliest_spaced.is_none_or(|e| t_spaced < e) {
                        earliest_spaced = Some(t_spaced);
                    }
                }
            }
            i += 1;
        }
        (best_anchor_next, earliest_spaced)
    }
}

impl Default for CursorHandoffOwner {
    fn default() -> Self {
        Self::new()
    }
}
