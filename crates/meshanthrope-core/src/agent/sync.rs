use super::*;

/// Zig-zag encode a signed 32-bit delta into an unsigned `u32` for compact varint encoding.
#[inline]
pub(crate) const fn zigzag_encode_i32(v: i32) -> u32 {
    ((v << 1) ^ (v >> 31)) as u32
}

/// Zig-zag decode an unsigned `u32` back to a signed 32-bit delta.
#[inline]
pub(crate) const fn zigzag_decode_u32(z: u32) -> i32 {
    ((z >> 1) as i32) ^ -((z & 1) as i32)
}

/// Encode `val` as LEB128 varint into `buf[pos..]`; returns new position or `None` if full.
#[inline]
pub(crate) fn encode_varint_u32(mut val: u32, buf: &mut [u8], mut pos: usize) -> Option<usize> {
    loop {
        if pos >= buf.len() {
            return None;
        }
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        buf[pos] = byte;
        pos += 1;
        if val == 0 {
            return Some(pos);
        }
    }
}

/// Decode LEB128 varint from `buf[pos..]`; returns `(val, new_pos)` or `None` if truncated/overflow.
#[inline]
pub(crate) fn decode_varint_u32(buf: &[u8], mut pos: usize) -> Option<(u32, usize)> {
    let mut val = 0u32;
    let mut shift = 0u32;
    while pos < buf.len() && shift < 35 {
        let b = buf[pos];
        pos += 1;
        val |= ((b & 0x7F) as u32) << shift;
        if (b & 0x80) == 0 {
            return Some((val, pos));
        }
        shift += 7;
    }
    None
}

/// Maximum `DataBundle` payload bytes that fit in a single unchunked `Baseline` LoRa frame
/// (`237 B MTU - 19 B max Baseline header - 9 B DataBundleHeader = 209 B`), saving `4 B`
/// `ChunkHeader` and eliminating 2-frame reassembly loss.
pub const SINGLE_FRAME_BUNDLE_PAYLOAD_MAX: usize = TransportAdapter::NativeLora
    .max_payload(HeaderProfile::Baseline)
    - crate::codec::DATA_BUNDLE_HDR_LEN;

/// Compute the authoritative `batch_end_seq` for a `CursorReply` chunk after `pack_burst_items`.
///
/// If `pack_burst_items` truncated early due to its `384 B` buffer ceiling (`0 < packed < collected`),
/// returns `seqs[packed - 1]` so the cursor NEVER advances past unpacked items.
pub const fn compute_packed_batch_end_seq(
    seqs: &[u32],
    collected: usize,
    packed: usize,
    fallback_end_seq: u32,
) -> u32 {
    if packed > 0 && packed < collected && packed <= seqs.len() {
        seqs[packed - 1]
    } else {
        fallback_end_seq
    }
}

/// Bounded `#![no_std]` coalescing window for `SyncCursorReq` cursors arriving at an anchor.
///
/// Instead of blindly broadcasting from `min_seq` (which lets a single lagging straggler
/// starve dozens of live leaves), `select_max_info_gain_base` chooses the starting cursor
/// Maximum distinct leaf requests tracked in one `CoalesceWindow`.
pub const COALESCE_WINDOW_CAP: usize = 6;

/// Planned SACK-driven GF(256) IDNC Coded Repair codeword: `k` (`2..=RLNC_MAX_K`) anchor
/// sequences whose linear combination instantly heals `beneficiaries.count_ones() >= 2`
/// distinct leaves in the coalescing window (each beneficiary has `k - 1` of the `k` sequences
/// and is missing exactly `1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodedRepairPlan {
    pub base_seq: u32,
    pub k: u8,
    pub seqs: [u32; crate::rlnc::RLNC_MAX_K],
    pub seq_deltas: [u8; crate::rlnc::RLNC_MAX_K],
    /// Bitmask of leaves in `CoalesceWindow` that instantly decode 1 missing sequence.
    pub beneficiaries: u8,
}

/// Bounded coalescing window of `SyncCursorReq` cursors + SACK bitmaps + subscribed scopes.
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
    scopes: [crate::iblt::ScopeMask64; COALESCE_WINDOW_CAP],
    len: u8,
    scope_mask: crate::iblt::ScopeMask64,
    min_handoff_base: Option<u32>,
}

impl CoalesceWindow {
    pub const EMPTY: Self = Self {
        seqs: [0; COALESCE_WINDOW_CAP],
        sacks: [0; COALESCE_WINDOW_CAP],
        scopes: [crate::iblt::ScopeMask64::ALL; COALESCE_WINDOW_CAP],
        len: 0,
        scope_mask: crate::iblt::ScopeMask64::EMPTY,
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
        self.scope_mask = crate::iblt::ScopeMask64::EMPTY;
        self.min_handoff_base = None;
    }

    /// Record that a watermarked cross-anchor handoff request resolved to `eff_base_seq`.
    pub fn record_handoff_base(&mut self, eff_base_seq: u32) {
        self.min_handoff_base = Some(match self.min_handoff_base {
            Some(cur) if cur < eff_base_seq => cur,
            _ => eff_base_seq,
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

    pub const fn scope_mask(&self) -> crate::iblt::ScopeMask64 {
        if self.scope_mask.is_empty() {
            crate::iblt::ScopeMask64::ALL
        } else {
            self.scope_mask
        }
    }

    /// Record a requested cursor into the bounded window (unfiltered scope, empty SACK).
    pub fn record(&mut self, seq: u32) {
        self.record_with_scope_and_sack(seq, crate::iblt::ScopeMask64::ALL, 0);
    }

    /// Record a requested cursor together with the leaf's subscribed `ScopeMask64` (empty SACK).
    pub fn record_with_scope(&mut self, seq: u32, scope_mask: crate::iblt::ScopeMask64) {
        self.record_with_scope_and_sack(seq, scope_mask, 0);
    }

    /// Record a requested cursor together with `ScopeMask64` and 64-bit SACK bitmap.
    /// If full, replaces the oldest (smallest) entry when the incoming cursor is newer so
    /// live requests are never crowded out by old stragglers.
    pub fn record_with_scope_and_sack(
        &mut self,
        seq: u32,
        scope_mask: crate::iblt::ScopeMask64,
        sack_bitmap: u64,
    ) {
        self.scope_mask = self.scope_mask.union(scope_mask);
        let eff_scope = if scope_mask.is_empty() {
            crate::iblt::ScopeMask64::ALL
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

        // O(n^2) bitwise pair search (n <= 6): leaf `a` has bit `ba` that `b` needs, and
        // leaf `b` has bit `bb` that `a` needs -> instant 2-item IDNC codeword, then greedily
        // check remaining leaves for a 3rd/4th complementary item.
        let mut a = 0usize;
        while a < n {
            let mut b = a + 1;
            while b < n {
                let mut a_only = has_masks[a] & !has_masks[b];
                let mut b_only = has_masks[b] & !has_masks[a];
                if a_only != 0 && b_only != 0 {
                    // Pick first eligible sequence in `a_only` (needed by `b`) and `b_only` (needed by `a`).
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
                        let bit0 = 1u64 << (s0 - min_in_win - 1);
                        let bit1 = 1u64 << (s1 - min_in_win - 1);
                        let mut ben = (1u8 << a) | (1u8 << b);
                        // Also mark any other leaf in the window that has exactly 1 of {s0, s1}.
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
                            seq_deltas: [0, (s1 - base_seq - 1) as u8, 0, 0],
                            beneficiaries: ben,
                        });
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
        let k = (plan.k as usize).min(crate::rlnc::RLNC_MAX_K);
        let mut any_remaining = false;
        let mut i = 0usize;
        while i < n {
            if (plan.beneficiaries & (1u8 << i)) != 0 {
                let mut sw = crate::rlnc::SackWindow::new(self.seqs[i]);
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
            _ => head_seq,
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
    ///
    /// - If at least one request is in-window (`>= oldest_seq`), chooses among in-window
    ///   candidates (never letting an evicted straggler drag `base` below `oldest_seq`).
    /// - If all requests are evicted (`< oldest_seq`), returns the newest evicted cursor so
    ///   `collect_cursor_reply_eids` emits a single clean `HistoryGap` snap to `oldest_seq`.
    /// - Tie-breaks toward higher (fresher) `base_seq`.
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
///
/// If `base < oldest_base`, snaps forward to `oldest_base` and sets `is_sparse_fallback = true`
/// for this chunk only; subsequent chunks with `base >= oldest_base` return `(base, false)`
/// so a burst can never loop on `oldest_base`.
pub const fn resolve_cursor_reply_base(base: u32, oldest_base: u32) -> (u32, bool) {
    if base < oldest_base {
        (oldest_base, true)
    } else {
        (base, false)
    }
}

/// Authoritative coalescing policy for `SyncCursorReq` cursors within an anchor's
/// `pending_coalesce` window.
///
/// Guards against a history-evicted straggler (`seq < oldest_seq`) dragging `min_seq`
/// below the retained MMR ring window and forcing repeated sparse-fallback replays,
/// while preserving normal `min` coalescing for all in-window catching-up leaves.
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

pub(super) struct DecodedRepairItem<'a> {
    pub(super) meta: CompactItemMeta,
    pub(super) record: Option<(RecordIndex, &'a [u8])>,
}

struct CollectedCursorReply {
    eids: [u32; 24],
    seqs: [u32; 24],
    collected: usize,
    effective_base: u32,
    batch_end_seq: u32,
    is_sparse_fallback: bool,
}

impl<const W: usize, H: CryptoHash + CryptoVerifier + AeadCipher, const R: usize>
    AnchorBeaconedAgent<W, H, R>
{
    pub(super) fn record_item_in_mmr(
        &mut self,
        event_id: u32,
        origin_uid: u32,
        ts_delta_ms: u32,
        priority: Priority,
        is_pli: bool,
    ) -> u32 {
        self.record_item_in_mmr_with_record(
            event_id,
            origin_uid,
            ts_delta_ms,
            priority,
            is_pli,
            None,
        )
    }

    pub(super) fn record_item_in_mmr_with_record(
        &mut self,
        event_id: u32,
        origin_uid: u32,
        ts_delta_ms: u32,
        priority: Priority,
        is_pli: bool,
        record_id: Option<[u8; 16]>,
    ) -> u32 {
        let mut priority = priority;
        if self.cfg.enable_sync_circuit
            && self.cfg.role == NodeRoleKind::HilltopAnchor
            && priority == Priority::P2Backfill
            && self.cell_interest_bloom.may_contain(origin_uid as u64)
        {
            priority = Priority::P1Standard;
        }
        // Isolate replaceable latest-wins PLI (`POSITION_APP` / `NODEINFO_APP`) into
        // `LatestStateTable<W>` so high-frequency state churn NEVER evicts or bloats
        // immutable messages in `MmrLog<W>` / `NegentropyStore<W>`.
        if is_pli {
            let pf = priority_to_u8(priority) | ITEM_FLAG_IS_PLI;
            let clamped_ts = ts_delta_ms.min(MAX_EPOCH_TS_DELTA_MS.saturating_sub(1));
            let mark_dirty = self.cfg.role == NodeRoleKind::HilltopAnchor;
            let kind_tag = record_id
                .and_then(|rid| self.record_store.get(&rid).map(|(idx, _)| idx.kind))
                .unwrap_or(0);
            let _ = self
                .state_plane
                .upsert(origin_uid, kind_tag, event_id, clamped_ts, pf, mark_dirty);
            return self.mmr.head_seq;
        }

        // Check if already present in MMR/Negentropy
        let mut id16 = [0u8; 16];
        id16[0..4].copy_from_slice(&event_id.to_le_bytes());
        id16[4..8].copy_from_slice(&origin_uid.to_le_bytes());
        if self.neg.contains_id(&id16) {
            return self.mmr.head_seq;
        }

        let item = SyncItem {
            ts_delta_ms: ts_delta_ms.min(MAX_EPOCH_TS_DELTA_MS.saturating_sub(1)),
            id: id16,
        };
        let slot = if W > 0 {
            (self.mmr.total_appends() as usize) % W
        } else {
            0
        };
        let seq = self.mmr.append(item, &self.crypto);
        self.neg.insert(item);
        if W > 0 {
            let pf = priority_to_u8(priority);
            self.item_meta[slot] = CompactItemMeta {
                event_id,
                origin_uid,
                ts_delta_ms: item.ts_delta_ms,
                priority_flags: pf,
                occupied: true,
                record_id,
            };
        }
        seq
    }

    pub(super) fn lookup_item_meta(&self, event_id: u32) -> CompactItemMeta {
        let mut i = 0;
        while i < W {
            if self.item_meta[i].occupied && self.item_meta[i].event_id == event_id {
                return self.item_meta[i];
            }
            i += 1;
        }
        if let Some(slot) = self.state_plane.lookup_by_event_id(event_id) {
            return CompactItemMeta {
                event_id: slot.event_id,
                origin_uid: slot.origin_uid,
                ts_delta_ms: slot.ts_delta_ms,
                priority_flags: slot.priority_flags,
                occupied: true,
                record_id: None,
            };
        }
        CompactItemMeta {
            event_id,
            origin_uid: self.cfg.node_uid,
            ts_delta_ms: (self.now_ms as u32).min(MAX_EPOCH_TS_DELTA_MS.saturating_sub(1)),
            priority_flags: priority_to_u8(Priority::P1Standard),
            occupied: true,
            record_id: None,
        }
    }

    pub(super) fn item_scope_id(&self, event_id: u32) -> u32 {
        let meta = self.lookup_item_meta(event_id);
        meta.record_id
            .and_then(|rid| self.record_store.get(&rid).map(|(idx, _)| idx.scope_id))
            .unwrap_or(0)
    }

    pub(super) fn effective_cell_scope_mask(&self) -> crate::iblt::ScopeMask64 {
        if !self.cfg.enable_scoped_sync || self.cell_scope_mask.is_empty() {
            crate::iblt::ScopeMask64::ALL
        } else {
            self.cell_scope_mask
        }
    }

    pub(super) fn send_sync_cursor_req(
        &mut self,
        now_ms: u64,
        anchor_idx: usize,
        target_seq: u32,
        attempt: u8,
        is_micro_anchor_pull: bool,
        out: &mut dyn OutputSink,
    ) {
        let peer_uid = self.tracked_anchors[anchor_idx].peer_uid;
        let peer_cell_id = self.tracked_anchors[anchor_idx].cell_id;
        let known_seq = self.tracked_anchors[anchor_idx].leaf_cursor;
        let sack_bitmap = self.tracked_anchors[anchor_idx].sack_bits;
        let mmr_tip_trunc = (self.tracked_anchors[anchor_idx].last_beacon_fp & 0xFFFF) as u16;
        let snr_x4 = self.tracked_anchors[anchor_idx].last_snr_db_x4;
        let seq_diff = target_seq.saturating_sub(known_seq);
        let unknown_diff = self.tracked_anchors[anchor_idx].last_known_head_seq <= known_seq;
        let candidate_phy = if is_micro_anchor_pull {
            self.select_link_phy(snr_x4)
        } else {
            self.cfg.base_phy
        };
        let requested_phy = if !is_micro_anchor_pull || candidate_phy == self.cfg.base_phy {
            self.cfg.base_phy
        } else if snr_x4 < SnrQuarterDb(-22) {
            // Weak shadowed indoor link: allow robustness downshift even for small diffs
            candidate_phy
        } else if !unknown_diff && seq_diff < 2 {
            // Single-item pulls do not amortize a PHY-lease turnaround unless weak-link downshifting.
            self.cfg.base_phy
        } else {
            let est_bytes = if unknown_diff {
                MAX_INNER_MTU
            } else {
                (seq_diff.max(1) as usize)
                    .saturating_mul(48)
                    .min(MAX_INNER_MTU)
            };
            let base_toa = phy_toa_ms_ceil(self.cfg.base_phy, est_bytes);
            let cand_toa = phy_toa_ms_ceil(candidate_phy, est_bytes);
            if cand_toa.saturating_mul(2) <= base_toa
                || ((unknown_diff || seq_diff >= 3) && cand_toa < base_toa)
            {
                candidate_phy
            } else {
                self.cfg.base_phy
            }
        };

        let mut flags_suite = (phy_to_code(requested_phy) & 0x07) | 0x20;
        if is_micro_anchor_pull {
            flags_suite |= FLAG_SYNC_MICRO_ANCHOR_PULL;
        }
        if self.cfg.role == NodeRoleKind::MicroAnchor {
            flags_suite |= FLAG_SYNC_SENDER_MICRO_ANCHOR;
        }

        let req = SyncCursorReq {
            cell_id: peer_cell_id,
            last_seq: known_seq,
            mmr_tip_trunc,
        };
        let handoff_since_ts_ms = if known_seq == 0 && !self.is_infra_role() {
            let overlap_ms = ((self.cfg.beacon_interval_s.clamp(30, 600) as u32)
                .saturating_mul(2_000))
            .max(90_000);
            self.leaf_sync.handoff_since_ts_ms(overlap_ms)
        } else {
            0
        };
        if handoff_since_ts_ms > 0 {
            self.tracked_anchors[anchor_idx].handoff_watermark_active = true;
        }
        let mut req_buf = [0u8; MAX_INNER_MTU];
        let req_len = if handoff_since_ts_ms > 0 {
            let scope = if self.cfg.enable_scoped_sync {
                self.cfg.local_scope_mask
            } else {
                crate::iblt::ScopeMask64::ALL
            };
            let Ok(l) = req.encode_full_with_watermark(
                scope,
                sack_bitmap,
                handoff_since_ts_ms,
                self.cfg.node_uid,
                peer_uid,
                self.active_epoch,
                flags_suite,
                &mut req_buf,
            ) else {
                return;
            };
            l
        } else if self.cfg.enable_sack_rlnc && sack_bitmap != 0 {
            let scope = if self.cfg.enable_scoped_sync {
                self.cfg.local_scope_mask
            } else {
                crate::iblt::ScopeMask64::ALL
            };
            let Ok(l) = req.encode_full_with_scope_and_sack(
                scope,
                sack_bitmap,
                self.cfg.node_uid,
                peer_uid,
                self.active_epoch,
                flags_suite,
                &mut req_buf,
            ) else {
                return;
            };
            l
        } else if self.cfg.enable_scoped_sync {
            let Ok(l) = req.encode_full_with_scope_mask(
                self.cfg.local_scope_mask,
                self.cfg.node_uid,
                peer_uid,
                self.active_epoch,
                flags_suite,
                &mut req_buf,
            ) else {
                return;
            };
            l
        } else {
            let Ok(l) = req.encode_full(
                self.cfg.node_uid,
                peer_uid,
                self.active_epoch,
                flags_suite,
                &mut req_buf,
            ) else {
                return;
            };
            l
        };

        // For `enable_cell_tdma` non-MicroAnchor pulls, `tx.rs` (`TxPurpose::CursorSync`) is the
        // single owner of post-TX RX listen / sleep-until-slot wake / `CursorSyncTimeout` so leaves
        // never stay awake unnecessarily while queued or waiting for a scheduled broadcast slot.
        let rx_ready =
            if self.is_always_on() || (!is_micro_anchor_pull && self.cfg.enable_cell_tdma) {
                true
            } else {
                let rx_win_ms: u64 = if is_micro_anchor_pull { 550 } else { 1_500 };
                self.open_rx_listen(
                    now_ms,
                    self.cfg.working_freq_hz,
                    self.cfg.base_phy,
                    now_ms.saturating_add(rx_win_ms),
                    false,
                    out,
                )
            };

        let split_ma_ch = self.cfg.channel_plan.is_eu_ma_split_ch()
            && is_micro_anchor_pull
            && self.cfg.role != NodeRoleKind::MicroAnchor;
        let reply_freq_hz = micro_anchor_reply_freq_hz(
            self.cfg.region,
            self.cfg.working_freq_hz,
            requested_phy,
            peer_uid,
            split_ma_ch,
        );
        let phy_token =
            if requested_phy == self.cfg.base_phy && reply_freq_hz == self.cfg.working_freq_hz {
                if !self.is_infra_role() && !is_micro_anchor_pull {
                    self.negotiated_concentrator_uplink_token(
                        (now_ms as u32).wrapping_add(self.cfg.node_uid),
                    )
                } else {
                    PhyLeaseToken::Base
                }
            } else {
                PhyLeaseToken::Pull {
                    peer: NodeUid(peer_uid),
                    reply_phy: requested_phy,
                    reply_freq_hz,
                }
            };
        let sent = if rx_ready {
            self.try_transmit_or_queue_cursor_sync(
                now_ms,
                phy_token,
                peer_uid,
                peer_cell_id,
                known_seq,
                target_seq,
                attempt,
                is_micro_anchor_pull,
                &req_buf[..req_len],
                out,
            )
        } else {
            TxSubmitOutcome::Rejected(TxRejectReason::OutputRejected)
        };
        match sent {
            TxSubmitOutcome::Sent(_) | TxSubmitOutcome::QueuedCtrl => {
                // `TxPurpose::CursorSync` carries the `pending_cursor_tx` + `CursorSyncTimeout`
                // obligation identically on immediate TX and deferred `pump_queues` TX.
            }
            TxSubmitOutcome::Rejected(_) if attempt < self.cfg.uplink_retry_limit => {
                let retry_timer = if is_micro_anchor_pull {
                    TimerId::MicroAnchorPull {
                        peer_cell: CellId(peer_cell_id),
                        attempt: attempt + 1,
                        periodic: false,
                    }
                } else {
                    TimerId::LeafCursorSync {
                        peer_cell: CellId(peer_cell_id),
                        attempt: attempt + 1,
                    }
                };
                let _ = out.push(NodeOutput::SetTimer {
                    at_ms: now_ms.saturating_add(800),
                    timer_id: retry_timer,
                });
            }
            TxSubmitOutcome::Rejected(_) => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn start_bundle_burst(
        &mut self,
        now_ms: u64,
        base_seq: u32,
        end_seq: u32,
        burst_cap: usize,
        dst_uid: u32,
        phy_token: PhyLeaseToken,
        is_micro_anchor_pull: bool,
        scope_mask: crate::iblt::ScopeMask64,
        out: &mut dyn OutputSink,
    ) -> bool {
        if self
            .begin_burst(
                dst_uid,
                phy_token,
                false,
                is_micro_anchor_pull,
                BurstProgress::CursorReply {
                    cur_base_seq: base_seq,
                    target_end_seq: end_seq.max(self.mmr.head_seq),
                    remaining_cap: burst_cap.min(u16::MAX as usize) as u16,
                    scope_mask,
                },
            )
            .is_none()
        {
            return false;
        }
        self.pump_burst_frame(now_ms, out)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn start_bundle_burst_with_handoff(
        &mut self,
        now_ms: u64,
        base_seq: u32,
        end_seq: u32,
        burst_cap: usize,
        dst_uid: u32,
        phy_token: PhyLeaseToken,
        is_micro_anchor_pull: bool,
        scope_mask: crate::iblt::ScopeMask64,
        handoff_safe: bool,
        out: &mut dyn OutputSink,
    ) -> bool {
        if self
            .begin_burst(
                dst_uid,
                phy_token,
                false,
                is_micro_anchor_pull,
                BurstProgress::CursorReply {
                    cur_base_seq: base_seq,
                    target_end_seq: end_seq.max(self.mmr.head_seq),
                    remaining_cap: burst_cap.min(u16::MAX as usize) as u16,
                    scope_mask,
                },
            )
            .is_none()
        {
            return false;
        }
        if handoff_safe {
            if let Some(active) = self.radio.pending_burst.as_mut() {
                active.handoff_safe_base_seq = Some(base_seq);
            }
        }
        self.pump_burst_frame(now_ms, out)
    }

    fn pack_burst_items(&self, header_word: u32, eids: &[u32]) -> ([u8; 384], usize, usize) {
        let mut has_record = false;
        let mut check = 0;
        while check < eids.len() {
            let meta = self.lookup_item_meta(eids[check]);
            if let Some(rid) = meta.record_id {
                if self.record_store.contains(&rid) {
                    has_record = true;
                    break;
                }
            }
            check += 1;
        }

        let mut payload = [0u8; 384];
        let mut plen = 7usize;
        payload[0..4].copy_from_slice(&header_word.to_le_bytes());

        if !has_record {
            if self.cfg.enable_compact_bundle && !eids.is_empty() {
                payload[6] = BUNDLE_PAD_COMPACT_V1;
                let mut prev_eid = 0u32;
                let mut prev_ts = 0u32;
                let mut origins = [0u32; 24];
                let mut actual_count = 0usize;
                let mut i = 0;
                while i < eids.len() && actual_count < 24 {
                    let meta = self.lookup_item_meta(eids[i]);
                    let eid_zz = zigzag_encode_i32(meta.event_id.wrapping_sub(prev_eid) as i32);
                    let ts_zz = zigzag_encode_i32(meta.ts_delta_ms.wrapping_sub(prev_ts) as i32);
                    let mut backref: Option<u8> = None;
                    let mut o = 0usize;
                    while o < actual_count {
                        if origins[o] == meta.origin_uid {
                            backref = Some(o as u8);
                            break;
                        }
                        o += 1;
                    }
                    let mut tmp = [0u8; 16];
                    let Some(p1) = encode_varint_u32(eid_zz, &mut tmp, 0) else {
                        break;
                    };
                    let Some(p2) = encode_varint_u32(ts_zz, &mut tmp, p1) else {
                        break;
                    };
                    let (pf_byte, extra_len) = if let Some(idx) = backref {
                        tmp[p2] = (meta.priority_flags & 0x7F) | 0x80;
                        tmp[p2 + 1] = idx;
                        (tmp[p2], 2usize)
                    } else {
                        tmp[p2] = meta.priority_flags & 0x7F;
                        tmp[p2 + 1..p2 + 5].copy_from_slice(&meta.origin_uid.to_le_bytes());
                        (tmp[p2], 5usize)
                    };
                    let _ = pf_byte;
                    let item_len = p2 + extra_len;
                    if plen + item_len > 384 {
                        break;
                    }
                    payload[plen..plen + item_len].copy_from_slice(&tmp[..item_len]);
                    plen += item_len;
                    origins[actual_count] = meta.origin_uid;
                    prev_eid = meta.event_id;
                    prev_ts = meta.ts_delta_ms;
                    actual_count += 1;
                    i += 1;
                }
                payload[4..6].copy_from_slice(&(actual_count as u16).to_le_bytes());
                return (payload, plen, actual_count);
            }
            let mut actual_count = 0usize;
            let mut i = 0;
            while i < eids.len() {
                if plen + 13 > 384 {
                    break;
                }
                let meta = self.lookup_item_meta(eids[i]);
                payload[plen..plen + 4].copy_from_slice(&meta.event_id.to_le_bytes());
                payload[plen + 4..plen + 8].copy_from_slice(&meta.origin_uid.to_le_bytes());
                payload[plen + 8..plen + 12].copy_from_slice(&meta.ts_delta_ms.to_le_bytes());
                payload[plen + 12] = meta.priority_flags;
                plen += 13;
                actual_count += 1;
                i += 1;
            }
            payload[4..6].copy_from_slice(&(actual_count as u16).to_le_bytes());
            payload[6] = 9;
            return (payload, plen, actual_count);
        }

        payload[6] = BUNDLE_PAD_RECORD_V1;
        let mut actual_count: u16 = 0;
        let mut prev_scope_id: Option<u32> = None;
        let mut prev_ts_delta_ms: Option<u32> = None;
        let mut i = 0;
        while i < eids.len() {
            let meta = self.lookup_item_meta(eids[i]);
            if let Some(rid) = meta.record_id {
                if let Some((idx, body)) = self.record_store.get(&rid) {
                    let inline_body = body.len() <= INLINE_BODY_MAX_LEN;
                    let extra = if inline_body { body.len() } else { 0 };
                    let mut tmp_idx = [0u8; crate::records::RECORD_INDEX_MAX_LEN];
                    let (entry_tag, written) = match idx.encode_compact(
                        prev_scope_id,
                        prev_ts_delta_ms,
                        &self.crypto,
                        &mut tmp_idx,
                    ) {
                        Ok(Some(n)) => (if inline_body { 3u8 } else { 4u8 }, n),
                        _ => match idx.encode(&mut tmp_idx) {
                            Ok(n) => (if inline_body { 1u8 } else { 2u8 }, n),
                            Err(_) => {
                                i += 1;
                                continue;
                            }
                        },
                    };
                    if plen + 5 + written + extra > 384 {
                        break;
                    }
                    payload[plen..plen + 4].copy_from_slice(&meta.event_id.to_le_bytes());
                    payload[plen + 4] = entry_tag;
                    payload[plen + 5..plen + 5 + written].copy_from_slice(&tmp_idx[..written]);
                    plen += 5 + written;
                    if inline_body && !body.is_empty() {
                        payload[plen..plen + body.len()].copy_from_slice(body);
                        plen += body.len();
                    }
                    prev_scope_id = Some(idx.scope_id);
                    prev_ts_delta_ms = Some(idx.ts_delta_ms);
                    actual_count = actual_count.saturating_add(1);
                    i += 1;
                    continue;
                }
            }
            if plen + 4 + 1 + 9 > 384 {
                break;
            }
            payload[plen..plen + 4].copy_from_slice(&meta.event_id.to_le_bytes());
            payload[plen + 4] = 0;
            payload[plen + 5..plen + 9].copy_from_slice(&meta.origin_uid.to_le_bytes());
            payload[plen + 9..plen + 13].copy_from_slice(&meta.ts_delta_ms.to_le_bytes());
            payload[plen + 13] = meta.priority_flags;
            plen += 14;
            actual_count = actual_count.saturating_add(1);
            i += 1;
        }
        payload[4..6].copy_from_slice(&actual_count.to_le_bytes());
        (payload, plen, actual_count as usize)
    }

    fn collect_cursor_reply_eids(
        &self,
        base: u32,
        take_cap: usize,
        scope_mask: crate::iblt::ScopeMask64,
    ) -> Result<CollectedCursorReply, ()> {
        let filter_scopes = self.cfg.enable_scoped_sync && !scope_mask.is_all();
        let mut sync_buf = [SyncItem::EMPTY; 24];
        let mut eids = [0u32; 24];
        let mut seqs = [0u32; 24];
        let mut collected = 0usize;
        let mut total_avail = 0usize;
        let mut last_scanned_seq = base;
        let mut effective_base = base;
        let mut is_sparse_fallback = false;

        match self.mmr.deltas_since(base, &mut sync_buf[..take_cap]) {
            Ok(cnt) => {
                total_avail = cnt;
                let mut i = 0;
                while i < cnt {
                    let item_seq = base.wrapping_add(i as u32 + 1);
                    last_scanned_seq = item_seq;
                    let eid = u32::from_le_bytes([
                        sync_buf[i].id[0],
                        sync_buf[i].id[1],
                        sync_buf[i].id[2],
                        sync_buf[i].id[3],
                    ]);
                    let meta = self.lookup_item_meta(eid);
                    let in_scope = !filter_scopes || scope_mask.contains(self.item_scope_id(eid));
                    if (meta.priority_flags & ITEM_FLAG_SUPERSEDED) == 0 && in_scope {
                        eids[collected] = eid;
                        seqs[collected] = item_seq;
                        collected += 1;
                    } else if collected == 0 && i + 1 == cnt {
                        seqs[0] = item_seq;
                    }
                    i += 1;
                }
            }
            Err(MmrError::HistoryEvicted) => {
                is_sparse_fallback = true;
            }
            Err(MmrError::BufferTooSmall) => {
                let mmr_len = self.mmr.len();
                let total_app = self.mmr.total_appends();
                let oldest_idx = total_app.saturating_sub(mmr_len as u64);
                let head_seq = self.mmr.head_seq;
                let mut k = 0usize;
                while k < mmr_len && W > 0 {
                    let slot = ((oldest_idx + k as u64) % (W as u64)) as usize;
                    let item_seq = head_seq.wrapping_sub((mmr_len - 1 - k) as u32);
                    let rel = item_seq.wrapping_sub(base);
                    if rel > 0 && rel <= mmr_len as u32 && self.item_meta[slot].occupied {
                        total_avail += 1;
                        let eid = self.item_meta[slot].event_id;
                        let in_scope =
                            !filter_scopes || scope_mask.contains(self.item_scope_id(eid));
                        if collected < take_cap {
                            last_scanned_seq = item_seq;
                            if (self.item_meta[slot].priority_flags & ITEM_FLAG_SUPERSEDED) == 0
                                && in_scope
                            {
                                eids[collected] = eid;
                                seqs[collected] = item_seq;
                                collected += 1;
                            }
                        }
                    }
                    k += 1;
                }
            }
            Err(_) => return Err(()),
        }

        if is_sparse_fallback {
            // Snap base forward to the oldest surviving sequence in the MMR ring so the leaf
            // emits `HistoryGap` once on this chunk and resumes normal contiguous `deltas_since`
            // on all subsequent chunks (never repeating `oldest_idx`).
            let mmr_len = self.mmr.len();
            let total_app = self.mmr.total_appends();
            let oldest_idx = total_app.saturating_sub(mmr_len as u64);
            let head_seq = self.mmr.head_seq;
            let oldest_base = head_seq.wrapping_sub(mmr_len as u32);
            let (snapped_base, _) = resolve_cursor_reply_base(effective_base, oldest_base);
            effective_base = snapped_base;
            let mut k = 0usize;
            while k < mmr_len && collected < take_cap && W > 0 {
                let slot = ((oldest_idx + k as u64) % (W as u64)) as usize;
                let item_seq = head_seq.wrapping_sub((mmr_len - 1 - k) as u32);
                last_scanned_seq = item_seq;
                let eid = self.item_meta[slot].event_id;
                let in_scope = !filter_scopes || scope_mask.contains(self.item_scope_id(eid));
                if self.item_meta[slot].occupied
                    && (self.item_meta[slot].priority_flags & ITEM_FLAG_SUPERSEDED) == 0
                    && in_scope
                {
                    eids[collected] = eid;
                    seqs[collected] = item_seq;
                    collected += 1;
                }
                k += 1;
            }
            total_avail = mmr_len;
        }

        if collected == 0 && self.mmr.head_seq <= effective_base {
            return Err(());
        }

        let batch_end_seq = if collected > 0 {
            let last_s = seqs[collected - 1].max(last_scanned_seq);
            if total_avail < take_cap && self.mmr.head_seq > last_s {
                self.mmr.head_seq
            } else {
                last_s.max(effective_base)
            }
        } else {
            last_scanned_seq.max(effective_base).max(self.mmr.head_seq)
        };
        Ok(CollectedCursorReply {
            eids,
            seqs,
            collected,
            effective_base,
            batch_end_seq,
            is_sparse_fallback,
        })
    }

    fn prepare_next_burst_chunk(&mut self) -> bool {
        let Some(burst) = self.radio.pending_burst.as_ref().copied() else {
            return false;
        };
        let max_per = self.cfg.bundle_max_items_per_frame.clamp(4, 24);
        match burst.progress {
            BurstProgress::NegentropyPush { eids, count, pos }
            | BurstProgress::StateSync { eids, count, pos } => {
                let pos_usize = pos as usize;
                let total = count as usize;
                if pos_usize >= total {
                    self.radio.pending_burst.clear();
                    return false;
                }
                let take = (total - pos_usize).min(max_per);
                let (mut payload, plen, packed) =
                    self.pack_burst_items(0, &eids[pos_usize..pos_usize + take]);
                let advance = packed.max(1).min(total - pos_usize);
                let is_final: u32 = if pos_usize + advance >= total { 1 } else { 0 };
                payload[0..4].copy_from_slice(&is_final.to_le_bytes());
                let chunk =
                    self.build_prepared_chunk(0, packed as u8, payload, plen, is_final == 1, false);
                if let Some(active) = self.radio.pending_burst.as_mut() {
                    match active.progress {
                        BurstProgress::NegentropyPush { pos: ref mut p, .. }
                        | BurstProgress::StateSync { pos: ref mut p, .. } => {
                            *p = (pos_usize + advance) as u8;
                        }
                        BurstProgress::CursorReply { .. } => {}
                    }
                    active.chunk = Some(chunk);
                }
                true
            }
            BurstProgress::CursorReply {
                cur_base_seq: base,
                remaining_cap,
                scope_mask,
                ..
            } => {
                if remaining_cap == 0 {
                    self.radio.pending_burst.clear();
                    return false;
                }
                let take_cap = max_per.min(remaining_cap as usize);
                let Ok(CollectedCursorReply {
                    eids,
                    seqs,
                    collected,
                    effective_base,
                    batch_end_seq,
                    is_sparse_fallback: chunk_sf,
                }) = self.collect_cursor_reply_eids(base, take_cap, scope_mask)
                else {
                    self.radio.pending_burst.clear();
                    return false;
                };
                let (mut payload, plen, packed) =
                    self.pack_burst_items(batch_end_seq, &eids[..collected]);
                let actual_end_seq =
                    compute_packed_batch_end_seq(&seqs, collected, packed, batch_end_seq);
                payload[0..4].copy_from_slice(&actual_end_seq.to_le_bytes());
                let at_head = actual_end_seq >= self.mmr.head_seq;
                let next_cap = if at_head || packed == 0 {
                    0
                } else {
                    remaining_cap.saturating_sub(packed as u16)
                };
                let chunk = self.build_prepared_chunk(
                    effective_base,
                    packed as u8,
                    payload,
                    plen,
                    at_head,
                    chunk_sf,
                );
                if let Some(active) = self.radio.pending_burst.as_mut() {
                    if let BurstProgress::CursorReply {
                        cur_base_seq: ref mut b,
                        remaining_cap: ref mut c,
                        ..
                    } = active.progress
                    {
                        *b = actual_end_seq;
                        *c = next_cap;
                    }
                    active.chunk = Some(chunk);
                }
                true
            }
        }
    }

    fn build_prepared_chunk(
        &mut self,
        base_seq: u32,
        item_count: u8,
        payload: [u8; 384],
        payload_len: usize,
        at_head: bool,
        is_sparse_fallback: bool,
    ) -> PreparedChunk {
        let bid = self.next_bundle_id;
        self.next_bundle_id = self.next_bundle_id.wrapping_add(1);
        let max_body = TransportAdapter::NativeLora.max_payload(HeaderProfile::Baseline);
        let overhead = crate::codec::DATA_BUNDLE_HDR_LEN + crate::codec::CHUNK_HDR_LEN;
        let stride = match self.cfg.chunk_parity_mode {
            ChunkParityMode::RlncBroadcast => {
                // Reserve 6 bytes in RLNC coded chunk for `orig_total_len: u16` + `coeffs: [u8; 4]`.
                (max_body - overhead - 6).min(crate::rlnc::RLNC_MAX_PAYLOAD)
            }
            ChunkParityMode::XorFec => {
                // Reserve 2 bytes in XOR parity chunk for `orig_total_len: u16`.
                max_body - overhead - 2
            }
            ChunkParityMode::None => max_body - overhead,
        };
        let total = if payload_len == 0 {
            1
        } else {
            payload_len.div_ceil(stride).min(u8::MAX as usize)
        };
        PreparedChunk {
            bundle_id: bid,
            base_seq,
            item_count,
            idx: 0,
            total: total as u8,
            stride,
            payload_len,
            payload,
            at_head,
            is_sparse_fallback,
        }
    }

    pub(super) fn pump_burst_frame(&mut self, now_ms: u64, out: &mut dyn OutputSink) -> bool {
        let Some(tx_idle) = self.try_mint_tx_idle_permit() else {
            return false;
        };
        let Some(burst) = self.radio.pending_burst.as_ref().copied() else {
            return false;
        };
        if matches!(burst.phy_token, PhyLeaseToken::Peer(lease) if !lease.is_live(now_ms))
            || matches!(burst.phy_token, PhyLeaseToken::ScheduledBackbone { .. } if !self.is_backbone_window_active(now_ms))
        {
            self.radio.pending_burst.clear();
            self.stats.phy_lease_rejected = self.stats.phy_lease_rejected.saturating_add(1);
            return false;
        }
        if burst.chunk.is_none() && !self.prepare_next_burst_chunk() {
            return false;
        }
        let Some(burst) = self.radio.pending_burst.as_ref().copied() else {
            return false;
        };
        let Some(chunk) = burst.chunk else {
            return false;
        };
        let idx = chunk.idx as usize;
        let stride = chunk.stride;
        let plen = chunk.payload_len;
        let is_rlnc_chunk = self.cfg.chunk_parity_mode == ChunkParityMode::RlncBroadcast
            && chunk.total >= 2
            && (chunk.total as usize) <= crate::rlnc::RLNC_MAX_K
            && chunk.idx == chunk.total;
        let is_parity_chunk = self.cfg.chunk_parity_mode == ChunkParityMode::XorFec
            && chunk.total >= 2
            && chunk.idx == chunk.total;
        let mut parity_buf = [0u8; MAX_INNER_MTU];
        let slice: &[u8] = if is_rlnc_chunk {
            let k = chunk.total as usize;
            let mut pkt_slices: [&[u8]; crate::rlnc::RLNC_MAX_K] = [&[]; crate::rlnc::RLNC_MAX_K];
            let mut c = 0usize;
            while c < k {
                let s = c.saturating_mul(stride);
                let e = s.saturating_add(stride).min(plen);
                pkt_slices[c] = if s <= plen { &chunk.payload[s..e] } else { &[] };
                c += 1;
            }
            let mut coeffs = [0u8; crate::rlnc::RLNC_MAX_K];
            let mut coded = [0u8; crate::rlnc::RLNC_MAX_PAYLOAD];
            let coded_len = crate::rlnc::rlnc_encode_packet(
                chunk.bundle_id,
                0,
                &pkt_slices[..k],
                &mut coeffs,
                &mut coded,
            )
            .unwrap_or(0)
            .min(stride);
            parity_buf[0..2].copy_from_slice(&(plen as u16).to_le_bytes());
            parity_buf[2..6].copy_from_slice(&coeffs);
            parity_buf[6..6 + stride].fill(0);
            parity_buf[6..6 + coded_len].copy_from_slice(&coded[..coded_len]);
            &parity_buf[..6 + stride]
        } else if is_parity_chunk {
            parity_buf[0..2].copy_from_slice(&(plen as u16).to_le_bytes());
            let mut j = 0usize;
            while j < stride && 2 + j < parity_buf.len() {
                let mut acc = 0u8;
                let mut c = 0usize;
                while c < chunk.total as usize {
                    let off = c.saturating_mul(stride) + j;
                    if off < plen {
                        acc ^= chunk.payload[off];
                    }
                    c += 1;
                }
                parity_buf[2 + j] = acc;
                j += 1;
            }
            &parity_buf[..2 + stride]
        } else {
            let start = idx.saturating_mul(stride);
            let end = start.saturating_add(stride).min(plen);
            if start <= plen {
                &chunk.payload[start..end]
            } else {
                &[]
            }
        };

        let mut body = [0u8; MAX_INNER_MTU];
        let bh = DataBundleHeader {
            cell_id: self.cell_id.0,
            base_seq: chunk.base_seq,
            count: chunk.item_count,
            flags: if is_rlnc_chunk {
                crate::codec::FLAG_CHUNKED | crate::codec::FLAG_CHUNK_RLNC
            } else {
                crate::codec::FLAG_CHUNKED
            },
        };
        let mut bh_bytes = [0u8; crate::codec::DATA_BUNDLE_HDR_LEN];
        bh.encode(&mut bh_bytes);
        body[0..crate::codec::DATA_BUNDLE_HDR_LEN].copy_from_slice(&bh_bytes);

        let ch = crate::codec::ChunkHeader {
            bundle_id: chunk.bundle_id,
            chunk_idx: chunk.idx,
            total_chunks: chunk.total,
        };
        let mut ch_bytes = [0u8; crate::codec::CHUNK_HDR_LEN];
        ch.encode(&mut ch_bytes);
        body[crate::codec::DATA_BUNDLE_HDR_LEN
            ..crate::codec::DATA_BUNDLE_HDR_LEN + crate::codec::CHUNK_HDR_LEN]
            .copy_from_slice(&ch_bytes);

        let body_len =
            crate::codec::DATA_BUNDLE_HDR_LEN + crate::codec::CHUNK_HDR_LEN + slice.len();
        body[crate::codec::DATA_BUNDLE_HDR_LEN + crate::codec::CHUNK_HDR_LEN..body_len]
            .copy_from_slice(slice);

        let mut flags_suite = 0x01u8;
        if matches!(burst.progress, BurstProgress::StateSync { .. }) {
            flags_suite |= FLAG_BUNDLE_STATE_SYNC;
        }
        if burst.is_micro_anchor_pull {
            flags_suite |= FLAG_BUNDLE_MICRO_ANCHOR_PULL;
        }
        if burst.is_inter_anchor {
            flags_suite |= FLAG_BUNDLE_INTER_ANCHOR;
        }
        if burst.handoff_safe_base_seq == Some(chunk.base_seq) {
            flags_suite |= FLAG_BUNDLE_HANDOFF_SAFE;
        }
        if chunk.is_sparse_fallback {
            flags_suite |= FLAG_BUNDLE_SPARSE_FALLBACK;
        }
        let has_parity_tail = (self.cfg.chunk_parity_mode == ChunkParityMode::XorFec
            && chunk.total >= 2)
            || (self.cfg.chunk_parity_mode == ChunkParityMode::RlncBroadcast
                && chunk.total >= 2
                && (chunk.total as usize) <= crate::rlnc::RLNC_MAX_K);
        let last_chunk_idx = if has_parity_tail {
            chunk.total
        } else {
            chunk.total.saturating_sub(1)
        };
        if chunk.at_head && chunk.idx >= last_chunk_idx {
            flags_suite |= FLAG_BUNDLE_AT_HEAD;
        }

        let hdr = FrameHeader {
            msg_type: MsgType::DataBundle as u8,
            proto_ver: 1,
            src_node: self.cfg.node_uid,
            dst_node: burst.dst_uid,
            epoch: self.active_epoch,
            flags_suite,
            scope_id: None,
        };
        let mut frame = [0u8; MAX_INNER_MTU];
        let Ok(flen) = encode_frame(HeaderProfile::Baseline, &hdr, &body[..body_len], &mut frame)
        else {
            self.radio.pending_burst.clear();
            return false;
        };

        let dst_opt = if burst.dst_uid == u32::MAX {
            None
        } else {
            Some(burst.dst_uid)
        };
        if let Ok(TxReceipt { toa_ms, .. }) = self.try_transmit_immediate_frame(
            tx_idle,
            now_ms,
            burst.phy_token,
            false,
            false,
            TxTrafficClass::P1,
            dst_opt,
            &frame[..flen],
            out,
        ) {
            let mut keep_running = true;
            let mut chunk_still_in_flight = false;
            let burst_id = burst.id;
            if let Some(active) = self.radio.pending_burst.as_mut() {
                if let PhyLeaseToken::Peer(lease) = &mut active.phy_token {
                    lease.extend_after_chunk(now_ms.saturating_add(toa_ms));
                }
                if let Some(active_chunk) = &mut active.chunk {
                    let end_idx = if (self.cfg.chunk_parity_mode == ChunkParityMode::XorFec
                        && active_chunk.total >= 2)
                        || (self.cfg.chunk_parity_mode == ChunkParityMode::RlncBroadcast
                            && active_chunk.total >= 2
                            && (active_chunk.total as usize) <= crate::rlnc::RLNC_MAX_K)
                    {
                        active_chunk.total.saturating_add(1)
                    } else {
                        active_chunk.total
                    };
                    active_chunk.idx = active_chunk.idx.saturating_add(1);
                    if active_chunk.idx >= end_idx {
                        active.chunk = None;
                        keep_running = match active.progress {
                            BurstProgress::NegentropyPush { pos, count, .. }
                            | BurstProgress::StateSync { pos, count, .. } => pos < count,
                            BurstProgress::CursorReply {
                                remaining_cap,
                                cur_base_seq,
                                target_end_seq,
                                ..
                            } => remaining_cap > 0 && cur_base_seq < target_end_seq,
                        };
                    } else {
                        chunk_still_in_flight = true;
                    }
                }
            }
            if !keep_running {
                let chain_state_sync = self.cfg.role == NodeRoleKind::HilltopAnchor
                    && burst.dst_uid == u32::MAX
                    && matches!(burst.progress, BurstProgress::CursorReply { .. })
                    && !self.state_plane.is_empty();
                self.radio.pending_burst.clear();
                if chain_state_sync {
                    if let Some(next_id) = self.enqueue_state_sync_burst(false) {
                        let _ = out.push(NodeOutput::SetTimer {
                            at_ms: now_ms.saturating_add(toa_ms).saturating_add(8),
                            timer_id: TimerId::BurstPump { burst: next_id },
                        });
                    }
                }
            } else {
                if chunk_still_in_flight {
                    self.radio.pending_burst.mark_in_flight_chunked();
                } else {
                    self.radio.pending_burst.mark_chunk_completed_stay_queued();
                }
                let _ = out.push(NodeOutput::SetTimer {
                    at_ms: now_ms.saturating_add(toa_ms).saturating_add(8),
                    timer_id: TimerId::BurstPump { burst: burst_id },
                });
            }
            true
        } else {
            false
        }
    }

    /// Mint a negotiated 8-channel + multi-SF `PhyLeaseToken::ConcentratorUplink` if and only if
    /// the leaf's best anchor advertised `FLAG_BEACON_CONCENTRATOR` (SX1302/SX1303 multi-channel
    /// multi-SF RX bank). Falls back to `PhyLeaseToken::Base` for single-radio anchors.
    pub(super) fn negotiated_concentrator_uplink_token(&self, salt: u32) -> PhyLeaseToken {
        let Some(best_cid) = self.leaf_sync.best_anchor_cell_id() else {
            return PhyLeaseToken::Base;
        };
        let Some(a_idx) = self.find_anchor_idx(CellId(best_cid)) else {
            return PhyLeaseToken::Base;
        };
        let anchor = &self.tracked_anchors[a_idx];
        if !anchor.is_concentrator {
            return PhyLeaseToken::Base;
        }
        let ch = ((self.cfg.node_uid ^ salt.wrapping_mul(2_654_435_761)) & 0x07) as usize;
        let snr_x4 = anchor.last_snr_db_x4.0;
        let adr_tier = self.concentrator_adr_tier;
        match self.cfg.region {
            SimRegime::Us915 => {
                // Realistic SX1302 silicon channel plan + closed-loop ADR ladder (all FCC §15.247):
                //   Tier 1 (>= +12 dB) -> FSK_50K (dedicated FSK demodulator)
                //   Tier 2 (>= +4  dB) -> SHORT_TURBO (SF7/500 kHz, dedicated 500 kHz LoRa demod)
                //   Tier 3 (>= -3  dB) -> base_phy (SF7/250 kHz)
                //   Tier 4 (>= -8  dB) -> SF8_125 (SX1302 8x multi-SF 125 kHz bank, +5.5 dB margin)
                //   Tier 5 (<  -8  dB) -> SF9_125 (SX1302 8x multi-SF 125 kHz bank, +8 dB margin)
                let phy = match adr_tier {
                    1 => PhyModulation::FSK_50K,
                    2 => PhyModulation::SHORT_TURBO,
                    3 => self.cfg.base_phy,
                    4 => PhyModulation::SF8_125,
                    5 => PhyModulation::SF9_125,
                    _ => {
                        if snr_x4 >= 48 {
                            PhyModulation::FSK_50K
                        } else if snr_x4 >= 16 {
                            PhyModulation::SHORT_TURBO
                        } else if snr_x4 >= -12 {
                            self.cfg.base_phy
                        } else if snr_x4 >= -32 {
                            PhyModulation::SF8_125
                        } else {
                            PhyModulation::SF9_125
                        }
                    }
                };
                let bw_khz = match phy {
                    PhyModulation::Lora { bw, .. } => bw.as_khz() as u32,
                    PhyModulation::Fsk { .. } => 125,
                };
                let num_fhss = legal_fhss_channels_for_phy(SimRegime::Us915, phy);
                let hop_idx = ((self.cfg.node_uid ^ salt.wrapping_mul(2_654_435_761)) as usize)
                    % (num_fhss as usize).max(1);
                let (_ch_idx, freq_hz) =
                    select_tx_channel(SimRegime::Us915, false, bw_khz, num_fhss, hop_idx);
                PhyLeaseToken::ConcentratorUplink { phy, freq_hz }
            }
            SimRegime::Eu868 => {
                // SNR-gated opportunistic offload: weak/indoor leaves (< +4 dB SNR) stay on
                // high-power h1.6 (869.525 MHz, +27 dBm, 10% DC) to preserve the +13 dB margin;
                // strong leaves (>= +4 dB) offload onto 8 legal +14 dBm h1.3/h1.4 125 kHz channels
                // matching real SX1302 8x 125 kHz multi-SF silicon (with matching RX1 downlink!).
                if anchor.last_snr_db_x4.0 < 16 {
                    return PhyLeaseToken::Base;
                }
                const EU868_CONC_CH: [u32; 8] = [
                    868_100_000,
                    868_200_000,
                    868_300_000,
                    868_400_000,
                    868_500_000,
                    868_800_000,
                    868_900_000,
                    869_100_000,
                ];
                let freq_hz = EU868_CONC_CH[ch];
                PhyLeaseToken::ConcentratorUplink {
                    phy: PhyModulation::EU_DEF_FAST,
                    freq_hz,
                }
            }
            SimRegime::Unknown => PhyLeaseToken::Base,
        }
    }

    pub(super) fn backbone_phy(&self) -> PhyModulation {
        match (self.cfg.region, self.cfg.backbone_phy_mode) {
            (SimRegime::Us915, 1) | (SimRegime::Eu868, 1) => PhyModulation::FSK_50K,
            (SimRegime::Us915, _) => PhyModulation::SHORT_TURBO,
            _ => self.cfg.base_phy,
        }
    }

    pub(super) fn is_backbone_window_active(&self, now_ms: u64) -> bool {
        self.cfg.enable_fast_backbone
            && self.cfg.role == NodeRoleKind::HilltopAnchor
            && self.backbone_window_until_ms > now_ms
    }

    pub(super) fn active_inter_anchor_phy_token(&self, now_ms: u64) -> PhyLeaseToken {
        if self.is_backbone_window_active(now_ms) {
            PhyLeaseToken::ScheduledBackbone {
                phy: self.backbone_phy(),
            }
        } else {
            PhyLeaseToken::Base
        }
    }

    pub(super) fn on_backbone_window_start(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        if !self.cfg.enable_fast_backbone || self.cfg.role != NodeRoleKind::HilltopAnchor {
            return;
        }
        let period = (self.cfg.backbone_period_ms as u64).max(4_000);
        let next_start = now_ms.saturating_add(period);
        if self.cfg.sim.sim_duration_ms == 0 || next_start < self.cfg.sim.sim_duration_ms {
            let _ = out.push(NodeOutput::SetTimer {
                at_ms: next_start,
                timer_id: TimerId::Custom {
                    tag: TIMER_TAG_BACKBONE_START,
                    arg: next_start,
                },
            });
        }
        // Never interrupt an active TX, PostBeaconBroadcast, or pending burst on base_phy.
        if self.radio.tx_active()
            || self.radio.pending_burst.is_some()
            || self.radio.post_beacon.is_some()
        {
            return;
        }
        let win_ms = (self.cfg.backbone_window_ms as u64).clamp(400, 3_000);
        let until_ms = now_ms.saturating_add(win_ms);
        let bphy = self.backbone_phy();
        self.backbone_window_until_ms = until_ms;
        self.open_rx_listen(now_ms, self.cfg.working_freq_hz, bphy, until_ms, false, out);
        let _ = out.push(NodeOutput::SetTimer {
            at_ms: until_ms,
            timer_id: TimerId::Custom {
                tag: TIMER_TAG_BACKBONE_END,
                arg: until_ms,
            },
        });
        let stagger = 60 + ((self.cfg.node_idx as u64 * 173) % (win_ms / 2).max(1));
        let ia_at = now_ms.saturating_add(stagger);
        if self.radio.inter_anchor_sync_timer.replace_arm(ia_at) {
            let _ = out.push(NodeOutput::SetTimer {
                at_ms: ia_at,
                timer_id: TimerId::InterAnchorSync,
            });
        }
    }

    pub(super) fn on_backbone_window_end(
        &mut self,
        now_ms: u64,
        until_ms: u64,
        out: &mut dyn OutputSink,
    ) {
        if self.backbone_window_until_ms != until_ms || until_ms == 0 {
            return;
        }
        self.backbone_window_until_ms = 0;
        if matches!(
            self.radio.pending_burst.as_ref().map(|b| b.phy_token),
            Some(PhyLeaseToken::ScheduledBackbone { .. })
        ) {
            self.radio.pending_burst.clear();
        }
        let resume_until = self
            .cfg
            .sim
            .sim_duration_ms
            .max(now_ms.saturating_add(300_000));
        self.open_rx_listen(
            now_ms,
            self.cfg.working_freq_hz,
            self.cfg.base_phy,
            resume_until,
            false,
            out,
        );
    }

    fn enqueue_state_sync_burst(&mut self, dirty_only: bool) -> Option<BurstId> {
        self.enqueue_state_sync_burst_with_opts(dirty_only, PhyLeaseToken::Base, false)
    }

    fn enqueue_state_sync_burst_with_opts(
        &mut self,
        dirty_only: bool,
        phy_token: PhyLeaseToken,
        is_inter_anchor: bool,
    ) -> Option<BurstId> {
        let mut slots = [LatestStateSlot::EMPTY; 24];
        let max_items = (self.cfg.state_sync_max_items as usize).clamp(4, 24);
        let mut count = self.state_plane.drain_dirty_batch(&mut slots[..max_items]);
        if count == 0 && !dirty_only && !self.state_plane.is_empty() {
            // Pack up to `max_items` entries (15 fits in 1 single LoRa frame) across consecutive
            // 16-buckets so even short 3–5 minute sessions rotate through all buckets quickly.
            let target_fill = max_items.min(24);
            let mut tries = 0usize;
            while tries < crate::state_plane::STATE_PLANE_BUCKETS && count < target_fill {
                let bucket = (self.state_rr_bucket & 0x0F) as usize;
                self.state_rr_bucket = self.state_rr_bucket.wrapping_add(1) & 0x0F;
                let added = self
                    .state_plane
                    .collect_bucket_entries(1u16 << bucket, &mut slots[count..target_fill]);
                count += added;
                tries += 1;
            }
        }
        if count == 0 {
            return None;
        }
        let mut eids = [0u32; 24];
        let mut i = 0;
        while i < count {
            eids[i] = slots[i].event_id;
            i += 1;
        }
        self.begin_burst(
            u32::MAX,
            phy_token,
            is_inter_anchor,
            false,
            BurstProgress::StateSync {
                eids,
                count: count as u8,
                pos: 0,
            },
        )
    }

    pub(super) fn send_single_item_bundle_now_or_coalesce(
        &mut self,
        now_ms: u64,
        seq: u32,
        dst_uid: u32,
        phy_token: PhyLeaseToken,
        out: &mut dyn OutputSink,
    ) {
        if self.radio.pending_burst.is_none() {
            let _ = self.start_bundle_burst(
                now_ms,
                seq.saturating_sub(1),
                seq,
                1,
                dst_uid,
                phy_token,
                false,
                crate::iblt::ScopeMask64::ALL,
                out,
            );
            return;
        }
        let base_seq = seq.saturating_sub(1);
        if !self.radio.tx_active() {
            if let Ok(CollectedCursorReply {
                eids,
                seqs,
                collected,
                effective_base,
                batch_end_seq,
                is_sparse_fallback,
            }) = self.collect_cursor_reply_eids(base_seq, 1, crate::iblt::ScopeMask64::ALL)
            {
                let (mut payload, plen, packed) =
                    self.pack_burst_items(batch_end_seq, &eids[..collected]);
                let actual_end_seq =
                    compute_packed_batch_end_seq(&seqs, collected, packed, batch_end_seq);
                payload[0..4].copy_from_slice(&actual_end_seq.to_le_bytes());
                let max_body = TransportAdapter::NativeLora.max_payload(HeaderProfile::Baseline);
                let overhead = crate::codec::DATA_BUNDLE_HDR_LEN + crate::codec::CHUNK_HDR_LEN;
                let max_single = max_body - overhead;
                if plen <= max_single {
                    let mut body = [0u8; MAX_INNER_MTU];
                    let bh = DataBundleHeader {
                        cell_id: self.cell_id.0,
                        base_seq: effective_base,
                        count: packed as u8,
                        flags: 0,
                    };
                    let mut bh_bytes = [0u8; crate::codec::DATA_BUNDLE_HDR_LEN];
                    bh.encode(&mut bh_bytes);
                    body[0..crate::codec::DATA_BUNDLE_HDR_LEN].copy_from_slice(&bh_bytes);
                    let body_len = crate::codec::DATA_BUNDLE_HDR_LEN + plen;
                    body[crate::codec::DATA_BUNDLE_HDR_LEN..body_len]
                        .copy_from_slice(&payload[..plen]);
                    let mut flags_suite = 0x01u8;
                    if is_sparse_fallback {
                        flags_suite |= FLAG_BUNDLE_SPARSE_FALLBACK;
                    }
                    if actual_end_seq >= self.mmr.head_seq {
                        flags_suite |= FLAG_BUNDLE_AT_HEAD;
                    }
                    let hdr = FrameHeader {
                        msg_type: MsgType::DataBundle as u8,
                        proto_ver: 1,
                        src_node: self.cfg.node_uid,
                        dst_node: dst_uid,
                        epoch: self.active_epoch,
                        flags_suite,
                        scope_id: None,
                    };
                    let mut frame = [0u8; MAX_INNER_MTU];
                    if let Ok(flen) =
                        encode_frame(HeaderProfile::Baseline, &hdr, &body[..body_len], &mut frame)
                    {
                        let dst_opt = if dst_uid == u32::MAX {
                            None
                        } else {
                            Some(dst_uid)
                        };
                        if self
                            .try_transmit_no_queue(
                                now_ms,
                                phy_token,
                                false,
                                false,
                                TxTrafficClass::P1,
                                dst_opt,
                                &frame[..flen],
                                out,
                            )
                            .is_ok()
                        {
                            return;
                        }
                    }
                }
            }
        }
        if matches!(phy_token, PhyLeaseToken::Base) {
            let was_empty = self.radio.pending_coalesce.is_empty();
            self.radio.pending_coalesce.record(base_seq);
            if was_empty {
                let _ = out.push(NodeOutput::SetTimer {
                    at_ms: now_ms.saturating_add(120),
                    timer_id: TimerId::FlushCoalescedSync,
                });
            }
        }
    }

    pub(super) fn on_post_beacon_broadcast(
        &mut self,
        now_ms: u64,
        base_seq: u32,
        out: &mut dyn OutputSink,
    ) {
        if self.cfg.role != NodeRoleKind::HilltopAnchor {
            return;
        }
        // In `NextBeaconEpoch` / `Hybrid`, flush any full-epoch accumulated `pending_coalesce`
        // requests right here while the entire cell is awake in `PostBeaconSnoop`!
        if !self.radio.pending_coalesce.is_empty()
            && self.cfg.coalesce_schedule.flushes_on_next_beacon()
        {
            let new_head = self.bcast_hist[0].max(self.mmr.head_seq);
            self.bcast_hist.rotate_right(1);
            self.bcast_hist[0] = new_head;
            self.on_flush_coalesced_sync(now_ms, out);
            return;
        }
        let end_seq = self.mmr.head_seq;
        if end_seq <= base_seq {
            let new_head = self.bcast_hist[0].max(end_seq);
            self.bcast_hist.rotate_right(1);
            self.bcast_hist[0] = new_head;
            if self.enqueue_state_sync_burst(false).is_some() {
                let _ = self.pump_burst_frame(now_ms, out);
            }
            return;
        }
        if self.has_mid_chunk_burst(now_ms) {
            let cell_mask = self.effective_cell_scope_mask();
            if let Some(active) = self.radio.pending_burst.as_mut() {
                if active.dst_uid == u32::MAX && matches!(active.phy_token, PhyLeaseToken::Base) {
                    if let BurstProgress::CursorReply {
                        cur_base_seq,
                        target_end_seq,
                        remaining_cap,
                        scope_mask,
                    } = &mut active.progress
                    {
                        fold_broadcast_cursor_progress(
                            cur_base_seq,
                            target_end_seq,
                            remaining_cap,
                            base_seq,
                            end_seq,
                            self.cfg.bundle_burst_cap,
                        );
                        *scope_mask = scope_mask.union(cell_mask);
                        crate::mailbox::drain_mailbox_epoch(&mut self.mailbox);
                        self.radio.last_bcast_base = self.radio.last_bcast_base.min(base_seq);
                        self.radio.last_bcast_end = self.radio.last_bcast_end.max(end_seq);
                        let new_head = self.bcast_hist[0].max(end_seq);
                        self.bcast_hist.rotate_right(1);
                        self.bcast_hist[0] = new_head;
                        return;
                    }
                }
            }
            let was_empty = self.radio.pending_coalesce.is_empty();
            self.radio.pending_coalesce.record(base_seq);
            if was_empty {
                let _ = out.push(NodeOutput::SetTimer {
                    at_ms: now_ms.saturating_add(120),
                    timer_id: TimerId::FlushCoalescedSync,
                });
            }
            return;
        }
        let bcast_scope = self.effective_cell_scope_mask();
        let started = self.start_bundle_burst(
            now_ms,
            base_seq,
            end_seq,
            self.cfg.bundle_burst_cap,
            u32::MAX,
            PhyLeaseToken::Base,
            false,
            bcast_scope,
            out,
        );
        let new_head = if started {
            crate::mailbox::drain_mailbox_epoch(&mut self.mailbox);
            self.radio.last_bcast_base = base_seq;
            self.radio.last_bcast_end = end_seq;
            self.radio.last_bcast_ms = now_ms;
            self.bcast_hist[0].max(end_seq)
        } else {
            self.bcast_hist[0]
        };
        self.bcast_hist.rotate_right(1);
        self.bcast_hist[0] = new_head;
    }

    pub(super) fn on_flush_coalesced_sync(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        let mut win = self.radio.pending_coalesce;
        self.radio.pending_coalesce.clear();
        if win.is_empty() || !self.is_infra_role() {
            return;
        }
        let head = self.mmr.head_seq;
        let oldest_seq = head.saturating_sub(self.mmr.len() as u32);
        let burst_cap = self.cfg.bundle_burst_cap as u32;
        // Opportunistic SACK-driven GF(256) IDNC Coded Repair: if >= 2 leaves hold
        // complementary holes, emit 1 coded repair DataBundle that instantly heals them together,
        // then re-arm `FlushCoalescedSync` if any leaf in the window still needs items `< head`.
        if self.cfg.enable_sack_rlnc && !self.has_mid_chunk_burst(now_ms) {
            if let Some(plan) =
                win.plan_coded_repair(oldest_seq, head, |s| self.repair_candidate_scope(s))
            {
                if self.send_coded_repair_frame(now_ms, &plan, out) {
                    if win.apply_coded_repair(&plan, head) {
                        self.radio.pending_coalesce = win;
                        let _ = out.push(NodeOutput::SetTimer {
                            at_ms: now_ms.saturating_add(200),
                            timer_id: TimerId::FlushCoalescedSync,
                        });
                    }
                    return;
                }
            }
        }
        let Some(base_seq) = win.select_max_info_gain_base(oldest_seq, head, burst_cap) else {
            return;
        };
        if head <= base_seq {
            if self.cfg.role == NodeRoleKind::HilltopAnchor
                && self.enqueue_state_sync_burst(false).is_some()
            {
                let _ = self.pump_burst_frame(now_ms, out);
            }
            return;
        }
        if self.has_mid_chunk_burst(now_ms) {
            if let Some(active) = self.radio.pending_burst.as_mut() {
                if active.dst_uid == u32::MAX && matches!(active.phy_token, PhyLeaseToken::Base) {
                    if let BurstProgress::CursorReply {
                        cur_base_seq,
                        target_end_seq,
                        remaining_cap,
                        scope_mask,
                    } = &mut active.progress
                    {
                        fold_broadcast_cursor_progress(
                            cur_base_seq,
                            target_end_seq,
                            remaining_cap,
                            base_seq,
                            head,
                            self.cfg.bundle_burst_cap,
                        );
                        *scope_mask = scope_mask.union(win.scope_mask());
                        self.radio.last_bcast_base = self.radio.last_bcast_base.min(base_seq);
                        self.radio.last_bcast_end = self.radio.last_bcast_end.max(head);
                        return;
                    }
                }
            }
            self.radio.pending_coalesce = win;
            let _ = out.push(NodeOutput::SetTimer {
                at_ms: now_ms.saturating_add(120),
                timer_id: TimerId::FlushCoalescedSync,
            });
            return;
        }
        // Broadcast (`u32::MAX`) so every leaf coalesced into this window clears
        // `pending_cursor_tx` and rewards `uplink_ewma` (and saves 4 wire bytes).
        let is_ma = self.cfg.role == NodeRoleKind::MicroAnchor;
        let flush_burst_cap = if is_ma {
            self.cfg
                .ma_bundle_burst_cap
                .min(MICRO_ANCHOR_COALESCE_BURST_CAP)
        } else {
            self.cfg.bundle_burst_cap
        };
        let flush_token = if is_ma && self.cfg.channel_plan.is_eu_ma_split_ch() {
            let split_freq = micro_anchor_reply_freq_hz(
                self.cfg.region,
                self.cfg.working_freq_hz,
                self.cfg.base_phy,
                self.cfg.node_uid,
                true,
            );
            if split_freq != self.cfg.working_freq_hz {
                PhyLeaseToken::MicroAnchorSplitChannel {
                    freq_hz: split_freq,
                }
            } else {
                PhyLeaseToken::Base
            }
        } else {
            PhyLeaseToken::Base
        };
        let handoff_safe = win.is_handoff_safe_for_base(base_seq);
        if self.start_bundle_burst_with_handoff(
            now_ms,
            base_seq,
            head,
            flush_burst_cap,
            u32::MAX,
            flush_token,
            is_ma,
            win.scope_mask(),
            handoff_safe,
            out,
        ) {
            self.radio.last_bcast_base = base_seq;
            self.radio.last_bcast_end = head;
            self.radio.last_bcast_ms = now_ms;
            if is_ma {
                self.radio.last_ma_reply_ms = now_ms;
            }
        }
    }

    pub(super) fn on_inter_anchor_sync(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        if self.cfg.role != NodeRoleKind::HilltopAnchor
            || !self
                .radio
                .inter_anchor_sync_timer
                .try_fire_or_unarmed(now_ms)
        {
            return;
        }
        if !self.cfg.enable_fast_backbone {
            let inter_ms = self.cfg.inter_anchor_sync_interval_s.clamp(4, 60) * 1_000;
            let next_at = now_ms.saturating_add(inter_ms);
            if (self.cfg.sim.sim_duration_ms == 0 || next_at < self.cfg.sim.sim_duration_ms)
                && self.radio.inter_anchor_sync_timer.replace_arm(next_at)
            {
                let _ = out.push(NodeOutput::SetTimer {
                    at_ms: next_at,
                    timer_id: TimerId::InterAnchorSync,
                });
            }
        }
        if self.cfg.enable_inter_anchor_state_sync
            && !self.state_plane.is_empty()
            && self.radio.pending_burst.is_none()
        {
            let tok = self.active_inter_anchor_phy_token(now_ms);
            if self
                .enqueue_state_sync_burst_with_opts(false, tok, true)
                .is_some()
            {
                let _ = self.pump_burst_frame(now_ms, out);
            }
        }
        if self.neg.is_empty() {
            return;
        }
        if self.cfg.channel_plan.is_eu_h17_dual_cell() && self.cfg.region == SimRegime::Eu868 {
            let inter_ms = self.cfg.inter_anchor_sync_interval_s.clamp(4, 60) * 1_000;
            let sync_epoch = (now_ms / inter_ms) as u32;
            let sync_freq = jump_stay_sync_freq_hz(
                self.cfg.working_freq_hz,
                self.cfg.base_phy,
                sync_epoch,
                self.cfg.region,
                true,
            );
            if sync_freq != self.cfg.working_freq_hz {
                let mask = self.effective_cell_scope_mask();
                let min_ts_ms = self.neg.eviction_watermark_ts_ms();
                self.send_scoped_iblt_sync_frame_with_token(
                    now_ms,
                    u32::MAX,
                    mask,
                    min_ts_ms,
                    PhyLeaseToken::ScheduledSyncHop { freq_hz: sync_freq },
                    out,
                );
                self.last_inter_anchor_sync_ms = now_ms;
                return;
            }
        }

        let full_fp = self.neg.fingerprint_range(0, u32::MAX, &self.crypto);
        // Find next audible hilltop neighbor whose peer_neg_fp != full_fp
        let mut target_idx: Option<usize> = None;
        let start = self.inter_anchor_rr % MAX_NEIGHBORS;
        let mut off = 0usize;
        while off < MAX_NEIGHBORS {
            let idx = (start + off) % MAX_NEIGHBORS;
            let nb = &self.neighbors[idx];
            if nb.occupied
                && nb.is_hilltop
                && now_ms.saturating_sub(nb.last_heard_ms) <= 240_000
                && nb.last_snr_db_x4.0 >= demod_snr_x4(self.cfg.base_phy)
                && nb.peer_neg_fp != full_fp
            {
                target_idx = Some(idx);
                self.inter_anchor_rr = (idx + 1) % MAX_NEIGHBORS;
                break;
            }
            off += 1;
        }
        let Some(t_idx) = target_idx else {
            return;
        };
        let target_uid = self.neighbors[t_idx].uid;
        let peer_fp = self.neighbors[t_idx].peer_neg_fp;
        let min_ts_ms = self.neg.eviction_watermark_ts_ms();
        match self.cfg.reconcile_mode {
            InterAnchorReconcileMode::RatelessIblt => {
                let mask = self.effective_cell_scope_mask();
                self.send_rateless_iblt_batch(
                    now_ms,
                    target_uid,
                    mask,
                    min_ts_ms,
                    0,
                    crate::rateless_iblt::RATELESS_INIT_SYMS,
                    out,
                );
            }
            InterAnchorReconcileMode::ScopedIblt20 => {
                let mask = self.effective_cell_scope_mask();
                self.send_scoped_iblt_sync_frame(now_ms, target_uid, mask, min_ts_ms, out);
            }
            InterAnchorReconcileMode::UnfilteredIblt20 => {
                self.send_iblt_sync_frame(now_ms, target_uid, out);
            }
            InterAnchorReconcileMode::Negentropy => {
                let lo_ts = self.neg.oldest_ts_delta_ms();
                let hi_ts = ((now_ms as u32).saturating_add(10))
                    .max(lo_ts.saturating_add(1))
                    .min(MAX_EPOCH_TS_DELTA_MS);
                self.send_neg_sync_frame(
                    now_ms, lo_ts, hi_ts, &peer_fp, 0, target_uid, true, false, false, out,
                );
            }
        }
        self.last_inter_anchor_sync_ms = now_ms;
    }

    /// Build a 20-cell IBLT sketch over all live `event_id`s currently in `self.neg`.
    pub(super) fn build_local_iblt20(&self) -> crate::iblt::Iblt20 {
        self.build_scoped_iblt20(crate::iblt::ScopeMask64::ALL, 0)
    }

    /// Build a 20-cell IBLT sketch over live `event_id`s in `self.neg` matching `scope_mask`
    /// and `ts_delta_ms >= min_ts_ms` (eviction watermark).
    pub(super) fn build_scoped_iblt20(
        &self,
        scope_mask: crate::iblt::ScopeMask64,
        min_ts_ms: u32,
    ) -> crate::iblt::Iblt20 {
        let mut iblt = crate::iblt::Iblt20::new();
        let filter = !scope_mask.is_all();
        let items = self.neg.as_slice();
        let mut i = 0;
        while i < items.len() {
            if items[i].ts_delta_ms >= min_ts_ms {
                let eid = u32::from_le_bytes([
                    items[i].id[0],
                    items[i].id[1],
                    items[i].id[2],
                    items[i].id[3],
                ]);
                if !filter || scope_mask.contains(self.item_scope_id(eid)) {
                    iblt.insert(eid);
                }
            }
            i += 1;
        }
        iblt
    }

    /// Send a scope-filtered, watermark-fenced 1-RTT 20-cell IBLT sketch (`0x64`, `197 B` body).
    pub(super) fn send_scoped_iblt_sync_frame(
        &mut self,
        now_ms: u64,
        dst_uid: u32,
        scope_mask: crate::iblt::ScopeMask64,
        min_ts_ms: u32,
        out: &mut dyn OutputSink,
    ) {
        let tok = self.active_inter_anchor_phy_token(now_ms);
        self.send_scoped_iblt_sync_frame_with_token(
            now_ms, dst_uid, scope_mask, min_ts_ms, tok, out,
        );
    }

    fn send_scoped_iblt_sync_frame_with_token(
        &mut self,
        now_ms: u64,
        dst_uid: u32,
        scope_mask: crate::iblt::ScopeMask64,
        min_ts_ms: u32,
        tok: PhyLeaseToken,
        out: &mut dyn OutputSink,
    ) {
        let frame_body = crate::iblt::ScopedIblt20Frame {
            scope_mask,
            view_seq: self.mmr.head_seq,
            min_ts_ms,
            sketch: self.build_scoped_iblt20(scope_mask, min_ts_ms),
        };
        let mut body = [0u8; crate::iblt::SCOPED_IBLT_WIRE_LEN];
        let Some(blen) = frame_body.encode(&mut body) else {
            return;
        };
        let hdr = FrameHeader {
            msg_type: MsgType::NegSyncFrame as u8,
            proto_ver: 1,
            src_node: self.cfg.node_uid,
            dst_node: dst_uid,
            epoch: self.active_epoch,
            flags_suite: FLAG_NEG_INTER_ANCHOR,
            scope_id: None,
        };
        let mut frame = [0u8; MAX_INNER_MTU];
        if let Ok(len) = encode_frame(HeaderProfile::Baseline, &hdr, &body[..blen], &mut frame) {
            let _ = self.try_transmit_or_queue_ctrl(
                now_ms,
                tok,
                false,
                false,
                TxTrafficClass::ControlSync,
                if dst_uid == u32::MAX {
                    None
                } else {
                    Some(dst_uid)
                },
                &frame[..len],
                out,
            );
        }
    }

    /// Build a slice of Rateless IBLT symbols `[start_sym, start_sym + count)` over `self.neg`
    /// items matching `scope_mask` and `ts_delta_ms >= min_ts_ms` (eviction watermark).
    pub(super) fn fill_scoped_rateless_symbols(
        &self,
        scope_mask: crate::iblt::ScopeMask64,
        min_ts_ms: u32,
        start_sym: u16,
        dst: &mut [crate::rateless_iblt::RatelessSymbol],
    ) {
        let filter = !scope_mask.is_all();
        let items = self.neg.as_slice();
        let mut i = 0;
        while i < items.len() {
            if items[i].ts_delta_ms >= min_ts_ms {
                let eid = u32::from_le_bytes([
                    items[i].id[0],
                    items[i].id[1],
                    items[i].id[2],
                    items[i].id[3],
                ]);
                if !filter || scope_mask.contains(self.item_scope_id(eid)) {
                    crate::rateless_iblt::apply_key_to_symbol_range(eid, 1, start_sym, dst);
                }
            }
            i += 1;
        }
    }

    /// Send a scope-filtered, watermark-fenced Rateless IBLT symbol batch (`0x65`, `93 B` initial/step).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn send_rateless_iblt_batch(
        &mut self,
        now_ms: u64,
        dst_uid: u32,
        scope_mask: crate::iblt::ScopeMask64,
        min_ts_ms: u32,
        start_sym: u16,
        count: usize,
        out: &mut dyn OutputSink,
    ) {
        let cap_left = crate::rateless_iblt::RATELESS_MAX_SYMS.saturating_sub(start_sym as usize);
        let sym_count = count
            .min(crate::rateless_iblt::RATELESS_MAX_PER_FRAME)
            .min(cap_left);
        if sym_count == 0 {
            return;
        }
        let mut syms = [crate::rateless_iblt::RatelessSymbol::ZERO;
            crate::rateless_iblt::RATELESS_MAX_PER_FRAME];
        self.fill_scoped_rateless_symbols(scope_mask, min_ts_ms, start_sym, &mut syms[..sym_count]);
        let rhdr = crate::rateless_iblt::RatelessIbltHeader {
            scope_mask,
            view_seq: self.mmr.head_seq,
            min_ts_ms,
            start_sym,
            sym_count: sym_count as u8,
            flags: 0,
        };
        let mut body = [0u8; crate::rateless_iblt::RATELESS_HDR_LEN
            + crate::rateless_iblt::RATELESS_MAX_PER_FRAME
                * crate::rateless_iblt::RATELESS_SYM_WIRE_LEN];
        let Some(blen) = rhdr.encode_frame(&syms[..sym_count], &mut body) else {
            return;
        };
        let hdr = FrameHeader {
            msg_type: MsgType::NegSyncFrame as u8,
            proto_ver: 1,
            src_node: self.cfg.node_uid,
            dst_node: dst_uid,
            epoch: self.active_epoch,
            flags_suite: FLAG_NEG_INTER_ANCHOR,
            scope_id: None,
        };
        let mut frame = [0u8; MAX_INNER_MTU];
        if let Ok(len) = encode_frame(HeaderProfile::Baseline, &hdr, &body[..blen], &mut frame) {
            let tok = self.active_inter_anchor_phy_token(now_ms);
            let _ = self.try_transmit_or_queue_ctrl(
                now_ms,
                tok,
                false,
                false,
                TxTrafficClass::ControlSync,
                Some(dst_uid),
                &frame[..len],
                out,
            );
        }
    }

    /// Send a `21 B` `RATELESS_FLAG_MORE_REQ` continuation request to stream the next batch.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn send_rateless_more_req(
        &mut self,
        now_ms: u64,
        dst_uid: u32,
        scope_mask: crate::iblt::ScopeMask64,
        view_seq: u32,
        min_ts_ms: u32,
        next_start_sym: u16,
        out: &mut dyn OutputSink,
    ) {
        let rhdr = crate::rateless_iblt::RatelessIbltHeader {
            scope_mask,
            view_seq,
            min_ts_ms,
            start_sym: next_start_sym,
            sym_count: 0,
            flags: crate::rateless_iblt::RATELESS_FLAG_MORE_REQ,
        };
        let mut body = [0u8; crate::rateless_iblt::RATELESS_HDR_LEN];
        let Some(blen) = rhdr.encode_frame(&[], &mut body) else {
            return;
        };
        let hdr = FrameHeader {
            msg_type: MsgType::NegSyncFrame as u8,
            proto_ver: 1,
            src_node: self.cfg.node_uid,
            dst_node: dst_uid,
            epoch: self.active_epoch,
            flags_suite: FLAG_NEG_INTER_ANCHOR,
            scope_id: None,
        };
        let mut frame = [0u8; MAX_INNER_MTU];
        if let Ok(len) = encode_frame(HeaderProfile::Baseline, &hdr, &body[..blen], &mut frame) {
            let tok = self.active_inter_anchor_phy_token(now_ms);
            let _ = self.try_transmit_or_queue_ctrl(
                now_ms,
                tok,
                false,
                false,
                TxTrafficClass::ControlSync,
                Some(dst_uid),
                &frame[..len],
                out,
            );
        }
    }

    /// Send a 1-RTT 20-cell IBLT sketch (`185 B` body) to a peer hilltop anchor.
    pub(super) fn send_iblt_sync_frame(
        &mut self,
        now_ms: u64,
        dst_uid: u32,
        out: &mut dyn OutputSink,
    ) {
        let iblt = self.build_local_iblt20();
        let mut body = [0u8; 5 + crate::iblt::IBLT_WIRE_LEN];
        body[0] = NEG_SUBTYPE_IBLT_20;
        body[1..5].copy_from_slice(&self.mmr.head_seq.to_le_bytes());
        if iblt.encode(&mut body[5..]).is_none() {
            return;
        }
        let hdr = FrameHeader {
            msg_type: MsgType::NegSyncFrame as u8,
            proto_ver: 1,
            src_node: self.cfg.node_uid,
            dst_node: dst_uid,
            epoch: self.active_epoch,
            flags_suite: FLAG_NEG_INTER_ANCHOR,
            scope_id: None,
        };
        let mut frame = [0u8; MAX_INNER_MTU];
        if let Ok(len) = encode_frame(HeaderProfile::Baseline, &hdr, &body, &mut frame) {
            let tok = self.active_inter_anchor_phy_token(now_ms);
            let _ = self.try_transmit_or_queue_ctrl(
                now_ms,
                tok,
                false,
                false,
                TxTrafficClass::ControlSync,
                Some(dst_uid),
                &frame[..len],
                out,
            );
        }
    }

    pub(super) fn on_ferry_sync(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        if self.cfg.role != NodeRoleKind::MobileFerry
            || !self.radio.ferry_sync_timer.try_fire_or_unarmed(now_ms)
        {
            return;
        }
        let interval = self.cfg.ferry_sync_interval_ms.max(5_000);
        let next_at = now_ms.saturating_add(interval);
        if (self.cfg.sim.sim_duration_ms == 0 || next_at < self.cfg.sim.sim_duration_ms)
            && self.radio.ferry_sync_timer.replace_arm(next_at)
        {
            let _ = out.push(NodeOutput::SetTimer {
                at_ms: next_at,
                timer_id: TimerId::FerrySync,
            });
        }
        let mut best: Option<(u32, i16)> = None;
        let mut i = 0;
        while i < MAX_TRACKED_ANCHORS {
            let a = &self.tracked_anchors[i];
            if a.occupied
                && !a.is_micro_anchor
                && now_ms.saturating_sub(a.last_heard_ms) <= 60_000
                && a.last_snr_db_x4.0 >= demod_snr_x4(self.cfg.base_phy)
                && best.is_none_or(|(_, bs)| a.last_snr_db_x4.0 > bs)
            {
                best = Some((a.peer_uid, a.last_snr_db_x4.0));
            }
            i += 1;
        }
        let Some((dst_uid, _)) = best else {
            return;
        };
        let hi_ts = ((now_ms as u32).saturating_add(10)).min(MAX_EPOCH_TS_DELTA_MS);
        let mut sentinel_fp = [0xFFu8; 16];
        if self.neg.fingerprint_range(0, hi_ts, &self.crypto) == sentinel_fp {
            sentinel_fp[0] ^= 0x01;
        }
        self.open_rx_listen(
            now_ms,
            self.cfg.working_freq_hz,
            self.cfg.base_phy,
            now_ms.saturating_add(1_500),
            false,
            out,
        );
        self.send_neg_sync_frame(
            now_ms,
            0,
            hi_ts,
            &sentinel_fp,
            0,
            dst_uid,
            false,
            true,
            self.neg.is_empty(),
            out,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn send_neg_sync_frame(
        &mut self,
        now_ms: u64,
        lo_ts: u32,
        hi_ts: u32,
        peer_fp: &[u8; 16],
        depth: u8,
        dst_uid: u32,
        is_inter_anchor: bool,
        is_ferry: bool,
        force_mode2_if_small: bool,
        out: &mut dyn OutputSink,
    ) {
        let hi_clamped = hi_ts.clamp(lo_ts.saturating_add(1), MAX_EPOCH_TS_DELTA_MS);
        let mut neg_buf = [0u8; MAX_INNER_MTU];
        let neg_len = if force_mode2_if_small {
            let mut ids = [[0u8; 16]; 12];
            let mut cnt = 0usize;
            let items = self.neg.as_slice();
            let mut i = 0;
            while i < items.len() {
                if items[i].ts_delta_ms >= lo_ts && items[i].ts_delta_ms < hi_clamped {
                    if cnt < max_mode2_ids(HeaderProfile::Baseline) {
                        ids[cnt] = items[i].id;
                        cnt += 1;
                    } else {
                        cnt = usize::MAX;
                        break;
                    }
                }
                i += 1;
            }
            if cnt <= max_mode2_ids(HeaderProfile::Baseline) {
                let Ok(n) = encode_neg_mode2(
                    HeaderProfile::Baseline,
                    hi_clamped as u64,
                    &ids[..cnt],
                    &mut neg_buf,
                ) else {
                    return;
                };
                n
            } else {
                let Some(n) = self.encode_neg_mode1_bounded(lo_ts, hi_clamped, &mut neg_buf) else {
                    return;
                };
                n
            }
        } else {
            let local_fp = self.neg.fingerprint_range(lo_ts, hi_clamped, &self.crypto);
            if local_fp == *peer_fp {
                return;
            }
            let items = self.neg.as_slice();
            let mut in_range = 0usize;
            let mut i = 0;
            while i < items.len() {
                if items[i].ts_delta_ms >= lo_ts && items[i].ts_delta_ms < hi_clamped {
                    in_range += 1;
                }
                i += 1;
            }
            if in_range <= max_mode2_ids(HeaderProfile::Baseline) {
                let mut ids = [[0u8; 16]; 12];
                let mut c = 0usize;
                let mut j = 0;
                while j < items.len() && c < 12 {
                    if items[j].ts_delta_ms >= lo_ts && items[j].ts_delta_ms < hi_clamped {
                        ids[c] = items[j].id;
                        c += 1;
                    }
                    j += 1;
                }
                let Ok(n) = encode_neg_mode2(
                    HeaderProfile::Baseline,
                    hi_clamped as u64,
                    &ids[..c],
                    &mut neg_buf,
                ) else {
                    return;
                };
                n
            } else {
                let Some(n) = self.encode_neg_mode1_bounded(lo_ts, hi_clamped, &mut neg_buf) else {
                    return;
                };
                n
            }
        };

        if 6 + neg_len > HeaderProfile::Baseline.max_payload() {
            return;
        }
        let mut body = [0u8; 216];
        body[0..4].copy_from_slice(&lo_ts.to_le_bytes());
        body[4] = depth;
        body[5] = 0; // req_phy_hint
        body[6..6 + neg_len].copy_from_slice(&neg_buf[..neg_len]);

        let mut flags_suite = 0x01u8;
        if is_inter_anchor {
            flags_suite |= FLAG_NEG_INTER_ANCHOR;
        }
        if is_ferry {
            flags_suite |= FLAG_NEG_FERRY;
        }

        let hdr = FrameHeader {
            msg_type: MsgType::NegSyncFrame as u8,
            proto_ver: 1,
            src_node: self.cfg.node_uid,
            dst_node: dst_uid,
            epoch: self.active_epoch,
            flags_suite,
            scope_id: None,
        };
        let mut frame = [0u8; MAX_INNER_MTU];
        if let Ok(len) = encode_frame(
            HeaderProfile::Baseline,
            &hdr,
            &body[..6 + neg_len],
            &mut frame,
        ) {
            let class = if is_ferry {
                TxTrafficClass::Ferry
            } else {
                TxTrafficClass::ControlSync
            };
            let phy_token = if is_inter_anchor {
                self.active_inter_anchor_phy_token(now_ms)
            } else {
                PhyLeaseToken::Base
            };
            let _ = self.try_transmit_or_queue_ctrl(
                now_ms,
                phy_token,
                false,
                false,
                class,
                Some(dst_uid),
                &frame[..len],
                out,
            );
        }
    }

    fn encode_neg_mode1_bounded(
        &self,
        lo_ts: u32,
        hi_ts: u32,
        out_buf: &mut [u8; MAX_INNER_MTU],
    ) -> Option<usize> {
        let span = hi_ts.saturating_sub(lo_ts);
        let max_k = if lo_ts > 0 { 6 } else { 7 };
        let k = self
            .cfg
            .neg_mode1_split_k
            .clamp(2, max_k)
            .min(span as usize);
        if k >= 2 && span >= k as u32 {
            let mut ranges = [NegRangeFp::ZERO; 7];
            let mut prev_t = lo_ts;
            let mut i = 1usize;
            while i <= k {
                let up_t = if i == k {
                    hi_ts
                } else {
                    let cand = lo_ts + ((span as u64 * i as u64) / (k as u64)) as u32;
                    cand.max(prev_t + 1).min(hi_ts - (k - i) as u32)
                };
                ranges[i - 1] = NegRangeFp {
                    upper_ts_delta_ms: up_t,
                    id_prefix: [0; 4],
                    fingerprint: self.neg.fingerprint_range_bound(
                        prev_t,
                        [0; 4],
                        up_t,
                        [0; 4],
                        &self.crypto,
                    ),
                };
                prev_t = up_t;
                i += 1;
            }
            encode_neg_mode1_with_skip(
                HeaderProfile::Baseline,
                lo_ts,
                [0; 4],
                &ranges[..k],
                out_buf,
            )
            .ok()
        } else {
            let mid_p = [0x80, 0x00, 0x00, 0x00];
            let ranges = [
                NegRangeFp {
                    upper_ts_delta_ms: lo_ts,
                    id_prefix: mid_p,
                    fingerprint: self.neg.fingerprint_range_bound(
                        lo_ts,
                        [0; 4],
                        lo_ts,
                        mid_p,
                        &self.crypto,
                    ),
                },
                NegRangeFp {
                    upper_ts_delta_ms: hi_ts,
                    id_prefix: [0; 4],
                    fingerprint: self.neg.fingerprint_range_bound(
                        lo_ts,
                        mid_p,
                        hi_ts,
                        [0; 4],
                        &self.crypto,
                    ),
                },
            ];
            encode_neg_mode1_with_skip(HeaderProfile::Baseline, lo_ts, [0; 4], &ranges, out_buf)
                .ok()
        }
    }

    /// Cache received item metadata in `self.item_meta` on leaves (which don't append to `mmr`)
    /// so leaves can deterministically reconstruct known items during GF(256) coded repair.
    pub(super) fn cache_leaf_item_meta(&mut self, meta: CompactItemMeta) {
        if W == 0 || self.is_infra_role() || self.cfg.role == NodeRoleKind::MobileFerry {
            return;
        }
        let slot = (meta.event_id as usize) % W;
        self.item_meta[slot] = meta;
    }

    /// Deterministically encode a single item (`event_id`) into canonical bytes for GF(256)
    /// SACK-driven coded repair (`<= RLNC_REPAIR_MAX_ITEM_LEN`). Both anchor and leaf produce
    /// bit-for-bit identical bytes for any item they both hold.
    pub(super) fn encode_canonical_repair_item(
        &self,
        event_id: u32,
        out: &mut [u8; crate::rlnc::RLNC_REPAIR_MAX_ITEM_LEN],
    ) -> Option<usize> {
        let meta = self.lookup_item_meta(event_id);
        if !meta.occupied || meta.event_id != event_id {
            return None;
        }
        if let Some(rid) = meta.record_id {
            if let Some((idx, body)) = self.record_store.get(&rid) {
                if body.len() > INLINE_BODY_MAX_LEN {
                    return None;
                }
                let mut tmp_idx = [0u8; crate::records::RECORD_INDEX_MAX_LEN];
                let idx_len = idx.encode(&mut tmp_idx).ok()?;
                let total = 1 + 4 + 4 + 4 + 1 + 1 + idx_len + 1 + body.len();
                if total > crate::rlnc::RLNC_REPAIR_MAX_ITEM_LEN {
                    return None;
                }
                out[0] = 0x01;
                out[1..5].copy_from_slice(&meta.event_id.to_le_bytes());
                out[5..9].copy_from_slice(&meta.origin_uid.to_le_bytes());
                out[9..13].copy_from_slice(&meta.ts_delta_ms.to_le_bytes());
                out[13] = meta.priority_flags;
                out[14] = idx_len as u8;
                out[15..15 + idx_len].copy_from_slice(&tmp_idx[..idx_len]);
                let blen_off = 15 + idx_len;
                out[blen_off] = body.len() as u8;
                out[blen_off + 1..blen_off + 1 + body.len()].copy_from_slice(body);
                return Some(total);
            }
            return None;
        }
        // Non-record compact item (`14 B`).
        out[0] = 0x00;
        out[1..5].copy_from_slice(&meta.event_id.to_le_bytes());
        out[5..9].copy_from_slice(&meta.origin_uid.to_le_bytes());
        out[9..13].copy_from_slice(&meta.ts_delta_ms.to_le_bytes());
        out[13] = meta.priority_flags;
        Some(14)
    }

    /// Inverse of `encode_canonical_repair_item` (strict length check, zero trailing bytes).
    pub(super) fn decode_canonical_repair_item(src: &[u8]) -> Option<DecodedRepairItem<'_>> {
        if src.len() < 14 {
            return None;
        }
        let kind = src[0];
        let event_id = u32::from_le_bytes([src[1], src[2], src[3], src[4]]);
        let origin_uid = u32::from_le_bytes([src[5], src[6], src[7], src[8]]);
        let ts_delta_ms = u32::from_le_bytes([src[9], src[10], src[11], src[12]]);
        let priority_flags = src[13];
        if kind == 0x00 {
            if src.len() != 14 {
                return None;
            }
            return Some(DecodedRepairItem {
                meta: CompactItemMeta {
                    event_id,
                    origin_uid,
                    ts_delta_ms,
                    priority_flags,
                    occupied: true,
                    record_id: None,
                },
                record: None,
            });
        }
        if kind != 0x01 || src.len() < 16 {
            return None;
        }
        let idx_len = src[14] as usize;
        if idx_len == 0 || 15 + idx_len + 1 > src.len() {
            return None;
        }
        let (idx, used) = RecordIndex::decode(&src[15..15 + idx_len]).ok()?;
        if used != idx_len {
            return None;
        }
        let blen_off = 15 + idx_len;
        let blen = src[blen_off] as usize;
        if blen_off + 1 + blen != src.len() || blen > INLINE_BODY_MAX_LEN {
            return None;
        }
        let body = &src[blen_off + 1..];
        let meta = CompactItemMeta {
            event_id,
            origin_uid,
            ts_delta_ms,
            priority_flags,
            occupied: true,
            record_id: Some(idx.record_id),
        };
        Some(DecodedRepairItem {
            meta,
            record: Some((idx, body)),
        })
    }

    /// Check if anchor sequence `seq` is eligible for SACK-driven GF(256) coded repair,
    /// returning `Some(scope_id)` (`0` for unscoped items) or `None` if ineligible/oversized.
    pub(super) fn repair_candidate_scope(&self, seq: u32) -> Option<u32> {
        let item = self.mmr.item_at_seq(seq)?;
        let eid = u32::from_le_bytes([item.id[0], item.id[1], item.id[2], item.id[3]]);
        let mut tmp = [0u8; crate::rlnc::RLNC_REPAIR_MAX_ITEM_LEN];
        let _ = self.encode_canonical_repair_item(eid, &mut tmp)?;
        let meta = self.lookup_item_meta(eid);
        if let Some(rid) = meta.record_id {
            if let Some((idx, _)) = self.record_store.get(&rid) {
                return Some(idx.scope_id);
            }
        }
        Some(0)
    }

    /// Encode and broadcast 1 SACK-driven GF(256) IDNC Coded Repair `DataBundle` frame
    /// (`FLAG_CHUNK_RLNC` with `FLAG_CHUNKED` clear) healing `>= 2` leaves simultaneously.
    pub(super) fn send_coded_repair_frame(
        &mut self,
        now_ms: u64,
        plan: &CodedRepairPlan,
        out: &mut dyn OutputSink,
    ) -> bool {
        let k = plan.k as usize;
        if !(2..=crate::rlnc::RLNC_MAX_K).contains(&k) {
            return false;
        }
        let Some(tx_idle) = self.try_mint_tx_idle_permit() else {
            return false;
        };
        let mut raw_bufs = [[0u8; crate::rlnc::RLNC_REPAIR_MAX_ITEM_LEN]; crate::rlnc::RLNC_MAX_K];
        let mut lens = [0usize; crate::rlnc::RLNC_MAX_K];
        let mut eids = [0u32; crate::rlnc::RLNC_MAX_K];
        let mut item_lens = [0u8; crate::rlnc::RLNC_MAX_K];
        let mut sum_lens = 0usize;
        let mut i = 0usize;
        while i < k {
            let Some(item) = self.mmr.item_at_seq(plan.seqs[i]) else {
                return false;
            };
            let eid = u32::from_le_bytes([item.id[0], item.id[1], item.id[2], item.id[3]]);
            let Some(len) = self.encode_canonical_repair_item(eid, &mut raw_bufs[i]) else {
                return false;
            };
            eids[i] = eid;
            lens[i] = len;
            item_lens[i] = len as u8;
            sum_lens = sum_lens.saturating_add(len);
            i += 1;
        }
        // Strict airtime-savings gate: only emit a standalone coded repair frame when the `k`
        // complementary items physically cannot fit together inside one uncoded `DataBundle`
        // (`SINGLE_FRAME_BUNDLE_PAYLOAD_MAX = 209 B`). Otherwise a single uncoded multi-item
        // `DataBundle` already delivers all `k` items (plus any neighbors) in 1 TX with zero
        // follow-up flush overhead!
        if sum_lens <= SINGLE_FRAME_BUNDLE_PAYLOAD_MAX {
            return false;
        }
        let mut pkts: [&[u8]; crate::rlnc::RLNC_MAX_K] = [&[]; crate::rlnc::RLNC_MAX_K];
        let mut p = 0usize;
        while p < k {
            pkts[p] = &raw_bufs[p][..lens[p]];
            p += 1;
        }
        let gen_id = (self.stats.sack_repairs_sent.wrapping_add(1) & 0xFFFF) as u16;
        let mut coeffs = [0u8; crate::rlnc::RLNC_MAX_K];
        let mut coded_payload = [0u8; crate::rlnc::RLNC_MAX_PAYLOAD];
        let Some(max_len) =
            crate::rlnc::rlnc_encode_packet(gen_id, 0, &pkts[..k], &mut coeffs, &mut coded_payload)
        else {
            return false;
        };
        let rhdr = crate::rlnc::CodedRepairHeader {
            gen_id,
            coded_idx: 0,
            k: k as u8,
            seq_deltas: plan.seq_deltas,
            eids,
            item_lens,
        };
        let mut body = [0u8; MAX_INNER_MTU];
        let bh = crate::codec::DataBundleHeader {
            cell_id: self.cell_id.0,
            base_seq: plan.base_seq,
            count: k as u8,
            flags: crate::codec::FLAG_CHUNK_RLNC,
        };
        let mut bh_bytes = [0u8; crate::codec::DATA_BUNDLE_HDR_LEN];
        bh.encode(&mut bh_bytes);
        body[..crate::codec::DATA_BUNDLE_HDR_LEN].copy_from_slice(&bh_bytes);
        let bh_len = crate::codec::DATA_BUNDLE_HDR_LEN;
        let Some(r_len) = rhdr.encode(&coded_payload[..max_len], &mut body[bh_len..]) else {
            return false;
        };
        let body_len = bh_len + r_len;
        let hdr = FrameHeader {
            msg_type: MsgType::DataBundle as u8,
            proto_ver: 1,
            src_node: self.cfg.node_uid,
            dst_node: u32::MAX,
            epoch: self.active_epoch,
            flags_suite: 0x01,
            scope_id: None,
        };
        let mut frame = [0u8; MAX_INNER_MTU];
        let Ok(flen) = encode_frame(HeaderProfile::Baseline, &hdr, &body[..body_len], &mut frame)
        else {
            return false;
        };
        if self
            .try_transmit_immediate_frame(
                tx_idle,
                now_ms,
                PhyLeaseToken::Base,
                false,
                false,
                TxTrafficClass::P1,
                None,
                &frame[..flen],
                out,
            )
            .is_ok()
        {
            self.stats.sack_repairs_sent = self.stats.sack_repairs_sent.saturating_add(1);
            true
        } else {
            false
        }
    }
}
