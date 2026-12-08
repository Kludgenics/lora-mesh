//! Stage 1 `MMR-Cursor` (`MAX_PEAKS = 32`), Stage 2 `Negentropy-LoRa (0x61)` hybrid set
//! reconciliation, and `1-Hop Micro-Anchor / Unicast Proxy` policy.
//! Fixed-size `#![no_std]` buffers sized for `nRF52840` SRAM budgets.
//!
//! Spec: `docs/01-architecture-and-reconciliation.md` §1.2, `docs/07-sram-budgets-and-memory-safety.md` §1.3
//! Formal: `formal/alloy/lora_topology_and_bridge.als` (`NoMicroAnchorChaining`, `OpaqueMicroAnchorIsolation`),
//!         `formal/quint/lora_reconcile.qnt` (`syncViaNegentropy`, `inv_micro_anchor_one_hop_and_no_beacon`),
//!         `kani_proofs.rs` (`proof_negentropy_range_split_terminates_and_fits_mtu`,
//!                           `proof_mmr_wraparound_and_cursor_order_no_panic`,
//!                           `proof_negentropy_mode2_roundtrip_and_diff_soundness`,
//!                           `proof_micro_anchor_one_hop_opaque_no_beacon`)

use crate::codec::{
    decode_varint_u32, encode_varint_u32, CodecError, HeaderProfile, MsgType, SyncCursorReq,
    MAX_INNER_MTU, NEGENTROPY_VERSION,
};

/// Fits in <= 4 B LEB128 varint (~74.5 h per epoch in ms).
pub const MAX_EPOCH_TS_DELTA_MS: u32 = (1 << 28) - 1;
/// Maximum bagged MMR peaks for `u32` sequence numbers.
pub const MAX_PEAKS: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MmrError {
    HistoryEvicted,
    BufferTooSmall,
    ZeroCapacity,
}

/// Overflow-free midpoint and strict sub-range progress for Negentropy range splitting.
pub fn split_range_mid(lo: u32, hi: u32) -> Option<u32> {
    if hi <= lo.saturating_add(1) {
        return None;
    }
    let mid = lo + (hi - lo) / 2;
    Some(mid)
}

/// Overflow-free midpoint over 4-byte big-endian `id_prefix` for timestamp-tie sub-splitting.
pub fn split_prefix_mid(lo: [u8; 4], hi: [u8; 4]) -> Option<[u8; 4]> {
    let a = u32::from_be_bytes(lo);
    let b = u32::from_be_bytes(hi);
    split_range_mid(a, b).map(|m| m.to_be_bytes())
}

/// Wire bytes for `range_count` Mode-1 Fingerprint entries (`25 B/entry + 1 B version`).
pub const fn negentropy_mode1_wire_bytes(range_count: usize) -> usize {
    1 + range_count * 25
}

/// Wire bytes for `id_count` Mode-2 16-byte Short-ID entries.
pub const fn negentropy_mode2_wire_bytes(id_count: usize) -> usize {
    1 + 6 + 1 + 1 + id_count * 16
}

/// Maximum Mode-1 ranges fitting in one `<= 237 B` frame for a given header profile.
pub const fn max_mode1_ranges(profile: HeaderProfile) -> usize {
    match profile {
        HeaderProfile::Baseline | HeaderProfile::FullAead => 8,
        HeaderProfile::ScopedAead => 7,
    }
}

/// Maximum Mode-2 16-byte IDs fitting in one `<= 237 B` frame for a given header profile.
pub const fn max_mode2_ids(profile: HeaderProfile) -> usize {
    match profile {
        HeaderProfile::Baseline | HeaderProfile::FullAead => 12,
        HeaderProfile::ScopedAead => 11,
    }
}

/// Compact 16-byte item identifier (truncated SHA-256) + epoch-relative timestamp.
/// Canonical ordering is strictly `(ts_delta_ms, id)` for deterministic tie-breaking.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SyncItem {
    pub ts_delta_ms: u32,
    pub id: [u8; 16],
}

impl SyncItem {
    pub const EMPTY: Self = Self {
        ts_delta_ms: 0,
        id: [0u8; 16],
    };

    pub const fn id_prefix(&self) -> [u8; 4] {
        [self.id[0], self.id[1], self.id[2], self.id[3]]
    }
}

#[inline]
fn mmr_hash_leaf(seq: u32, item: &SyncItem) -> u64 {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325 ^ (seq as u64);
    h = h.wrapping_mul(0x0000_0100_0000_01B3);
    h ^= item.ts_delta_ms as u64;
    h = h.wrapping_mul(0x0000_0100_0000_01B3);
    let lo = u64::from_le_bytes([
        item.id[0], item.id[1], item.id[2], item.id[3], item.id[4], item.id[5], item.id[6],
        item.id[7],
    ]);
    let hi = u64::from_le_bytes([
        item.id[8],
        item.id[9],
        item.id[10],
        item.id[11],
        item.id[12],
        item.id[13],
        item.id[14],
        item.id[15],
    ]);
    h ^= lo ^ hi.rotate_left(17);
    h.wrapping_mul(0x0000_0100_0000_01B3)
}

#[inline]
fn mmr_merge_peaks(left: u64, right: u64) -> u64 {
    let mut h = left ^ right.rotate_left(23);
    h = h.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    h ^ (h >> 29)
}

/// Stage 1 append-only per-cell MMR cursor log (single writer per cell) with `MAX_PEAKS = 32`
/// peak bagging and wraparound-safe monotonic `u64` write indexing.
pub struct MmrLog<const N: usize> {
    pub cell_id: u32,
    pub head_seq: u32,
    pub state_fp: u64,
    total_appends: u64,
    peaks: [u64; MAX_PEAKS],
    items: [SyncItem; N],
    seqs: [u32; N],
    len: usize,
}

impl<const N: usize> MmrLog<N> {
    pub const fn new(cell_id: u32) -> Self {
        Self {
            cell_id,
            head_seq: 0,
            state_fp: 0xCBF2_9CE4_8422_2325,
            total_appends: 0,
            peaks: [0u64; MAX_PEAKS],
            items: [SyncItem::EMPTY; N],
            seqs: [0; N],
            len: 0,
        }
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub const fn total_appends(&self) -> u64 {
        self.total_appends
    }

    pub const fn peaks(&self) -> &[u64; MAX_PEAKS] {
        &self.peaks
    }

    /// Append a new cell event; updates monotonic `head_seq`, MMR bagged `peaks`, and `state_fp`.
    /// Never underflows even when `head_seq` wraps `u32::MAX -> 0`.
    pub fn append(&mut self, item: SyncItem) -> u32 {
        let write_idx = self.total_appends;
        self.head_seq = self.head_seq.wrapping_add(1);

        // True MMR peak merge along binary carry of `write_idx`
        let mut cur = mmr_hash_leaf(self.head_seq, &item);
        let mut h = 0usize;
        while h + 1 < MAX_PEAKS && ((write_idx >> h) & 1) == 1 {
            cur = mmr_merge_peaks(self.peaks[h], cur);
            self.peaks[h] = 0;
            h += 1;
        }
        if h < MAX_PEAKS {
            self.peaks[h] = cur;
        }

        self.total_appends = write_idx.saturating_add(1);

        // Bag all active peaks from highest to lowest for `state_fp`
        let mut bagged: u64 = 0xCBF2_9CE4_8422_2325 ^ (self.cell_id as u64);
        let mut ph = MAX_PEAKS;
        while ph > 0 {
            ph -= 1;
            if ph < 64 && ((self.total_appends >> ph) & 1) == 1 {
                bagged = mmr_merge_peaks(bagged, self.peaks[ph]);
            }
        }
        self.state_fp = bagged;

        if N > 0 {
            let slot = (write_idx % (N as u64)) as usize;
            self.items[slot] = item;
            self.seqs[slot] = self.head_seq;
            if self.len < N {
                self.len += 1;
            }
        }
        self.head_seq
    }

    /// 16-bit truncated MMR tip for `SYNC_CURSOR_REQ` fork/reset detection.
    pub const fn mmr_tip_trunc(&self) -> u16 {
        (self.state_fp & 0xFFFF) as u16
    }

    /// Oldest sequence number retained in the ring buffer (if non-empty).
    pub const fn oldest_retained_seq(&self) -> Option<u32> {
        if N == 0 || self.len == 0 {
            return None;
        }
        let oldest_idx = self.total_appends.saturating_sub(self.len as u64);
        let slot = (oldest_idx % (N as u64)) as usize;
        Some(self.seqs[slot])
    }

    /// Collect items strictly newer than `since_seq` into `out` in ascending logical `seq` order.
    /// Returns `Err(MmrError::HistoryEvicted)` if `since_seq` predates evicted ring entries so
    /// callers deterministically escalate to Stage-2 Negentropy.
    pub fn deltas_since(&self, since_seq: u32, out: &mut [SyncItem]) -> Result<usize, MmrError> {
        if N == 0 {
            return Err(MmrError::ZeroCapacity);
        }
        if self.len == 0 {
            return Ok(0);
        }
        let start_write_idx = self.total_appends.saturating_sub(self.len as u64);
        if self.total_appends > (self.len as u64) {
            let oldest_slot = (start_write_idx % (N as u64)) as usize;
            let oldest_seq = self.seqs[oldest_slot];
            // Modular eviction check works identically across both wrapped and non-wrapped windows
            let span = self.head_seq.wrapping_sub(oldest_seq);
            let dist_from_head = self.head_seq.wrapping_sub(since_seq);
            if dist_from_head > span && since_seq != oldest_seq.wrapping_sub(1) {
                return Err(MmrError::HistoryEvicted);
            }
        }

        let mut count = 0usize;
        let mut offset = 0usize;
        while offset < self.len && count < out.len() {
            let slot = ((start_write_idx + offset as u64) % (N as u64)) as usize;
            let seq = self.seqs[slot];
            // Strictly newer in modular/monotonic sequence order within window
            let rel_since = seq.wrapping_sub(since_seq);
            if rel_since > 0 && rel_since <= self.len as u32 {
                out[count] = self.items[slot];
                count += 1;
            }
            offset += 1;
        }
        Ok(count)
    }
}

/// Negentropy range mode (0x61 wire protocol).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum NegMode {
    Skip = 0,
    Fingerprint = 1,
    IdList = 2,
}

/// One Mode-1 range fingerprint entry (`<= 25 B` on wire).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NegRangeFp {
    pub upper_ts_delta_ms: u32,
    pub id_prefix: [u8; 4],
    pub fingerprint: [u8; 16],
}

impl NegRangeFp {
    pub const ZERO: Self = Self {
        upper_ts_delta_ms: 0,
        id_prefix: [0; 4],
        fingerprint: [0; 16],
    };
}

/// Compute a 16-byte commutative fingerprint over a slice of `SyncItem`s.
/// Uses 128-bit modular addition + item-count mixing (order-independent, multi-writer safe).
pub fn commutative_fingerprint(items: &[SyncItem]) -> [u8; 16] {
    let mut sum_lo: u64 = 0;
    let mut sum_hi: u64 = 0;
    let mut i = 0;
    while i < items.len() {
        let id = &items[i].id;
        let lo = u64::from_le_bytes([id[0], id[1], id[2], id[3], id[4], id[5], id[6], id[7]]);
        let hi = u64::from_le_bytes([id[8], id[9], id[10], id[11], id[12], id[13], id[14], id[15]]);
        let (new_lo, carry) = sum_lo.overflowing_add(lo);
        sum_lo = new_lo;
        sum_hi = sum_hi.wrapping_add(hi).wrapping_add(carry as u64);
        i += 1;
    }
    let count = items.len() as u64;
    let mixed_lo =
        (sum_lo ^ count.wrapping_mul(0x9E37_79B9_7F4A_7C15)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    let mixed_hi = (sum_hi ^ count.rotate_left(31)).wrapping_mul(0x94D0_49BB_1331_11EB);
    let mut fp = [0u8; 16];
    fp[0..8].copy_from_slice(&mixed_lo.to_le_bytes());
    fp[8..16].copy_from_slice(&mixed_hi.to_le_bytes());
    fp
}

/// Encode a Mode-1 Negentropy-LoRa (`0x61`) frame body into `out` (returns bytes written).
/// Enforces canonical `(upper_ts_delta_ms, id_prefix)` monotonicity on timestamp ties.
pub fn encode_neg_mode1(
    profile: HeaderProfile,
    ranges: &[NegRangeFp],
    out: &mut [u8],
) -> Result<usize, CodecError> {
    if ranges.len() > max_mode1_ranges(profile) {
        return Err(CodecError::PayloadExceedsMtu);
    }
    let max_body = profile.max_payload();
    if out.len() < max_body {
        return Err(CodecError::BufferTooSmall);
    }
    out[0] = NEGENTROPY_VERSION;
    let mut pos = 1;
    let mut prev_ts: u32 = 0;
    let mut prev_prefix: [u8; 4] = [0; 4];
    let mut i = 0;
    while i < ranges.len() {
        let r = &ranges[i];
        if i > 0
            && (r.upper_ts_delta_ms < prev_ts
                || (r.upper_ts_delta_ms == prev_ts && r.id_prefix < prev_prefix))
        {
            return Err(CodecError::NonMonotonicRange);
        }
        let delta = r.upper_ts_delta_ms - prev_ts;
        if delta > MAX_EPOCH_TS_DELTA_MS {
            return Err(CodecError::PayloadExceedsMtu);
        }
        prev_ts = r.upper_ts_delta_ms;
        prev_prefix = r.id_prefix;
        let vn = encode_varint_u32(delta, &mut out[pos..max_body])?;
        pos += vn;
        if pos + 21 > max_body {
            return Err(CodecError::PayloadExceedsMtu);
        }
        out[pos..pos + 4].copy_from_slice(&r.id_prefix);
        pos += 4;
        out[pos] = NegMode::Fingerprint as u8;
        pos += 1;
        out[pos..pos + 16].copy_from_slice(&r.fingerprint);
        pos += 16;
        i += 1;
    }
    Ok(pos)
}

/// Decode Mode-1 Negentropy-LoRa (`0x61`) ranges from a frame body.
pub fn decode_neg_mode1(buf: &[u8], out: &mut [NegRangeFp]) -> Result<usize, CodecError> {
    if buf.is_empty() || buf.len() > MAX_INNER_MTU {
        return Err(CodecError::TruncatedInput);
    }
    if buf[0] != NEGENTROPY_VERSION {
        return Err(CodecError::InvalidVersion);
    }
    let mut pos = 1;
    let mut count = 0;
    let mut acc_ts: u32 = 0;
    let mut prev_prefix: [u8; 4] = [0; 4];
    while pos < buf.len() {
        if count >= out.len() {
            return Err(CodecError::BufferTooSmall);
        }
        let (delta, vn) = decode_varint_u32(&buf[pos..])?;
        pos += vn;
        acc_ts = acc_ts
            .checked_add(delta)
            .ok_or(CodecError::NonMonotonicRange)?;
        if pos + 21 > buf.len() {
            return Err(CodecError::TruncatedInput);
        }
        let id_prefix = [buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]];
        if count > 0 && delta == 0 && id_prefix < prev_prefix {
            return Err(CodecError::NonMonotonicRange);
        }
        prev_prefix = id_prefix;
        pos += 4;
        if buf[pos] != NegMode::Fingerprint as u8 {
            return Err(CodecError::InvalidNegMode);
        }
        pos += 1;
        let mut fp = [0u8; 16];
        fp.copy_from_slice(&buf[pos..pos + 16]);
        pos += 16;
        out[count] = NegRangeFp {
            upper_ts_delta_ms: acc_ts,
            id_prefix,
            fingerprint: fp,
        };
        count += 1;
    }
    Ok(count)
}

/// Encode a Mode-2 Negentropy-LoRa (`0x61`) IdList frame body (`<= 12` or `<= 11` 16B IDs).
pub fn encode_neg_mode2(
    profile: HeaderProfile,
    upper_bound_u48_ms: u64,
    ids: &[[u8; 16]],
    out: &mut [u8],
) -> Result<usize, CodecError> {
    if ids.len() > max_mode2_ids(profile) {
        return Err(CodecError::PayloadExceedsMtu);
    }
    let needed = negentropy_mode2_wire_bytes(ids.len());
    if needed > profile.max_payload() || out.len() < needed {
        return Err(CodecError::PayloadExceedsMtu);
    }
    out[0] = NEGENTROPY_VERSION;
    let ub_bytes = upper_bound_u48_ms.to_le_bytes();
    out[1..7].copy_from_slice(&ub_bytes[0..6]);
    out[7] = NegMode::IdList as u8;
    out[8] = ids.len() as u8;
    let mut pos = 9;
    let mut i = 0;
    while i < ids.len() {
        out[pos..pos + 16].copy_from_slice(&ids[i]);
        pos += 16;
        i += 1;
    }
    Ok(pos)
}

/// Decode a Mode-2 Negentropy-LoRa (`0x61`) IdList frame body.
/// Returns `(upper_bound_u48_ms, id_count)`.
pub fn decode_neg_mode2(buf: &[u8], out_ids: &mut [[u8; 16]]) -> Result<(u64, usize), CodecError> {
    if buf.len() < 9 || buf.len() > MAX_INNER_MTU {
        return Err(CodecError::TruncatedInput);
    }
    if buf[0] != NEGENTROPY_VERSION {
        return Err(CodecError::InvalidVersion);
    }
    if buf[7] != NegMode::IdList as u8 {
        return Err(CodecError::InvalidNegMode);
    }
    let count = buf[8] as usize;
    let expected_len = negentropy_mode2_wire_bytes(count);
    if buf.len() < expected_len {
        return Err(CodecError::TruncatedInput);
    }
    if count > out_ids.len() {
        return Err(CodecError::BufferTooSmall);
    }
    let mut ub = [0u8; 8];
    ub[0..6].copy_from_slice(&buf[1..7]);
    let upper_bound_u48_ms = u64::from_le_bytes(ub);

    let mut pos = 9;
    let mut i = 0;
    while i < count {
        out_ids[i].copy_from_slice(&buf[pos..pos + 16]);
        pos += 16;
        i += 1;
    }
    Ok((upper_bound_u48_ms, count))
}

/// Result of one `NegentropyEngine::reconcile_step` evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NegStepAction {
    /// Fingerprints match — zero further frames needed (`Mode 0 Skip`).
    Converged,
    /// Mismatching range split into sub-ranges (`Mode 1`).
    EmitMode1Ranges { count: usize },
    /// Small mismatching range resolved directly via explicit ID list (`Mode 2`).
    EmitMode2Ids { count: usize },
}

/// Fixed-capacity sorted Negentropy set store (`W = 512` fits in `~10.25 KB` on nRF52840).
pub struct NegentropyStore<const N: usize> {
    items: [SyncItem; N],
    len: usize,
}

impl<const N: usize> NegentropyStore<N> {
    pub const fn new() -> Self {
        Self {
            items: [SyncItem::EMPTY; N],
            len: 0,
        }
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Insert an item in canonical `(ts_delta_ms, id)` sorted order, deduplicating exact matches.
    pub fn insert(&mut self, item: SyncItem) -> bool {
        let mut pos = 0;
        while pos < self.len {
            if self.items[pos] == item {
                return false;
            }
            if self.items[pos] > item {
                break;
            }
            pos += 1;
        }
        if self.len == N {
            if pos == 0 || N == 0 {
                return false;
            }
            let mut i = 0;
            while i + 1 < pos {
                self.items[i] = self.items[i + 1];
                i += 1;
            }
            self.items[pos - 1] = item;
            return true;
        }
        let mut i = self.len;
        while i > pos {
            self.items[i] = self.items[i - 1];
            i -= 1;
        }
        self.items[pos] = item;
        self.len += 1;
        true
    }

    fn bounds_slice(&self, lo_ts: u32, hi_ts: u32) -> (usize, usize) {
        let mut start = 0;
        while start < self.len && self.items[start].ts_delta_ms < lo_ts {
            start += 1;
        }
        let mut end = start;
        while end < self.len && self.items[end].ts_delta_ms < hi_ts {
            end += 1;
        }
        (start, end)
    }

    fn bounds_slice_with_prefix(
        &self,
        lo_ts: u32,
        lo_prefix: [u8; 4],
        hi_ts: u32,
        hi_prefix: [u8; 4],
    ) -> (usize, usize) {
        let mut start = 0;
        while start < self.len {
            let it = &self.items[start];
            let p = it.id_prefix();
            if it.ts_delta_ms < lo_ts || (it.ts_delta_ms == lo_ts && p < lo_prefix) {
                start += 1;
            } else {
                break;
            }
        }
        let mut end = start;
        while end < self.len {
            let it = &self.items[end];
            let p = it.id_prefix();
            if it.ts_delta_ms < hi_ts || (it.ts_delta_ms == hi_ts && p < hi_prefix) {
                end += 1;
            } else {
                break;
            }
        }
        (start, end)
    }

    pub fn fingerprint_range(&self, lo_ts: u32, hi_ts: u32) -> [u8; 16] {
        let (start, end) = self.bounds_slice(lo_ts, hi_ts);
        commutative_fingerprint(&self.items[start..end])
    }

    pub fn fingerprint_range_bound(
        &self,
        lo_ts: u32,
        lo_prefix: [u8; 4],
        hi_ts: u32,
        hi_prefix: [u8; 4],
    ) -> [u8; 16] {
        let (start, end) = self.bounds_slice_with_prefix(lo_ts, lo_prefix, hi_ts, hi_prefix);
        commutative_fingerprint(&self.items[start..end])
    }

    pub fn contains_id(&self, id: &[u8; 16]) -> bool {
        let mut i = 0;
        while i < self.len {
            if self.items[i].id == *id {
                return true;
            }
            i += 1;
        }
        false
    }

    /// Compare a peer's Mode-2 `IdList` within `[lo_ts, hi_ts)` against local store items,
    /// returning `(missing_from_local_count, needed_by_peer_count)`.
    pub fn diff_mode2_ids(
        &self,
        lo_ts: u32,
        hi_ts: u32,
        peer_ids: &[[u8; 16]],
        missing_from_local: &mut [[u8; 16]],
        needed_by_peer: &mut [[u8; 16]],
    ) -> (usize, usize) {
        let (start, end) = self.bounds_slice(lo_ts, hi_ts);
        let local_slice = &self.items[start..end];

        let mut miss_cnt = 0usize;
        let mut p_idx = 0usize;
        while p_idx < peer_ids.len() && miss_cnt < missing_from_local.len() {
            let pid = &peer_ids[p_idx];
            let mut found = false;
            let mut l_idx = 0usize;
            while l_idx < local_slice.len() {
                if local_slice[l_idx].id == *pid {
                    found = true;
                    break;
                }
                l_idx += 1;
            }
            if !found {
                missing_from_local[miss_cnt] = *pid;
                miss_cnt += 1;
            }
            p_idx += 1;
        }

        let mut need_cnt = 0usize;
        let mut l_idx = 0usize;
        while l_idx < local_slice.len() && need_cnt < needed_by_peer.len() {
            let lid = &local_slice[l_idx].id;
            let mut found = false;
            let mut q_idx = 0usize;
            while q_idx < peer_ids.len() {
                if peer_ids[q_idx] == *lid {
                    found = true;
                    break;
                }
                q_idx += 1;
            }
            if !found {
                needed_by_peer[need_cnt] = *lid;
                need_cnt += 1;
            }
            l_idx += 1;
        }
        (miss_cnt, need_cnt)
    }

    /// Execute one Negentropy reconciliation step over `[lo_ts, hi_ts)`.
    /// Delegates to `reconcile_step_bounded` with full `[0; 4]..=[0xFF; 4]` prefix bounds.
    pub fn reconcile_step(
        &self,
        profile: HeaderProfile,
        lo_ts: u32,
        hi_ts: u32,
        peer_fp: &[u8; 16],
        out_frame: &mut [u8],
    ) -> Result<NegStepAction, CodecError> {
        self.reconcile_step_bounded(profile, lo_ts, hi_ts, [0; 4], [0xFF; 4], peer_fp, out_frame)
    }

    /// Execute one Negentropy reconciliation step over bounded `[(lo_ts, lo_prefix), (hi_ts, hi_prefix))`:
    /// compares local fingerprint vs. `peer_fp`; if equal -> `Converged`;
    /// if local count `<= max_mode2_ids(profile)` -> emits `Mode 2` `IdList` into `out_frame`;
    /// otherwise splits by `ts_delta_ms` or recursively by `id_prefix` via `split_prefix_mid` on ties.
    #[allow(clippy::too_many_arguments)]
    pub fn reconcile_step_bounded(
        &self,
        profile: HeaderProfile,
        lo_ts: u32,
        hi_ts: u32,
        lo_prefix: [u8; 4],
        hi_prefix: [u8; 4],
        peer_fp: &[u8; 16],
        out_frame: &mut [u8],
    ) -> Result<NegStepAction, CodecError> {
        let local_fp = self.fingerprint_range_bound(lo_ts, lo_prefix, hi_ts, hi_prefix);
        if local_fp == *peer_fp {
            return Ok(NegStepAction::Converged);
        }
        let (start, end) = self.bounds_slice_with_prefix(lo_ts, lo_prefix, hi_ts, hi_prefix);
        let count = end - start;
        let max_ids = max_mode2_ids(profile);
        if count <= max_ids {
            let mut ids = [[0u8; 16]; 12];
            let mut i = 0;
            while i < count {
                ids[i] = self.items[start + i].id;
                i += 1;
            }
            let _ = encode_neg_mode2(profile, hi_ts as u64, &ids[..count], out_frame)?;
            return Ok(NegStepAction::EmitMode2Ids { count });
        }

        // Split by timestamp when span > 1 ms
        if let Some(mid_ts) = split_range_mid(lo_ts, hi_ts) {
            let fp_lo = self.fingerprint_range_bound(lo_ts, lo_prefix, mid_ts, [0; 4]);
            let fp_hi = self.fingerprint_range_bound(mid_ts, [0; 4], hi_ts, hi_prefix);
            let ranges = [
                NegRangeFp {
                    upper_ts_delta_ms: mid_ts,
                    id_prefix: [0; 4],
                    fingerprint: fp_lo,
                },
                NegRangeFp {
                    upper_ts_delta_ms: hi_ts,
                    id_prefix: hi_prefix,
                    fingerprint: fp_hi,
                },
            ];
            let _ = encode_neg_mode1(profile, &ranges, out_frame)?;
            return Ok(NegStepAction::EmitMode1Ranges { count: 2 });
        }

        // Timestamp tie (`hi_ts <= lo_ts + 1`): sub-split recursively using `split_prefix_mid`
        let mid_opt = if lo_ts < hi_ts {
            split_prefix_mid(lo_prefix, [0xFF; 4])
        } else {
            split_prefix_mid(lo_prefix, hi_prefix)
        };
        if let Some(mid_p) = mid_opt {
            let fp_lo = self.fingerprint_range_bound(lo_ts, lo_prefix, lo_ts, mid_p);
            let fp_hi = self.fingerprint_range_bound(lo_ts, mid_p, hi_ts, hi_prefix);
            let ranges = [
                NegRangeFp {
                    upper_ts_delta_ms: lo_ts,
                    id_prefix: mid_p,
                    fingerprint: fp_lo,
                },
                NegRangeFp {
                    upper_ts_delta_ms: hi_ts,
                    id_prefix: hi_prefix,
                    fingerprint: fp_hi,
                },
            ];
            let _ = encode_neg_mode1(profile, &ranges, out_frame)?;
            return Ok(NegStepAction::EmitMode1Ranges { count: 2 });
        }

        // Prefix atomic tie (hi_prefix <= lo_prefix + 1): emit bounded Mode 2 batch
        let emit_count = count.min(max_ids);
        let mut ids = [[0u8; 16]; 12];
        let mut i = 0;
        while i < emit_count {
            ids[i] = self.items[start + i].id;
            i += 1;
        }
        let _ = encode_neg_mode2(profile, hi_ts as u64, &ids[..emit_count], out_frame)?;
        Ok(NegStepAction::EmitMode2Ids { count: emit_count })
    }

    pub fn as_slice(&self) -> &[SyncItem] {
        &self.items[..self.len]
    }
}

impl<const N: usize> Default for NegentropyStore<N> {
    fn default() -> Self {
        Self::new()
    }
}

// =========================================================================
// 1-Hop Micro-Anchor / Unicast Proxy Policy
// =========================================================================

/// Mesh node role classification including the 1-hop Micro-Anchor Unicast Proxy role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum NodeRoleKind {
    HilltopAnchor = 0,
    MicroAnchor = 1,
    MobileFerry = 2,
    BatteryLeaf = 3,
}

impl NodeRoleKind {
    /// Only Tier-1 `HilltopAnchor` nodes emit periodic beacons, preserving the `< 0.5%` airtime cap.
    pub const fn emits_periodic_beacon(self) -> bool {
        matches!(self, Self::HilltopAnchor)
    }

    /// Meshanthrope forbids blind flood-relay across all node roles (`allows_flood_relay == false`).
    pub const fn allows_flood_relay(self) -> bool {
        false
    }

    /// Maximum extra hops a node may proxy away from a Tier-1 anchor (`1` for `MicroAnchor`, `0` for `BatteryLeaf`).
    pub const fn max_extra_hops_from_anchor(self) -> u8 {
        match self {
            Self::HilltopAnchor => 0,
            Self::MicroAnchor => 1,
            Self::MobileFerry => 1,
            Self::BatteryLeaf => 0,
        }
    }

    /// Anchors, Micro-Anchors, and Ferries remain cryptographically opaque (0 payload keys unless endpoint).
    pub const fn holds_payload_keys_as_relay(self) -> bool {
        false
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyPolicyError {
    NotAMicroAnchor,
    MultiHopMicroAnchorChainingForbidden,
    FloodRelayForbidden,
    BeaconEmissionForbidden,
    InvalidUpstreamAnchor,
    WrongFrameTypeForPull,
}

/// Bounded policy state for a `1-Hop Micro-Anchor / Unicast Proxy` node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MicroAnchorProxyPolicy {
    pub role: NodeRoleKind,
    pub node_uid: u32,
    pub upstream_anchor_uid: u32,
    pub holds_payload_keys: bool,
    pub max_extra_hops_from_anchor: u8,
}

impl MicroAnchorProxyPolicy {
    pub const fn new_micro_anchor(node_uid: u32, upstream_anchor_uid: u32) -> Self {
        Self {
            role: NodeRoleKind::MicroAnchor,
            node_uid,
            upstream_anchor_uid,
            holds_payload_keys: false,
            max_extra_hops_from_anchor: 1,
        }
    }

    pub const fn emits_periodic_beacon(&self) -> bool {
        self.role.emits_periodic_beacon()
    }

    pub const fn allows_flood_relay(&self) -> bool {
        self.role.allows_flood_relay()
    }

    /// Validate a targeted 1-hop unicast `SYNC_CURSOR_REQ` or `NEG_SYNC_FRAME` pull request
    /// arriving at a `MicroAnchor` from a shadowed leaf, rejecting any `MicroAnchor -> MicroAnchor`
    /// multi-hop chaining or broadcast flood attempts.
    pub fn validate_unicast_pull(
        &self,
        sender_role: NodeRoleKind,
        current_proxy_hops: u8,
        msg_type: MsgType,
        is_broadcast: bool,
        cursor: Option<&SyncCursorReq>,
    ) -> Result<(), ProxyPolicyError> {
        if !matches!(self.role, NodeRoleKind::MicroAnchor) {
            return Err(ProxyPolicyError::NotAMicroAnchor);
        }
        if self.upstream_anchor_uid == 0 || self.upstream_anchor_uid == self.node_uid {
            return Err(ProxyPolicyError::InvalidUpstreamAnchor);
        }
        if is_broadcast {
            return Err(ProxyPolicyError::FloodRelayForbidden);
        }
        // Strictly reject MicroAnchor -> MicroAnchor chaining or hop depth >= max_extra_hops_from_anchor
        if matches!(sender_role, NodeRoleKind::MicroAnchor)
            || current_proxy_hops >= self.max_extra_hops_from_anchor
        {
            return Err(ProxyPolicyError::MultiHopMicroAnchorChainingForbidden);
        }
        if !matches!(msg_type, MsgType::SyncCursorReq | MsgType::NegSyncFrame) {
            return Err(ProxyPolicyError::WrongFrameTypeForPull);
        }
        if let Some(req) = cursor {
            if req.cell_id == 0 {
                return Err(ProxyPolicyError::InvalidUpstreamAnchor);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mmr_wraparound_and_eviction_order() {
        let mut mmr = MmrLog::<4>::new(1);
        for i in 1..=6u32 {
            let item = SyncItem {
                ts_delta_ms: i * 100,
                id: [i as u8; 16],
            };
            mmr.append(item);
        }
        // Items 1 and 2 were evicted; 3..=6 remain in ascending seq order
        let mut out = [SyncItem::EMPTY; 4];
        assert_eq!(mmr.deltas_since(1, &mut out), Err(MmrError::HistoryEvicted));
        let n = mmr.deltas_since(3, &mut out).unwrap();
        assert_eq!(n, 3);
        assert_eq!(out[0].ts_delta_ms, 400);
        assert_eq!(out[1].ts_delta_ms, 500);
        assert_eq!(out[2].ts_delta_ms, 600);

        // Simulate u32 wraparound at head_seq == u32::MAX without panic
        mmr.head_seq = u32::MAX;
        let wrapped = mmr.append(SyncItem {
            ts_delta_ms: 700,
            id: [7; 16],
        });
        assert_eq!(wrapped, 0);
    }

    #[test]
    fn mmr_deltas_since_oldest_minus_one_consistent_across_wraparound() {
        // Non-wrapped: [3, 4, 5, 6]
        let mut mmr = MmrLog::<4>::new(1);
        for i in 1..=6u32 {
            mmr.append(SyncItem {
                ts_delta_ms: i * 10,
                id: [i as u8; 16],
            });
        }
        let mut out = [SyncItem::EMPTY; 4];
        let oldest = mmr.oldest_retained_seq().unwrap();
        assert_eq!(oldest, 3);
        assert_eq!(mmr.deltas_since(oldest.wrapping_sub(1), &mut out), Ok(4));
        assert_eq!(
            mmr.deltas_since(oldest.wrapping_sub(2), &mut out),
            Err(MmrError::HistoryEvicted)
        );

        // Wrapped: [u32::MAX, 0, 1, 2]
        let mut w_mmr = MmrLog::<4>::new(1);
        w_mmr.head_seq = u32::MAX - 2;
        for i in 1..=5u32 {
            w_mmr.append(SyncItem {
                ts_delta_ms: i * 10,
                id: [i as u8; 16],
            });
        }
        let w_oldest = w_mmr.oldest_retained_seq().unwrap();
        assert_eq!(w_oldest, u32::MAX);
        assert_eq!(
            w_mmr.deltas_since(w_oldest.wrapping_sub(1), &mut out),
            Ok(4)
        );
        assert_eq!(
            w_mmr.deltas_since(w_oldest.wrapping_sub(2), &mut out),
            Err(MmrError::HistoryEvicted)
        );
    }

    #[test]
    fn negentropy_reconcile_step_bounded_handles_timestamp_ties_below_0x80() {
        let mut store = NegentropyStore::<32>::new();
        for i in 0..16u8 {
            let mut id = [0u8; 16];
            id[0] = i * 4; // all in [0x00.., 0x40..) < 0x80
            id[15] = i;
            store.insert(SyncItem {
                ts_delta_ms: 100,
                id,
            });
        }
        let mut out_frame = [0u8; 216];
        let empty_fp = [0u8; 16];

        // Top-level split on [100, 101) produces Mode 1 ranges
        let act1 = store
            .reconcile_step(HeaderProfile::Baseline, 100, 101, &empty_fp, &mut out_frame)
            .unwrap();
        assert_eq!(act1, NegStepAction::EmitMode1Ranges { count: 2 });

        // Recursive bounded split on lower half [0x00.., 0x80..) splits further instead of stalling
        let act2 = store
            .reconcile_step_bounded(
                HeaderProfile::Baseline,
                100,
                100,
                [0; 4],
                [0x80, 0, 0, 0],
                &empty_fp,
                &mut out_frame,
            )
            .unwrap();
        assert_eq!(act2, NegStepAction::EmitMode1Ranges { count: 2 });

        let mut ranges = [NegRangeFp::ZERO; 8];
        let dec = decode_neg_mode1(&out_frame[..45], &mut ranges).unwrap();
        assert_eq!(dec, 2);
        assert!(ranges[0].id_prefix < ranges[1].id_prefix);

        // Next split [0x00.., 0x40..) still has 16 > 12 items -> splits again into [0x00.., 0x20..) and [0x20.., 0x40..)
        let act3 = store
            .reconcile_step_bounded(
                HeaderProfile::Baseline,
                100,
                100,
                [0; 4],
                ranges[0].id_prefix,
                &empty_fp,
                &mut out_frame,
            )
            .unwrap();
        assert_eq!(act3, NegStepAction::EmitMode1Ranges { count: 2 });
        let mut ranges2 = [NegRangeFp::ZERO; 8];
        let dec2 = decode_neg_mode1(&out_frame[..45], &mut ranges2).unwrap();
        assert_eq!(dec2, 2);

        // Next split [0x00.., 0x20..) has 8 <= 12 items -> Mode 2 IdList
        let act4 = store
            .reconcile_step_bounded(
                HeaderProfile::Baseline,
                100,
                100,
                [0; 4],
                ranges2[0].id_prefix,
                &empty_fp,
                &mut out_frame,
            )
            .unwrap();
        assert_eq!(act4, NegStepAction::EmitMode2Ids { count: 8 });
    }

    #[test]
    fn negentropy_mode1_mode2_roundtrip_and_diff() {
        let ranges = [
            NegRangeFp {
                upper_ts_delta_ms: 1000,
                id_prefix: [1, 2, 3, 4],
                fingerprint: [0xAA; 16],
            },
            NegRangeFp {
                upper_ts_delta_ms: 1000,
                id_prefix: [5, 6, 7, 8],
                fingerprint: [0xBB; 16],
            },
        ];
        let mut buf = [0u8; 216];
        let n = encode_neg_mode1(HeaderProfile::Baseline, &ranges, &mut buf).unwrap();
        let mut out = [NegRangeFp::ZERO; 8];
        let dec_n = decode_neg_mode1(&buf[..n], &mut out).unwrap();
        assert_eq!(dec_n, 2);
        assert_eq!(out[0], ranges[0]);
        assert_eq!(out[1], ranges[1]);

        let ids = [[0x11u8; 16], [0x22u8; 16]];
        let n2 = encode_neg_mode2(HeaderProfile::Baseline, 5000, &ids, &mut buf).unwrap();
        let mut dec_ids = [[0u8; 16]; 12];
        let (ub, cnt) = decode_neg_mode2(&buf[..n2], &mut dec_ids).unwrap();
        assert_eq!(ub, 5000);
        assert_eq!(cnt, 2);
        assert_eq!(&dec_ids[..2], &ids);

        let mut store = NegentropyStore::<16>::new();
        store.insert(SyncItem {
            ts_delta_ms: 100,
            id: [0x11; 16],
        });
        store.insert(SyncItem {
            ts_delta_ms: 200,
            id: [0x33; 16],
        });
        let mut missing_local = [[0u8; 16]; 4];
        let mut needed_peer = [[0u8; 16]; 4];
        let (ml, np) =
            store.diff_mode2_ids(0, 1000, &dec_ids[..2], &mut missing_local, &mut needed_peer);
        assert_eq!(ml, 1);
        assert_eq!(missing_local[0], [0x22; 16]);
        assert_eq!(np, 1);
        assert_eq!(needed_peer[0], [0x33; 16]);
    }

    #[test]
    fn micro_anchor_policy_enforces_one_hop_and_no_beacon() {
        let policy = MicroAnchorProxyPolicy::new_micro_anchor(200, 1);
        assert!(!policy.emits_periodic_beacon());
        assert!(!policy.allows_flood_relay());
        assert!(!policy.holds_payload_keys);
        assert_eq!(policy.max_extra_hops_from_anchor, 1);

        let cursor = SyncCursorReq {
            cell_id: 1,
            last_seq: 10,
            mmr_tip_trunc: 0x1234,
        };
        assert!(policy
            .validate_unicast_pull(
                NodeRoleKind::BatteryLeaf,
                0,
                MsgType::SyncCursorReq,
                false,
                Some(&cursor)
            )
            .is_ok());
        assert_eq!(
            policy.validate_unicast_pull(
                NodeRoleKind::MicroAnchor,
                0,
                MsgType::SyncCursorReq,
                false,
                Some(&cursor)
            ),
            Err(ProxyPolicyError::MultiHopMicroAnchorChainingForbidden)
        );
        assert_eq!(
            policy.validate_unicast_pull(
                NodeRoleKind::BatteryLeaf,
                0,
                MsgType::SyncCursorReq,
                true,
                Some(&cursor)
            ),
            Err(ProxyPolicyError::FloodRelayForbidden)
        );
    }
}
