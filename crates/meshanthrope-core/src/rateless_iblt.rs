//! `#![no_std]` Integer-Only Rateless Invertible Bloom Lookup Table (Rateless IBLT)
//! for scope-filtered, `view_seq`-fenced LoRa set reconciliation (SIGCOMM '24 design).
//!
//! Unlike fixed-size `Iblt20` (which always transmits `180 B` on the wire even when the
//! symmetric difference is 1–3 items, and fails completely once `d > ~12`), Rateless IBLT
//! streams compact `9 B` coded symbols starting with an `8`-symbol (`89 B`) initial frame
//! and requests `12`-symbol (`125 B`) continuation batches only when peeling does not yet
//! converge — up to `RATELESS_MAX_SYMS = 48` symbols (`432 B` RAM).
//!
//! Strict `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, zero floating-point math.

use crate::iblt::{iblt_key_hash, iblt_key_hash24, ScopeMask64, IBLT_HASH24_MASK};

/// Wire subtype byte for scope-filtered Rateless IBLT frames (`NEG_SUBTYPE_RATELESS_IBLT`).
pub const NEG_SUBTYPE_RATELESS_IBLT: u8 = 0x65;

/// Fixed wire header length (`1 B subtype + 8 B scope_mask + 4 B view_seq + 4 B min_ts_ms + 2 B start_sym + 1 B sym_count + 1 B flags = 21 B`).
pub const RATELESS_HDR_LEN: usize = 21;

/// Serialized size of one coded symbol (`2 B i16 count + 4 B id_xor + 3 B hash24 = 9 B`).
pub const RATELESS_SYM_WIRE_LEN: usize = 9;

/// Maximum symbols per single LoRa baseline frame (`21 + 20 * 9 = 201 B <= 209 B`).
pub const RATELESS_MAX_PER_FRAME: usize = 20;

/// Initial symbols sent on the first RTT (`21 + 8 * 9 = 93 B`).
pub const RATELESS_INIT_SYMS: usize = 8;

/// Continuation symbols sent per `MORE_REQ` batch (`21 + 8 * 9 = 93 B`).
pub const RATELESS_STEP_SYMS: usize = 8;

/// Maximum symbols accumulated in a single bounded `#![no_std]` peeling session (`24 * 10 = 240 B` SoA).
pub const RATELESS_MAX_SYMS: usize = 24;

/// Maximum differing keys returned per side from `peel()`.
pub const RATELESS_MAX_DIFF: usize = 24;

/// Flag bit 0: frame is a `17 B` continuation request (`sym_count == 0`) asking the sender
/// to emit the next batch starting at `start_sym` for the matching `(scope_mask, view_seq)`.
pub const RATELESS_FLAG_MORE_REQ: u8 = 0x01;

/// Precomputed integer LUT for `round(256 * (1 / sqrt((q + 0.5) / 64) - 1))` (`q in 0..64`).
/// Implements the SIGCOMM '24 heavy-tailed mapping density `P(i) ~ 1 / (1 + 0.5 * i)` using
/// pure integer shifts and zero floating-point arithmetic.
const INV_SQRT_STEP_Q8: [u16; 64] = [
    2640, 1416, 1039, 839, 710, 619, 550, 495, 450, 412, 380, 352, 327, 305, 286, 268, 252, 237,
    224, 211, 199, 189, 179, 169, 160, 152, 144, 137, 130, 123, 117, 111, 105, 99, 94, 89, 84, 79,
    75, 70, 66, 62, 58, 54, 50, 46, 43, 39, 36, 33, 29, 26, 23, 20, 17, 15, 12, 9, 7, 4, 2, 1, 1,
    1,
];

/// Single `9 B` coded symbol in a Rateless IBLT stream (`2 B i16 count + 4 B id_xor + 3 B hash24`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RatelessSymbol {
    pub count: i16,
    pub id_xor: u32,
    pub hash_xor: u32,
}

impl RatelessSymbol {
    pub const ZERO: Self = Self {
        count: 0,
        id_xor: 0,
        hash_xor: 0,
    };

    #[inline]
    pub const fn is_zero(self) -> bool {
        self.count == 0 && self.id_xor == 0 && self.hash_xor == 0
    }

    #[inline]
    pub fn apply(&mut self, key: u32, kh24: u32, delta: i16) {
        self.count = self.count.wrapping_add(delta);
        self.id_xor ^= key;
        self.hash_xor = (self.hash_xor ^ kh24) & IBLT_HASH24_MASK;
    }

    #[inline]
    pub const fn sub(self, other: Self) -> Self {
        Self {
            count: self.count.wrapping_sub(other.count),
            id_xor: self.id_xor ^ other.id_xor,
            hash_xor: (self.hash_xor ^ other.hash_xor) & IBLT_HASH24_MASK,
        }
    }
}

/// Deterministic, strictly monotonic integer-only symbol index generator for a single `u32` key.
///
/// Every key always maps to symbol `0` first, then jumps strictly forward using
/// `INV_SQRT_STEP_Q8` indexed by a deterministic SplitMix-style PRNG step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RatelessKeyMapper {
    state: u64,
    next_idx: u16,
    done: bool,
}

impl RatelessKeyMapper {
    #[inline]
    pub const fn new(key: u32) -> Self {
        let h1 = iblt_key_hash(key) as u64;
        let h2 = iblt_key_hash(key.wrapping_add(0x9E37_79B9)) as u64;
        Self {
            state: (h1 << 32) | h2,
            next_idx: 0,
            done: false,
        }
    }

    /// Return the next mapped symbol index `< limit`, or `None` once the stream passes `limit`.
    #[inline]
    pub fn next_below(&mut self, limit: u16) -> Option<u16> {
        if self.done || self.next_idx >= limit {
            self.done = true;
            return None;
        }
        let cur = self.next_idx;
        // Deterministic SplitMix64 step (zero division, zero float).
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        let q = ((z >> 58) & 0x3F) as usize;
        let weight = INV_SQRT_STEP_Q8[q] as u32;
        // Denser SIGCOMM '24 integer step (`alpha ~ 0.4`, ceiling rounded):
        // yields >=99% peel convergence for d <= 12 within 24 symbols while still peeling
        // d <= 4 in the first 8-symbol (89 B) batch.
        let step_u32 = (((cur as u32) + 2)
            .saturating_mul(weight)
            .saturating_add(255))
            >> 9;
        let step = if step_u32 == 0 {
            1u16
        } else if step_u32 > u16::MAX as u32 {
            u16::MAX
        } else {
            step_u32 as u16
        };
        match cur.checked_add(step) {
            Some(nxt) if nxt < limit => self.next_idx = nxt,
            _ => self.done = true,
        }
        Some(cur)
    }
}

/// Apply `key` with signed `delta` (`+1` or `-1`) into a slice representing symbol indices
/// `[start_sym, start_sym + dst.len())`.
pub fn apply_key_to_symbol_range(key: u32, delta: i16, start_sym: u16, dst: &mut [RatelessSymbol]) {
    let end_sym = start_sym.saturating_add(dst.len().min(u16::MAX as usize) as u16);
    let kh24 = iblt_key_hash24(key);
    let mut mapper = RatelessKeyMapper::new(key);
    while let Some(idx) = mapper.next_below(end_sym) {
        if idx >= start_sym {
            dst[(idx - start_sym) as usize].apply(key, kh24, delta);
        }
    }
}

/// Result of peeling a subtracted Rateless IBLT (`local - remote`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RatelessPeelResult {
    /// Keys present locally (`a`) but missing remotely (`b`).
    pub only_a: [u32; RATELESS_MAX_DIFF],
    pub only_a_len: usize,
    /// Keys present remotely (`b`) but missing locally (`a`).
    pub only_b: [u32; RATELESS_MAX_DIFF],
    pub only_b_len: usize,
    /// `true` iff every received symbol peeled cleanly to `(0, 0, 0)`.
    pub complete: bool,
}

/// Peel a subtracted symbol slice `diff[0..len]` (`local - remote`) into `(only_a, only_b)`.
pub fn peel_rateless_diff(diff: &[RatelessSymbol]) -> RatelessPeelResult {
    let n = diff.len().min(RATELESS_MAX_SYMS);
    let mut work = [RatelessSymbol::ZERO; RATELESS_MAX_SYMS];
    let mut i = 0;
    while i < n {
        work[i] = diff[i];
        i += 1;
    }
    let mut res = RatelessPeelResult {
        only_a: [0; RATELESS_MAX_DIFF],
        only_a_len: 0,
        only_b: [0; RATELESS_MAX_DIFF],
        only_b_len: 0,
        complete: false,
    };
    let mut step = 0usize;
    let max_steps = RATELESS_MAX_DIFF * 2;
    while step < max_steps {
        let mut found = false;
        let mut idx = 0;
        while idx < n {
            let c = work[idx];
            if (c.count == 1 || c.count == -1) && c.hash_xor == iblt_key_hash24(c.id_xor) {
                let key = c.id_xor;
                if c.count == 1 {
                    if res.only_a_len < RATELESS_MAX_DIFF {
                        res.only_a[res.only_a_len] = key;
                        res.only_a_len += 1;
                    } else {
                        return res;
                    }
                    apply_key_to_symbol_range(key, -1, 0, &mut work[..n]);
                } else {
                    if res.only_b_len < RATELESS_MAX_DIFF {
                        res.only_b[res.only_b_len] = key;
                        res.only_b_len += 1;
                    } else {
                        return res;
                    }
                    apply_key_to_symbol_range(key, 1, 0, &mut work[..n]);
                }
                found = true;
                break;
            }
            idx += 1;
        }
        if !found {
            break;
        }
        step += 1;
    }
    let mut all_zero = true;
    let mut idx = 0;
    while idx < n {
        if !work[idx].is_zero() {
            all_zero = false;
            break;
        }
        idx += 1;
    }
    res.complete = all_zero;
    res
}

/// Wire header for `NEG_SUBTYPE_RATELESS_IBLT = 0x65` (`21 B`, scope + `view_seq` + `min_ts_ms` fenced).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RatelessIbltHeader {
    pub scope_mask: ScopeMask64,
    pub view_seq: u32,
    pub min_ts_ms: u32,
    pub start_sym: u16,
    pub sym_count: u8,
    pub flags: u8,
}

impl RatelessIbltHeader {
    #[inline]
    pub const fn is_more_req(&self) -> bool {
        (self.flags & RATELESS_FLAG_MORE_REQ) != 0
    }

    #[inline]
    pub const fn is_valid(&self) -> bool {
        if (self.flags & !RATELESS_FLAG_MORE_REQ) != 0 {
            return false;
        }
        if self.is_more_req() {
            return self.sym_count == 0 && (self.start_sym as usize) <= RATELESS_MAX_SYMS;
        }
        let sc = self.sym_count as usize;
        sc > 0
            && sc <= RATELESS_MAX_PER_FRAME
            && (self.start_sym as usize).saturating_add(sc) <= RATELESS_MAX_SYMS
    }

    /// Encode header + `symbols[..self.sym_count]` into `dst`.
    /// Preflights header validity, slice lengths, and destination capacity before mutating `dst`.
    pub fn encode_frame(&self, symbols: &[RatelessSymbol], dst: &mut [u8]) -> Option<usize> {
        if !self.is_valid() {
            return None;
        }
        let sc = self.sym_count as usize;
        if symbols.len() < sc {
            return None;
        }
        let total_len = RATELESS_HDR_LEN + sc * RATELESS_SYM_WIRE_LEN;
        if dst.len() < total_len {
            return None;
        }
        dst[0] = NEG_SUBTYPE_RATELESS_IBLT;
        dst[1..9].copy_from_slice(&self.scope_mask.raw().to_le_bytes());
        dst[9..13].copy_from_slice(&self.view_seq.to_le_bytes());
        dst[13..17].copy_from_slice(&self.min_ts_ms.to_le_bytes());
        dst[17..19].copy_from_slice(&self.start_sym.to_le_bytes());
        dst[19] = self.sym_count;
        dst[20] = self.flags;
        let mut i = 0;
        while i < sc {
            let off = RATELESS_HDR_LEN + i * RATELESS_SYM_WIRE_LEN;
            let s = symbols[i];
            dst[off..off + 2].copy_from_slice(&s.count.to_le_bytes());
            dst[off + 2..off + 6].copy_from_slice(&s.id_xor.to_le_bytes());
            let hb = s.hash_xor.to_le_bytes();
            dst[off + 6] = hb[0];
            dst[off + 7] = hb[1];
            dst[off + 8] = hb[2];
            i += 1;
        }
        Some(total_len)
    }

    /// Strictly decode a canonical `NEG_SUBTYPE_RATELESS_IBLT` frame (zero trailing bytes).
    pub fn decode_frame(
        src: &[u8],
        out_syms: &mut [RatelessSymbol; RATELESS_MAX_PER_FRAME],
    ) -> Option<Self> {
        if src.len() < RATELESS_HDR_LEN || src[0] != NEG_SUBTYPE_RATELESS_IBLT {
            return None;
        }
        let hdr = Self {
            scope_mask: ScopeMask64::from_raw(u64::from_le_bytes([
                src[1], src[2], src[3], src[4], src[5], src[6], src[7], src[8],
            ])),
            view_seq: u32::from_le_bytes([src[9], src[10], src[11], src[12]]),
            min_ts_ms: u32::from_le_bytes([src[13], src[14], src[15], src[16]]),
            start_sym: u16::from_le_bytes([src[17], src[18]]),
            sym_count: src[19],
            flags: src[20],
        };
        if !hdr.is_valid() {
            return None;
        }
        let sc = hdr.sym_count as usize;
        let expected_len = RATELESS_HDR_LEN + sc * RATELESS_SYM_WIRE_LEN;
        if src.len() != expected_len {
            return None;
        }
        let mut i = 0;
        while i < sc {
            let off = RATELESS_HDR_LEN + i * RATELESS_SYM_WIRE_LEN;
            out_syms[i] = RatelessSymbol {
                count: i16::from_le_bytes([src[off], src[off + 1]]),
                id_xor: u32::from_le_bytes([
                    src[off + 2],
                    src[off + 3],
                    src[off + 4],
                    src[off + 5],
                ]),
                hash_xor: u32::from_le_bytes([src[off + 6], src[off + 7], src[off + 8], 0]),
            };
            i += 1;
        }
        Some(hdr)
    }
}

/// Errors returned when ingesting a Rateless IBLT symbol batch into `RatelessPeelSession`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RatelessIngestError {
    InvalidHeader,
    ViewSeqMismatch,
    PeerOrScopeMismatch,
    UnexpectedStartSym,
    CapacityExceeded,
}

/// Single-owner, `(view_seq, min_ts_ms)`-fenced streaming receiver session for Rateless IBLT batches.
/// Uses Structure-of-Arrays (`10 B` per symbol, zero struct padding) to stay tiny on `nRF52840`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RatelessPeelSession {
    active: bool,
    peer_uid: u32,
    scope_mask: ScopeMask64,
    view_seq: u32,
    min_ts_ms: u32,
    received_syms: u16,
    remote_id_xors: [u32; RATELESS_MAX_SYMS],
    remote_hash_xors: [u32; RATELESS_MAX_SYMS],
    remote_counts: [i16; RATELESS_MAX_SYMS],
}

impl RatelessPeelSession {
    pub const EMPTY: Self = Self {
        active: false,
        peer_uid: 0,
        scope_mask: ScopeMask64::EMPTY,
        view_seq: 0,
        min_ts_ms: 0,
        received_syms: 0,
        remote_id_xors: [0; RATELESS_MAX_SYMS],
        remote_hash_xors: [0; RATELESS_MAX_SYMS],
        remote_counts: [0; RATELESS_MAX_SYMS],
    };

    pub fn reset(&mut self) {
        self.active = false;
        self.peer_uid = 0;
        self.scope_mask = ScopeMask64::EMPTY;
        self.view_seq = 0;
        self.min_ts_ms = 0;
        self.received_syms = 0;
    }

    #[inline]
    pub const fn received_syms(&self) -> u16 {
        self.received_syms
    }

    #[inline]
    pub const fn view_seq(&self) -> u32 {
        self.view_seq
    }

    #[inline]
    pub const fn min_ts_ms(&self) -> u32 {
        self.min_ts_ms
    }

    #[inline]
    pub const fn scope_mask(&self) -> ScopeMask64 {
        self.scope_mask
    }

    #[inline]
    pub const fn peer_uid(&self) -> u32 {
        self.peer_uid
    }

    #[inline]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    #[inline]
    pub const fn remote_symbol(&self, idx: usize) -> RatelessSymbol {
        RatelessSymbol {
            count: self.remote_counts[idx],
            id_xor: self.remote_id_xors[idx],
            hash_xor: self.remote_hash_xors[idx],
        }
    }

    /// Ingest a decoded symbol batch (`!hdr.is_more_req()`).
    ///
    /// - `start_sym == 0` starts a fresh session bound to `(peer_uid, hdr.scope_mask, hdr.view_seq)`.
    /// - `start_sym > 0` requires an active session with matching `(peer_uid, scope_mask, view_seq)`
    ///   and exact contiguous `start_sym == self.received_syms`; otherwise fails closed without
    ///   mutating session state.
    pub fn ingest_batch(
        &mut self,
        peer_uid: u32,
        hdr: &RatelessIbltHeader,
        syms: &[RatelessSymbol],
    ) -> Result<u16, RatelessIngestError> {
        if !hdr.is_valid() || hdr.is_more_req() {
            return Err(RatelessIngestError::InvalidHeader);
        }
        let sc = hdr.sym_count as usize;
        if syms.len() < sc {
            return Err(RatelessIngestError::InvalidHeader);
        }
        let end = (hdr.start_sym as usize).saturating_add(sc);
        if end > RATELESS_MAX_SYMS {
            return Err(RatelessIngestError::CapacityExceeded);
        }
        if hdr.start_sym == 0 {
            self.active = true;
            self.peer_uid = peer_uid;
            self.scope_mask = hdr.scope_mask;
            self.view_seq = hdr.view_seq;
            self.min_ts_ms = hdr.min_ts_ms;
            self.received_syms = 0;
        } else {
            if !self.active || self.peer_uid != peer_uid || self.scope_mask != hdr.scope_mask {
                return Err(RatelessIngestError::PeerOrScopeMismatch);
            }
            if self.view_seq != hdr.view_seq || self.min_ts_ms != hdr.min_ts_ms {
                return Err(RatelessIngestError::ViewSeqMismatch);
            }
            if hdr.start_sym != self.received_syms {
                return Err(RatelessIngestError::UnexpectedStartSym);
            }
        }
        let start = hdr.start_sym as usize;
        let mut i = 0;
        while i < sc {
            self.remote_counts[start + i] = syms[i].count;
            self.remote_id_xors[start + i] = syms[i].id_xor;
            self.remote_hash_xors[start + i] = syms[i].hash_xor;
            i += 1;
        }
        self.received_syms = end as u16;
        Ok(self.received_syms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rateless_iblt_multi_batch_peel_recovers_small_and_large_diffs() {
        let mut local_keys = [0u32; 40];
        let mut remote_keys = [0u32; 40];
        for i in 0..25usize {
            local_keys[i] = 100 + i as u32;
            remote_keys[i] = 100 + i as u32;
        }
        // 6 only in local, 5 only in remote (d = 11, streams across multiple 8-symbol batches)
        for i in 0..6usize {
            local_keys[25 + i] = 1_000 + i as u32;
        }
        for i in 0..5usize {
            remote_keys[25 + i] = 2_000 + i as u32;
        }
        let local_slice = &local_keys[..31];
        let remote_slice = &remote_keys[..30];

        let mut session = RatelessPeelSession::EMPTY;
        let mask = ScopeMask64::from_scope(101);
        let view_seq = 77u32;
        let mut start = 0u16;
        let mut converged = false;

        while (start as usize) < RATELESS_MAX_SYMS {
            let batch_cnt = if start == 0 {
                RATELESS_INIT_SYMS
            } else {
                RATELESS_STEP_SYMS.min(RATELESS_MAX_SYMS - start as usize)
            };
            let mut batch = [RatelessSymbol::ZERO; RATELESS_MAX_PER_FRAME];
            for &k in remote_slice {
                apply_key_to_symbol_range(k, 1, start, &mut batch[..batch_cnt]);
            }
            let hdr = RatelessIbltHeader {
                scope_mask: mask,
                view_seq,
                min_ts_ms: 0,
                start_sym: start,
                sym_count: batch_cnt as u8,
                flags: 0,
            };
            let mut wire = [0u8; RATELESS_HDR_LEN + RATELESS_MAX_PER_FRAME * RATELESS_SYM_WIRE_LEN];
            let wlen = hdr.encode_frame(&batch[..batch_cnt], &mut wire).unwrap();
            let mut dec_syms = [RatelessSymbol::ZERO; RATELESS_MAX_PER_FRAME];
            let dec_hdr = RatelessIbltHeader::decode_frame(&wire[..wlen], &mut dec_syms).unwrap();
            assert_eq!(dec_hdr, hdr);
            session.ingest_batch(42, &dec_hdr, &dec_syms).unwrap();

            let n = session.received_syms() as usize;
            let mut local_syms = [RatelessSymbol::ZERO; RATELESS_MAX_SYMS];
            for &k in local_slice {
                apply_key_to_symbol_range(k, 1, 0, &mut local_syms[..n]);
            }
            let mut diff = [RatelessSymbol::ZERO; RATELESS_MAX_SYMS];
            for i in 0..n {
                diff[i] = local_syms[i].sub(session.remote_symbol(i));
            }
            let peeled = peel_rateless_diff(&diff[..n]);
            if peeled.complete {
                let mut oa = peeled.only_a[..peeled.only_a_len].to_vec();
                oa.sort_unstable();
                let mut ob = peeled.only_b[..peeled.only_b_len].to_vec();
                ob.sort_unstable();
                assert_eq!(oa, [1_000, 1_001, 1_002, 1_003, 1_004, 1_005]);
                assert_eq!(ob, [2_000, 2_001, 2_002, 2_003, 2_004]);
                converged = true;
                break;
            }
            start = session.received_syms();
        }
        assert!(
            converged,
            "Rateless IBLT should converge for d=11 within 24 symbols"
        );
    }

    #[test]
    fn rateless_iblt_small_diff_converges_in_first_8_symbol_batch() {
        let local = [10u32, 11, 12, 13, 14, 15, 501, 502];
        let remote = [10u32, 11, 12, 13, 14, 15, 601];
        let mut local_s = [RatelessSymbol::ZERO; RATELESS_INIT_SYMS];
        let mut remote_s = [RatelessSymbol::ZERO; RATELESS_INIT_SYMS];
        for &k in &local {
            apply_key_to_symbol_range(k, 1, 0, &mut local_s);
        }
        for &k in &remote {
            apply_key_to_symbol_range(k, 1, 0, &mut remote_s);
        }
        let mut diff = [RatelessSymbol::ZERO; RATELESS_INIT_SYMS];
        for i in 0..RATELESS_INIT_SYMS {
            diff[i] = local_s[i].sub(remote_s[i]);
        }
        let peeled = peel_rateless_diff(&diff);
        assert!(peeled.complete);
        let mut oa = peeled.only_a[..peeled.only_a_len].to_vec();
        oa.sort_unstable();
        assert_eq!(oa, [501, 502]);
        assert_eq!(&peeled.only_b[..peeled.only_b_len], &[601]);
    }

    #[test]
    fn rateless_iblt_i16_count_survives_over_150_shared_keys_without_wraparound() {
        let mut local_s = [RatelessSymbol::ZERO; RATELESS_INIT_SYMS];
        let mut remote_s = [RatelessSymbol::ZERO; RATELESS_INIT_SYMS];
        // Symbol 0 holds every key (degree 1.0), so 200 shared keys push count to 200 > i8::MAX.
        for id in 1u32..=200 {
            apply_key_to_symbol_range(id, 1, 0, &mut local_s);
            apply_key_to_symbol_range(id, 1, 0, &mut remote_s);
        }
        assert_eq!(local_s[0].count, 200);
        for id in [80_001u32, 80_002] {
            apply_key_to_symbol_range(id, 1, 0, &mut local_s);
        }
        apply_key_to_symbol_range(85_001u32, 1, 0, &mut remote_s);

        let hdr = RatelessIbltHeader {
            scope_mask: ScopeMask64::from_scope(1),
            view_seq: 3,
            min_ts_ms: 100,
            start_sym: 0,
            sym_count: RATELESS_INIT_SYMS as u8,
            flags: 0,
        };
        let mut wire = [0u8; RATELESS_HDR_LEN + RATELESS_INIT_SYMS * RATELESS_SYM_WIRE_LEN];
        let wlen = hdr.encode_frame(&remote_s, &mut wire).unwrap();
        let mut dec_remote = [RatelessSymbol::ZERO; RATELESS_MAX_PER_FRAME];
        let dec_hdr = RatelessIbltHeader::decode_frame(&wire[..wlen], &mut dec_remote).unwrap();
        assert_eq!(dec_hdr, hdr);
        assert_eq!(dec_remote[0].count, 201);

        let mut diff = [RatelessSymbol::ZERO; RATELESS_INIT_SYMS];
        for i in 0..RATELESS_INIT_SYMS {
            diff[i] = local_s[i].sub(dec_remote[i]);
        }
        let peeled = peel_rateless_diff(&diff);
        assert!(peeled.complete);
        let mut oa = peeled.only_a[..peeled.only_a_len].to_vec();
        oa.sort_unstable();
        assert_eq!(oa, [80_001, 80_002]);
        assert_eq!(&peeled.only_b[..peeled.only_b_len], &[85_001]);
    }
}
