//! `#![no_std]` Random Linear Network Coding (RLNC) over $\mathbb{F}_{2^8}$ (GF(256)).
//!
//! Uses the standard AES irreducible polynomial $x^8 + x^4 + x^3 + x + 1$ (`0x11B`).
//! Given $k \in 2..=4$ systematic packets in a broadcast burst, the anchor emits 1–2
//! GF(256) random linear combination packets (`coeffs[0..k]` + coded payload). Any leaf
//! missing *any* subset of up to `coded_count` packets recovers the full block via
//! bounded GF(256) Gaussian elimination in `< 2 KB` stack/SRAM with zero heap allocation.

/// Maximum generation size ($k$) per RLNC coded broadcast block.
pub const RLNC_MAX_K: usize = 4;

/// Maximum coded payload bytes per RLNC packet (fits inside `237 B` LoRa MTU with header).
pub const RLNC_MAX_PAYLOAD: usize = 200;

/// Maximum canonical single-item byte length in a SACK-driven Coded Repair `DataBundle`
/// (`21 B` baseline hdr + `9 B` DataBundleHeader + `4 + 6*4 B` repair hdr + `172 B` = `230 B <= 237 B`).
pub const RLNC_REPAIR_MAX_ITEM_LEN: usize = 172;

/// Single-owner normalized SACK cursor window for one tracked anchor on a leaf.
///
/// Invariant: `(sack_bits & 1) == 0` always holds after every mutation — whenever sequence
/// `cursor + 1` is received, `cursor` advances contiguously and `sack_bits` shifts right.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SackWindow {
    cursor: u32,
    sack_bits: u64,
}

impl SackWindow {
    pub const EMPTY: Self = Self {
        cursor: 0,
        sack_bits: 0,
    };

    #[inline]
    pub const fn new(cursor: u32) -> Self {
        Self {
            cursor,
            sack_bits: 0,
        }
    }

    #[inline]
    pub const fn cursor(&self) -> u32 {
        self.cursor
    }

    #[inline]
    pub const fn sack_bits(&self) -> u64 {
        self.sack_bits
    }

    /// Returns `true` iff `seq` is already held (either `<= cursor` or set in `sack_bits`).
    #[inline]
    pub const fn has_seq(&self, seq: u32) -> bool {
        if seq <= self.cursor {
            return true;
        }
        let delta = seq - self.cursor;
        if delta > 64 {
            return false;
        }
        (self.sack_bits & (1u64 << (delta - 1))) != 0
    }

    /// Normalize by advancing `cursor` over any contiguous leading 1-bits in `sack_bits` (`O(1)`).
    #[inline]
    fn normalize(&mut self) {
        let shift = self.sack_bits.trailing_ones();
        if shift > 0 {
            self.cursor = self.cursor.saturating_add(shift);
            self.sack_bits = if shift >= 64 {
                0
            } else {
                self.sack_bits >> shift
            };
        }
    }

    /// Mark half-open sequence range `(start_exclusive, end_inclusive]` as received and advance
    /// `cursor` contiguously (`O(1)` bitmask).
    pub fn record_range(&mut self, start_exclusive: u32, end_inclusive: u32) {
        if end_inclusive <= self.cursor || end_inclusive <= start_exclusive {
            return;
        }
        let lo = if start_exclusive < self.cursor {
            self.cursor.saturating_add(1)
        } else {
            start_exclusive.saturating_add(1)
        };
        let hi_cap = self.cursor.saturating_add(64);
        let hi = if end_inclusive > hi_cap {
            hi_cap
        } else {
            end_inclusive
        };
        if lo <= hi {
            let start_bit = lo - self.cursor - 1;
            let count = (hi - lo) + 1;
            let mask = if count >= 64 {
                u64::MAX
            } else {
                (1u64 << count) - 1
            };
            self.sack_bits |= mask << start_bit;
        }
        self.normalize();
    }

    /// Mark a single anchor sequence `seq` (`>= 1`) as received and advance `cursor` contiguously.
    #[inline]
    pub fn record_seq(&mut self, seq: u32) {
        if seq > 0 {
            self.record_range(seq - 1, seq);
        }
    }

    /// Advance `cursor` forward on a `HistoryGap` snap (`new_cursor > self.cursor`), shifting
    /// `sack_bits` accordingly and preserving the `(sack_bits & 1) == 0` invariant.
    pub fn snap_cursor_to(&mut self, new_cursor: u32) {
        if new_cursor <= self.cursor {
            return;
        }
        let shift = new_cursor - self.cursor;
        self.cursor = new_cursor;
        if shift >= 64 {
            self.sack_bits = 0;
        } else {
            self.sack_bits >>= shift;
        }
        self.normalize();
    }
}

/// Wire subheader for a SACK-driven GF(256) IDNC Coded Repair `DataBundle` (`FLAG_CHUNK_RLNC`
/// set with `FLAG_CHUNKED` clear).
///
/// Wire layout (`4 + 6*k` bytes, immediately followed by `max(item_lens[..k])` coded bytes):
/// - `gen_id: u16` (LE)
/// - `coded_idx: u8`
/// - `k: u8` (`2..=RLNC_MAX_K`)
/// - `seq_deltas[0..k]: [u8; k]` (strictly increasing; `seq_j = base_seq + 1 + seq_deltas[j]`)
/// - `eids[0..k]: [u32; k]` (LE)
/// - `item_lens[0..k]: [u8; k]` (`1..=RLNC_REPAIR_MAX_ITEM_LEN`)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodedRepairHeader {
    pub gen_id: u16,
    pub coded_idx: u8,
    pub k: u8,
    pub seq_deltas: [u8; RLNC_MAX_K],
    pub eids: [u32; RLNC_MAX_K],
    pub item_lens: [u8; RLNC_MAX_K],
}

impl CodedRepairHeader {
    #[inline]
    pub const fn hdr_len(k: usize) -> usize {
        4 + 6 * k
    }

    pub const fn is_valid(&self) -> bool {
        let k = self.k as usize;
        if k < 2 || k > RLNC_MAX_K {
            return false;
        }
        let mut i = 0;
        while i < k {
            if self.item_lens[i] == 0 || (self.item_lens[i] as usize) > RLNC_REPAIR_MAX_ITEM_LEN {
                return false;
            }
            if i > 0 && self.seq_deltas[i] <= self.seq_deltas[i - 1] {
                return false;
            }
            i += 1;
        }
        let mut z = k;
        while z < RLNC_MAX_K {
            if self.seq_deltas[z] != 0 || self.eids[z] != 0 || self.item_lens[z] != 0 {
                return false;
            }
            z += 1;
        }
        true
    }

    pub const fn max_item_len(&self) -> usize {
        let k = self.k as usize;
        let mut m = 0usize;
        let mut i = 0;
        while i < k && i < RLNC_MAX_K {
            if (self.item_lens[i] as usize) > m {
                m = self.item_lens[i] as usize;
            }
            i += 1;
        }
        m
    }

    /// Encode header + `coded_payload[..max_item_len()]` into `out` with preflight bounds check.
    pub fn encode(&self, coded_payload: &[u8], out: &mut [u8]) -> Option<usize> {
        if !self.is_valid() {
            return None;
        }
        let k = self.k as usize;
        let max_len = self.max_item_len();
        if coded_payload.len() < max_len {
            return None;
        }
        let total = Self::hdr_len(k) + max_len;
        if out.len() < total {
            return None;
        }
        out[0..2].copy_from_slice(&self.gen_id.to_le_bytes());
        out[2] = self.coded_idx;
        out[3] = self.k;
        let mut off = 4usize;
        let mut i = 0;
        while i < k {
            out[off] = self.seq_deltas[i];
            off += 1;
            out[off..off + 4].copy_from_slice(&self.eids[i].to_le_bytes());
            off += 4;
            out[off] = self.item_lens[i];
            off += 1;
            i += 1;
        }
        out[off..off + max_len].copy_from_slice(&coded_payload[..max_len]);
        Some(total)
    }

    /// Decode a canonical `CodedRepairHeader` + borrowed coded payload slice (rejects trailing bytes).
    pub fn decode(src: &[u8]) -> Option<(Self, &[u8])> {
        if src.len() < 4 {
            return None;
        }
        let gen_id = u16::from_le_bytes([src[0], src[1]]);
        let coded_idx = src[2];
        let k = src[3] as usize;
        if !(2..=RLNC_MAX_K).contains(&k) {
            return None;
        }
        let hlen = Self::hdr_len(k);
        if src.len() < hlen {
            return None;
        }
        let mut seq_deltas = [0u8; RLNC_MAX_K];
        let mut eids = [0u32; RLNC_MAX_K];
        let mut item_lens = [0u8; RLNC_MAX_K];
        let mut off = 4usize;
        let mut i = 0;
        while i < k {
            seq_deltas[i] = src[off];
            off += 1;
            eids[i] = u32::from_le_bytes([src[off], src[off + 1], src[off + 2], src[off + 3]]);
            off += 4;
            item_lens[i] = src[off];
            off += 1;
            i += 1;
        }
        let hdr = Self {
            gen_id,
            coded_idx,
            k: k as u8,
            seq_deltas,
            eids,
            item_lens,
        };
        if !hdr.is_valid() {
            return None;
        }
        let max_len = hdr.max_item_len();
        if src.len() != hlen + max_len {
            return None;
        }
        Some((hdr, &src[hlen..]))
    }

    /// Loop-free `const` structural equivalence check for [`Self::decode`] + `hdr.k == expected_k`.
    /// Eliminates 4 dynamic loops and array allocations on hot wire-classification and CBMC paths
    /// (proved bit-for-bit equivalent to `Self::decode(src).is_some_and(|(h, _)| h.k == expected_k)`).
    pub const fn is_canonical_wire_slice(src: &[u8], expected_k: u8) -> bool {
        if src.len() < 4 || src[3] != expected_k {
            return false;
        }
        let (k, hlen) = match expected_k {
            2 => (2usize, 16usize),
            3 => (3usize, 22usize),
            4 => (4usize, 28usize),
            _ => return false,
        };
        if src.len() < hlen {
            return false;
        }
        let d0 = src[4];
        let l0 = src[9] as usize;
        let d1 = src[10];
        let l1 = src[15] as usize;
        if l0 == 0
            || l0 > RLNC_REPAIR_MAX_ITEM_LEN
            || l1 == 0
            || l1 > RLNC_REPAIR_MAX_ITEM_LEN
            || d1 <= d0
        {
            return false;
        }
        let mut max_len = if l0 >= l1 { l0 } else { l1 };
        if k >= 3 {
            let d2 = src[16];
            let l2 = src[21] as usize;
            if l2 == 0 || l2 > RLNC_REPAIR_MAX_ITEM_LEN || d2 <= d1 {
                return false;
            }
            if l2 > max_len {
                max_len = l2;
            }
            if k == 4 {
                let d3 = src[22];
                let l3 = src[27] as usize;
                if l3 == 0 || l3 > RLNC_REPAIR_MAX_ITEM_LEN || d3 <= d2 {
                    return false;
                }
                if l3 > max_len {
                    max_len = l3;
                }
            }
        }
        src.len() == hlen + max_len
    }
}

/// Instantly decode the single missing packet `missing_idx` from a GF(256) linear combination
/// `coded_payload = sum_{j=0}^{k-1} rlnc_coeff(hdr.gen_id, hdr.coded_idx, j) * P_j`, given the
/// other `k - 1` known packets in `known_items[j]` (`known_items[missing_idx]` is ignored).
///
/// Writes `hdr.item_lens[missing_idx]` recovered bytes into `out_recovered[..missing_len]`.
pub fn rlnc_recover_single_missing(
    hdr: &CodedRepairHeader,
    missing_idx: usize,
    coded_payload: &[u8],
    known_items: &[&[u8]; RLNC_MAX_K],
    out_recovered: &mut [u8; RLNC_REPAIR_MAX_ITEM_LEN],
) -> Option<usize> {
    if !hdr.is_valid() {
        return None;
    }
    let k = hdr.k as usize;
    if missing_idx >= k {
        return None;
    }
    let missing_len = hdr.item_lens[missing_idx] as usize;
    if coded_payload.len() < missing_len {
        return None;
    }
    let cm = rlnc_coeff(hdr.gen_id, hdr.coded_idx, missing_idx as u8);
    let inv_cm = gf256_inv(cm);
    if inv_cm == 0 {
        return None;
    }
    let mut b = 0usize;
    while b < missing_len {
        let mut acc = coded_payload[b];
        let mut j = 0usize;
        while j < k {
            if j != missing_idx {
                let item = known_items[j];
                if b < item.len() {
                    let cj = rlnc_coeff(hdr.gen_id, hdr.coded_idx, j as u8);
                    acc ^= gf256_mul(cj, item[b]);
                }
            }
            j += 1;
        }
        out_recovered[b] = gf256_mul(acc, inv_cm);
        b += 1;
    }
    Some(missing_len)
}

/// Multiply two elements in $\mathbb{F}_{2^8}$ modulo `0x11B` (Russian peasant, `#![no_std]`).
#[inline]
pub const fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut acc: u8 = 0;
    let mut i = 0;
    while i < 8 {
        if (b & 1) != 0 {
            acc ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1B;
        }
        b >>= 1;
        i += 1;
    }
    acc
}

/// Compile-time computed $\mathbb{F}_{2^8}$ multiplicative inverse lookup table (`256 B` flash,
/// `0 B` SRAM). Computed via Fermat's little theorem ($a^{254}$) using `gf256_mul`.
const GF256_INV_LUT: [u8; 256] = {
    let mut lut = [0u8; 256];
    let mut i = 1usize;
    while i < 256 {
        let a = i as u8;
        let a2 = gf256_mul(a, a);
        let a4 = gf256_mul(a2, a2);
        let a8 = gf256_mul(a4, a4);
        let a16 = gf256_mul(a8, a8);
        let a32 = gf256_mul(a16, a16);
        let a64 = gf256_mul(a32, a32);
        let a128 = gf256_mul(a64, a64);
        let t1 = gf256_mul(a2, a4);
        let t2 = gf256_mul(t1, a8);
        let t3 = gf256_mul(t2, a16);
        let t4 = gf256_mul(t3, a32);
        let t5 = gf256_mul(t4, a64);
        lut[i] = gf256_mul(t5, a128);
        i += 1;
    }
    lut
};

/// Compute $a^{-1}$ in $\mathbb{F}_{2^8}$ (returns `0` for `a == 0`) via O(1) flash LUT.
#[inline]
pub const fn gf256_inv(a: u8) -> u8 {
    GF256_INV_LUT[a as usize]
}

/// Deterministic non-zero GF(256) coefficient generator for `(gen_id, coded_idx, src_idx)`.
#[inline]
pub const fn rlnc_coeff(gen_id: u16, coded_idx: u8, src_idx: u8) -> u8 {
    let mut x = (gen_id as u32)
        .wrapping_mul(0x9E37_79B9)
        .wrapping_add((coded_idx as u32) * 0x045D_9F3B)
        .wrapping_add((src_idx as u32) * 0x119D_E1F3);
    x ^= x >> 16;
    x = x.wrapping_mul(0x045D_9F3B);
    x ^= x >> 16;
    let b = (x & 0xFF) as u8;
    if b == 0 {
        1
    } else {
        b
    }
}

/// Encode a single GF(256) linear combination of `packets[..k]` into `out_payload[..max_len]`,
/// returning the `k` coefficients in `out_coeffs[..k]`.
pub fn rlnc_encode_packet(
    gen_id: u16,
    coded_idx: u8,
    packets: &[&[u8]],
    out_coeffs: &mut [u8; RLNC_MAX_K],
    out_payload: &mut [u8; RLNC_MAX_PAYLOAD],
) -> Option<usize> {
    let k = packets.len();
    if k == 0 || k > RLNC_MAX_K {
        return None;
    }
    let mut max_len = 0usize;
    let mut i = 0;
    while i < k {
        if packets[i].len() > RLNC_MAX_PAYLOAD {
            return None;
        }
        if packets[i].len() > max_len {
            max_len = packets[i].len();
        }
        i += 1;
    }
    *out_coeffs = [0u8; RLNC_MAX_K];
    let mut b = 0;
    while b < max_len {
        out_payload[b] = 0;
        b += 1;
    }
    let mut s = 0;
    while s < k {
        let c = rlnc_coeff(gen_id, coded_idx, s as u8);
        out_coeffs[s] = c;
        let pkt = packets[s];
        let mut j = 0;
        while j < pkt.len() {
            out_payload[j] ^= gf256_mul(c, pkt[j]);
            j += 1;
        }
        s += 1;
    }
    Some(max_len)
}

/// Solve a `k x k` GF(256) linear system in-place using Gauss-Jordan elimination.
///
/// On entry: `coeffs[row][col]` is the `k x k` coefficient matrix and `data[row][..payload_len]`
/// holds the `k` received (systematic or coded) packet payloads.
/// On `true`: `data[i][..payload_len]` holds the exact recovered `i`-th original packet!
pub fn rlnc_solve_block(
    k: usize,
    payload_len: usize,
    coeffs: &mut [[u8; RLNC_MAX_K]; RLNC_MAX_K],
    data: &mut [[u8; RLNC_MAX_PAYLOAD]; RLNC_MAX_K],
) -> bool {
    if k == 0 || k > RLNC_MAX_K || payload_len > RLNC_MAX_PAYLOAD {
        return false;
    }
    let mut col = 0;
    while col < k {
        // Find pivot row with non-zero entry in `col`
        let mut pivot = col;
        while pivot < k && coeffs[pivot][col] == 0 {
            pivot += 1;
        }
        if pivot == k {
            return false; // Singular matrix (linearly dependent packets)
        }
        if pivot != col {
            coeffs.swap(col, pivot);
            let mut b = 0;
            while b < payload_len {
                let tmp = data[col][b];
                data[col][b] = data[pivot][b];
                data[pivot][b] = tmp;
                b += 1;
            }
        }
        // Normalize pivot row
        let inv = gf256_inv(coeffs[col][col]);
        let mut c = 0;
        while c < k {
            coeffs[col][c] = gf256_mul(coeffs[col][c], inv);
            c += 1;
        }
        let mut b = 0;
        while b < payload_len {
            data[col][b] = gf256_mul(data[col][b], inv);
            b += 1;
        }
        // Eliminate `col` from all other rows
        let mut row = 0;
        while row < k {
            if row != col {
                let factor = coeffs[row][col];
                if factor != 0 {
                    let mut c2 = 0;
                    while c2 < k {
                        coeffs[row][c2] ^= gf256_mul(factor, coeffs[col][c2]);
                        c2 += 1;
                    }
                    let mut b2 = 0;
                    while b2 < payload_len {
                        data[row][b2] ^= gf256_mul(factor, data[col][b2]);
                        b2 += 1;
                    }
                }
            }
            row += 1;
        }
        col += 1;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gf256_inverse_is_exact_for_all_nonzero_elements() {
        for a in 1u8..=255 {
            assert_eq!(gf256_mul(a, gf256_inv(a)), 1);
        }
        assert_eq!(gf256_inv(0), 0);
    }

    #[test]
    fn rlnc_recovers_any_two_erased_packets_from_two_coded_packets() {
        let p0 = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66];
        let p1 = [0xAAu8, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let p2 = [0x01u8, 0x02, 0x03, 0x04, 0x05, 0x06];
        let p3 = [0x99u8, 0x88, 0x77, 0x66, 0x55, 0x44];
        let pkts: [&[u8]; 4] = [&p0, &p1, &p2, &p3];

        let mut c0 = [0u8; RLNC_MAX_K];
        let mut y0 = [0u8; RLNC_MAX_PAYLOAD];
        let len0 = rlnc_encode_packet(42, 0, &pkts, &mut c0, &mut y0).unwrap();
        assert_eq!(len0, 6);

        let mut c1 = [0u8; RLNC_MAX_K];
        let mut y1 = [0u8; RLNC_MAX_PAYLOAD];
        let len1 = rlnc_encode_packet(42, 1, &pkts, &mut c1, &mut y1).unwrap();
        assert_eq!(len1, 6);

        // Suppose receiver lost p1 and p3, and received p0, p2, y0, y1!
        let mut coeffs = [[0u8; RLNC_MAX_K]; RLNC_MAX_K];
        let mut data = [[0u8; RLNC_MAX_PAYLOAD]; RLNC_MAX_K];
        coeffs[0][0] = 1;
        data[0][..6].copy_from_slice(&p0);
        coeffs[1][2] = 1;
        data[1][..6].copy_from_slice(&p2);
        coeffs[2] = c0;
        data[2][..6].copy_from_slice(&y0[..6]);
        coeffs[3] = c1;
        data[3][..6].copy_from_slice(&y1[..6]);

        assert!(rlnc_solve_block(4, 6, &mut coeffs, &mut data));
        assert_eq!(&data[0][..6], &p0);
        assert_eq!(&data[1][..6], &p1);
        assert_eq!(&data[2][..6], &p2);
        assert_eq!(&data[3][..6], &p3);
    }
}
