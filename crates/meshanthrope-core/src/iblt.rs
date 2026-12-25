//! `#![no_std]` Invertible Bloom Lookup Table (IBLT) for 1-RTT inter-anchor set reconciliation.
//!
//! A 20-cell IBLT (`20 * 9 B = 180 B`, fitting comfortably inside the `237 B` LoRa MTU)
//! encodes a set of 32-bit `event_id`s using `k = 3` distinct hash positions per key.
//! Subtracting two sketches (`remote - local`) and peeling `|count| == 1` pure cells
//! algebraically recovers up to ~12 differing `event_id`s in a single round trip with
//! zero heap allocation. If the symmetric difference exceeds capacity, `peel()` reports
//! `complete == false` so the caller cleanly falls back to multi-RTT Negentropy-LoRa.

/// Number of cells in the LoRa-MTU IBLT sketch (`20 * 9 B = 180 B`).
pub const IBLT_CELLS: usize = 20;

/// Serialized wire size of `Iblt20` in bytes (`20 * 9 = 180 B`).
pub const IBLT_WIRE_LEN: usize = IBLT_CELLS * 9;

/// Maximum differing IDs returned per side from `peel()`.
pub const IBLT_MAX_DIFF: usize = 16;

/// Single IBLT cell (`9 B` on wire: `count: i8`, `id_xor: u32`, `hash_xor: u32`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IbltCell {
    pub count: i8,
    pub id_xor: u32,
    pub hash_xor: u32,
}

/// Bounded 20-cell Invertible Bloom Lookup Table for `u32` event IDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Iblt20 {
    pub cells: [IbltCell; IBLT_CELLS],
}

/// Result of peeling a subtracted IBLT (`a - b`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IbltPeelResult {
    /// Keys present in `a` but missing from `b`.
    pub only_a: [u32; IBLT_MAX_DIFF],
    pub only_a_len: usize,
    /// Keys present in `b` but missing from `a`.
    pub only_b: [u32; IBLT_MAX_DIFF],
    pub only_b_len: usize,
    /// `true` iff every cell peeled cleanly to `(0, 0, 0)` (exact symmetric difference).
    pub complete: bool,
}

impl Default for Iblt20 {
    fn default() -> Self {
        Self::new()
    }
}

/// Deterministic, fast 32-bit mixing hash (Murmur3 finalizer, `#![no_std]`).
#[inline]
pub const fn iblt_key_hash(key: u32) -> u32 {
    let mut h = key ^ 0x9E37_79B9;
    h ^= h >> 16;
    h = h.wrapping_mul(0x85EB_CA6B);
    h ^= h >> 13;
    h = h.wrapping_mul(0xC2B2_AE35);
    h ^= h >> 16;
    if h == 0 {
        1
    } else {
        h
    }
}

/// Compute `k = 3` distinct cell indices in `0..IBLT_CELLS` for `key` (O(1), loop-free).
#[inline]
pub const fn iblt_indices(key: u32) -> [usize; 3] {
    let h1 = iblt_key_hash(key);
    let h2 = iblt_key_hash(key.wrapping_add(0x517C_C1B7));
    let h3 = iblt_key_hash(key.wrapping_add(0x27D4_EB2D));
    let i0 = (h1 as usize) % IBLT_CELLS;
    let d1 = 1 + ((h2 as usize) % (IBLT_CELLS - 1));
    let i1 = (i0 + d1) % IBLT_CELLS;
    let mut d2 = 1 + ((h3 as usize) % (IBLT_CELLS - 2));
    if d2 >= d1 {
        d2 += 1;
    }
    let i2 = (i0 + d2) % IBLT_CELLS;
    [i0, i1, i2]
}

impl Iblt20 {
    pub const EMPTY: Self = Self {
        cells: [IbltCell {
            count: 0,
            id_xor: 0,
            hash_xor: 0,
        }; IBLT_CELLS],
    };

    pub const fn new() -> Self {
        Self::EMPTY
    }

    /// Insert a key into the sketch (`delta = +1`).
    pub fn insert(&mut self, key: u32) {
        self.apply(key, 1);
    }

    /// Remove a key from the sketch (`delta = -1`).
    pub fn remove(&mut self, key: u32) {
        self.apply(key, -1);
    }

    #[inline]
    fn apply(&mut self, key: u32, delta: i8) {
        let kh = iblt_key_hash(key);
        let idxs = iblt_indices(key);
        let mut j = 0;
        while j < 3 {
            let c = &mut self.cells[idxs[j]];
            c.count = c.count.wrapping_add(delta);
            c.id_xor ^= key;
            c.hash_xor ^= kh;
            j += 1;
        }
    }

    /// Compute `self - other` cell-wise.
    pub fn subtract(&self, other: &Self) -> Self {
        let mut out = Self::EMPTY;
        let mut i = 0;
        while i < IBLT_CELLS {
            out.cells[i] = IbltCell {
                count: self.cells[i].count.wrapping_sub(other.cells[i].count),
                id_xor: self.cells[i].id_xor ^ other.cells[i].id_xor,
                hash_xor: self.cells[i].hash_xor ^ other.cells[i].hash_xor,
            };
            i += 1;
        }
        out
    }

    /// Encode into exactly `IBLT_WIRE_LEN` (`180`) bytes.
    pub fn encode(&self, dst: &mut [u8]) -> Option<usize> {
        if dst.len() < IBLT_WIRE_LEN {
            return None;
        }
        let mut i = 0;
        while i < IBLT_CELLS {
            let off = i * 9;
            let c = self.cells[i];
            dst[off] = c.count as u8;
            dst[off + 1..off + 5].copy_from_slice(&c.id_xor.to_le_bytes());
            dst[off + 5..off + 9].copy_from_slice(&c.hash_xor.to_le_bytes());
            i += 1;
        }
        Some(IBLT_WIRE_LEN)
    }

    /// Decode from at least `IBLT_WIRE_LEN` (`180`) bytes.
    pub fn decode(src: &[u8]) -> Option<Self> {
        if src.len() < IBLT_WIRE_LEN {
            return None;
        }
        let mut out = Self::EMPTY;
        let mut i = 0;
        while i < IBLT_CELLS {
            let off = i * 9;
            out.cells[i] = IbltCell {
                count: src[off] as i8,
                id_xor: u32::from_le_bytes([
                    src[off + 1],
                    src[off + 2],
                    src[off + 3],
                    src[off + 4],
                ]),
                hash_xor: u32::from_le_bytes([
                    src[off + 5],
                    src[off + 6],
                    src[off + 7],
                    src[off + 8],
                ]),
            };
            i += 1;
        }
        Some(out)
    }

    /// Iteratively peel pure cells (`count == +1` or `-1` with matching key hash) to recover
    /// the symmetric difference `(only_a, only_b)`.
    pub fn peel(&self) -> IbltPeelResult {
        self.peel_bounded(IBLT_MAX_DIFF * 2)
    }

    /// Bounded peeling helper (`max_steps <= IBLT_MAX_DIFF * 2`).
    pub fn peel_bounded(&self, max_steps: usize) -> IbltPeelResult {
        let mut work = *self;
        let mut res = IbltPeelResult {
            only_a: [0; IBLT_MAX_DIFF],
            only_a_len: 0,
            only_b: [0; IBLT_MAX_DIFF],
            only_b_len: 0,
            complete: false,
        };

        let limit = if max_steps > IBLT_MAX_DIFF * 2 {
            IBLT_MAX_DIFF * 2
        } else {
            max_steps
        };
        let mut step = 0;
        while step < limit {
            let mut found = false;
            let mut i = 0;
            while i < IBLT_CELLS {
                let c = work.cells[i];
                if (c.count == 1 || c.count == -1) && c.hash_xor == iblt_key_hash(c.id_xor) {
                    let key = c.id_xor;
                    if c.count == 1 {
                        if res.only_a_len < IBLT_MAX_DIFF {
                            res.only_a[res.only_a_len] = key;
                            res.only_a_len += 1;
                        } else {
                            return res;
                        }
                        work.apply(key, -1);
                    } else {
                        if res.only_b_len < IBLT_MAX_DIFF {
                            res.only_b[res.only_b_len] = key;
                            res.only_b_len += 1;
                        } else {
                            return res;
                        }
                        work.apply(key, 1);
                    }
                    found = true;
                    break;
                }
                i += 1;
            }
            if !found {
                break;
            }
            step += 1;
        }

        let mut all_zero = true;
        let mut i = 0;
        while i < IBLT_CELLS {
            let c = work.cells[i];
            if c.count != 0 || c.id_xor != 0 || c.hash_xor != 0 {
                all_zero = false;
                break;
            }
            i += 1;
        }
        res.complete = all_zero;
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iblt20_subtract_and_peel_recovers_exact_symmetric_diff() {
        let mut a = Iblt20::new();
        let mut b = Iblt20::new();
        for id in 100u32..140 {
            a.insert(id);
            b.insert(id);
        }
        // 4 items only in A, 3 items only in B
        for id in [501, 502, 503, 504] {
            a.insert(id);
        }
        for id in [601, 602, 603] {
            b.insert(id);
        }
        let mut wire = [0u8; IBLT_WIRE_LEN];
        assert_eq!(a.encode(&mut wire), Some(IBLT_WIRE_LEN));
        let a_dec = Iblt20::decode(&wire).expect("decode");
        let diff = a_dec.subtract(&b);
        let peeled = diff.peel();
        assert!(peeled.complete);
        assert_eq!(peeled.only_a_len, 4);
        assert_eq!(peeled.only_b_len, 3);
        let mut oa = peeled.only_a[..4].to_vec();
        oa.sort_unstable();
        assert_eq!(oa, [501, 502, 503, 504]);
        let mut ob = peeled.only_b[..3].to_vec();
        ob.sort_unstable();
        assert_eq!(ob, [601, 602, 603]);
    }

    #[test]
    fn iblt20_high_volume_differential_peeling_up_to_ten_diffs() {
        let mut seed = 0x1234_5678u32;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed
        };
        let mut complete_count = 0usize;
        for trial in 0..1_000usize {
            let mut a = Iblt20::new();
            let mut b = Iblt20::new();
            let base = (trial as u32).wrapping_mul(10_000);
            for s in 0..32u32 {
                let id = base.wrapping_add(s);
                a.insert(id);
                b.insert(id);
            }
            let na = (next() % 5) as usize;
            let nb = (next() % 5) as usize;
            let mut exp_a = [0u32; 8];
            let mut exp_b = [0u32; 8];
            for (i, slot) in exp_a.iter_mut().enumerate().take(na) {
                let id = base.wrapping_add(1_000 + i as u32);
                a.insert(id);
                *slot = id;
            }
            for (i, slot) in exp_b.iter_mut().enumerate().take(nb) {
                let id = base.wrapping_add(2_000 + i as u32);
                b.insert(id);
                *slot = id;
            }
            let peeled = a.subtract(&b).peel();
            if peeled.complete {
                complete_count += 1;
                let mut got_a = peeled.only_a[..peeled.only_a_len].to_vec();
                let mut got_b = peeled.only_b[..peeled.only_b_len].to_vec();
                got_a.sort_unstable();
                got_b.sort_unstable();
                let mut ea = exp_a[..na].to_vec();
                let mut eb = exp_b[..nb].to_vec();
                ea.sort_unstable();
                eb.sort_unstable();
                assert_eq!(got_a, ea);
                assert_eq!(got_b, eb);
            }
        }
        assert!(
            complete_count >= 990,
            "expected >=99% peel success for d<=8, got {complete_count}/1000"
        );
    }
}
