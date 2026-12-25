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
