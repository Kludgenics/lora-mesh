//! Content-defined 16-bucket state digest for anchor-agnostic partial sync of
//! latest-wins `NodeRosterApp` (`KIND_NODE_INFO`) and `LocationApp` (`KIND_POSITION`) tables.
//!
//! Partitions peer state deterministically by `origin_uid & 0x0F` into 16 commutative
//! 64-bit XOR-avalanche buckets (`16 * 8 B = 128 B`, fitting in a single `237 B` LoRa frame).
//! Because bucket membership and hashes depend solely on `(origin_uid, kind, version, content_fp)`
//! rather than anchor-local `MmrLog` insertion order:
//! - Every hilltop and micro-anchor computes identical digests for identical state.
//! - Multi-anchor failover never restarts from `seq = 0`.
//! - A leaf or peer diffs all 200+ nodes in 1 frame (`diff_bucket_mask() -> u16`) and pulls
//!   only the 1–2 buckets that actually changed.

use crate::location::LocationTable;
use crate::roster::{NodeListView, RosterStub};
use crate::{AppError, KIND_NODE_INFO, KIND_POSITION};

/// Number of deterministic hash-prefix buckets (`origin_uid & 0x0F`).
pub const STATE_DIGEST_BUCKETS: usize = 16;
/// Exact wire length of a [`StateBucketDigest16`] (`16 * 8 B = 128 B <= 237 B` LoRa MTU).
pub const STATE_DIGEST_WIRE_LEN: usize = STATE_DIGEST_BUCKETS * 8;

/// Deterministic bucket index (`0..16`) for an `origin_uid`.
#[inline]
pub const fn bucket_for_origin(origin_uid: u32) -> usize {
    (origin_uid & 0x0F) as usize
}

/// SplitMix64 avalanche mixer (integer-only, `#![no_std]`, zero-heap).
#[inline]
const fn mix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// Deterministic 64-bit entry fingerprint for `(origin_uid, kind, version, content_fp)`.
#[inline]
pub const fn state_entry_fp(origin_uid: u32, kind: u8, version: u16, content_fp: u64) -> u64 {
    let tag = ((origin_uid as u64) << 32) | ((kind as u64) << 16) | (version as u64);
    mix64(tag ^ mix64(content_fp))
}

/// Anchor-agnostic `128 B` 16-bucket state digest for partial `NodeInfo` / `Position` sync.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateBucketDigest16 {
    pub buckets: [u64; STATE_DIGEST_BUCKETS],
}

impl Default for StateBucketDigest16 {
    fn default() -> Self {
        Self::EMPTY
    }
}

impl StateBucketDigest16 {
    pub const EMPTY: Self = Self {
        buckets: [0u64; STATE_DIGEST_BUCKETS],
    };
    pub const WIRE_LEN: usize = STATE_DIGEST_WIRE_LEN;

    /// Commutatively XOR a pre-mixed 64-bit entry hash into `origin_uid`'s content-defined bucket.
    #[inline]
    pub fn xor_bucket_hash(&mut self, origin_uid: u32, entry_hash: u64) {
        let b = bucket_for_origin(origin_uid);
        self.buckets[b] ^= entry_hash;
    }

    /// Commutatively XOR an entry fingerprint into its content-defined bucket (`origin_uid & 0x0F`).
    #[inline]
    pub fn insert_entry(&mut self, origin_uid: u32, kind: u8, version: u16, content_fp: u64) {
        self.xor_bucket_hash(
            origin_uid,
            state_entry_fp(origin_uid, kind, version, content_fp),
        );
    }

    /// Build a deterministic `128 B` digest directly from live `NodeListView` and `LocationTable`.
    pub fn from_tables<const CAP: usize>(
        roster: &NodeListView<CAP>,
        locations: &LocationTable<CAP>,
    ) -> Self {
        let mut digest = Self::EMPTY;
        for entry in roster.iter() {
            let stub = RosterStub::from_card(&entry.card);
            let fp = ((u32::from_le_bytes(stub.short_name) as u64) << 32)
                | ((stub.board as u64) << 24)
                | ((stub.role as u64) << 16)
                | ((stub.flags as u64) << 8)
                | (stub.key_fp as u64);
            digest.insert_entry(entry.origin_uid, KIND_NODE_INFO, stub.version, fp);
        }
        for entry in locations.iter() {
            let fp = ((entry.fix.lat_1e7 as u32 as u64) << 32)
                ^ (entry.fix.lon_1e7 as u32 as u64)
                ^ ((entry.fix.fix_ts_s as u64) << 16)
                ^ (entry.fix.alt_m as u16 as u64);
            digest.insert_entry(entry.origin_uid, KIND_POSITION, entry.version, fp);
        }
        digest
    }

    /// Return a 16-bit bitmask where bit `b` is set iff `self.buckets[b] != peer.buckets[b]`.
    /// `0` means all 16 buckets match (100% converged).
    pub const fn diff_bucket_mask(&self, peer: &Self) -> u16 {
        let mut mask = 0u16;
        let mut b = 0usize;
        while b < STATE_DIGEST_BUCKETS {
            if self.buckets[b] != peer.buckets[b] {
                mask |= 1u16 << b;
            }
            b += 1;
        }
        mask
    }

    /// Encode into exactly `128 B` (little-endian `u64` per bucket).
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, AppError> {
        if out.len() < STATE_DIGEST_WIRE_LEN {
            return Err(AppError::BufferTooSmall);
        }
        let mut b = 0usize;
        while b < STATE_DIGEST_BUCKETS {
            let off = b * 8;
            out[off..off + 8].copy_from_slice(&self.buckets[b].to_le_bytes());
            b += 1;
        }
        Ok(STATE_DIGEST_WIRE_LEN)
    }

    /// Decode from exactly `128 B`.
    pub fn decode(buf: &[u8]) -> Result<Self, AppError> {
        if buf.len() != STATE_DIGEST_WIRE_LEN {
            return Err(AppError::TruncatedInput);
        }
        let mut buckets = [0u64; STATE_DIGEST_BUCKETS];
        let mut b = 0usize;
        while b < STATE_DIGEST_BUCKETS {
            let off = b * 8;
            buckets[b] = u64::from_le_bytes([
                buf[off],
                buf[off + 1],
                buf[off + 2],
                buf[off + 3],
                buf[off + 4],
                buf[off + 5],
                buf[off + 6],
                buf[off + 7],
            ]);
            b += 1;
        }
        Ok(Self { buckets })
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    use crate::location::{PositionDelta, POSITION_DELTA_WIRE_LEN};
    use crate::roster::{RosterStub, ROSTER_STUB_WIRE_LEN};
    use meshanthrope_core::boards::BoardTarget;
    use meshanthrope_core::codec::MAX_LORA_PAYLOAD_BYTES;
    use meshanthrope_core::reconcile::NodeRoleKind;

    /// Order-independence, 128 B roundtrip, and exact 16-bucket diff isolation for `StateBucketDigest16` (`< 1 s`).
    #[kani::proof]
    fn proof_state_bucket_digest_order_independent_and_exact_diff() {
        let u1: u32 = kani::any();
        let u2: u32 = kani::any();
        let h1: u64 = kani::any();
        let h2: u64 = kani::any();
        let h2_new: u64 = kani::any();

        let mut d_ab = StateBucketDigest16::EMPTY;
        d_ab.xor_bucket_hash(u1, h1);
        d_ab.xor_bucket_hash(u2, h2);

        let mut d_ba = StateBucketDigest16::EMPTY;
        d_ba.xor_bucket_hash(u2, h2);
        d_ba.xor_bucket_hash(u1, h1);

        // Commutative: arrival order NEVER changes the 128 B digest.
        assert!(d_ab == d_ba);
        assert!(d_ab.diff_bucket_mask(&d_ba) == 0);

        // Wire roundtrip fits strictly within 237 B LoRa MTU.
        assert!(STATE_DIGEST_WIRE_LEN <= MAX_LORA_PAYLOAD_BYTES);
        let mut wire = [0u8; STATE_DIGEST_WIRE_LEN];
        assert!(d_ab.encode(&mut wire).is_ok());
        assert!(StateBucketDigest16::decode(&wire) == Ok(d_ab));

        // Mutating u2 only ever affects bucket `bucket_for_origin(u2)`.
        let mut d_mod = StateBucketDigest16::EMPTY;
        d_mod.xor_bucket_hash(u1, h1);
        d_mod.xor_bucket_hash(u2, h2_new);
        let mask = d_ab.diff_bucket_mask(&d_mod);
        let expected_bit = 1u16 << bucket_for_origin(u2);
        assert!((mask & !expected_bit) == 0);
        if h2 != h2_new {
            assert!(mask == expected_bit);
        }
    }

    /// Wire roundtrip and MTU bounds for `RosterStub` (10 B) and `PositionDelta` (8 B) (`< 1 s`).
    #[kani::proof]
    fn proof_roster_stub_and_position_delta_wire_roundtrip() {
        let ver: u16 = kani::any();
        kani::assume(ver > 0);
        let stub = RosterStub {
            version: ver,
            short_name: kani::any(),
            board: BoardTarget::XiaoNrf52840Sx1262,
            role: NodeRoleKind::BatteryLeaf,
            flags: kani::any(),
            key_fp: kani::any(),
        };
        let mut sbuf = [0u8; ROSTER_STUB_WIRE_LEN];
        assert!(stub.encode(&mut sbuf) == Ok(ROSTER_STUB_WIRE_LEN));
        assert!(RosterStub::decode(&sbuf) == Ok(stub));
        assert!(ROSTER_STUB_WIRE_LEN <= MAX_LORA_PAYLOAD_BYTES);

        let delta = PositionDelta {
            dx_m: kani::any(),
            dy_m: kani::any(),
            dz_m: kani::any(),
            speed_dm_s: kani::any(),
            heading_2deg: kani::any(),
            flags: kani::any(),
        };
        let mut dbuf = [0u8; POSITION_DELTA_WIRE_LEN];
        assert!(delta.encode(&mut dbuf) == Ok(POSITION_DELTA_WIRE_LEN));
        assert!(PositionDelta::decode(&dbuf) == Ok(delta));
        assert!(POSITION_DELTA_WIRE_LEN <= MAX_LORA_PAYLOAD_BYTES);
    }
}
