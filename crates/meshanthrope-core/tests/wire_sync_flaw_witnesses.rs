//! Constructive, zero-mock mathematical witness proofs demonstrating 7 concrete
//! wire-protocol and reconciliation defects in `meshanthrope-core`.
//!
//! Run with:
//!   `cargo test -p meshanthrope-core --test wire_sync_flaw_witnesses -- --nocapture`

use meshanthrope_core::codec::{
    decode_frame, decode_varint_u32, encode_varint_u32, BeaconFrame, CodecError, DataBundleChunker,
    DataBundleHeader, DataBundleReassembler, HeaderProfile, TransportAdapter, MAX_INNER_MTU,
    NEGENTROPY_VERSION,
};
use meshanthrope_core::crypto::{
    build_scoped_aad, open_frame_header, seal_frame_header, CipherSuite, RebootNonceGuard,
};
use meshanthrope_core::mailbox::{RecipientBloom64, RecipientBloom640};
use meshanthrope_core::reconcile::{
    commutative_fingerprint, decode_neg_mode1, decode_neg_mode2, MmrLog, NegMode, NegRangeFp,
    NegStepAction, NegentropyStore, SyncItem, MAX_EPOCH_TS_DELTA_MS,
};
use meshanthrope_core::ulp::{
    evaluate_ulp_beacon_check, RtcBeaconCache, UlpWakeDecision, UlpWakeReason,
};

fn sim_sync_item(event_id: u32, origin_node_uid: u32, ts_delta_ms: u32) -> SyncItem {
    // Exact ID packing used by `crates/mesh-sim/src/protocols.rs::make_sync_item`
    let mut id = [0u8; 16];
    id[0..4].copy_from_slice(&event_id.to_le_bytes());
    id[4..8].copy_from_slice(&origin_node_uid.to_le_bytes());
    SyncItem { ts_delta_ms, id }
}

/// Flaw 1 Proof:
/// `commutative_fingerprint` sums raw unhashed 128-bit IDs mod 2^128 (omitting `ts_delta_ms`
/// and omitting any finalizer right-shift xorshift).
/// Witness A: Disjoint sets `{event 1, event 4}` and `{event 2, event 3}` from the same node
/// have identical 128-bit fingerprints, causing `NegentropyStore::reconcile_step` to falsely
/// return `Ok(NegStepAction::Converged)` with 0% overlap.
/// Witness B: Flipping MSB bit 63 of an item ID flips ONLY 1 bit out of 128 (Hamming distance 1).
#[test]
fn proof_flaw_1_unhashed_commutative_fingerprint_linear_cancellation_and_no_msb_avalanche() {
    let origin_uid = 0x1234_5678;
    let mut store_a = NegentropyStore::<8>::new();
    let mut store_b = NegentropyStore::<8>::new();

    assert!(store_a.insert(sim_sync_item(1, origin_uid, 1_000)));
    assert!(store_a.insert(sim_sync_item(4, origin_uid, 4_000)));

    assert!(store_b.insert(sim_sync_item(2, origin_uid, 2_000)));
    assert!(store_b.insert(sim_sync_item(3, origin_uid, 3_000)));

    // Verify the two stores are 100% disjoint (0 shared items)
    for it in store_a.as_slice() {
        assert!(!store_b.contains_id(&it.id));
    }

    let fp_a = store_a.fingerprint_range(0, MAX_EPOCH_TS_DELTA_MS);
    let fp_b = store_b.fingerprint_range(0, MAX_EPOCH_TS_DELTA_MS);

    // 16-byte fingerprint collides deterministically: (1 + 4) == (2 + 3)
    assert_eq!(fp_a, fp_b);

    let mut out_frame = [0u8; MAX_INNER_MTU];
    let action = store_a
        .reconcile_step(
            HeaderProfile::Baseline,
            0,
            MAX_EPOCH_TS_DELTA_MS,
            &fp_b,
            &mut out_frame,
        )
        .unwrap();

    // Negentropy falsely declares full convergence across completely disjoint stores!
    assert_eq!(action, NegStepAction::Converged);

    // Witness B: 2-adic T-function non-avalanche (flipping bit 63 flips only 1 of 128 output bits)
    let item_0 = SyncItem {
        ts_delta_ms: 500,
        id: [0x11; 16],
    };
    let mut item_1 = item_0;
    item_1.id[7] ^= 0x80; // Flip bit 63 of `lo`
    let fp0 = commutative_fingerprint(&[item_0]);
    let fp1 = commutative_fingerprint(&[item_1]);
    let hamming_bits: u32 = fp0
        .iter()
        .zip(fp1.iter())
        .map(|(a, b)| (a ^ b).count_ones())
        .sum();
    assert_eq!(hamming_bits, 1);

    println!(
        "[PROVEN FLAW 1] Disjoint sets {{1,4}} vs {{2,3}} fp={:02x?} -> {:?}; MSB flip Hamming={}/128 bits",
        fp_a, action, hamming_bits
    );
}

/// Flaw 2 Proof:
/// `reconcile_step(lo_ts, hi_ts)` is documented as reconciling half-open `[lo_ts, hi_ts)`,
/// which in lexicographic `(ts, prefix)` order is `[(lo_ts, 0x00000000), (hi_ts, 0x00000000))`.
/// Instead, line 671 passes `hi_prefix = [0xFF; 4]`, which evaluates
/// `ts < hi_ts || (ts == hi_ts && prefix < 0xFFFFFFFF)`!
/// Witness A: Two stores IDENTICAL on `[0, 1000)` fail to converge in `reconcile_step(0, 1000)`
/// when one store has an item at `ts == 1000` (out-of-range bleed).
/// Witness B: Conversely, at `ts == MAX_EPOCH_TS_DELTA_MS`, an item with `prefix == [0xFF; 4]`
/// is excluded by strict `p < [0xFF; 4]`, falsely returning `Converged` against an empty peer!
#[test]
fn proof_flaw_2_reconcile_step_half_open_hi_prefix_0xffffffff_boundary_leak_and_blind_spot() {
    let shared = SyncItem {
        ts_delta_ms: 500,
        id: [0x11; 16],
    };
    let out_of_range_at_1000 = SyncItem {
        ts_delta_ms: 1_000,
        id: [0x22; 16],
    };

    let mut store_a = NegentropyStore::<8>::new();
    let mut store_b = NegentropyStore::<8>::new();
    store_a.insert(shared);
    store_b.insert(shared);
    store_b.insert(out_of_range_at_1000);

    // Both stores agree 100% on `[0, 1000)`
    let fp_a_0_1000 = store_a.fingerprint_range(0, 1_000);
    let fp_b_0_1000 = store_b.fingerprint_range(0, 1_000);
    assert_eq!(fp_a_0_1000, fp_b_0_1000);

    // Yet `store_b.reconcile_step(..., 0, 1000, &fp_a_0_1000, ...)` bleeds into `ts == 1000`!
    let mut out = [0u8; MAX_INNER_MTU];
    let step_res = store_b
        .reconcile_step(HeaderProfile::Baseline, 0, 1_000, &fp_a_0_1000, &mut out)
        .unwrap();
    assert_eq!(step_res, NegStepAction::EmitMode2Ids { count: 2 });

    // Witness B: Item at `(MAX_EPOCH_TS_DELTA_MS, [0xFF; 16])` is completely invisible to `reconcile_step`
    let empty_store = NegentropyStore::<4>::new();
    let mut max_boundary_store = NegentropyStore::<4>::new();
    max_boundary_store.insert(SyncItem {
        ts_delta_ms: MAX_EPOCH_TS_DELTA_MS,
        id: [0xFF; 16],
    });
    let empty_fp = empty_store.fingerprint_range(0, MAX_EPOCH_TS_DELTA_MS);
    let blind_res = max_boundary_store
        .reconcile_step(
            HeaderProfile::Baseline,
            0,
            MAX_EPOCH_TS_DELTA_MS,
            &empty_fp,
            &mut out,
        )
        .unwrap();
    assert_eq!(blind_res, NegStepAction::Converged);

    println!(
        "[PROVEN FLAW 2] [0,1000) identical stores emitted {:?}; non-empty 0xFFFFFFFF boundary returned {:?}",
        step_res, blind_res
    );
}

/// Flaw 3 Proof:
/// `Negentropy-LoRa (0x61)` wire frames are non-self-describing on sub-ranges:
/// (A) `NegMode::Skip (0)` is rejected by `decode_neg_mode1`, and `encode_neg_mode1` always
///     delta-encodes from `0`, erasing `lo_ts` from sub-range `[1000, 2000)` wire replies.
/// (B) On timestamp-tie prefix splits `[(100, 0x00..), (100, 0x80..))`, `Mode 2` encodes
///     `ub = 100` with no `lo_ts`, `lo_prefix`, or `hi_prefix`:
///     - `diff_mode2_ids(100, 100, ...)` scans an EMPTY local slice (0 local items sent, 100% of
///       peer items falsely marked missing even when already held!).
///     - `diff_mode2_ids(100, 101, ...)` sweeps outside `[0x00.., 0x80..)` into `[0x80.., 0xFF..]`,
///       falsely retransmitting already-converged items!
/// (C) Atomic `(ts, 4B-prefix)` ties with `> 12` items silently drop items `13..count`.
#[test]
fn proof_flaw_3_negentropy_wire_missing_skip_mode0_subrange_framing_and_tie_truncation() {
    // (A1) `decode_neg_mode1` rejects compact `NegMode::Skip` (`0x00`, 7B w/ no 16B fp) with
    // `TruncatedInput` and rejects 16B-padded `NegMode::Skip` (`23B`) with `InvalidNegMode`
    let raw_skip_compact = [NEGENTROPY_VERSION, 0x10, 0, 0, 0, 0, NegMode::Skip as u8];
    let mut raw_skip_padded = [0u8; 23];
    raw_skip_padded[..7].copy_from_slice(&raw_skip_compact);
    let mut dec_ranges = [NegRangeFp::ZERO; 4];
    assert_eq!(
        decode_neg_mode1(&raw_skip_compact, &mut dec_ranges),
        Err(CodecError::TruncatedInput)
    );
    assert_eq!(
        decode_neg_mode1(&raw_skip_padded, &mut dec_ranges),
        Err(CodecError::InvalidNegMode)
    );

    // (A2) Sub-range `[1000, 2000)` loses `lo_ts = 1000` on the wire
    let mut peer_a = NegentropyStore::<32>::new();
    let mut peer_b = NegentropyStore::<32>::new();
    peer_b.insert(sim_sync_item(999, 1, 100)); // Item in `[0, 1000)`, outside `[1000, 2000)`
    for i in 0..16u32 {
        let it = sim_sync_item(i + 1, 7, 1_000 + i * 50); // All 16 items in `[1000, 1750)` identical!
        peer_a.insert(it);
        peer_b.insert(it);
    }
    let mut wire = [0u8; MAX_INNER_MTU];
    let act = peer_a
        .reconcile_step_bounded(
            HeaderProfile::Baseline,
            1_000,
            2_000,
            [0; 4],
            [0; 4],
            &[0xEE; 16],
            &mut wire,
        )
        .unwrap();
    assert_eq!(act, NegStepAction::EmitMode1Ranges { count: 2 });
    // 1B version + 2 * (2B varint + 4B prefix + 1B mode + 16B fp) = 47B
    let n_ranges = decode_neg_mode1(&wire[..47], &mut dec_ranges).unwrap();
    assert_eq!(n_ranges, 2);
    assert_eq!(dec_ranges[0].upper_ts_delta_ms, 1_500);
    // Wire-only receiver B starts from implicit `(0, [0; 4])` because no `Mode 0 Skip(1000)` exists:
    let b_wire_fp0 = peer_b.fingerprint_range_bound(
        0,
        [0; 4],
        dec_ranges[0].upper_ts_delta_ms,
        dec_ranges[0].id_prefix,
    );
    assert_ne!(
        b_wire_fp0, dec_ranges[0].fingerprint,
        "wire-only receiver falsely sees mismatch on identical [1000, 1500) sub-range"
    );

    // (B) Timestamp-tie prefix split Mode 2 + `diff_mode2_ids` unsoundness
    let mut tie_a = NegentropyStore::<32>::new();
    let mut tie_b = NegentropyStore::<32>::new();
    for i in 0..8u8 {
        let mut id = [0u8; 16];
        id[0] = i * 4; // < 0x80 (shared)
        id[15] = i;
        let it = SyncItem {
            ts_delta_ms: 100,
            id,
        };
        tie_a.insert(it);
        tie_b.insert(it);
    }
    for i in 0..7u8 {
        let mut id = [0u8; 16];
        id[0] = 0x80 + i * 4; // >= 0x80 (shared, already converged in upper half)
        id[15] = 0x80 + i;
        let it = SyncItem {
            ts_delta_ms: 100,
            id,
        };
        tie_a.insert(it);
        tie_b.insert(it);
    }
    let mut a_only = [0u8; 16];
    a_only[0] = 0x30;
    a_only[15] = 0xAA;
    tie_a.insert(SyncItem {
        ts_delta_ms: 100,
        id: a_only,
    });

    let mut b_only = [0u8; 16];
    b_only[0] = 0x34;
    b_only[15] = 0xBB;
    tie_b.insert(SyncItem {
        ts_delta_ms: 100,
        id: b_only,
    });

    // Round 2 on mismatching lower prefix half `[(100, 0x00..), (100, 0x80..))`:
    let b_lo_fp = tie_b.fingerprint_range_bound(100, [0; 4], 100, [0x80, 0, 0, 0]);
    let act_tie = tie_a
        .reconcile_step_bounded(
            HeaderProfile::Baseline,
            100,
            100,
            [0; 4],
            [0x80, 0, 0, 0],
            &b_lo_fp,
            &mut wire,
        )
        .unwrap();
    assert_eq!(act_tie, NegStepAction::EmitMode2Ids { count: 9 });

    let mut peer_ids = [[0u8; 16]; 12];
    let (ub_ms, cnt) = decode_neg_mode2(&wire[..9 + 9 * 16], &mut peer_ids).unwrap();
    assert_eq!(ub_ms, 100);
    assert_eq!(cnt, 9);

    let mut miss_exact = [[0u8; 16]; 32];
    let mut need_exact = [[0u8; 16]; 32];
    let (ml_exact, np_exact) = tie_b.diff_mode2_ids(
        100,
        ub_ms as u32,
        &peer_ids[..cnt],
        &mut miss_exact,
        &mut need_exact,
    );
    // Exact `ub = 100` -> `bounds_slice(100, 100)` is empty: `b_only` lost (`np=0`), 8 owned items flagged missing (`ml=9`)!
    assert_eq!((ml_exact, np_exact), (9, 0));

    let mut miss_clamped = [[0u8; 16]; 32];
    let mut need_clamped = [[0u8; 16]; 32];
    let (ml_clamp, np_clamp) = tie_b.diff_mode2_ids(
        100,
        (ub_ms as u32) + 1,
        &peer_ids[..cnt],
        &mut miss_clamped,
        &mut need_clamped,
    );
    // Clamped `ub + 1 = 101` -> sweeps all 7 already-matched `>= 0x80` items into `needed_by_peer` (`1 + 7 = 8`)!
    assert_eq!((ml_clamp, np_clamp), (1, 8));

    // (C) Atomic `(ts, 4B-prefix)` tie with 15 items silently drops 3 items (`15 -> 12`)
    let mut atomic_store = NegentropyStore::<32>::new();
    for k in 0..15u8 {
        let mut id = [0u8; 16];
        id[0..4].copy_from_slice(&[0x42, 0x00, 0x00, 0x00]);
        id[15] = k;
        atomic_store.insert(SyncItem {
            ts_delta_ms: 100,
            id,
        });
    }
    let act_atomic = atomic_store
        .reconcile_step_bounded(
            HeaderProfile::Baseline,
            100,
            100,
            [0x42, 0, 0, 0],
            [0x42, 0, 0, 1],
            &[0; 16],
            &mut wire,
        )
        .unwrap();
    assert_eq!(act_atomic, NegStepAction::EmitMode2Ids { count: 12 });

    println!(
        "[PROVEN FLAW 3] Mode2 tie diff(100,100)=({},{}) [lost b_only!], diff(100,101)=({},{}) [7 dupes!], atomic 15->{:?}",
        ml_exact, np_exact, ml_clamp, np_clamp, act_atomic
    );
}

/// Multiplicative inverse of odd `a` modulo `2^64` via Newton-Raphson lifting.
const fn mod_inv_u64(a: u64) -> u64 {
    let mut x = 1u64;
    let mut i = 0;
    while i < 6 {
        x = x.wrapping_mul(2u64.wrapping_sub(a.wrapping_mul(x)));
        i += 1;
    }
    x
}

/// Flaw 4 Proof:
/// (A) Closed-form O(1) cross-length `MmrLog` collision: because `mmr_hash_leaf` is algebraically
///     invertible mod 2^64 and peak bagging neither binds `total_appends` nor domain-separates
///     leaf vs internal merges, for ANY 2-item `MmrLog` we solve in O(1) arithmetic for a 1-item
///     `MmrLog` with identical 64-bit `state_fp` and 16-bit `mmr_tip_trunc`, tricking
///     `evaluate_ulp_beacon_check` into `StayInLowPower` (sleeping through unread messages).
/// (B) Post-reboot anchor cursor blindness: when an anchor reboots into `MmrLog<512>` and appends
///     10 new items (`head_seq = 10`, `total_appends <= 512`), a leaf querying `deltas_since(50)`
///     receives `Ok(0)` instead of `Err(MmrError::HistoryEvicted)`!
/// (C) Silent delta truncation: `deltas_since` silently drops newer items when `out.len() < count`
///     instead of returning `Err(MmrError::BufferTooSmall)`.
#[test]
fn proof_flaw_4_mmr_o1_cross_length_collision_ulp_sleep_bypass_and_post_reboot_cursor_blindness() {
    const FNV_PRIME: u64 = 0x0000_0100_0000_01B3;
    const FNV_INV: u64 = mod_inv_u64(FNV_PRIME);
    const { assert!(FNV_PRIME.wrapping_mul(FNV_INV) == 1) };

    // (A) 2-item MmrLog
    let mut mmr_two = MmrLog::<16>::new(1);
    mmr_two.append(sim_sync_item(101, 10, 1_000));
    mmr_two.append(sim_sync_item(102, 10, 2_000));
    let target_peak = mmr_two.peaks()[1];

    // Closed-form O(1) inversion of `mmr_hash_leaf(seq=1, ts=500, hi=0)` to match `target_peak`:
    let forged_ts: u32 = 500;
    let h_pre = ((0xCBF2_9CE4_8422_2325u64 ^ 1u64).wrapping_mul(FNV_PRIME) ^ (forged_ts as u64))
        .wrapping_mul(FNV_PRIME);
    let forged_lo = h_pre ^ target_peak.wrapping_mul(FNV_INV);
    let mut forged_id = [0u8; 16];
    forged_id[0..8].copy_from_slice(&forged_lo.to_le_bytes());

    let mut mmr_one = MmrLog::<16>::new(1);
    mmr_one.append(SyncItem {
        ts_delta_ms: forged_ts,
        id: forged_id,
    });

    assert_eq!(mmr_one.len(), 1);
    assert_eq!(mmr_two.len(), 2);
    assert_eq!(mmr_one.state_fp, mmr_two.state_fp);
    assert_eq!(mmr_one.mmr_tip_trunc(), mmr_two.mmr_tip_trunc());

    // ULP sleeping leaf synced to `mmr_one` receives beacon from `mmr_two` -> stays asleep!
    let mut rtc_cache = RtcBeaconCache {
        cell_id: 1,
        last_beacon_seq: 1,
        drift_accum_ms: 0,
        cached_state_fp: mmr_one.state_fp,
    };
    let beacon_two = BeaconFrame {
        ver_flags: 0x10,
        cell_id: 1,
        beacon_seq: 2,
        epoch: 1,
        util_pct: 5,
        active_cnt: 10,
        cell_state_fp: mmr_two.state_fp,
        mac_trunc: 0,
        ext_mailbox_bloom: None,
    };
    let ulp_decision = evaluate_ulp_beacon_check(&mut rtc_cache, &beacon_two, 1, None, 5, 62);
    assert_eq!(ulp_decision, UlpWakeDecision::StayInLowPower);

    // (B) Post-reboot anchor (`MmrLog<512>` with 10 SOS items, `head_seq = 10`) vs leaf `since_seq = 50`
    let mut rebooted_anchor = MmrLog::<512>::new(1);
    for seq_i in 1..=10u32 {
        rebooted_anchor.append(sim_sync_item(900 + seq_i, 1, seq_i * 100));
    }
    let mut delta_buf = [SyncItem::EMPTY; 64];
    let post_reboot_res = rebooted_anchor.deltas_since(50, &mut delta_buf);
    assert_eq!(
        post_reboot_res,
        Ok(0),
        "post-reboot anchor falsely tells leaf with cursor=50 that 0 items are missing!"
    );

    // (C) Silent truncation when 80 deltas exceed 64-slot buffer
    let mut busy_anchor = MmrLog::<128>::new(1);
    for seq_i in 1..=80u32 {
        busy_anchor.append(sim_sync_item(seq_i, 2, seq_i * 10));
    }
    let truncated_res = busy_anchor.deltas_since(0, &mut delta_buf);
    assert_eq!(truncated_res, Ok(64)); // Items 65..=80 silently omitted instead of Err(BufferTooSmall)

    println!(
        "[PROVEN FLAW 4] O(1) MMR collision fp=0x{:016x} (len 1 == len 2) -> ULP {:?}; post-reboot deltas_since(50)={:?}",
        mmr_two.state_fp, ulp_decision, post_reboot_res
    );
}

/// Flaw 5 Proof:
/// `seal_frame_header` for `HeaderProfile::FullAead` (`33 B` header with `16 B` AEAD tag)
/// folds `(reboot_epoch: u32, msg_counter: u32)` into 4 bytes via:
///   `folded = epoch ^ counter.wrapping_mul(0x9E37_79B9)`
/// Because `restore_after_wake(DeepSleepWake)` increments `reboot_epoch` on every deep-sleep
/// wake (~1,440 wakes/day) and resets `msg_counter = 0`, two distinct `(reboot_epoch, msg_counter)`
/// states collide on the exact same 4-byte wire nonce and 25-byte `ScopedAad` under the same key!
#[test]
fn proof_flaw_5_full_aead_compact_wire_nonce_4b_collision_across_deepsleep_wakes() {
    // Exact Hurwitz / Fibonacci Diophantine witness on golden-ratio constant C = 0x9E37_79B9:
    // F_25 = 75,025 gives `(c1 = 23, c2 = 75_048)` colliding at `(e1 = 1, e2 = 11_894)` (~8.25 days of 60s wakes)!
    const C_GOLDEN: u32 = 0x9E37_79B9;
    let (c1, c2): (u32, u32) = (23, 75_048);
    let e1: u32 = 1;
    let e2: u32 = e1 ^ c1.wrapping_mul(C_GOLDEN) ^ c2.wrapping_mul(C_GOLDEN);
    assert_eq!(e2, 11_894);
    assert_ne!((e1, c1), (e2, c2));
    assert_eq!(
        e1 ^ c1.wrapping_mul(C_GOLDEN),
        e2 ^ c2.wrapping_mul(C_GOLDEN)
    );

    // Drive `RebootNonceGuard` + `seal_frame_header(HeaderProfile::FullAead, ...)` to both states
    let mut g1 = RebootNonceGuard {
        reboot_epoch: e1,
        msg_counter: c1 - 1,
    };
    let mut g2 = RebootNonceGuard {
        reboot_epoch: e2,
        msg_counter: c2 - 1,
    };
    let n1 = g1.next_wire_nonce().unwrap();
    let n2 = g2.next_wire_nonce().unwrap();
    assert_ne!(n1, n2);

    let key = [0x77u8; 32];
    let hdr = meshanthrope_core::codec::FrameHeader {
        msg_type: meshanthrope_core::codec::MsgType::DirectP2p as u8,
        proto_ver: 1,
        src_node: 101,
        dst_node: 202,
        epoch: 1,
        flags_suite: CipherSuite::X25519ChaCha20Poly1305 as u8,
        scope_id: None,
    };
    let mut frame1 = [0u8; MAX_INNER_MTU];
    let mut frame2 = [0u8; MAX_INNER_MTU];
    let len1 = seal_frame_header(
        HeaderProfile::FullAead,
        &hdr,
        n1,
        &key,
        b"SECRET_PLAINTEXT_ALPHA",
        &mut frame1,
    )
    .unwrap();
    let len2 = seal_frame_header(
        HeaderProfile::FullAead,
        &hdr,
        n2,
        &key,
        b"SECRET_PLAINTEXT_BRAVO",
        &mut frame2,
    )
    .unwrap();

    let (_, dec_wire_nonce_1, _) =
        open_frame_header(HeaderProfile::FullAead, &key, &frame1[..len1]).unwrap();
    let (_, dec_wire_nonce_2, _) =
        open_frame_header(HeaderProfile::FullAead, &key, &frame2[..len2]).unwrap();

    // Identical 4B wire nonce AND identical 25B AAD under the same key for two distinct messages!
    assert_eq!(frame1[13..17], frame2[13..17]);
    assert_eq!(dec_wire_nonce_1, dec_wire_nonce_2);
    assert_eq!(
        build_scoped_aad(&hdr, dec_wire_nonce_1),
        build_scoped_aad(&hdr, dec_wire_nonce_2)
    );

    println!(
        "[PROVEN FLAW 5] FullAead AEAD nonce reuse (Fibonacci F_25 witness): (epoch={}, ctr={}) and (epoch={}, ctr={}) both emit wire_nonce={:02x?}",
        e1, c1, e2, c2, &dec_wire_nonce_1[..4]
    );
}

/// Flaw 6 Proof:
/// `RecipientBloom64` and `RecipientBloom640` compute `h1 = tag as u32` and
/// `h2 = ((tag >> 32) as u32) | 1` WITHOUT hashing `tag`.
/// For any `u32` `node_uid` widened via `node_uid as u64` (`protocols.rs:2688, 2990`),
/// `tag >> 32 == 0`, collapsing `h2 == 1` for every node in the mesh!
/// Inserting just 2 mailbox tags (`uid = 100` and `uid = 105`) causes 100% deterministic
/// false-positive ULP wakeups on every intermediate node `101, 102, 103, 104`.
#[test]
fn proof_flaw_6_recipient_bloom64_and_640_h2_collapse_100pct_adjacent_uid_false_positives() {
    let mut b64 = RecipientBloom64::new();
    b64.insert(100u32 as u64);
    b64.insert(105u32 as u64);

    for innocent_uid in 101..=104u32 {
        assert!(
            b64.may_contain(innocent_uid as u64),
            "innocent uid {} suffers deterministic 100% false positive",
            innocent_uid
        );
        // Confirm ULP sleeping leaf wakes main core unnecessarily!
        let mut cache = RtcBeaconCache {
            cell_id: 1,
            last_beacon_seq: 1,
            drift_accum_ms: 0,
            cached_state_fp: 0xABCD,
        };
        let beacon = BeaconFrame {
            ver_flags: 0x10,
            cell_id: 1,
            beacon_seq: 2,
            epoch: 1,
            util_pct: 5,
            active_cnt: 10,
            cell_state_fp: 0xABCD, // Unchanged cell state!
            mac_trunc: 0,
            ext_mailbox_bloom: Some(b64.0),
        };
        let wake =
            evaluate_ulp_beacon_check(&mut cache, &beacon, 1, Some(innocent_uid as u64), 5, 62);
        assert_eq!(
            wake,
            UlpWakeDecision::WakeMainCore(UlpWakeReason::MailboxBloomHit)
        );
    }

    let mut b640 = RecipientBloom640::new();
    b640.insert(100u32 as u64);
    b640.insert(107u32 as u64);
    for innocent_uid in 101..=106u32 {
        assert!(b640.may_contain(innocent_uid as u64));
    }

    println!(
        "[PROVEN FLAW 6] 2 mailbox entries (100, 105) caused 4/4 (100%) false-positive ULP wakes on UIDs 101..=104 (theoretical n=2 FPR = 0.052%)"
    );
}

/// Flaw 7 Proof:
/// (A) `encode_varint_u32` accepts `v >= 2^28` (writing 5 bytes) which `decode_varint_u32`
///     unconditionally rejects (`TruncatedInput`), and `decode_varint_u32` accepts 4 non-canonical
///     overlong representations of `0`.
/// (B) `DataBundleReassembler` keys chunks exclusively by `bundle_id` (`u16`), ignoring
///     `DataBundleHeader.{cell_id, base_seq}` on chunks `1..K` and silently splicing chunks
///     from two different cells/sequences into corrupted output bytes!
#[test]
fn proof_flaw_7_varint_u32_roundtrip_failure_overlong_malleability_and_databundle_cross_cell_splicing(
) {
    // (A1) Roundtrip failure for every `u32 >= 2^28`
    let v_28: u32 = 1 << 28;
    let mut vbuf = [0u8; 8];
    let enc_len = encode_varint_u32(v_28, &mut vbuf).unwrap();
    assert_eq!(enc_len, 5);
    assert_eq!(
        decode_varint_u32(&vbuf[..enc_len]),
        Err(CodecError::TruncatedInput)
    );

    // (A2) 4 distinct wire encodings of `0` accepted by `decode_varint_u32` and `decode_neg_mode1`
    let overlong_zeros: [&[u8]; 4] = [
        &[0x00],
        &[0x80, 0x00],
        &[0x80, 0x80, 0x00],
        &[0x80, 0x80, 0x80, 0x00],
    ];
    for enc in overlong_zeros {
        let (val, used) = decode_varint_u32(enc).unwrap();
        assert_eq!((val, used), (0, enc.len()));
    }

    // (B) Cross-cell / cross-sequence chunk splicing in `DataBundleReassembler`
    let payload_cell1 = [0xAAu8; 300]; // 2 chunks under Baseline (202B + 98B)
    let payload_cell2 = [0xBBu8; 300]; // 2 chunks from a DIFFERENT cell & base_seq sharing bundle_id=7

    let mut chunker_cell1 = DataBundleChunker::new(
        HeaderProfile::Baseline,
        TransportAdapter::NativeLora,
        1,  // cell_id = 1
        10, // base_seq = 10
        7,  // bundle_id = 7
        &payload_cell1,
    )
    .unwrap();
    let mut chunker_cell2 = DataBundleChunker::new(
        HeaderProfile::Baseline,
        TransportAdapter::NativeLora,
        99,    // DIFFERENT cell_id = 99
        5_000, // DIFFERENT base_seq = 5000
        7,     // colliding u16 bundle_id = 7
        &payload_cell2,
    )
    .unwrap();

    let mut c1_f0 = [0u8; MAX_INNER_MTU];
    let c1_f0_len = chunker_cell1
        .next_frame(11, 22, 1, 0x01, None, &mut c1_f0)
        .unwrap()
        .unwrap();

    let mut c2_f0 = [0u8; MAX_INNER_MTU];
    let mut c2_f1 = [0u8; MAX_INNER_MTU];
    let _ = chunker_cell2
        .next_frame(88, 22, 1, 0x01, None, &mut c2_f0)
        .unwrap()
        .unwrap();
    let c2_f1_len = chunker_cell2
        .next_frame(88, 22, 1, 0x01, None, &mut c2_f1)
        .unwrap()
        .unwrap();

    let (_, body_cell1_chunk0) =
        decode_frame(HeaderProfile::Baseline, &c1_f0[..c1_f0_len]).unwrap();
    let (_, body_cell2_chunk1) =
        decode_frame(HeaderProfile::Baseline, &c2_f1[..c2_f1_len]).unwrap();

    assert_eq!(
        DataBundleHeader::decode(body_cell1_chunk0).unwrap().cell_id,
        1
    );
    assert_eq!(
        DataBundleHeader::decode(body_cell2_chunk1).unwrap().cell_id,
        99
    );

    let mut reasm = DataBundleReassembler::<512, 8>::new();
    assert_eq!(reasm.ingest_body(body_cell1_chunk0), Ok(None));
    // Chunk 1 from Cell 99 (base_seq 5000) splices onto Chunk 0 from Cell 1 (base_seq 10) without error!
    assert_eq!(reasm.ingest_body(body_cell2_chunk1), Ok(Some(300)));
    assert_eq!(&reasm.reassembled_bytes()[..202], &[0xAAu8; 202]);
    assert_eq!(&reasm.reassembled_bytes()[202..300], &[0xBBu8; 98]);

    println!(
        "[PROVEN FLAW 7] encode_varint_u32(2^28)=5B fails decode; 4 overlong 0s accepted; Cell 1 + Cell 99 chunks spliced into 300B Franken-bundle"
    );
}

#[cfg(kani)]
mod kani_universal_flaw_proofs {
    use super::*;

    /// Universal CBMC Theorem 1: For ALL `base_ev <= u32::MAX - 3`, ALL `origin_uid: u32`, and
    /// ALL arbitrary timestamps, disjoint sets `{base_ev, base_ev + 3}` and `{base_ev + 1, base_ev + 2}`
    /// produce identical 128-bit `commutative_fingerprint`s (`assert!` avoids `core::fmt` bloat).
    #[kani::proof]
    #[kani::solver(kissat)]
    fn kani_universal_flaw_1_unhashed_fingerprint_cancellation() {
        let base_ev: u32 = kani::any();
        let origin_uid: u32 = kani::any();
        let ts_a1: u32 = kani::any();
        let ts_a2: u32 = kani::any();
        let ts_b1: u32 = kani::any();
        let ts_b2: u32 = kani::any();
        kani::assume(base_ev <= u32::MAX - 3);
        let fp_a = commutative_fingerprint(&[
            sim_sync_item(base_ev, origin_uid, ts_a1),
            sim_sync_item(base_ev + 3, origin_uid, ts_a2),
        ]);
        let fp_b = commutative_fingerprint(&[
            sim_sync_item(base_ev + 1, origin_uid, ts_b1),
            sim_sync_item(base_ev + 2, origin_uid, ts_b2),
        ]);
        let idx: usize = kani::any();
        kani::assume(idx < 16);
        assert!(fp_a[idx] == fp_b[idx]);
    }

    /// Universal CBMC Theorem 2: For ALL `uid <= u32::MAX - 5`, inserting `uid as u64` and
    /// `(uid + 5) as u64` into `RecipientBloom64` triggers 100% false positives on `uid + 1..=uid + 4`.
    #[kani::proof]
    fn kani_universal_flaw_6_bloom64_adjacent_uid_100pct_fp() {
        let uid: u32 = kani::any();
        kani::assume(uid <= u32::MAX - 5);
        let mut bloom = RecipientBloom64::new();
        bloom.insert(uid as u64);
        bloom.insert((uid + 5) as u64);
        assert!(bloom.may_contain((uid + 1) as u64));
        assert!(bloom.may_contain((uid + 2) as u64));
        assert!(bloom.may_contain((uid + 3) as u64));
        assert!(bloom.may_contain((uid + 4) as u64));
    }

    /// Universal CBMC Theorem 3: For ALL `v >= (1 << 28)`, `encode_varint_u32` succeeds (`Ok(5)`)
    /// while `decode_varint_u32` fails (`Err(CodecError::TruncatedInput)`), and for ALL `e1 > 0`
    /// and `c1 != c2` (`> 0`), closed-form `e2` collides under `FullAead` 4B wire-nonce folding.
    #[kani::proof]
    #[kani::solver(kissat)]
    fn kani_universal_flaw_5_and_7_nonce_fold_and_varint_domain() {
        let e1: u32 = kani::any();
        let c1: u32 = kani::any();
        let c2: u32 = kani::any();
        kani::assume(e1 > 0 && c1 > 0 && c2 > 0 && c1 != c2);
        let e2 = e1 ^ c1.wrapping_mul(0x9E37_79B9) ^ c2.wrapping_mul(0x9E37_79B9);
        assert!((e1, c1) != (e2, c2));
        assert!((e1 ^ c1.wrapping_mul(0x9E37_79B9)) == (e2 ^ c2.wrapping_mul(0x9E37_79B9)));

        let v: u32 = kani::any();
        kani::assume(v >= (1 << 28));
        let mut vbuf = [0u8; 5];
        let n = encode_varint_u32(v, &mut vbuf).expect("encode >= 2^28");
        assert!(n == 5);
        assert!(matches!(
            decode_varint_u32(&vbuf),
            Err(CodecError::TruncatedInput)
        ));
    }
}
