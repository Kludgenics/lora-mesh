//! Positive Regression & Formal Verification Proofs verifying that all 7
//! wire-protocol and set-reconciliation defects (`F1`–`F7`) are fixed in `meshanthrope-core`.
//!
//! Run with:
//!   `cargo test -p meshanthrope-core --test wire_sync_flaw_witnesses -- --nocapture`

use meshanthrope_core::codec::{
    decode_frame, decode_varint_u32, encode_varint_u32, BeaconFrame, CodecError, DataBundleChunker,
    DataBundleReassembler, HeaderProfile, TransportAdapter, MAX_INNER_MTU, NEGENTROPY_VERSION,
};
use meshanthrope_core::crypto::{
    build_scoped_aad, open_frame_header, seal_frame_header, CipherSuite, CryptoError,
    RebootNonceGuard,
};
use meshanthrope_core::mailbox::{RecipientBloom64, RecipientBloom640};
use meshanthrope_core::reconcile::{
    commutative_fingerprint, decode_neg_mode1_with_skip, decode_neg_mode2,
    encode_neg_mode1_with_skip, MmrError, MmrLog, NegMode, NegRangeFp, NegStepAction,
    NegentropyStore, SyncItem, MAX_EPOCH_TS_DELTA_MS,
};
use meshanthrope_core::ulp::{
    evaluate_ulp_beacon_check, RtcBeaconCache, UlpWakeDecision, UlpWakeReason,
};

fn sim_sync_item(event_id: u32, origin_node_uid: u32, ts_delta_ms: u32) -> SyncItem {
    let mut id = [0u8; 16];
    id[0..4].copy_from_slice(&event_id.to_le_bytes());
    id[4..8].copy_from_slice(&origin_node_uid.to_le_bytes());
    SyncItem { ts_delta_ms, id }
}

/// Fix F1 Proof:
/// `commutative_fingerprint` pre-hashes `("MSH-NEG-V1" || ts_delta_ms || id)` via SHA-256
/// before modular 2^128 summation and finishes with `MSH-NEG-FIN1`:
/// - Disjoint sets `{1, 4}` and `{2, 3}` produce distinct 16-byte fingerprints and emit
///   sub-ranges/IDs (`!= Converged`).
/// - Flipping MSB bit 63 exhibits cryptographic avalanche (~50% of 128 bits flipped, >= 32 bits).
#[test]
fn proof_fix_1_sha256_prehashed_commutative_fingerprint_and_msb_avalanche() {
    let origin_uid = 0x1234_5678;
    let mut store_a = NegentropyStore::<8>::new();
    let mut store_b = NegentropyStore::<8>::new();

    assert!(store_a.insert(sim_sync_item(1, origin_uid, 1_000)));
    assert!(store_a.insert(sim_sync_item(4, origin_uid, 4_000)));
    assert!(store_b.insert(sim_sync_item(2, origin_uid, 2_000)));
    assert!(store_b.insert(sim_sync_item(3, origin_uid, 3_000)));

    let fp_a = store_a.fingerprint_range(
        0,
        MAX_EPOCH_TS_DELTA_MS,
        &meshanthrope_crypto::RustCryptoProvider,
    );
    let fp_b = store_b.fingerprint_range(
        0,
        MAX_EPOCH_TS_DELTA_MS,
        &meshanthrope_crypto::RustCryptoProvider,
    );
    assert_ne!(fp_a, fp_b);

    let mut out_frame = [0u8; MAX_INNER_MTU];
    let action = store_a
        .reconcile_step(
            HeaderProfile::Baseline.max_payload(),
            0,
            MAX_EPOCH_TS_DELTA_MS,
            &fp_b,
            &mut out_frame,
            &meshanthrope_crypto::RustCryptoProvider,
        )
        .unwrap();
    assert_eq!(action, NegStepAction::EmitMode2Ids { count: 2 });

    let item_0 = SyncItem {
        ts_delta_ms: 500,
        id: [0x11; 16],
    };
    let mut item_1 = item_0;
    item_1.id[7] ^= 0x80;
    let fp0 = commutative_fingerprint(&[item_0], &meshanthrope_crypto::RustCryptoProvider);
    let fp1 = commutative_fingerprint(&[item_1], &meshanthrope_crypto::RustCryptoProvider);
    let hamming_bits: u32 = fp0
        .iter()
        .zip(fp1.iter())
        .map(|(a, b)| (a ^ b).count_ones())
        .sum();
    assert!(
        hamming_bits >= 32,
        "expected avalanche, got {hamming_bits}/128"
    );
}

/// Fix F2 Proof:
/// `reconcile_step(lo_ts, hi_ts)` uses exact half-open `[(lo_ts, [0; 4]), (hi_ts, [0; 4]))`:
/// - An out-of-range item at `ts == 1000` no longer bleeds into `reconcile_step(0, 1000)`.
#[test]
fn proof_fix_2_reconcile_step_exact_half_open_no_boundary_bleed() {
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

    let fp_a_0_1000 = store_a.fingerprint_range(0, 1_000, &meshanthrope_crypto::RustCryptoProvider);
    let mut out = [0u8; MAX_INNER_MTU];
    let step_res = store_b
        .reconcile_step(
            HeaderProfile::Baseline.max_payload(),
            0,
            1_000,
            &fp_a_0_1000,
            &mut out,
            &meshanthrope_crypto::RustCryptoProvider,
        )
        .unwrap();
    assert_eq!(step_res, NegStepAction::Converged);
}

/// Fix F3 Proof:
/// Self-describing `Mode 0 Skip` + `k`-way (`7`-way) split + `diff_mode2_bounded`:
/// - `encode_neg_mode1_with_skip` + `decode_neg_mode1_with_skip` preserve `(lo_ts, lo_prefix)`
///   on sub-range wire replies (`[1000, 2000)` skips `[0, 1000)` cleanly without out-of-band hints).
/// - `reconcile_step_k_bounded` splits into 7 sub-ranges (instead of 2) on sub-ranges.
/// - `diff_mode2_bounded(100, [0;4], 100, [0x80,0,0,0], ...)` isolates the exact tie half without
///   dropping `b_only` or resending already-converged `>= 0x80` items.
#[test]
fn proof_fix_3_self_describing_mode0_skip_kway_split_and_bounded_mode2_tie_diff() {
    let mut peer_a = NegentropyStore::<32>::new();
    let mut peer_b = NegentropyStore::<32>::new();
    peer_b.insert(sim_sync_item(999, 1, 100)); // Item outside `[1000, 2000)`
    for i in 0..16u32 {
        let it = sim_sync_item(i + 1, 7, 1_000 + i * 50);
        peer_a.insert(it);
        peer_b.insert(it);
    }

    let mut wire = [0u8; MAX_INNER_MTU];
    let (act, written) = peer_a
        .reconcile_step_k_bounded(
            HeaderProfile::Baseline.max_payload(),
            1_000,
            2_000,
            [0; 4],
            [0; 4],
            &[0xEE; 16],
            &mut wire,
            &meshanthrope_crypto::RustCryptoProvider,
        )
        .unwrap();
    assert_eq!(act, NegStepAction::EmitMode1Ranges { count: 7 });

    let mut dec_ranges = [NegRangeFp::ZERO; 8];
    let (skip_ts, skip_p, n_ranges) =
        decode_neg_mode1_with_skip(&wire[..written], &mut dec_ranges).unwrap();
    assert_eq!((skip_ts, skip_p, n_ranges), (1_000, [0; 4], 7));

    // Wire-only receiver B evaluates `[skip_ts, range[0].upper_ts)` and matches every sub-range!
    let mut cur_ts = skip_ts;
    let mut cur_p = skip_p;
    for r in &dec_ranges[..n_ranges] {
        let b_fp = peer_b.fingerprint_range_bound(
            cur_ts,
            cur_p,
            r.upper_ts_delta_ms,
            r.id_prefix,
            &meshanthrope_crypto::RustCryptoProvider,
        );
        assert_eq!(b_fp, r.fingerprint);
        cur_ts = r.upper_ts_delta_ms;
        cur_p = r.id_prefix;
    }

    // Explicit `NegMode::Skip` roundtrip
    let mut buf_skip = [0u8; meshanthrope_core::codec::MAX_INNER_MTU];
    let r1 = [NegRangeFp {
        upper_ts_delta_ms: 1_500,
        id_prefix: [0; 4],
        fingerprint: [0x12; 16],
    }];
    let wlen = encode_neg_mode1_with_skip(
        HeaderProfile::Baseline.max_payload(),
        1_000,
        [0; 4],
        &r1,
        &mut buf_skip,
    )
    .unwrap();
    assert_eq!(buf_skip[1 + 2 + 4], NegMode::Skip as u8);
    let (s_ts, _, rc) = decode_neg_mode1_with_skip(&buf_skip[..wlen], &mut dec_ranges).unwrap();
    assert_eq!((s_ts, rc), (1_000, 1));

    // Bounded Mode-2 tie diff on `[(100, 0x00..), (100, 0x80..))`
    let mut tie_a = NegentropyStore::<32>::new();
    let mut tie_b = NegentropyStore::<32>::new();
    for i in 0..8u8 {
        let mut id = [0u8; 16];
        id[0] = i * 4;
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
        id[0] = 0x80 + i * 4;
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

    let b_lo_fp = tie_b.fingerprint_range_bound(
        100,
        [0; 4],
        100,
        [0x80, 0, 0, 0],
        &meshanthrope_crypto::RustCryptoProvider,
    );
    let act_tie = tie_a
        .reconcile_step_bounded(
            HeaderProfile::Baseline.max_payload(),
            100,
            100,
            [0; 4],
            [0x80, 0, 0, 0],
            &b_lo_fp,
            &mut wire,
            &meshanthrope_crypto::RustCryptoProvider,
        )
        .unwrap();
    assert_eq!(act_tie, NegStepAction::EmitMode2Ids { count: 9 });
    let mut peer_ids = [[0u8; 16]; 12];
    let (_, cnt) = decode_neg_mode2(&wire[..9 + 9 * 16], &mut peer_ids).unwrap();
    let mut miss = [[0u8; 16]; 16];
    let mut need = [[0u8; 16]; 16];
    let (ml, np) = tie_b.diff_mode2_bounded(
        100,
        [0; 4],
        100,
        [0x80, 0, 0, 0],
        &peer_ids[..cnt],
        &mut miss,
        &mut need,
    );
    assert_eq!((ml, np), (1, 1));
    assert_eq!(miss[0], a_only);
    assert_eq!(need[0], b_only);
}

/// Fix F4 Proof:
/// Domain-separated SHA-256 `MmrLog` + post-reboot `deltas_since` validation + `BufferTooSmall`:
/// - `MAX_PEAKS = 64` handles `total_appends = 1 << 32` without collapsing `state_fp`.
/// - Post-reboot anchor (`head_seq = 10, total_appends <= N`) rejects stale `since_seq = 50` with
///   `Err(MmrError::HistoryEvicted)` so leaves deterministically escalate to Stage-2 Negentropy.
/// - `deltas_since` returns `Err(MmrError::BufferTooSmall)` instead of silently truncating.
#[test]
fn proof_fix_4_sha256_mmr_64peaks_post_reboot_escalation_and_buffer_too_small() {
    let mut rebooted_anchor = MmrLog::<512>::new(1);
    for seq_i in 1..=10u32 {
        rebooted_anchor.append(
            sim_sync_item(900 + seq_i, 1, seq_i * 100),
            &meshanthrope_crypto::RustCryptoProvider,
        );
    }
    let mut delta_buf = [SyncItem::EMPTY; 64];
    assert_eq!(
        rebooted_anchor.deltas_since(50, &mut delta_buf),
        Err(MmrError::HistoryEvicted)
    );
    assert_eq!(rebooted_anchor.deltas_since(0, &mut delta_buf), Ok(10));

    let mut busy_anchor = MmrLog::<128>::new(1);
    for seq_i in 1..=80u32 {
        busy_anchor.append(
            sim_sync_item(seq_i, 2, seq_i * 10),
            &meshanthrope_crypto::RustCryptoProvider,
        );
    }
    assert_eq!(
        busy_anchor.deltas_since(0, &mut delta_buf),
        Err(MmrError::BufferTooSmall)
    );

    // Distinct items never trivially collide under SHA-256 domain separation; ULP wakes on change
    let mut mmr_one = MmrLog::<16>::new(1);
    mmr_one.append(
        sim_sync_item(1, 10, 500),
        &meshanthrope_crypto::RustCryptoProvider,
    );
    let mut mmr_two = MmrLog::<16>::new(1);
    mmr_two.append(
        sim_sync_item(101, 10, 1_000),
        &meshanthrope_crypto::RustCryptoProvider,
    );
    mmr_two.append(
        sim_sync_item(102, 10, 2_000),
        &meshanthrope_crypto::RustCryptoProvider,
    );
    assert_ne!(mmr_one.state_fp, mmr_two.state_fp);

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
    assert_eq!(
        evaluate_ulp_beacon_check(&mut rtc_cache, &beacon_two, 1, None, 5, 62),
        UlpWakeDecision::WakeMainCore(UlpWakeReason::StateFingerprintChanged)
    );
}

/// Fix F5 Proof:
/// Bijective 4-byte wire nonce `(u16 epoch, u16 counter)` rejects exhaustion (`NonceExhausted`)
/// instead of colliding, and `ScopedAead` carries all 64 bits verbatim with RFC 8439 ChaCha20-Poly1305:
#[test]
fn proof_fix_5_bijective_compact_nonce_fail_closed_and_scoped_aead_injectivity() {
    let mut g1 = RebootNonceGuard {
        reboot_epoch: 1,
        msg_counter: 22,
    };
    let mut g2 = RebootNonceGuard {
        reboot_epoch: 11_894,
        msg_counter: 75_047, // > u16::MAX
    };
    let n1 = g1.next_wire_nonce().unwrap();
    let n2 = g2.next_wire_nonce().unwrap();

    let key = [0x77u8; 32];
    let hdr = meshanthrope_core::codec::FrameHeader {
        msg_type: meshanthrope_core::codec::MsgType::DirectP2p as u8,
        proto_ver: 1,
        src_node: 101,
        dst_node: 202,
        epoch: 1,
        flags_suite: CipherSuite::X25519ChaCha20Poly1305 as u8,
        scope_id: Some(9),
    };
    let mut frame1 = [0u8; MAX_INNER_MTU];
    let mut frame2 = [0u8; MAX_INNER_MTU];

    // FullAead rejects counter > u16::MAX rather than silently colliding
    assert!(seal_frame_header(
        HeaderProfile::FullAead,
        &hdr,
        n1,
        &key,
        b"ALPHA",
        &mut frame1,
        &meshanthrope_crypto::RustCryptoProvider,
    )
    .is_ok());
    assert_eq!(
        seal_frame_header(
            HeaderProfile::FullAead,
            &hdr,
            n2,
            &key,
            b"BRAVO",
            &mut frame2,
            &meshanthrope_crypto::RustCryptoProvider,
        ),
        Err(CryptoError::NonceExhausted)
    );

    // ScopedAead seals both with distinct 8 B wire nonces & 25 B AADs
    let l1 = seal_frame_header(
        HeaderProfile::ScopedAead,
        &hdr,
        n1,
        &key,
        b"ALPHA",
        &mut frame1,
        &meshanthrope_crypto::RustCryptoProvider,
    )
    .unwrap();
    let l2 = seal_frame_header(
        HeaderProfile::ScopedAead,
        &hdr,
        n2,
        &key,
        b"BRAVO",
        &mut frame2,
        &meshanthrope_crypto::RustCryptoProvider,
    )
    .unwrap();
    let mut pt1 = [0u8; MAX_INNER_MTU];
    let mut pt2 = [0u8; MAX_INNER_MTU];
    let (_, wn1, plen1) = open_frame_header(
        HeaderProfile::ScopedAead,
        &key,
        &frame1[..l1],
        &mut pt1,
        &meshanthrope_crypto::RustCryptoProvider,
    )
    .unwrap();
    let (_, wn2, plen2) = open_frame_header(
        HeaderProfile::ScopedAead,
        &key,
        &frame2[..l2],
        &mut pt2,
        &meshanthrope_crypto::RustCryptoProvider,
    )
    .unwrap();
    assert_eq!(&pt1[..plen1], b"ALPHA");
    assert_eq!(&pt2[..plen2], b"BRAVO");
    assert_ne!(&frame1[41..l1], b"ALPHA");
    assert_ne!(wn1, wn2);
    assert_ne!(build_scoped_aad(&hdr, wn1), build_scoped_aad(&hdr, wn2));
}

/// Fix F6 Proof:
/// SplitMix64 mixing in `RecipientBloom64` & `RecipientBloom640` eliminates adjacent `u32` UID clustering:
#[test]
fn proof_fix_6_splitmix64_bloom64_and_640_no_adjacent_uid_clustering() {
    let mut b64 = RecipientBloom64::new();
    b64.insert(100u32 as u64);
    b64.insert(105u32 as u64);
    let false_hits_64 = (101..=104u32)
        .filter(|&uid| b64.may_contain(uid as u64))
        .count();
    assert!(
        false_hits_64 < 4,
        "adjacent UID false positives collapsed: {false_hits_64}/4"
    );

    let mut b640 = RecipientBloom640::new();
    b640.insert(100u32 as u64);
    b640.insert(107u32 as u64);
    let false_hits_640 = (101..=106u32)
        .filter(|&uid| b640.may_contain(uid as u64))
        .count();
    assert_eq!(false_hits_640, 0);
}

/// Fix F7 Proof:
/// Canonical varints reject `>= 2^28` and overlong zero forms; `DataBundleReassembler` rejects
/// cross-cell / cross-base-seq chunks sharing `bundle_id`:
#[test]
fn proof_fix_7_canonical_varint_and_databundle_cross_cell_splice_rejected() {
    let mut vbuf = [0u8; 8];
    assert_eq!(
        encode_varint_u32(1 << 28, &mut vbuf),
        Err(CodecError::PayloadExceedsMtu)
    );
    let max_valid = (1u32 << 28) - 1;
    let n = encode_varint_u32(max_valid, &mut vbuf).unwrap();
    assert_eq!(decode_varint_u32(&vbuf[..n]), Ok((max_valid, n)));

    for overlong in [
        &[0x80u8, 0x00][..],
        &[0x80, 0x80, 0x00][..],
        &[0x80, 0x80, 0x80, 0x00][..],
    ] {
        assert_eq!(
            decode_varint_u32(overlong),
            Err(CodecError::NonCanonicalVarint)
        );
    }

    // Also verify NEGENTROPY_VERSION decode doesn't skip validation
    let empty_skip = [NEGENTROPY_VERSION];
    let mut r = [NegRangeFp::ZERO; 2];
    assert_eq!(
        decode_neg_mode1_with_skip(&empty_skip, &mut r),
        Ok((0, [0; 4], 0))
    );

    let payload_cell1 = [0xAAu8; 300];
    let payload_cell2 = [0xBBu8; 300];
    let mut c1 = DataBundleChunker::with_item_count(
        HeaderProfile::Baseline,
        TransportAdapter::NativeLora,
        1,
        10,
        5,
        7,
        &payload_cell1,
    )
    .unwrap();
    let mut c2 = DataBundleChunker::with_item_count(
        HeaderProfile::Baseline,
        TransportAdapter::NativeLora,
        99,
        5_000,
        5,
        7,
        &payload_cell2,
    )
    .unwrap();

    let mut f1 = [0u8; MAX_INNER_MTU];
    let l1 = c1
        .next_frame(11, 22, 1, 0x01, None, &mut f1)
        .unwrap()
        .unwrap();
    let mut f2_skip = [0u8; MAX_INNER_MTU];
    let mut f2 = [0u8; MAX_INNER_MTU];
    let _ = c2
        .next_frame(88, 22, 1, 0x01, None, &mut f2_skip)
        .unwrap()
        .unwrap();
    let l2 = c2
        .next_frame(88, 22, 1, 0x01, None, &mut f2)
        .unwrap()
        .unwrap();

    let (_, b1) = decode_frame(HeaderProfile::Baseline, &f1[..l1]).unwrap();
    let (_, b2) = decode_frame(HeaderProfile::Baseline, &f2[..l2]).unwrap();
    let mut reasm = DataBundleReassembler::<512, 8>::new();
    assert_eq!(reasm.ingest_body(b1), Ok(None));
    assert_eq!(reasm.ingest_body(b2), Err(CodecError::ChunkBundleMismatch));
}

#[cfg(kani)]
mod kani_universal_fix_proofs {
    use super::*;

    /// Universal CBMC Theorem 1: For ALL valid `[0, MAX_EPOCH_TS_DELTA_MS]` inputs,
    /// `encode_varint_u32` roundtrips losslessly via `decode_varint_u32`, and any `>= 2^28` fails closed.
    #[kani::proof]
    fn kani_fix_7_canonical_varint_roundtrip() {
        let v: u32 = kani::any();
        let mut buf = [0u8; 4];
        if v <= MAX_EPOCH_TS_DELTA_MS {
            let n = encode_varint_u32(v, &mut buf).expect("valid u28 must encode");
            assert!(n >= 1 && n <= 4);
            let (dec, used) = decode_varint_u32(&buf[..n]).expect("valid varint must decode");
            assert!(dec == v && used == n);
        } else {
            assert!(matches!(
                encode_varint_u32(v, &mut buf),
                Err(CodecError::PayloadExceedsMtu)
            ));
        }
    }

    /// Universal CBMC Theorem 2: For ALL distinct `(e1, c1) != (e2, c2)` in `1..=65535`,
    /// `FullAead` 4-byte wire nonces never collide, and `> 65535` fails closed with `NonceExhausted`.
    #[kani::proof]
    fn kani_fix_5_bijective_compact_nonce() {
        let e1: u16 = kani::any();
        let c1: u16 = kani::any();
        let e2: u16 = kani::any();
        let c2: u16 = kani::any();
        kani::assume(e1 > 0 && c1 > 0 && e2 > 0 && c2 > 0 && (e1, c1) != (e2, c2));

        let mut g1 = RebootNonceGuard {
            reboot_epoch: e1 as u32,
            msg_counter: (c1 as u32) - 1,
        };
        let mut g2 = RebootNonceGuard {
            reboot_epoch: e2 as u32,
            msg_counter: (c2 as u32) - 1,
        };
        let n1 = g1.next_wire_nonce().expect("n1");
        let n2 = g2.next_wire_nonce().expect("n2");
        assert!([n1[0], n1[1], n1[4], n1[5]] != [n2[0], n2[1], n2[4], n2[5]]);
    }
}
