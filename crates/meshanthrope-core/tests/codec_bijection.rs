//! Exhaustive bijective / round-trip and negative canonicality tests covering every
//! wire packet codec in `meshanthrope-core`.
//!
//! For every codec we verify:
//! 1. Domain -> Wire -> Domain (`decode(encode(v)) == Ok(v)`).
//! 2. Wire -> Domain -> Wire (`encode(decode(b)) == Ok(b)`).
//! 3. Truncation, trailing garbage bytes, non-canonical elided/reserved fields, and
//!    preflight non-mutation fail closed without panicking.

use meshanthrope_core::agent::{decode_concentrator_adr_tpc, encode_concentrator_adr_tpc};
use meshanthrope_core::codec::{
    decode_frame, decode_varint_u32, encode_frame, encode_varint_u32, pack_ts_prio, pack_ver_type,
    unpack_ts_prio, unpack_ver_type, wire_header_len, AppUplinkHeader, BeaconFrame, ChunkHeader,
    CodecError, DataBundleChunker, DataBundleHeader, DataBundleReassembler, DiscoveryAdvert,
    FrameHeader, HeaderProfile, MsgType, SyncCursorReq, TransportAdapter, APP_UPLINK_HDR_LEN,
    BEACON_EXT_LEN, BEACON_MIN_LEN, BEACON_STD_LEN, CHUNK_HDR_LEN, DATA_BUNDLE_HDR_LEN,
    FLAG_CHUNKED, FLAG_CHUNK_RLNC, MAX_INNER_MTU, NEGENTROPY_VERSION,
};
use meshanthrope_core::crypto::{
    open_frame_header, seal_frame_header, CipherSuite, KemHandshakeChunker, KemMessageKind,
    KEM_INIT_BYTES,
};
use meshanthrope_core::discovery::{
    JoinAck, JoinReq, SignedDiscoveryAdvert, JOIN_ACK_LEN, JOIN_ACK_WITH_HEAD_SEQ_LEN,
    JOIN_REQ_LEN, JOIN_REQ_WITH_ROLE_LEN, SIGNED_DISCOVERY_ADVERT_LEN,
};
use meshanthrope_core::iblt::{Iblt20, IBLT_WIRE_LEN};
use meshanthrope_core::reconcile::{
    decode_neg_mode1_with_skip, decode_neg_mode2, encode_neg_mode1_with_skip, encode_neg_mode2,
    NegMode, NegRangeFp,
};
use meshanthrope_core::records::{
    decode_inline_record, encode_inline_record, BodyChunk, BodyReq, RecordError, RecordIndex,
    BODY_CHUNK_HDR_LEN, BODY_REQ_LEN, RECORD_FLAG_HAS_KEY, RECORD_FLAG_HAS_RECIPIENT,
    RECORD_FLAG_INLINE_BODY, RECORD_FLAG_LATEST_WINS, RECORD_INDEX_MAX_LEN, RECORD_INDEX_MIN_LEN,
    SUBTYPE_BODY_CHUNK, SUBTYPE_BODY_REQ, SUBTYPE_RECORD_INLINE,
};
use meshanthrope_core::regulatory::SimRegime;
use meshanthrope_core::rlnc::{rlnc_encode_packet, RLNC_MAX_PAYLOAD};
use meshanthrope_crypto::RustCryptoProvider;

#[test]
fn bit_packers_and_adr_tpc_roundtrip() {
    for proto_ver in 0..=3u8 {
        for is_bcast in [false, true] {
            for msg_type in 0..=31u8 {
                let packed = pack_ver_type(proto_ver, is_bcast, msg_type);
                assert_eq!(unpack_ver_type(packed), (proto_ver, is_bcast, msg_type));
                assert_eq!(pack_ver_type(proto_ver, is_bcast, msg_type), packed);
            }
        }
    }

    for ts in [0u32, 1, 0x12_3456, 0x0FFF_FFFF] {
        for pf in [0u8, 0x01, 0x07, 0x0F] {
            let word = pack_ts_prio(ts, pf);
            assert_eq!(unpack_ts_prio(word), (ts, pf));
        }
    }

    // ADR/TPC stays strictly bounded over all 256 encoded wire bytes.
    for b in 0..=255u8 {
        let (tier, backoff_cb) = decode_concentrator_adr_tpc(b);
        assert!(tier <= 5);
        assert!(backoff_cb <= 2_000);
        assert_eq!(backoff_cb % 200, 0);
    }
    for region in [SimRegime::Us915, SimRegime::Eu868, SimRegime::Unknown] {
        for snr in [-60i16, -32, -12, 0, 16, 24, 40, 48, 56, 80] {
            let code = encode_concentrator_adr_tpc(region, snr);
            let (tier, backoff_cb) = decode_concentrator_adr_tpc(code);
            assert!(tier <= 5);
            assert!(backoff_cb <= 2_000);
        }
    }
}

#[test]
fn frame_header_and_aead_roundtrip_all_profiles() {
    let crypto = RustCryptoProvider;
    let key = [0x42u8; 32];
    let payload = b"bijective payload check";

    for profile in [
        HeaderProfile::Baseline,
        HeaderProfile::FullAead,
        HeaderProfile::ScopedAead,
    ] {
        for dst_node in [0x0102_0304u32, u32::MAX] {
            let hdr = FrameHeader {
                msg_type: MsgType::AppUplink as u8,
                proto_ver: 2,
                src_node: 0x1122_3344,
                dst_node,
                epoch: 7,
                flags_suite: CipherSuite::X25519ChaCha20Poly1305 as u8,
                scope_id: matches!(profile, HeaderProfile::ScopedAead).then_some(0xAABB_CCDD),
            };
            let mut wire = [0u8; MAX_INNER_MTU];
            let n = encode_frame(profile, &hdr, payload, &mut wire).unwrap();
            assert_eq!(
                n,
                wire_header_len(profile, dst_node == u32::MAX) + payload.len()
            );
            let (dec_hdr, dec_body) = decode_frame(profile, &wire[..n]).unwrap();
            assert_eq!(dec_hdr, hdr);
            assert_eq!(dec_body, payload);

            // Re-encoding decoded frame produces byte-identical output.
            let mut wire2 = [0u8; MAX_INNER_MTU];
            let n2 = encode_frame(profile, &dec_hdr, dec_body, &mut wire2).unwrap();
            assert_eq!(&wire2[..n2], &wire[..n]);

            // Authenticated AEAD seal/open roundtrip (Baseline/FullAead pack u16 epoch + u16 counter).
            let nonce = match profile {
                HeaderProfile::Baseline | HeaderProfile::FullAead => {
                    [0x05, 0x04, 0x00, 0x00, 0x03, 0x02, 0x00, 0x00]
                }
                HeaderProfile::ScopedAead => [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
            };
            let sn =
                seal_frame_header(profile, &hdr, nonce, &key, payload, &mut wire, &crypto).unwrap();
            let mut pt = [0u8; MAX_INNER_MTU];
            let (open_hdr, open_nonce, pt_len) =
                open_frame_header(profile, &key, &wire[..sn], &mut pt, &crypto).unwrap();
            let expected_open_nonce = match profile {
                HeaderProfile::Baseline | HeaderProfile::FullAead => {
                    [0x05, 0x04, 0x03, 0x02, 0, 0, 0, 0]
                }
                HeaderProfile::ScopedAead => nonce,
            };
            assert_eq!(open_hdr, hdr);
            assert_eq!(open_nonce, expected_open_nonce);
            assert_eq!(&pt[..pt_len], payload);

            // Trailing byte fails closed.
            let mut extra = [0u8; MAX_INNER_MTU];
            extra[..sn].copy_from_slice(&wire[..sn]);
            assert!(open_frame_header(profile, &key, &extra[..sn + 1], &mut pt, &crypto).is_err());

            // Truncated header fails closed.
            let hlen = wire_header_len(profile, dst_node == u32::MAX);
            assert_eq!(
                decode_frame(profile, &wire[..hlen - 1]),
                Err(CodecError::TruncatedInput)
            );
        }
    }

    // KEM handshake chunker emits bounded <= 237 B frames carrying valid chunk metadata.
    let init_bytes = [0xCDu8; KEM_INIT_BYTES];
    let mut chunker = KemHandshakeChunker::new(
        KemMessageKind::KemInit,
        HeaderProfile::Baseline,
        99,
        &init_bytes,
    )
    .unwrap();
    let mut out = [0u8; MAX_INNER_MTU];
    let mut idx = 0u8;
    let total = chunker.total_chunks();
    let mut reasm = [0u8; KEM_INIT_BYTES];
    let mut off = 0usize;
    while let Some(len) = chunker
        .next_frame(1, 2, 1, [idx, 0, 0, 0, 0, 0, 0, 0], &key, &mut out, &crypto)
        .unwrap()
    {
        assert!(len <= MAX_INNER_MTU);
        let mut pt = [0u8; MAX_INNER_MTU];
        let (hdr, _, pt_len) =
            open_frame_header(HeaderProfile::Baseline, &key, &out[..len], &mut pt, &crypto)
                .unwrap();
        assert_eq!(hdr.msg_type, MsgType::KemHandshake as u8);
        assert_eq!(pt[0], KemMessageKind::KemInit as u8);
        assert_eq!(u16::from_le_bytes([pt[1], pt[2]]), 99);
        assert_eq!(pt[3], idx);
        assert_eq!(pt[4], total);
        let data = &pt[KemHandshakeChunker::HANDSHAKE_HDR_LEN..pt_len];
        reasm[off..off + data.len()].copy_from_slice(data);
        off += data.len();
        idx += 1;
    }
    assert_eq!(idx, total);
    assert_eq!(off, KEM_INIT_BYTES);
    assert_eq!(reasm, init_bytes);
}

#[test]
fn app_uplink_bundle_chunk_and_fec_rlnc_bijection() {
    let up = AppUplinkHeader {
        event_id: 0x1234_5678,
        ts_delta_ms: 0x00AB_CDEF,
        prio_flags: 0x0A,
    };
    let mut ub = [0u8; APP_UPLINK_HDR_LEN];
    up.encode(&mut ub);
    assert_eq!(AppUplinkHeader::decode(&ub), Ok(up));
    assert_eq!(
        AppUplinkHeader::decode(&ub[..APP_UPLINK_HDR_LEN - 1]),
        Err(CodecError::TruncatedInput)
    );

    let bh = DataBundleHeader {
        cell_id: 0x0102_0304,
        base_seq: 999,
        count: 17,
        flags: FLAG_CHUNKED,
    };
    let mut bb = [0u8; DATA_BUNDLE_HDR_LEN];
    bh.encode(&mut bb);
    let bh_dec = DataBundleHeader::decode(&bb).unwrap();
    assert_eq!(bh_dec, bh);
    let mut bb2 = [0u8; DATA_BUNDLE_HDR_LEN];
    bh_dec.encode(&mut bb2);
    assert_eq!(bb2, bb);

    let ch = ChunkHeader {
        bundle_id: 0xBEEF,
        chunk_idx: 2,
        total_chunks: 4,
    };
    let mut cb = [0u8; CHUNK_HDR_LEN];
    ch.encode(&mut cb);
    assert_eq!(ChunkHeader::decode(&cb), Ok(ch));
    assert_eq!(
        ChunkHeader::decode(&cb[..CHUNK_HDR_LEN - 1]),
        Err(CodecError::TruncatedInput)
    );

    // DataBundleChunker + Reassembler exact roundtrip across 2 chunks.
    let mut payload = [0u8; 320];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(37).wrapping_add(5);
    }
    let mut chunker = DataBundleChunker::with_item_count(
        HeaderProfile::Baseline,
        TransportAdapter::NativeLora,
        0xA001,
        10,
        3,
        42,
        &payload,
    )
    .unwrap();
    let mut frame = [0u8; MAX_INNER_MTU];
    let mut reasm = DataBundleReassembler::<384, 8>::new();
    let mut got = None;
    while let Some(n) = chunker.next_frame(1, 2, 1, 0x01, None, &mut frame).unwrap() {
        let (_, body) = decode_frame(HeaderProfile::Baseline, &frame[..n]).unwrap();
        got = reasm.ingest_body(body).unwrap();
    }
    assert_eq!(got, Some(payload.len()));
    assert_eq!(reasm.reassembled_bytes(), &payload);

    // Single-parity XOR FEC recovers missing chunk 1.
    let stride = 160usize;
    let mut xor_r = DataBundleReassembler::<384, 4>::new();
    let mut c0_body = [0u8; DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN + 160];
    let mut p_body = [0u8; DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN + 2 + 160];
    let bh2 = DataBundleHeader {
        cell_id: 1,
        base_seq: 1,
        count: 2,
        flags: FLAG_CHUNKED,
    };
    let mut bh2_b = [0u8; DATA_BUNDLE_HDR_LEN];
    bh2.encode(&mut bh2_b);
    let mut ch_b = [0u8; CHUNK_HDR_LEN];
    ChunkHeader {
        bundle_id: 7,
        chunk_idx: 0,
        total_chunks: 2,
    }
    .encode(&mut ch_b);
    c0_body[..DATA_BUNDLE_HDR_LEN].copy_from_slice(&bh2_b);
    c0_body[DATA_BUNDLE_HDR_LEN..DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN].copy_from_slice(&ch_b);
    c0_body[DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN..].copy_from_slice(&payload[..stride]);
    assert_eq!(xor_r.ingest_body(&c0_body), Ok(None));

    ChunkHeader {
        bundle_id: 7,
        chunk_idx: 2,
        total_chunks: 2,
    }
    .encode(&mut ch_b);
    p_body[..DATA_BUNDLE_HDR_LEN].copy_from_slice(&bh2_b);
    p_body[DATA_BUNDLE_HDR_LEN..DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN].copy_from_slice(&ch_b);
    p_body[DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN..DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN + 2]
        .copy_from_slice(&(payload.len() as u16).to_le_bytes());
    for j in 0..stride {
        p_body[DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN + 2 + j] = payload[j] ^ payload[stride + j];
    }
    assert_eq!(xor_r.ingest_body(&p_body), Ok(Some(payload.len())));
    assert_eq!(xor_r.reassembled_bytes(), &payload);

    // GF(256) RLNC coded parity chunk preserves `FLAG_CHUNK_RLNC` on the wire and recovers
    // missing chunk 0 even when chunk 1 (150 B < stride 160 B) arrived first and was stashed.
    let rlnc_len = 310usize;
    let mut rlnc_r = DataBundleReassembler::<384, 4>::new();
    let bh_rlnc = DataBundleHeader {
        cell_id: 1,
        base_seq: 1,
        count: 2,
        flags: FLAG_CHUNKED | FLAG_CHUNK_RLNC,
    };
    let mut bh_rlnc_b = [0u8; DATA_BUNDLE_HDR_LEN];
    bh_rlnc.encode(&mut bh_rlnc_b);
    assert_eq!(DataBundleHeader::decode(&bh_rlnc_b), Ok(bh_rlnc));

    let mut c1_body = [0u8; DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN + 150];
    ChunkHeader {
        bundle_id: 9,
        chunk_idx: 1,
        total_chunks: 2,
    }
    .encode(&mut ch_b);
    c1_body[..DATA_BUNDLE_HDR_LEN].copy_from_slice(&bh_rlnc_b);
    c1_body[DATA_BUNDLE_HDR_LEN..DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN].copy_from_slice(&ch_b);
    c1_body[DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN..].copy_from_slice(&payload[stride..rlnc_len]);
    assert_eq!(rlnc_r.ingest_body(&c1_body), Ok(None));

    let mut coeffs = [0u8; 4];
    let mut coded = [0u8; RLNC_MAX_PAYLOAD];
    let clen = rlnc_encode_packet(
        9,
        0,
        &[&payload[..stride], &payload[stride..rlnc_len]],
        &mut coeffs,
        &mut coded,
    )
    .unwrap();
    assert_eq!(clen, stride);
    let mut r_body = [0u8; DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN + 6 + 160];
    r_body[..DATA_BUNDLE_HDR_LEN].copy_from_slice(&bh_rlnc_b);
    ChunkHeader {
        bundle_id: 9,
        chunk_idx: 2,
        total_chunks: 2,
    }
    .encode(&mut ch_b);
    r_body[DATA_BUNDLE_HDR_LEN..DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN].copy_from_slice(&ch_b);
    r_body[DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN..DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN + 2]
        .copy_from_slice(&(rlnc_len as u16).to_le_bytes());
    r_body[DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN + 2..DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN + 6]
        .copy_from_slice(&coeffs);
    r_body[DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN + 6..].copy_from_slice(&coded[..stride]);
    assert_eq!(rlnc_r.ingest_body(&r_body), Ok(Some(rlnc_len)));
    assert_eq!(rlnc_r.reassembled_bytes(), &payload[..rlnc_len]);
}

#[test]
fn beacon_discovery_join_sync_and_iblt_bijection_and_trailing_rejection() {
    let bcn = BeaconFrame {
        ver_flags: 0x15,
        cell_id: 0xA001,
        beacon_seq: 42,
        epoch: 3,
        util_pct: 17,
        active_cnt: 123,
        cell_state_fp: 0x0102_0304_0506_0708,
        mac_trunc: 0xDEAD_BEEF,
        ext_mailbox_bloom: Some(0x8000_0000_0000_0001),
    };
    let mut bb_ext = [0u8; BEACON_EXT_LEN];
    assert_eq!(bcn.encode(&mut bb_ext), BEACON_EXT_LEN);
    assert_eq!(BeaconFrame::decode(&bb_ext), Ok(bcn));
    let mut bb_re = [0u8; BEACON_EXT_LEN];
    assert_eq!(
        BeaconFrame::decode(&bb_ext).unwrap().encode(&mut bb_re),
        BEACON_EXT_LEN
    );
    assert_eq!(bb_re, bb_ext);

    let bcn_std = BeaconFrame {
        ext_mailbox_bloom: None,
        ..bcn
    };
    assert_eq!(bcn_std.encode(&mut bb_ext), BEACON_STD_LEN);
    assert_eq!(BeaconFrame::decode(&bb_ext[..BEACON_STD_LEN]), Ok(bcn_std));

    let mut bb_min = [0u8; BEACON_MIN_LEN];
    assert_eq!(bcn.encode_minimal(&mut bb_min), BEACON_MIN_LEN);
    let min_dec = BeaconFrame::decode(&bb_min).unwrap();
    let mut bb_min2 = [0u8; BEACON_MIN_LEN];
    assert_eq!(min_dec.encode_minimal(&mut bb_min2), BEACON_MIN_LEN);
    assert_eq!(bb_min2, bb_min);
    assert_eq!(
        BeaconFrame::decode(&bb_ext[..15]),
        Err(CodecError::InvalidBeaconLen)
    );

    let sr = SyncCursorReq {
        cell_id: 0x1020_3040,
        last_seq: 55,
        mmr_tip_trunc: 0xCAFE,
    };
    let mut srb = [0u8; SyncCursorReq::BODY_LEN];
    sr.encode_body(&mut srb);
    assert_eq!(SyncCursorReq::decode_body(&srb), Ok(sr));
    let mut sr_extra = [0u8; SyncCursorReq::BODY_LEN + 1];
    sr_extra[..SyncCursorReq::BODY_LEN].copy_from_slice(&srb);
    assert_eq!(
        SyncCursorReq::decode_body(&sr_extra),
        Err(CodecError::TruncatedInput)
    );
    let mut sr_full = [0u8; MAX_INNER_MTU];
    let flen = sr.encode_full(11, 22, 3, 0x01, &mut sr_full).unwrap();
    let (_, sr_body) = decode_frame(HeaderProfile::Baseline, &sr_full[..flen]).unwrap();
    assert_eq!(SyncCursorReq::decode_body(sr_body), Ok(sr));

    let adv = DiscoveryAdvert {
        cell_id: 1,
        working_freq_khz: 906_875,
        phy_profile_id: 2,
        pow_difficulty: 8,
        slot_offset_ms: 400,
        beacon_interval_s: 70,
        active_epoch: 1,
        pending_epoch: 2,
    };
    let mut ab = [0u8; DiscoveryAdvert::BODY_LEN];
    adv.encode_body(&mut ab);
    assert_eq!(DiscoveryAdvert::decode_body(&ab), Ok(adv));
    let mut ab_extra = [0u8; DiscoveryAdvert::BODY_LEN + 1];
    ab_extra[..DiscoveryAdvert::BODY_LEN].copy_from_slice(&ab);
    assert_eq!(
        DiscoveryAdvert::decode_body(&ab_extra),
        Err(CodecError::TruncatedInput)
    );

    let sadv = SignedDiscoveryAdvert {
        repeater_id: 0xA002,
        working_freq_hz: 906_875_000,
        working_phy: 2,
        tdma_phase_ms: 12_345,
        frame_len_ms: 500,
        epoch: 4,
        pow_bits: 8,
        epoch_challenge: [1, 2, 3],
        cap_bitmap: 0x03,
        ed25519_sig: [0x5A; 64],
    };
    let mut sb = [0u8; SIGNED_DISCOVERY_ADVERT_LEN];
    sadv.encode(&mut sb);
    assert_eq!(SignedDiscoveryAdvert::decode(&sb), Ok(sadv));
    let mut sb_extra = [0u8; SIGNED_DISCOVERY_ADVERT_LEN + 1];
    sb_extra[..SIGNED_DISCOVERY_ADVERT_LEN].copy_from_slice(&sb);
    assert_eq!(
        SignedDiscoveryAdvert::decode(&sb_extra),
        Err(CodecError::TruncatedInput)
    );

    let jr = JoinReq {
        repeater_id: 0xA002,
        src_pubkey: [0x33; 32],
        cert_digest: [0x44; 8],
        epoch_challenge: [9, 8, 7],
        pow_nonce: 0x0123_4567_89AB_CDEF,
        cap_bitmap: 0x01,
    };
    let mut jrb = [0u8; JOIN_REQ_LEN];
    jr.encode(&mut jrb);
    assert_eq!(JoinReq::decode(&jrb), Ok(jr));
    let mut jr_extra = [0u8; JOIN_REQ_LEN + 1];
    jr_extra[..JOIN_REQ_LEN].copy_from_slice(&jrb);
    assert_eq!(JoinReq::decode(&jr_extra), Err(CodecError::TruncatedInput));

    let mut jrr = [0u8; JOIN_REQ_WITH_ROLE_LEN];
    jr.encode_with_role(3, &mut jrr);
    assert_eq!(JoinReq::decode_with_role(&jrr), Ok((jr, 3)));
    let mut jrr_extra = [0u8; JOIN_REQ_WITH_ROLE_LEN + 1];
    jrr_extra[..JOIN_REQ_WITH_ROLE_LEN].copy_from_slice(&jrr);
    assert_eq!(
        JoinReq::decode_with_role(&jrr_extra),
        Err(CodecError::TruncatedInput)
    );

    let ja = JoinAck {
        repeater_id: 0xA002,
        working_freq_hz: 869_525_000,
        working_phy: 3,
        tdma_phase_ms: 42_000,
        active_epoch: 5,
        lease_ttl_s: 3_600,
    };
    let mut jab = [0u8; JOIN_ACK_LEN];
    ja.encode(&mut jab);
    assert_eq!(JoinAck::decode(&jab), Ok(ja));
    let mut ja_extra = [0u8; JOIN_ACK_LEN + 1];
    ja_extra[..JOIN_ACK_LEN].copy_from_slice(&jab);
    assert_eq!(JoinAck::decode(&ja_extra), Err(CodecError::TruncatedInput));

    let mut jah = [0u8; JOIN_ACK_WITH_HEAD_SEQ_LEN];
    ja.encode_with_head_seq(777, &mut jah);
    assert_eq!(JoinAck::decode_with_head_seq(&jah), Ok((ja, 777)));
    let mut jah_extra = [0u8; JOIN_ACK_WITH_HEAD_SEQ_LEN + 1];
    jah_extra[..JOIN_ACK_WITH_HEAD_SEQ_LEN].copy_from_slice(&jah);
    assert_eq!(
        JoinAck::decode_with_head_seq(&jah_extra),
        Err(CodecError::TruncatedInput)
    );

    let mut iblt = Iblt20::EMPTY;
    iblt.insert(1);
    iblt.insert(42);
    iblt.insert(999_999);
    let mut iw = [0u8; IBLT_WIRE_LEN];
    assert_eq!(iblt.encode(&mut iw), Some(IBLT_WIRE_LEN));
    assert_eq!(Iblt20::decode(&iw), Some(iblt));
    let mut iw_extra = [0u8; IBLT_WIRE_LEN + 1];
    iw_extra[..IBLT_WIRE_LEN].copy_from_slice(&iw);
    assert_eq!(Iblt20::decode(&iw_extra), None);
}

#[test]
fn varint_negentropy_and_record_codecs_bijection_and_canonicality() {
    for v in [0u32, 1, 127, 128, 16_383, 16_384, (1 << 28) - 1] {
        let mut buf = [0u8; 4];
        let n = encode_varint_u32(v, &mut buf).unwrap();
        assert_eq!(decode_varint_u32(&buf[..n]), Ok((v, n)));
        let mut buf2 = [0u8; 4];
        let n2 = encode_varint_u32(v, &mut buf2).unwrap();
        assert_eq!(&buf2[..n2], &buf[..n]);
    }
    assert_eq!(
        encode_varint_u32(1 << 28, &mut [0u8; 4]),
        Err(CodecError::PayloadExceedsMtu)
    );
    assert_eq!(
        decode_varint_u32(&[0x80, 0x00]),
        Err(CodecError::NonCanonicalVarint)
    );

    // Negentropy Mode 1 with skip.
    let ranges = [
        NegRangeFp {
            upper_ts_delta_ms: 2_000,
            id_prefix: [1, 2, 3, 4],
            fingerprint: [0x11; 16],
        },
        NegRangeFp {
            upper_ts_delta_ms: 5_000,
            id_prefix: [5, 6, 7, 8],
            fingerprint: [0x22; 16],
        },
    ];
    let mut nb = [0u8; MAX_INNER_MTU];
    let wn = encode_neg_mode1_with_skip(
        HeaderProfile::Baseline.max_payload(),
        500,
        [0, 0, 0, 9],
        &ranges,
        &mut nb,
    )
    .unwrap();
    let mut dec_r = [NegRangeFp::ZERO; 4];
    let (sl_ts, sl_p, rc) = decode_neg_mode1_with_skip(&nb[..wn], &mut dec_r).unwrap();
    assert_eq!((sl_ts, sl_p, rc), (500, [0, 0, 0, 9], 2));
    assert_eq!(&dec_r[..rc], &ranges);
    let mut nb2 = [0u8; MAX_INNER_MTU];
    let wn2 = encode_neg_mode1_with_skip(
        HeaderProfile::Baseline.max_payload(),
        sl_ts,
        sl_p,
        &dec_r[..rc],
        &mut nb2,
    )
    .unwrap();
    assert_eq!(&nb2[..wn2], &nb[..wn]);

    // Exact-size output buffer succeeds even when `out.len() < max_body`, and overflow
    // leaves `out` untouched (`AGENTS.md` §8.3 preflight non-mutation).
    let mut exact_out = [0xAAu8; 64];
    let wn_exact = encode_neg_mode1_with_skip(
        HeaderProfile::Baseline.max_payload(),
        500,
        [0, 0, 0, 9],
        &ranges,
        &mut exact_out,
    )
    .unwrap();
    assert_eq!(&exact_out[..wn_exact], &nb[..wn]);

    // When `skip + ranges` overflows `max_body`, `out` MUST remain completely untouched.
    let mut sentinel = [0xCCu8; 64];
    assert_eq!(
        encode_neg_mode1_with_skip(51, 500, [0, 0, 0, 9], &ranges, &mut sentinel),
        Err(CodecError::PayloadExceedsMtu)
    );
    assert_eq!(sentinel, [0xCCu8; 64]);

    // Reject trailing Skip entry and all-zero Skip entry.
    let bad_zero_skip = [NEGENTROPY_VERSION, 0, 0, 0, 0, 0, NegMode::Skip as u8];
    assert_eq!(
        decode_neg_mode1_with_skip(&bad_zero_skip, &mut dec_r),
        Err(CodecError::InvalidNegMode)
    );
    let mut bad_second_skip = [0u8; MAX_INNER_MTU];
    bad_second_skip[..wn].copy_from_slice(&nb[..wn]);
    let off = wn;
    bad_second_skip[off..off + 6].copy_from_slice(&[1, 0, 0, 0, 1, NegMode::Skip as u8]);
    assert_eq!(
        decode_neg_mode1_with_skip(&bad_second_skip[..off + 6], &mut dec_r),
        Err(CodecError::InvalidNegMode)
    );

    // Reject accumulated timestamp delta > MAX_EPOCH_TS_DELTA_MS (`(1 << 28) - 1`).
    let mut bad_ts = [0u8; 32];
    bad_ts[0] = NEGENTROPY_VERSION;
    let vn1 = encode_varint_u32((1 << 28) - 1, &mut bad_ts[1..]).unwrap();
    let mut pos = 1 + vn1;
    bad_ts[pos..pos + 5].copy_from_slice(&[0, 0, 0, 1, NegMode::Skip as u8]);
    pos += 5;
    let vn2 = encode_varint_u32(1, &mut bad_ts[pos..]).unwrap();
    pos += vn2;
    bad_ts[pos..pos + 5].copy_from_slice(&[0, 0, 0, 2, NegMode::Fingerprint as u8]);
    pos += 21;
    assert_eq!(
        decode_neg_mode1_with_skip(&bad_ts[..pos], &mut dec_r),
        Err(CodecError::PayloadExceedsMtu)
    );

    // Negentropy Mode 2: reject > 48-bit upper bound and trailing bytes.
    let ids = [[0xAA; 16], [0xBB; 16]];
    assert_eq!(
        encode_neg_mode2(
            HeaderProfile::Baseline.max_payload(),
            0x0001_0000_0000_0000,
            &ids,
            &mut nb
        ),
        Err(CodecError::PayloadExceedsMtu)
    );
    let m2_len = encode_neg_mode2(
        HeaderProfile::Baseline.max_payload(),
        0xFFFF_FFFF_FFFF,
        &ids,
        &mut nb,
    )
    .unwrap();
    let mut out_ids = [[0u8; 16]; 4];
    assert_eq!(
        decode_neg_mode2(&nb[..m2_len], &mut out_ids),
        Ok((0xFFFF_FFFF_FFFF, 2))
    );
    assert_eq!(&out_ids[..2], &ids);
    assert_eq!(
        decode_neg_mode2(&nb[..m2_len + 1], &mut out_ids),
        Err(CodecError::TruncatedInput)
    );

    // RecordIndex canonical + compact + elided-field rejection.
    let crypto = RustCryptoProvider;
    let mut bad_idx = RecordIndex {
        record_id: [1; 16],
        origin_uid: 7,
        ts_delta_ms: 100,
        kind: 2,
        scope_id: 1,
        key: 99, // forbidden without RECORD_FLAG_HAS_KEY
        version: 0,
        recipient_tag: 0,
        flags: 0,
        body_len: 10,
    };
    let mut rb = [0u8; RECORD_INDEX_MAX_LEN];
    assert_eq!(bad_idx.encode(&mut rb), Err(RecordError::InvalidChunk));
    bad_idx.key = 0;
    bad_idx.recipient_tag = 5; // forbidden without RECORD_FLAG_HAS_RECIPIENT
    assert_eq!(bad_idx.encode(&mut rb), Err(RecordError::InvalidChunk));

    let good_min = RecordIndex {
        recipient_tag: 0,
        ..bad_idx
    };
    let mn = good_min.encode(&mut rb).unwrap();
    assert_eq!(mn, RECORD_INDEX_MIN_LEN);
    assert_eq!(RecordIndex::decode(&rb[..mn]), Ok((good_min, mn)));

    let rid = RecordIndex::compute_record_id(7, 4, 2, 7, 3, &crypto);
    let good_full = RecordIndex {
        record_id: rid,
        origin_uid: 7,
        ts_delta_ms: 5_000,
        kind: 4,
        scope_id: 2,
        key: 7,
        version: 3,
        recipient_tag: 0xDEAD,
        flags: RECORD_FLAG_HAS_KEY
            | RECORD_FLAG_HAS_RECIPIENT
            | RECORD_FLAG_LATEST_WINS
            | RECORD_FLAG_INLINE_BODY,
        body_len: 20,
    };
    let cn = good_full
        .encode_compact(Some(2), Some(4_500), &crypto, &mut rb)
        .unwrap()
        .unwrap();
    let (dec_c, used_c) =
        RecordIndex::decode_compact(&rb[..cn], Some(2), Some(4_500), &crypto).unwrap();
    assert_eq!(used_c, cn);
    assert_eq!(dec_c, good_full);

    // BodyReq exact length rejection.
    let breq = BodyReq {
        record_id: rid,
        start_chunk: 2,
        max_chunk_bytes: 160,
    };
    let mut brb = [0u8; BODY_REQ_LEN + 1];
    assert_eq!(breq.encode(&mut brb[..BODY_REQ_LEN]), Ok(BODY_REQ_LEN));
    assert_eq!(brb[0], SUBTYPE_BODY_REQ);
    assert_eq!(BodyReq::decode(&brb[..BODY_REQ_LEN]), Ok(breq));
    assert_eq!(BodyReq::decode(&brb), Err(RecordError::TruncatedInput));

    // BodyChunk + inline record bijection.
    let bch = BodyChunk {
        record_id: rid,
        chunk_idx: 1,
        total_chunks: 2,
        total_body_len: 200,
    };
    let mut bcb = [0u8; MAX_INNER_MTU];
    let bcn_len = bch.encode_with_data(&[0xEE; 40], &mut bcb).unwrap();
    assert_eq!(bcn_len, BODY_CHUNK_HDR_LEN + 40);
    assert_eq!(bcb[0], SUBTYPE_BODY_CHUNK);
    assert_eq!(
        BodyChunk::decode_with_data(&bcb[..bcn_len]),
        Ok((bch, &[0xEE; 40][..]))
    );

    let mut ib = [0u8; MAX_INNER_MTU];
    let ilen = encode_inline_record(&good_full, &[0x77; 20], &mut ib).unwrap();
    assert_eq!(ib[0], SUBTYPE_RECORD_INLINE);
    assert_eq!(
        decode_inline_record(&ib[..ilen]),
        Ok((good_full, &[0x77; 20][..]))
    );
}
