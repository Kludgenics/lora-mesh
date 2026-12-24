//! Exhaustive bijective / round-trip and negative canonicality tests covering every
//! wire packet codec in `meshanthrope-apps`.

use meshanthrope_apps::board::{
    encode_board_chunk, open_board_record, seal_board_record, BoardChunkReassembler, BoardRecord,
    BulletinPost, ChatMessage, BOARD_CHUNK_HEADER_LEN, BOARD_INNER_HEADER_LEN,
    BOARD_PUBLIC_OUTER_LEN, MAX_BULLETIN_BODY_LEN, MAX_CHAT_BODY_LEN, MAX_SEALED_BOARD_PAYLOAD,
};
use meshanthrope_apps::keys::{
    decode_owner_binding, encode_owner_binding, open_pairwise_dm, seal_pairwise_dm,
    KeyAnnounceRecord, WrappedScopeKey, DM_ENVELOPE_OVERHEAD, KEY_ANNOUNCE_WIRE_LEN,
    OWNER_BINDING_WIRE_LEN, WRAPPED_SCOPE_KEY_WIRE_LEN,
};
use meshanthrope_apps::location::{
    PositionDelta, PositionFix, POSITION_DELTA_WIRE_LEN, POSITION_FIX_WIRE_LEN, POS_FLAG_3D_FIX,
};
use meshanthrope_apps::roster::{
    NodeInfoCard, RosterStub, MAX_LONG_NAME_LEN, ROSTER_STUB_WIRE_LEN,
};
use meshanthrope_apps::state_digest::{StateBucketDigest16, STATE_DIGEST_WIRE_LEN};
use meshanthrope_apps::telemetry::{
    OwnerDiagnostics, PublicVitals, TelemetryRequest, TelemetryResponse, OWNER_DIAG_WIRE_LEN,
    PUBLIC_VITALS_WIRE_LEN, TELEMETRY_REQ_OWNER_LEN, TELEMETRY_REQ_PUBLIC_LEN,
    TELEMETRY_RESP_OWNER_LEN, TELEMETRY_RESP_PUBLIC_LEN,
};
use meshanthrope_apps::AppError;
use meshanthrope_core::boards::BoardTarget;
use meshanthrope_core::codec::MAX_LORA_PAYLOAD_BYTES;
use meshanthrope_core::identity::{
    ControlAction, DeviceId, OwnerControlCmd, OwnerDeviceBinding, OwnerId, OwnerRole,
};
use meshanthrope_core::power::PowerState;
use meshanthrope_core::reconcile::NodeRoleKind;
use meshanthrope_crypto::RustCryptoProvider;

#[test]
fn roster_stub_and_node_info_card_bijection_and_canonicality() {
    let stub = RosterStub {
        version: 3,
        short_name: *b"MESH",
        board: BoardTarget::Rak4631WisBlock,
        role: NodeRoleKind::HilltopAnchor,
        flags: 0x05,
        key_fp: 0xAB,
    };
    let mut sb = [0u8; ROSTER_STUB_WIRE_LEN + 1];
    assert_eq!(
        stub.encode(&mut sb[..ROSTER_STUB_WIRE_LEN]),
        Ok(ROSTER_STUB_WIRE_LEN)
    );
    assert_eq!(RosterStub::decode(&sb[..ROSTER_STUB_WIRE_LEN]), Ok(stub));
    assert_eq!(RosterStub::decode(&sb), Err(AppError::TruncatedInput));

    for digest in [None, Some([0x55; 16])] {
        let card = NodeInfoCard::new(
            7,
            *b"AUST",
            b"Austin Hilltop",
            BoardTarget::XiaoNrf52840Sx1262,
            NodeRoleKind::MicroAnchor,
            [0x11; 32],
            [0x22; 32],
            digest,
        )
        .unwrap();
        let mut buf = [0u8; MAX_LORA_PAYLOAD_BYTES];
        let n = card.encode(&mut buf).unwrap();
        assert_eq!(NodeInfoCard::decode(&buf[..n]), Ok(card));
        let mut buf2 = [0u8; MAX_LORA_PAYLOAD_BYTES];
        let n2 = NodeInfoCard::decode(&buf[..n])
            .unwrap()
            .encode(&mut buf2)
            .unwrap();
        assert_eq!(&buf2[..n2], &buf[..n]);
        assert_eq!(
            NodeInfoCard::decode(&buf[..n + 1]),
            Err(AppError::TruncatedInput)
        );

        // Non-zero tail padding in `long_name` must fail closed on encode.
        let mut dirty = card;
        dirty.long_name[MAX_LONG_NAME_LEN - 1] = 0xFF;
        assert_eq!(dirty.encode(&mut buf), Err(AppError::InvalidRequest));
    }
}

#[test]
fn location_and_state_digest_bijection_and_trailing_rejection() {
    let delta = PositionDelta {
        dx_m: -1_234,
        dy_m: 4_321,
        dz_m: -12,
        speed_dm_s: 85,
        heading_2deg: 90,
        flags: 0x03,
    };
    let mut db = [0u8; POSITION_DELTA_WIRE_LEN + 1];
    assert_eq!(
        delta.encode(&mut db[..POSITION_DELTA_WIRE_LEN]),
        Ok(POSITION_DELTA_WIRE_LEN)
    );
    assert_eq!(
        PositionDelta::decode(&db[..POSITION_DELTA_WIRE_LEN]),
        Ok(delta)
    );
    assert_eq!(PositionDelta::decode(&db), Err(AppError::TruncatedInput));

    let fix = PositionFix {
        lat_1e7: 302_671_530,
        lon_1e7: -977_430_608,
        alt_m: 150,
        speed_cm_s: 450,
        heading_deg_x100: 18_000,
        fix_ts_s: 1_700_000_123,
        flags: POS_FLAG_3D_FIX,
    };
    let wire = fix.encode_array().unwrap();
    assert_eq!(PositionFix::decode(&wire), Ok(fix));
    let mut fb = [0u8; POSITION_FIX_WIRE_LEN + 1];
    fb[..POSITION_FIX_WIRE_LEN].copy_from_slice(&wire);
    assert_eq!(PositionFix::decode(&fb), Err(AppError::TruncatedInput));

    let mut dig = StateBucketDigest16::EMPTY;
    dig.xor_bucket_hash(0x1001, 0x0123_4567_89AB_CDEF);
    dig.xor_bucket_hash(0x100F, 0xFEDC_BA98_7654_3210);
    let mut sb = [0u8; STATE_DIGEST_WIRE_LEN + 1];
    assert_eq!(
        dig.encode(&mut sb[..STATE_DIGEST_WIRE_LEN]),
        Ok(STATE_DIGEST_WIRE_LEN)
    );
    assert_eq!(
        StateBucketDigest16::decode(&sb[..STATE_DIGEST_WIRE_LEN]),
        Ok(dig)
    );
    assert_eq!(
        StateBucketDigest16::decode(&sb),
        Err(AppError::TruncatedInput)
    );
}

#[test]
fn telemetry_and_keys_bijection_and_trailing_rejection() {
    let vitals = PublicVitals {
        battery_mv: 3_950,
        mah_used: 123_456,
        power_state: PowerState::WarmSleep,
        board: BoardTarget::LilyGoTEcho,
        uptime_s: 86_400,
        tx_ms: 1_200,
        rx_ms: 9_800,
        best_anchor_cell_id: 0xA001,
        snr_db_x4: -12,
        dc_rem_pct: 95,
    };
    let mut vb = [0u8; PUBLIC_VITALS_WIRE_LEN + 1];
    assert_eq!(
        vitals.encode(&mut vb[..PUBLIC_VITALS_WIRE_LEN]),
        Ok(PUBLIC_VITALS_WIRE_LEN)
    );
    assert_eq!(
        PublicVitals::decode(&vb[..PUBLIC_VITALS_WIRE_LEN]),
        Ok(vitals)
    );
    assert_eq!(PublicVitals::decode(&vb), Err(AppError::TruncatedInput));

    let diag = OwnerDiagnostics {
        acl_epoch: 5,
        legal_tx_violations: 0,
        phy_mismatch_drops: 2,
        queue_drops: 1,
        reboot_count: 3,
        free_slots: 12,
    };
    let mut ob = [0u8; OWNER_DIAG_WIRE_LEN + 1];
    assert_eq!(
        diag.encode(&mut ob[..OWNER_DIAG_WIRE_LEN]),
        Ok(OWNER_DIAG_WIRE_LEN)
    );
    assert_eq!(
        OwnerDiagnostics::decode(&ob[..OWNER_DIAG_WIRE_LEN]),
        Ok(diag)
    );
    assert_eq!(OwnerDiagnostics::decode(&ob), Err(AppError::TruncatedInput));

    let req_pub = TelemetryRequest::public(99, 1, 2);
    let mut rb = [0u8; MAX_LORA_PAYLOAD_BYTES];
    assert_eq!(req_pub.encode(&mut rb), Ok(TELEMETRY_REQ_PUBLIC_LEN));
    assert_eq!(
        TelemetryRequest::decode(&rb[..TELEMETRY_REQ_PUBLIC_LEN]),
        Ok(req_pub)
    );
    assert_eq!(
        TelemetryRequest::decode(&rb[..TELEMETRY_REQ_PUBLIC_LEN + 1]),
        Err(AppError::TruncatedInput)
    );

    let cmd = OwnerControlCmd {
        target_device: DeviceId([0x11; 32]),
        owner_id: OwnerId([0x22; 32]),
        acl_epoch: 1,
        cmd_seq: 42,
        scope_id: 7,
        issued_at_s: 1_000,
        ttl_s: 60,
        action: ControlAction::StatusPing,
        sig: [0x33; 64],
    };
    let req_own = TelemetryRequest::owner_detailed(100, 1, 2, cmd);
    assert_eq!(req_own.encode(&mut rb), Ok(TELEMETRY_REQ_OWNER_LEN));
    assert_eq!(
        TelemetryRequest::decode(&rb[..TELEMETRY_REQ_OWNER_LEN]),
        Ok(req_own)
    );

    for (owner_diag, expected_len) in [
        (None, TELEMETRY_RESP_PUBLIC_LEN),
        (Some(diag), TELEMETRY_RESP_OWNER_LEN),
    ] {
        let resp = TelemetryResponse {
            request_nonce: 100,
            responder_uid: 2,
            requester_uid: 1,
            vitals,
            owner_diag,
        };
        assert_eq!(resp.encode(&mut rb), Ok(expected_len));
        assert_eq!(TelemetryResponse::decode(&rb[..expected_len]), Ok(resp));
        assert_eq!(
            TelemetryResponse::decode(&rb[..expected_len + 1]),
            Err(AppError::TruncatedInput)
        );
    }

    let ann = KeyAnnounceRecord {
        ed25519_pk: [0x11; 32],
        x25519_pk: [0x22; 32],
        key_epoch: 4,
        valid_until_s: 9_999,
        sig: [0xAA; 64],
    };
    assert_eq!(ann.encode(&mut rb), Ok(KEY_ANNOUNCE_WIRE_LEN));
    assert_eq!(
        KeyAnnounceRecord::decode(&rb[..KEY_ANNOUNCE_WIRE_LEN]),
        Ok(ann)
    );
    assert_eq!(
        KeyAnnounceRecord::decode(&rb[..KEY_ANNOUNCE_WIRE_LEN + 1]),
        Err(AppError::TruncatedInput)
    );

    let binding = OwnerDeviceBinding {
        owner_id: OwnerId([0x44; 32]),
        device_id: DeviceId([0x55; 32]),
        role: OwnerRole::Admin,
        valid_until_s: 88_888,
        binding_sig: [0x66; 64],
    };
    assert_eq!(
        encode_owner_binding(&binding, &mut rb),
        Ok(OWNER_BINDING_WIRE_LEN)
    );
    assert_eq!(
        decode_owner_binding(&rb[..OWNER_BINDING_WIRE_LEN]),
        Ok(binding)
    );
    assert_eq!(
        decode_owner_binding(&rb[..OWNER_BINDING_WIRE_LEN + 1]),
        Err(AppError::TruncatedInput)
    );

    let crypto = RustCryptoProvider;
    let dm_key = [0x77; 32];
    let scope_key = [0x88; 32];
    let nonce = [0x12; 12];
    let wrapped = WrappedScopeKey::wrap(9, 2, 0xABCD, &scope_key, &dm_key, nonce, &crypto);
    assert_eq!(wrapped.encode(&mut rb), Ok(WRAPPED_SCOPE_KEY_WIRE_LEN));
    let wdec = WrappedScopeKey::decode(&rb[..WRAPPED_SCOPE_KEY_WIRE_LEN]).unwrap();
    assert_eq!(wdec, wrapped);
    assert_eq!(wdec.unwrap(&dm_key, &crypto), Ok(scope_key));
    assert_eq!(
        WrappedScopeKey::decode(&rb[..WRAPPED_SCOPE_KEY_WIRE_LEN + 1]),
        Err(AppError::TruncatedInput)
    );

    let dm_len =
        seal_pairwise_dm(11, 22, 3, &dm_key, &nonce, b"secret dm", &crypto, &mut rb).unwrap();
    assert_eq!(dm_len, DM_ENVELOPE_OVERHEAD + 9);
    let mut pt = [0u8; MAX_LORA_PAYLOAD_BYTES];
    let hdr = open_pairwise_dm(&rb[..dm_len], 22, &dm_key, &crypto, &mut pt).unwrap();
    assert_eq!(
        (
            hdr.sender_uid,
            hdr.recipient_tag,
            hdr.epoch,
            hdr.plaintext_len
        ),
        (11, 22, 3, 9)
    );
    assert_eq!(&pt[..9], b"secret dm");
}

#[test]
fn board_records_and_chunk_bijection_and_canonical_rejection() {
    let crypto = RustCryptoProvider;
    let scope_key = [0x91; 32];
    let nonce = [0x21; 12];
    let mut wire = [0u8; MAX_SEALED_BOARD_PAYLOAD];

    let chat = BoardRecord::Chat(ChatMessage::new(7, 42, 10, 5_000, b"hello squad").unwrap());
    let pub_len = seal_board_record(&chat, None, &crypto, &mut wire).unwrap();
    assert_eq!(
        open_board_record(&wire[..pub_len], 7, None, &crypto),
        Ok(chat)
    );
    // Reserved byte [3] inside inner header must fail closed.
    let mut bad_res = wire;
    bad_res[BOARD_PUBLIC_OUTER_LEN + 3] = 1;
    assert_eq!(
        open_board_record(&bad_res[..pub_len], 7, None, &crypto),
        Err(AppError::InvalidMagicOrVersion)
    );
    // Chat version != 1 must fail closed.
    let mut bad_ver = wire;
    bad_ver[BOARD_PUBLIC_OUTER_LEN + 16..BOARD_PUBLIC_OUTER_LEN + 18]
        .copy_from_slice(&2u16.to_le_bytes());
    assert_eq!(
        open_board_record(&bad_ver[..pub_len], 7, None, &crypto),
        Err(AppError::InvalidRequest)
    );
    // Non-zero tail padding inside ChatMessage must fail closed on encode.
    let mut dirty_chat = match chat {
        BoardRecord::Chat(c) => c,
        _ => unreachable!(),
    };
    dirty_chat.body[MAX_CHAT_BODY_LEN - 1] = 0xAA;
    assert_eq!(
        seal_board_record(&BoardRecord::Chat(dirty_chat), None, &crypto, &mut wire),
        Err(AppError::InvalidRequest)
    );

    let enc_len = seal_board_record(&chat, Some((&scope_key, &nonce)), &crypto, &mut wire).unwrap();
    assert_eq!(
        open_board_record(&wire[..enc_len], 7, Some(&scope_key), &crypto),
        Ok(chat)
    );

    // Tombstone with dirty body_len or non-zero tail must fail closed on encode.
    let mut dirty_tomb = BulletinPost::tombstone(7, 5, 42, 2, 6_000).unwrap();
    dirty_tomb.body_len = 1;
    assert_eq!(
        seal_board_record(&BoardRecord::Bulletin(dirty_tomb), None, &crypto, &mut wire),
        Err(AppError::InvalidRequest)
    );
    dirty_tomb.body_len = 0;
    dirty_tomb.body[MAX_BULLETIN_BODY_LEN - 1] = 0x01;
    assert_eq!(
        seal_board_record(&BoardRecord::Bulletin(dirty_tomb), None, &crypto, &mut wire),
        Err(AppError::InvalidRequest)
    );

    // Multi-chunk 512 B bulletin roundtrip + reserved chunk byte rejection.
    let big = [0x5Au8; MAX_BULLETIN_BODY_LEN];
    let bul = BoardRecord::Bulletin(BulletinPost::new(7, 9, 42, 1, 7_000, &big).unwrap());
    let slen = seal_board_record(&bul, Some((&scope_key, &nonce)), &crypto, &mut wire).unwrap();
    assert_eq!(slen, 34 + BOARD_INNER_HEADER_LEN + MAX_BULLETIN_BODY_LEN);
    let mut reasm = BoardChunkReassembler::new();
    let mut chunk = [0u8; MAX_LORA_PAYLOAD_BYTES];
    let mut cidx = 0u8;
    let mut assembled_len;
    loop {
        let (clen, total) = encode_board_chunk(77, &wire[..slen], cidx, &mut chunk).unwrap();
        assert!((BOARD_CHUNK_HEADER_LEN..=MAX_LORA_PAYLOAD_BYTES).contains(&clen));
        let mut bad_c = chunk;
        bad_c[3] = 0xFF;
        assert_eq!(
            reasm.push_chunk(&bad_c[..clen]),
            Err(AppError::InvalidMagicOrVersion)
        );
        assembled_len = reasm.push_chunk(&chunk[..clen]).unwrap();
        cidx += 1;
        if cidx >= total {
            break;
        }
    }
    assert_eq!(assembled_len, Some(slen));
    let mut got = [0u8; MAX_SEALED_BOARD_PAYLOAD];
    assert_eq!(reasm.copy_assembled(&mut got), Ok(slen));
    assert_eq!(&got[..slen], &wire[..slen]);
    assert_eq!(
        open_board_record(&got[..slen], 7, Some(&scope_key), &crypto),
        Ok(bul)
    );
}
