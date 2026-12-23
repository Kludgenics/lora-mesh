use meshanthrope_apps::board::{
    encode_board_chunk, open_board_record, peek_board_header, seal_board_record,
    BoardChunkReassembler, BoardIngestOutcome, BoardRecord, BulletinPost, ChatMessage,
    MessageBoardApp, MAX_BULLETIN_BODY_LEN, MAX_SEALED_BOARD_PAYLOAD,
};
use meshanthrope_apps::keys::{
    decode_owner_binding, derive_hybrid_dm_key, derive_pairwise_dm_key, derive_private_scope_id,
    encode_owner_binding, open_pairwise_dm, seal_pairwise_dm, KeyAgreement, KeyAnnounceRecord,
    KeyExchangeApp, RecipientTagPolicy, WrappedScopeKey, KEY_ANNOUNCE_WIRE_LEN, MAX_DM_BODY_LEN,
    OWNER_BINDING_WIRE_LEN, WRAPPED_SCOPE_KEY_WIRE_LEN,
};
use meshanthrope_apps::location::{
    LocationApp, LocationUpdateOutcome, PositionFix, HEADING_UNKNOWN, POSITION_FIX_WIRE_LEN,
    POS_FLAG_3D_FIX, POS_FLAG_MOBILE,
};
use meshanthrope_apps::roster::{
    owner_id_digest, HeardProvenance, NodeInfoCard, NodeRosterApp, RosterUpdateOutcome,
    NODE_INFO_MAX_WIRE_LEN,
};
use meshanthrope_apps::telemetry::{
    OwnerDiagnostics, PublicVitals, TelemetryDetailLevel, TelemetryRequest, TelemetryResponse,
    TelemetryRpcApp, TELEMETRY_REQ_OWNER_LEN, TELEMETRY_REQ_PUBLIC_LEN, TELEMETRY_RESP_OWNER_LEN,
    TELEMETRY_RESP_PUBLIC_LEN,
};
use meshanthrope_apps::{
    bulletin_post_record_index, chat_msg_record_index, node_info_record_index,
    position_record_index, telemetry_record_index, AppError, KIND_BULLETIN_POST, KIND_CHAT_MSG,
    KIND_NODE_INFO, KIND_POSITION, KIND_TELEMETRY_REQ,
};
use meshanthrope_core::boards::BoardTarget;
use meshanthrope_core::codec::MAX_LORA_PAYLOAD_BYTES;
use meshanthrope_core::crypto::CryptoError;
use meshanthrope_core::identity::{
    ControlAction, DeviceId, DeviceIdentityState, DeviceOwnerAcl, IdentityError, OwnerControlCmd,
    OwnerDeviceBinding, OwnerId, OwnerRole,
};
use meshanthrope_core::power::PowerState;
use meshanthrope_core::reconcile::NodeRoleKind;
use meshanthrope_core::records::{RecordIndex, RECORD_INDEX_MAX_LEN};
use meshanthrope_crypto::{Ed25519Verifier, RustCryptoProvider};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};

struct DalekX25519;

impl KeyAgreement for DalekX25519 {
    fn x25519_shared_secret(&self, local_secret: &[u8; 32], peer_public: &[u8; 32]) -> [u8; 32] {
        let sk = X25519Secret::from(*local_secret);
        let pk = X25519Public::from(*peer_public);
        *sk.diffie_hellman(&pk).as_bytes()
    }
}

fn ed25519_pubkey(sk: &[u8; 32]) -> [u8; 32] {
    Ed25519Verifier::sign(sk, b"init").0
}

fn x25519_pubkey(sk: &[u8; 32]) -> [u8; 32] {
    let secret = X25519Secret::from(*sk);
    X25519Public::from(&secret).to_bytes()
}

// =========================================================================
// 1. NodeRosterApp (`KIND_NODE_INFO = 1`)
// =========================================================================

#[test]
fn roster_card_roundtrip_and_latest_wins_eviction() {
    let crypto = RustCryptoProvider;
    let ed_sk = [0x11u8; 32];
    let ed_pk = ed25519_pubkey(&ed_sk);
    let x_pk = x25519_pubkey(&[0x22u8; 32]);
    let owner = OwnerId(ed25519_pubkey(&[0x33u8; 32]));
    let digest = owner_id_digest(&owner, &crypto);

    let card = NodeInfoCard::new(
        1,
        *b"ATX1",
        b"Austin-Hilltop-01",
        BoardTarget::XiaoNrf52840Sx1262,
        NodeRoleKind::HilltopAnchor,
        ed_pk,
        x_pk,
        Some(digest),
    )
    .expect("valid card");

    let mut wire = [0u8; NODE_INFO_MAX_WIRE_LEN];
    let n = card.encode(&mut wire).expect("encode");
    assert!(n <= MAX_LORA_PAYLOAD_BYTES);
    let decoded = NodeInfoCard::decode(&wire[..n]).expect("decode");
    assert_eq!(decoded, card);
    assert_eq!(decoded.long_name_bytes(), b"Austin-Hilltop-01");

    // Oversize long name rejected
    assert_eq!(
        NodeInfoCard::new(
            1,
            *b"LONG",
            b"0123456789012345678901234",
            BoardTarget::HeltecV3,
            NodeRoleKind::BatteryLeaf,
            ed_pk,
            x_pk,
            None,
        ),
        Err(AppError::FieldTooLong)
    );

    // Verified ingest rejects spoofed origin_uid
    let uid = DeviceId(ed_pk).node_uid(&crypto);
    let mut app: NodeRosterApp<2> = NodeRosterApp::new();
    assert_eq!(
        app.ingest_verified_payload(
            uid ^ 1,
            &wire[..n],
            1_000,
            HeardProvenance::Direct,
            Some(32),
            &crypto,
        ),
        Err(AppError::OriginUidMismatch)
    );

    // Valid ingest inserts
    assert_eq!(
        app.ingest_verified_payload(
            uid,
            &wire[..n],
            1_000,
            HeardProvenance::ViaCell(7),
            Some(24),
            &crypto,
        ),
        Ok(RosterUpdateOutcome::Inserted)
    );
    assert_eq!(app.view().len(), 1);

    // Same version refreshes metadata
    assert_eq!(
        app.ingest_verified_payload(
            uid,
            &wire[..n],
            2_000,
            HeardProvenance::Direct,
            Some(40),
            &crypto,
        ),
        Ok(RosterUpdateOutcome::Refreshed)
    );
    assert_eq!(
        app.view().get(uid).unwrap().provenance,
        HeardProvenance::Direct
    );

    // Version 2 supersedes version 1; then version 1 is rejected as stale
    let mut card_v2 = card;
    card_v2.version = 2;
    let n2 = card_v2.encode(&mut wire).unwrap();
    assert_eq!(
        app.ingest_verified_payload(
            uid,
            &wire[..n2],
            3_000,
            HeardProvenance::Direct,
            Some(44),
            &crypto,
        ),
        Ok(RosterUpdateOutcome::Superseded { old_version: 1 })
    );
    let n1 = card.encode(&mut wire).unwrap();
    assert_eq!(
        app.ingest_verified_payload(
            uid,
            &wire[..n1],
            4_000,
            HeardProvenance::Direct,
            Some(44),
            &crypto,
        ),
        Err(AppError::StaleVersion)
    );
    assert_eq!(app.view().stale_rejects(), 1);

    // Bounded capacity eviction (CAP = 2)
    let ed_pk2 = ed25519_pubkey(&[0x44u8; 32]);
    let uid2 = DeviceId(ed_pk2).node_uid(&crypto);
    let card2 = NodeInfoCard::new(
        1,
        *b"LF02",
        b"Leaf-2",
        BoardTarget::Rak4631WisBlock,
        NodeRoleKind::BatteryLeaf,
        ed_pk2,
        x_pk,
        None,
    )
    .unwrap();
    let n_c2 = card2.encode(&mut wire).unwrap();
    assert_eq!(
        app.ingest_verified_payload(
            uid2,
            &wire[..n_c2],
            5_000,
            HeardProvenance::Direct,
            None,
            &crypto
        ),
        Ok(RosterUpdateOutcome::Inserted)
    );

    let ed_pk3 = ed25519_pubkey(&[0x55u8; 32]);
    let uid3 = DeviceId(ed_pk3).node_uid(&crypto);
    let card3 = NodeInfoCard::new(
        1,
        *b"LF03",
        b"Leaf-3",
        BoardTarget::LilyGoTEcho,
        NodeRoleKind::MobileFerry,
        ed_pk3,
        x_pk,
        None,
    )
    .unwrap();
    let n_c3 = card3.encode(&mut wire).unwrap();
    assert_eq!(
        app.ingest_verified_payload(
            uid3,
            &wire[..n_c3],
            6_000,
            HeardProvenance::Direct,
            None,
            &crypto
        ),
        Ok(RosterUpdateOutcome::EvictedOldest { evicted_uid: uid })
    );
    assert_eq!(app.view().evictions(), 1);
    assert!(app.view().get(uid).is_none());
    assert!(app.view().get(uid3).is_some());

    app.reset();
    assert!(app.view().is_empty());
    assert_eq!(app.view().evictions(), 0);
}

// =========================================================================
// 2. MessageBoardApp (`KIND_CHAT_MSG = 2`, `KIND_BULLETIN_POST = 3`)
// =========================================================================

#[test]
fn board_encrypted_opacity_tamper_and_convergence() {
    let crypto = RustCryptoProvider;
    let scope_key = [0xA5u8; 32];
    let wrong_key = [0x5Au8; 32];
    let scope_id = derive_private_scope_id(&scope_key, &crypto);

    let msg1 = ChatMessage::new(scope_id, 101, 1, 10_000, b"Meet at Barton Springs").unwrap();
    let msg2 = ChatMessage::new(scope_id, 202, 1, 12_000, b"On my way via MoPac").unwrap();
    let post_v1 = BulletinPost::new(scope_id, 42, 101, 1, 11_000, b"Trail status: open").unwrap();
    let post_v2 = BulletinPost::new(scope_id, 42, 101, 2, 13_000, b"Trail status: muddy").unwrap();
    let post_del = BulletinPost::tombstone(scope_id, 42, 101, 3, 15_000).unwrap();

    let mut wire_m1 = [0u8; MAX_LORA_PAYLOAD_BYTES];
    let n_m1 = seal_board_record(
        &BoardRecord::Chat(msg1),
        Some((&scope_key, &[1u8; 12])),
        &crypto,
        &mut wire_m1,
    )
    .unwrap();
    assert!(n_m1 <= MAX_LORA_PAYLOAD_BYTES);
    assert_eq!(peek_board_header(&wire_m1[..n_m1]), Ok((scope_id, true)));

    // Opaque anchor (no key) MUST fail closed
    assert_eq!(
        open_board_record(&wire_m1[..n_m1], scope_id, None, &crypto),
        Err(AppError::Unauthorized)
    );
    // Wrong key MUST fail closed
    assert_eq!(
        open_board_record(&wire_m1[..n_m1], scope_id, Some(&wrong_key), &crypto),
        Err(AppError::Crypto(CryptoError::AuthenticationFailed))
    );
    // Wrong expected scope MUST fail closed
    assert_eq!(
        open_board_record(&wire_m1[..n_m1], scope_id ^ 1, Some(&scope_key), &crypto),
        Err(AppError::Crypto(CryptoError::ScopeMismatch))
    );
    // 1-bit ciphertext tamper MUST fail closed
    let mut tampered = wire_m1;
    tampered[n_m1 - 1] ^= 0x01;
    assert_eq!(
        open_board_record(&tampered[..n_m1], scope_id, Some(&scope_key), &crypto),
        Err(AppError::Crypto(CryptoError::AuthenticationFailed))
    );

    // Seal remaining records
    let mut wire_m2 = [0u8; MAX_LORA_PAYLOAD_BYTES];
    let n_m2 = seal_board_record(
        &BoardRecord::Chat(msg2),
        Some((&scope_key, &[2u8; 12])),
        &crypto,
        &mut wire_m2,
    )
    .unwrap();
    let mut wire_p1 = [0u8; MAX_LORA_PAYLOAD_BYTES];
    let n_p1 = seal_board_record(
        &BoardRecord::Bulletin(post_v1),
        Some((&scope_key, &[3u8; 12])),
        &crypto,
        &mut wire_p1,
    )
    .unwrap();
    let mut wire_p2 = [0u8; MAX_LORA_PAYLOAD_BYTES];
    let n_p2 = seal_board_record(
        &BoardRecord::Bulletin(post_v2),
        Some((&scope_key, &[4u8; 12])),
        &crypto,
        &mut wire_p2,
    )
    .unwrap();
    let mut wire_p3 = [0u8; MAX_LORA_PAYLOAD_BYTES];
    let n_p3 = seal_board_record(
        &BoardRecord::Bulletin(post_del),
        Some((&scope_key, &[5u8; 12])),
        &crypto,
        &mut wire_p3,
    )
    .unwrap();

    // Node A receives in forward order; Node B receives in reverse order
    let mut node_a: MessageBoardApp<8, 8> = MessageBoardApp::new();
    let mut node_b: MessageBoardApp<8, 8> = MessageBoardApp::new();

    assert_eq!(
        node_a.ingest_wire_payload(&wire_m1[..n_m1], scope_id, Some(&scope_key), &crypto),
        Ok(BoardIngestOutcome::ChatAppended)
    );
    assert_eq!(
        node_a.ingest_wire_payload(&wire_m2[..n_m2], scope_id, Some(&scope_key), &crypto),
        Ok(BoardIngestOutcome::ChatAppended)
    );
    assert_eq!(
        node_a.ingest_wire_payload(&wire_p1[..n_p1], scope_id, Some(&scope_key), &crypto),
        Ok(BoardIngestOutcome::BulletinInserted)
    );
    assert_eq!(
        node_a.ingest_wire_payload(&wire_p2[..n_p2], scope_id, Some(&scope_key), &crypto),
        Ok(BoardIngestOutcome::BulletinSuperseded {
            old_version: 1,
            tombstoned: false
        })
    );
    assert_eq!(
        node_a.ingest_wire_payload(&wire_p3[..n_p3], scope_id, Some(&scope_key), &crypto),
        Ok(BoardIngestOutcome::BulletinSuperseded {
            old_version: 2,
            tombstoned: true
        })
    );

    // Reverse order on Node B: v3 tombstone arrives first, v2 and v1 are rejected as stale!
    assert_eq!(
        node_b.ingest_wire_payload(&wire_m2[..n_m2], scope_id, Some(&scope_key), &crypto),
        Ok(BoardIngestOutcome::ChatAppended)
    );
    assert_eq!(
        node_b.ingest_wire_payload(&wire_m1[..n_m1], scope_id, Some(&scope_key), &crypto),
        Ok(BoardIngestOutcome::ChatAppended)
    );
    assert_eq!(
        node_b.ingest_wire_payload(&wire_p3[..n_p3], scope_id, Some(&scope_key), &crypto),
        Ok(BoardIngestOutcome::BulletinInserted)
    );
    assert_eq!(
        node_b.ingest_wire_payload(&wire_p2[..n_p2], scope_id, Some(&scope_key), &crypto),
        Err(AppError::StaleVersion)
    );
    assert_eq!(
        node_b.ingest_wire_payload(&wire_p1[..n_p1], scope_id, Some(&scope_key), &crypto),
        Err(AppError::StaleVersion)
    );
    assert_eq!(node_b.stale_rejects(), 2);

    // Deterministic converged views match bit-for-bit!
    let mut chat_a = [msg1; 4];
    let mut chat_b = [msg1; 4];
    let ca = node_a.collect_chat_for_scope(scope_id, &mut chat_a);
    let cb = node_b.collect_chat_for_scope(scope_id, &mut chat_b);
    assert_eq!(ca, 2);
    assert_eq!(cb, 2);
    assert_eq!(chat_a[..ca], chat_b[..cb]);

    let mut bul_a = [post_v1; 4];
    let mut bul_b = [post_v1; 4];
    assert_eq!(
        node_a.collect_bulletins_for_scope(scope_id, false, &mut bul_a),
        0
    );
    assert_eq!(
        node_b.collect_bulletins_for_scope(scope_id, false, &mut bul_b),
        0
    );
    let ba = node_a.collect_bulletins_for_scope(scope_id, true, &mut bul_a);
    let bb = node_b.collect_bulletins_for_scope(scope_id, true, &mut bul_b);
    assert_eq!(ba, 1);
    assert_eq!(bb, 1);
    assert_eq!(bul_a[0], bul_b[0]);
    assert!(bul_a[0].tombstone);
}

#[test]
fn board_512b_multi_chunk_encrypted_bulletin_roundtrip() {
    let crypto = RustCryptoProvider;
    let scope_key = [0x77u8; 32];
    let scope_id = 0x1001;
    let big_body = [b'X'; MAX_BULLETIN_BODY_LEN];
    let post = BulletinPost::new(scope_id, 99, 777, 1, 50_000, &big_body).unwrap();

    let mut sealed = [0u8; MAX_SEALED_BOARD_PAYLOAD];
    let sealed_len = seal_board_record(
        &BoardRecord::Bulletin(post),
        Some((&scope_key, &[9u8; 12])),
        &crypto,
        &mut sealed,
    )
    .unwrap();
    assert!(sealed_len > MAX_LORA_PAYLOAD_BYTES);

    let mut reasm = BoardChunkReassembler::new();
    let mut chunk_buf = [0u8; MAX_LORA_PAYLOAD_BYTES];
    let (_, total_chunks) =
        encode_board_chunk(0xCAFE, &sealed[..sealed_len], 0, &mut chunk_buf).unwrap();
    assert_eq!(total_chunks, 3);

    // Feed chunks out of order: 2, 0, 1
    let mut done_len = None;
    for idx in [2u8, 0u8, 1u8] {
        let (clen, _) =
            encode_board_chunk(0xCAFE, &sealed[..sealed_len], idx, &mut chunk_buf).unwrap();
        assert!(clen <= MAX_LORA_PAYLOAD_BYTES);
        done_len = reasm.push_chunk(&chunk_buf[..clen]).unwrap();
    }
    assert_eq!(done_len, Some(sealed_len));

    let mut assembled = [0u8; MAX_SEALED_BOARD_PAYLOAD];
    let alen = reasm.copy_assembled(&mut assembled).unwrap();
    assert_eq!(alen, sealed_len);
    assert_eq!(&assembled[..alen], &sealed[..sealed_len]);

    let opened =
        open_board_record(&assembled[..alen], scope_id, Some(&scope_key), &crypto).unwrap();
    assert_eq!(opened, BoardRecord::Bulletin(post));
}

// =========================================================================
// 3. LocationApp (`KIND_POSITION = 4`)
// =========================================================================

#[test]
fn location_20b_codec_and_latest_wins_table() {
    let fix1 = PositionFix {
        lat_1e7: 302_671_530,  // Austin, TX ~30.267153 N
        lon_1e7: -977_430_608, // -97.7430608 W
        alt_m: 149,
        speed_cm_s: 2_500, // 25 m/s
        heading_deg_x100: 18_000,
        fix_ts_s: 1_700_000_100,
        flags: POS_FLAG_3D_FIX | POS_FLAG_MOBILE,
    };

    let wire = fix1.encode_array().unwrap();
    assert_eq!(wire.len(), POSITION_FIX_WIRE_LEN);
    assert_eq!(PositionFix::decode(&wire), Ok(fix1));

    // Invalid latitude rejected
    let bad_fix = PositionFix {
        lat_1e7: 950_000_000,
        ..fix1
    };
    assert_eq!(bad_fix.encode_array(), Err(AppError::InvalidRequest));

    // Unknown heading sentinel allowed
    let unknown_hdg = PositionFix {
        heading_deg_x100: HEADING_UNKNOWN,
        ..fix1
    };
    assert_eq!(
        PositionFix::decode(&unknown_hdg.encode_array().unwrap()),
        Ok(unknown_hdg)
    );

    // Table latest-wins + stale rejection + eviction
    let mut app: LocationApp<2> = LocationApp::new();
    assert_eq!(
        app.ingest_payload(10, 1, &wire, 100_000),
        Ok(LocationUpdateOutcome::Inserted)
    );
    // Older fix rejected
    let older = PositionFix {
        fix_ts_s: fix1.fix_ts_s - 5,
        ..fix1
    };
    assert_eq!(
        app.ingest_payload(10, 2, &older.encode_array().unwrap(), 101_000),
        Err(AppError::StaleVersion)
    );
    assert_eq!(app.table().stale_rejects(), 1);

    // Newer fix supersedes
    let newer = PositionFix {
        fix_ts_s: fix1.fix_ts_s + 15,
        lat_1e7: fix1.lat_1e7 + 1_000,
        ..fix1
    };
    assert_eq!(
        app.ingest_payload(10, 2, &newer.encode_array().unwrap(), 115_000),
        Ok(LocationUpdateOutcome::Superseded {
            old_fix_ts_s: fix1.fix_ts_s
        })
    );
    assert_eq!(app.table().get(10).unwrap().age_s(fix1.fix_ts_s + 20), 5);
}

// =========================================================================
// 4. KeyExchangeApp (`KIND_KEY_ANNOUNCE = 5`, `KIND_OWNER_BINDING = 6`)
// =========================================================================

#[test]
fn keys_announce_binding_dm_and_wrapped_scope_key() {
    let crypto = RustCryptoProvider;
    let dh = DalekX25519;

    let alice_ed_sk = [0x12u8; 32];
    let alice_ed_pk = ed25519_pubkey(&alice_ed_sk);
    let alice_x_sk = [0x34u8; 32];
    let alice_x_pk = x25519_pubkey(&alice_x_sk);
    let alice_uid = DeviceId(alice_ed_pk).node_uid(&crypto);

    let bob_ed_sk = [0x56u8; 32];
    let bob_ed_pk = ed25519_pubkey(&bob_ed_sk);
    let bob_x_sk = [0x78u8; 32];
    let bob_x_pk = x25519_pubkey(&bob_x_sk);
    let bob_uid = DeviceId(bob_ed_pk).node_uid(&crypto);

    let mut bob_ann = KeyAnnounceRecord {
        ed25519_pk: bob_ed_pk,
        x25519_pk: bob_x_pk,
        key_epoch: 1,
        valid_until_s: 2_000,
        sig: [0u8; 64],
    };
    let (_, sig) = Ed25519Verifier::sign(&bob_ed_sk, &bob_ann.canonical_body());
    bob_ann.sig = sig;

    let mut ann_wire = [0u8; KEY_ANNOUNCE_WIRE_LEN];
    let n = bob_ann.encode(&mut ann_wire).unwrap();
    assert_eq!(n, KEY_ANNOUNCE_WIRE_LEN);
    assert!(n <= MAX_LORA_PAYLOAD_BYTES);

    let mut alice_roster: NodeRosterApp<16> = NodeRosterApp::new();
    let mut alice_keys: KeyExchangeApp<8> = KeyExchangeApp::new();
    // Tampered X25519 key rejected
    let mut bad_wire = ann_wire;
    bad_wire[40] ^= 0x80;
    assert_eq!(
        alice_keys.ingest_key_announce(
            alice_roster.view_mut(),
            bob_uid,
            &bad_wire,
            1_000,
            &crypto,
            &crypto,
        ),
        Err(AppError::Unauthorized)
    );
    assert_eq!(alice_keys.verification_failures(), 1);

    // Valid announcement accepted directly into the authoritative NodeListView SSOT
    assert_eq!(
        alice_keys.ingest_key_announce(
            alice_roster.view_mut(),
            bob_uid,
            &ann_wire,
            1_000,
            &crypto,
            &crypto,
        ),
        Ok(())
    );
    assert_eq!(alice_roster.view().len(), 1);

    // Alice & Bob derive identical pairwise DM key and pairwise rotating recipient_tag
    let (ss_ab, dm_key_ab) = alice_keys
        .derive_dm_key_for_peer(
            alice_roster.view(),
            alice_uid,
            &alice_x_sk,
            bob_uid,
            7,
            &dh,
            &crypto,
        )
        .unwrap();
    let ss_ba = dh.x25519_shared_secret(&bob_x_sk, &alice_x_pk);
    let dm_key_ba = derive_pairwise_dm_key(&ss_ba, bob_uid, alice_uid, 7, &crypto);
    assert_eq!(ss_ab, ss_ba);
    assert_eq!(dm_key_ab, dm_key_ba);

    // Hybrid DM key helper is symmetric
    let mlkem_ss = [0xEEu8; 32];
    assert_eq!(
        derive_hybrid_dm_key(&ss_ab, &mlkem_ss, alice_uid, bob_uid, 7, &crypto),
        derive_hybrid_dm_key(&ss_ba, &mlkem_ss, bob_uid, alice_uid, 7, &crypto)
    );

    // Rotating recipient tags (docs/22 Q3 Option D)
    let rtag_pair_ab = RecipientTagPolicy::PairwiseSecret {
        shared_secret: ss_ab,
        epoch: 7,
    }
    .compute_tag(&crypto);
    let rtag_pair_ba = RecipientTagPolicy::PairwiseSecret {
        shared_secret: ss_ba,
        epoch: 7,
    }
    .compute_tag(&crypto);
    assert_eq!(rtag_pair_ab, rtag_pair_ba);

    let rtag_pub_e7 = RecipientTagPolicy::PublicRotating {
        recipient_ed25519_pk: bob_ed_pk,
        epoch: 7,
    }
    .compute_tag(&crypto);
    let rtag_pub_e8 = RecipientTagPolicy::PublicRotating {
        recipient_ed25519_pk: bob_ed_pk,
        epoch: 8,
    }
    .compute_tag(&crypto);
    assert_ne!(rtag_pub_e7, rtag_pub_e8);
    assert_eq!(
        RecipientTagPolicy::CleartextUid {
            recipient_uid: bob_uid
        }
        .compute_tag(&crypto),
        bob_uid
    );

    // Pairwise AEAD DM seal/open + tamper rejection
    let mut dm_wire = [0u8; MAX_LORA_PAYLOAD_BYTES];
    let dm_len = seal_pairwise_dm(
        alice_uid,
        rtag_pair_ab,
        7,
        &dm_key_ab,
        &[0x42u8; 12],
        b"Meet at 14:00",
        &crypto,
        &mut dm_wire,
    )
    .unwrap();
    assert!(dm_len <= MAX_LORA_PAYLOAD_BYTES);

    let mut plain = [0u8; MAX_DM_BODY_LEN];
    let hdr = open_pairwise_dm(
        &dm_wire[..dm_len],
        rtag_pair_ba,
        &dm_key_ba,
        &crypto,
        &mut plain,
    )
    .unwrap();
    assert_eq!(hdr.sender_uid, alice_uid);
    assert_eq!(&plain[..hdr.plaintext_len], b"Meet at 14:00");

    // Wrong recipient_tag fails closed
    assert_eq!(
        open_pairwise_dm(
            &dm_wire[..dm_len],
            rtag_pair_ba ^ 1,
            &dm_key_ba,
            &crypto,
            &mut plain
        ),
        Err(AppError::Unauthorized)
    );

    // Wrapped group scope_key roundtrip + tamper rejection
    let group_key = [0x99u8; 32];
    let wrapped = WrappedScopeKey::wrap(
        0x5555,
        3,
        rtag_pair_ab,
        &group_key,
        &dm_key_ab,
        [0x24u8; 12],
        &crypto,
    );
    let mut wk_wire = [0u8; WRAPPED_SCOPE_KEY_WIRE_LEN];
    let wn = wrapped.encode(&mut wk_wire).unwrap();
    assert_eq!(wn, WRAPPED_SCOPE_KEY_WIRE_LEN);
    let decoded_wk = WrappedScopeKey::decode(&wk_wire).unwrap();
    assert_eq!(decoded_wk.unwrap(&dm_key_ba, &crypto), Ok(group_key));
    assert_eq!(
        decoded_wk.unwrap(&[0x00u8; 32], &crypto),
        Err(AppError::Crypto(CryptoError::AuthenticationFailed))
    );

    // OwnerDeviceBinding roundtrip + verification + self-auth rejection
    let owner_sk = [0xABu8; 32];
    let owner_pk = ed25519_pubkey(&owner_sk);
    let mut binding = OwnerDeviceBinding {
        owner_id: OwnerId(owner_pk),
        device_id: DeviceId(bob_ed_pk),
        role: OwnerRole::Admin,
        valid_until_s: 5_000,
        binding_sig: [0u8; 64],
    };
    let (_, bsig) = Ed25519Verifier::sign(&owner_sk, &binding.canonical_body());
    binding.binding_sig = bsig;
    let mut bwire = [0u8; OWNER_BINDING_WIRE_LEN];
    encode_owner_binding(&binding, &mut bwire).unwrap();
    assert_eq!(decode_owner_binding(&bwire), Ok(binding));
    assert_eq!(
        alice_keys.ingest_owner_binding(&bwire, 1_000, &crypto),
        Ok(())
    );
    assert_eq!(
        alice_keys.has_verified_binding(&OwnerId(owner_pk), &DeviceId(bob_ed_pk), 1_000),
        Some(OwnerRole::Admin)
    );
}

// =========================================================================
// 5. TelemetryRpcApp (`KIND_TELEMETRY_REQ = 7` -> `KIND_TELEMETRY_RESP = 8`)
// =========================================================================

#[test]
fn telemetry_on_demand_public_and_owner_acl_gating() {
    let crypto = RustCryptoProvider;

    let dev_sk = [0x61u8; 32];
    let dev_pk = ed25519_pubkey(&dev_sk);
    let dev_id = DeviceId(dev_pk);
    let dev_uid = dev_id.node_uid(&crypto);

    let owner_sk = [0x62u8; 32];
    let owner_pk = ed25519_pubkey(&owner_sk);
    let owner_id = OwnerId(owner_pk);

    let attacker_sk = [0x63u8; 32];
    let attacker_pk = ed25519_pubkey(&attacker_sk);
    let attacker_id = OwnerId(attacker_pk);

    let mut acl: DeviceOwnerAcl<4> = DeviceOwnerAcl::new(1);
    acl.add_owner(&dev_id, owner_id, OwnerRole::Operator)
        .unwrap();
    let mut dev_state = DeviceIdentityState {
        device_id: dev_id,
        cert_valid: true,
        owner_acl: acl,
    };

    let vitals = PublicVitals {
        battery_mv: 3_920,
        mah_used: 185,
        power_state: PowerState::WarmSleep,
        board: BoardTarget::XiaoNrf52840Sx1262,
        uptime_s: 86_400,
        tx_ms: 1_240,
        rx_ms: 9_800,
        best_anchor_cell_id: 7,
        snr_db_x4: 36,
        dc_rem_pct: 94,
    };
    let diag = OwnerDiagnostics {
        acl_epoch: dev_state.owner_acl.acl_epoch,
        legal_tx_violations: 0,
        phy_mismatch_drops: 0,
        queue_drops: 1,
        reboot_count: 2,
        free_slots: 180,
    };

    let requester_uid = 0x1234_5678;
    let mut client: TelemetryRpcApp<8> = TelemetryRpcApp::new(100);
    let mut server: TelemetryRpcApp<8> = TelemetryRpcApp::new(1);

    // 1. Public vitals request/response roundtrip
    let pub_req = client
        .build_request(
            requester_uid,
            dev_uid,
            TelemetryDetailLevel::PublicVitals,
            None,
            10_000,
        )
        .unwrap();
    let mut req_wire = [0u8; MAX_LORA_PAYLOAD_BYTES];
    let rlen = pub_req.encode(&mut req_wire).unwrap();
    assert_eq!(rlen, TELEMETRY_REQ_PUBLIC_LEN);
    let decoded_req = TelemetryRequest::decode(&req_wire[..rlen]).unwrap();
    assert_eq!(decoded_req, pub_req);

    let pub_resp = server
        .handle_request(
            &decoded_req,
            dev_uid,
            &mut dev_state,
            1_000,
            &crypto,
            vitals,
            Some(diag),
        )
        .unwrap();
    assert!(pub_resp.owner_diag.is_none()); // Public request NEVER leaks owner_diag!

    let mut resp_wire = [0u8; MAX_LORA_PAYLOAD_BYTES];
    let plen = pub_resp.encode(&mut resp_wire).unwrap();
    assert_eq!(plen, TELEMETRY_RESP_PUBLIC_LEN);
    let decoded_resp = TelemetryResponse::decode(&resp_wire[..plen]).unwrap();
    assert_eq!(decoded_resp, pub_resp);

    // Client correlates response; second replay is rejected as unsolicited
    assert!(client.ingest_response(&decoded_resp, requester_uid).is_ok());
    assert_eq!(
        client.ingest_response(&decoded_resp, requester_uid),
        Err(AppError::NonceMismatch)
    );
    assert_eq!(client.unsolicited_rejects(), 1);

    // 2. Authorized owner-detailed request succeeds
    let mut owner_cmd = OwnerControlCmd {
        target_device: dev_id,
        owner_id,
        acl_epoch: dev_state.owner_acl.acl_epoch,
        cmd_seq: 1,
        scope_id: 0,
        issued_at_s: 1_000,
        ttl_s: 120,
        action: ControlAction::StatusPing,
        sig: [0u8; 64],
    };
    let (_, sig) = Ed25519Verifier::sign(&owner_sk, &owner_cmd.canonical_body());
    owner_cmd.sig = sig;

    let own_req = client
        .build_request(
            requester_uid,
            dev_uid,
            TelemetryDetailLevel::OwnerDetailed,
            Some(owner_cmd),
            20_000,
        )
        .unwrap();
    let olen = own_req.encode(&mut req_wire).unwrap();
    assert_eq!(olen, TELEMETRY_REQ_OWNER_LEN);
    assert!(olen <= MAX_LORA_PAYLOAD_BYTES);
    let decoded_own_req = TelemetryRequest::decode(&req_wire[..olen]).unwrap();

    let own_resp = server
        .handle_request(
            &decoded_own_req,
            dev_uid,
            &mut dev_state,
            1_050,
            &crypto,
            vitals,
            Some(diag),
        )
        .unwrap();
    assert_eq!(own_resp.owner_diag, Some(diag));
    let orlen = own_resp.encode(&mut resp_wire).unwrap();
    assert_eq!(orlen, TELEMETRY_RESP_OWNER_LEN);
    assert_eq!(TelemetryResponse::decode(&resp_wire[..orlen]), Ok(own_resp));
    assert!(client.ingest_response(&own_resp, requester_uid).is_ok());

    // 3. Replaying the same cmd_seq fails closed!
    assert_eq!(
        server.handle_request(
            &decoded_own_req,
            dev_uid,
            &mut dev_state,
            1_055,
            &crypto,
            vitals,
            Some(diag),
        ),
        Err(AppError::Identity(IdentityError::StaleOrReplayedCmdSeq))
    );

    // 4. Unauthorized attacker fails closed!
    let mut bad_cmd = OwnerControlCmd {
        target_device: dev_id,
        owner_id: attacker_id,
        acl_epoch: dev_state.owner_acl.acl_epoch,
        cmd_seq: 1,
        scope_id: 0,
        issued_at_s: 1_050,
        ttl_s: 120,
        action: ControlAction::StatusPing,
        sig: [0u8; 64],
    };
    let (_, asig) = Ed25519Verifier::sign(&attacker_sk, &bad_cmd.canonical_body());
    bad_cmd.sig = asig;
    let bad_req = TelemetryRequest::owner_detailed(999, requester_uid, dev_uid, bad_cmd);
    assert_eq!(
        server.handle_request(
            &bad_req,
            dev_uid,
            &mut dev_state,
            1_060,
            &crypto,
            vitals,
            Some(diag),
        ),
        Err(AppError::Identity(IdentityError::OwnerNotAuthorized))
    );
    assert_eq!(server.acl_rejections(), 2);

    // 5. Wrong target_uid fails closed
    let wrong_target = TelemetryRequest::public(500, requester_uid, dev_uid ^ 1);
    assert_eq!(
        server.handle_request(
            &wrong_target,
            dev_uid,
            &mut dev_state,
            1_060,
            &crypto,
            vitals,
            Some(diag),
        ),
        Err(AppError::InvalidRequest)
    );

    // 6. Revoked owner fails closed (acl_epoch bumps on revoke)
    dev_state.owner_acl.revoke_owner(owner_id).unwrap();
    let mut rev_cmd = OwnerControlCmd {
        target_device: dev_id,
        owner_id,
        acl_epoch: dev_state.owner_acl.acl_epoch,
        cmd_seq: 2,
        scope_id: 0,
        issued_at_s: 1_060,
        ttl_s: 120,
        action: ControlAction::StatusPing,
        sig: [0u8; 64],
    };
    let (_, rsig) = Ed25519Verifier::sign(&owner_sk, &rev_cmd.canonical_body());
    rev_cmd.sig = rsig;
    let rev_req = TelemetryRequest::owner_detailed(501, requester_uid, dev_uid, rev_cmd);
    assert_eq!(
        server.handle_request(
            &rev_req,
            dev_uid,
            &mut dev_state,
            1_065,
            &crypto,
            vitals,
            Some(diag),
        ),
        Err(AppError::Identity(IdentityError::OwnerRevoked))
    );
    assert_eq!(server.acl_rejections(), 3);
}

// =========================================================================
// 6. Core RecordIndex Integration Helpers
// =========================================================================

#[test]
fn record_index_builders_encode_decode_roundtrip() {
    let crypto = RustCryptoProvider;
    let mut buf = [0u8; RECORD_INDEX_MAX_LEN];

    let idx_node = node_info_record_index(101, 1, 500, 2, 90, &crypto);
    assert_eq!(idx_node.kind, KIND_NODE_INFO);
    assert!(idx_node.is_latest_wins());
    assert!(idx_node.has_key());
    assert!(idx_node.is_inline_body()); // 90 B <= INLINE_BODY_MAX_LEN (160 B)
    let idx_large = node_info_record_index(101, 1, 500, 2, 180, &crypto);
    assert!(!idx_large.is_inline_body()); // 180 B > INLINE_BODY_MAX_LEN (160 B)
    let n = idx_node.encode(&mut buf).unwrap();
    assert_eq!(RecordIndex::decode(&buf[..n]).unwrap().0, idx_node);

    let idx_pos = position_record_index(101, 1, 510, 3, POSITION_FIX_WIRE_LEN as u16, &crypto);
    assert_eq!(idx_pos.kind, KIND_POSITION);
    assert!(idx_pos.is_latest_wins());
    assert!(idx_pos.is_inline_body());
    let n = idx_pos.encode(&mut buf).unwrap();
    assert_eq!(RecordIndex::decode(&buf[..n]).unwrap().0, idx_pos);

    let idx_chat = chat_msg_record_index(101, 0xCAFE, 520, 7, true, 64, &crypto);
    assert_eq!(idx_chat.kind, KIND_CHAT_MSG);
    assert!(idx_chat.is_encrypted());
    assert!(!idx_chat.is_latest_wins());

    let idx_bul = bulletin_post_record_index(101, 0xCAFE, 530, 42, 3, true, true, 0, &crypto);
    assert_eq!(idx_bul.kind, KIND_BULLETIN_POST);
    assert!(idx_bul.is_tombstone());
    assert!(idx_bul.is_latest_wins());

    let idx_tel = telemetry_record_index(
        KIND_TELEMETRY_REQ,
        101,
        1,
        540,
        99,
        0xDEAD_1234,
        false,
        TELEMETRY_REQ_PUBLIC_LEN as u16,
        &crypto,
    );
    assert_eq!(idx_tel.kind, KIND_TELEMETRY_REQ);
    assert!(idx_tel.has_recipient());
    assert_eq!(idx_tel.recipient_tag, 0xDEAD_1234);
    let n = idx_tel.encode(&mut buf).unwrap();
    assert_eq!(RecordIndex::decode(&buf[..n]).unwrap().0, idx_tel);
}

#[test]
fn message_board_missing_seq_gaps_detects_and_heals_holes() {
    use meshanthrope_apps::board::{ChatMessage, ChatSeqGap, MessageBoardApp};

    let mut board = MessageBoardApp::<32, 8>::new();
    let scope_a = 0x1111;
    let scope_b = 0x2222;

    // Author 10 sends seq 1 and 4 (gap 2..=3); Author 20 sends seq 5 and 7 (gap 6..=6).
    // Scope B has seq 1 and 9 from Author 10 (must not leak into Scope A query).
    board
        .append_chat(ChatMessage::new(scope_a, 10, 4, 400, b"four").unwrap())
        .unwrap();
    board
        .append_chat(ChatMessage::new(scope_a, 10, 1, 100, b"one").unwrap())
        .unwrap();
    board
        .append_chat(ChatMessage::new(scope_a, 20, 5, 500, b"five").unwrap())
        .unwrap();
    board
        .append_chat(ChatMessage::new(scope_a, 20, 7, 700, b"seven").unwrap())
        .unwrap();
    board
        .append_chat(ChatMessage::new(scope_b, 10, 1, 100, b"b1").unwrap())
        .unwrap();
    board
        .append_chat(ChatMessage::new(scope_b, 10, 9, 900, b"b9").unwrap())
        .unwrap();

    let mut gaps = [ChatSeqGap::default(); 8];
    let n = board.missing_seq_gaps(scope_a, &mut gaps);
    assert_eq!(n, 2);
    assert_eq!(
        gaps[0],
        ChatSeqGap {
            author_uid: 10,
            missing_from_seq: 2,
            missing_to_seq: 3,
        }
    );
    assert_eq!(
        gaps[1],
        ChatSeqGap {
            author_uid: 20,
            missing_from_seq: 6,
            missing_to_seq: 6,
        }
    );

    // Heal author 20's seq 6 and author 10's seq 2 -> only (10, 3..=3) remains.
    board
        .append_chat(ChatMessage::new(scope_a, 20, 6, 600, b"six").unwrap())
        .unwrap();
    board
        .append_chat(ChatMessage::new(scope_a, 10, 2, 200, b"two").unwrap())
        .unwrap();
    let n2 = board.missing_seq_gaps(scope_a, &mut gaps);
    assert_eq!(n2, 1);
    assert_eq!(
        gaps[0],
        ChatSeqGap {
            author_uid: 10,
            missing_from_seq: 3,
            missing_to_seq: 3,
        }
    );
}

#[test]
fn roster_stub_position_delta_and_state_bucket_digest16_partial_sync() {
    use meshanthrope_apps::location::{
        PositionDelta, POSITION_DELTA_WIRE_LEN, POS_FLAG_3D_FIX, POS_FLAG_MOBILE,
    };
    use meshanthrope_apps::roster::{RosterStub, ROSTER_STUB_WIRE_LEN};
    use meshanthrope_apps::state_digest::{
        bucket_for_origin, StateBucketDigest16, STATE_DIGEST_WIRE_LEN,
    };

    // 1. RosterStub: 10 B vs 75-115 B full NodeInfoCard
    let card = NodeInfoCard::new(
        3,
        *b"ALIC",
        b"Alice Mobile",
        BoardTarget::XiaoNrf52840Sx1262,
        NodeRoleKind::BatteryLeaf,
        [0x11; 32],
        [0x22; 32],
        None,
    )
    .unwrap();
    let stub = RosterStub::from_card(&card);
    let mut sbuf = [0u8; ROSTER_STUB_WIRE_LEN];
    assert_eq!(stub.encode(&mut sbuf).unwrap(), 10);
    assert_eq!(RosterStub::decode(&sbuf).unwrap(), stub);

    // 2. PositionDelta: 8 B relative to Austin anchor reference
    let ref_lat = 302_671_530i32;
    let ref_lon = -977_430_608i32;
    let ref_alt = 150i16;
    let fix = PositionFix {
        lat_1e7: ref_lat + 120 * 90,
        lon_1e7: ref_lon - 450 * 90,
        alt_m: 162,
        speed_cm_s: 1_200,
        heading_deg_x100: 18_000,
        fix_ts_s: 1_700_000_500,
        flags: POS_FLAG_3D_FIX | POS_FLAG_MOBILE,
    };
    let delta = PositionDelta::from_fix_relative(&fix, ref_lat, ref_lon, ref_alt).unwrap();
    assert_eq!(delta.dx_m, -450);
    assert_eq!(delta.dy_m, 120);
    assert_eq!(delta.dz_m, 12);
    let mut dbuf = [0u8; POSITION_DELTA_WIRE_LEN];
    assert_eq!(delta.encode(&mut dbuf).unwrap(), 8);
    let dec = PositionDelta::decode(&dbuf).unwrap();
    assert_eq!(dec, delta);
    let recon = dec.to_fix_relative(ref_lat, ref_lon, ref_alt, fix.fix_ts_s);
    assert_eq!(recon.lat_1e7, fix.lat_1e7);
    assert_eq!(recon.lon_1e7, fix.lon_1e7);
    assert_eq!(recon.alt_m, fix.alt_m);

    // Out-of-range (> 32.7 km) cleanly returns None -> caller uses 20 B PositionFix
    let far_fix = PositionFix {
        lat_1e7: ref_lat + 50_000 * 90,
        ..fix
    };
    assert!(PositionDelta::from_fix_relative(&far_fix, ref_lat, ref_lon, ref_alt).is_none());

    // 3. StateBucketDigest16: 128 B order-independent partial-sync digest
    let mut roster_a = NodeRosterApp::<32>::new();
    let mut roster_b = NodeRosterApp::<32>::new();
    let mut loc_a = LocationApp::<32>::new();
    let mut loc_b = LocationApp::<32>::new();

    roster_a
        .view_mut()
        .upsert(0x1001, card, 1_000, HeardProvenance::Direct, Some(20))
        .unwrap();
    roster_a
        .view_mut()
        .upsert(0x1002, card, 1_000, HeardProvenance::Direct, Some(20))
        .unwrap();
    // Insert in reverse order on B
    roster_b
        .view_mut()
        .upsert(0x1002, card, 2_000, HeardProvenance::Direct, Some(16))
        .unwrap();
    roster_b
        .view_mut()
        .upsert(0x1001, card, 2_000, HeardProvenance::Direct, Some(16))
        .unwrap();

    let mut f_buf = [0u8; 20];
    fix.encode(&mut f_buf).unwrap();
    loc_a.ingest_payload(0x1001, 1, &f_buf, 1_000).unwrap();
    loc_b.ingest_payload(0x1001, 1, &f_buf, 2_000).unwrap();

    let da = StateBucketDigest16::from_tables(roster_a.view(), loc_a.table());
    let db = StateBucketDigest16::from_tables(roster_b.view(), loc_b.table());
    assert_eq!(da, db);
    assert_eq!(da.diff_bucket_mask(&db), 0);

    let mut w = [0u8; STATE_DIGEST_WIRE_LEN];
    assert_eq!(da.encode(&mut w).unwrap(), 128);
    assert_eq!(StateBucketDigest16::decode(&w).unwrap(), da);

    // Move node 0x1001 on A -> ONLY bucket `bucket_for_origin(0x1001)` flips!
    let fix_moved = PositionFix {
        lat_1e7: fix.lat_1e7 + 900,
        fix_ts_s: fix.fix_ts_s + 30,
        ..fix
    };
    fix_moved.encode(&mut f_buf).unwrap();
    loc_a.ingest_payload(0x1001, 2, &f_buf, 3_000).unwrap();
    let da2 = StateBucketDigest16::from_tables(roster_a.view(), loc_a.table());
    assert_eq!(
        da2.diff_bucket_mask(&db),
        1u16 << bucket_for_origin(0x1001)
    );
}
