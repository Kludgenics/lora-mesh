//! Gate 2 Adversarial & Boundary Regression Tests for `meshanthrope-core`.
//!
//! Three-Part Feature Rule Cross-References:
//! - Part 1 (Human Spec): `docs/01-architecture-and-reconciliation.md`, `docs/03-bridge-scoping-and-evolution.md`,
//!   `docs/04-identity-ownership-and-crypto.md`, `docs/05-joining-warm-cold-persistence-and-ttls.md`,
//!   `docs/06-power-sleep-locks-amnesia-ulp-and-boards.md`, `docs/13-compatibility-and-border-gateways.md`
//! - Part 2 (Formal Spec): `formal/alloy/lora_topology_and_bridge.als`, `formal/quint/lora_reconcile.qnt` (`inv_all`),
//!   `crates/meshanthrope-core/src/kani_proofs.rs`
//! - Part 3 (Core Impl): `crates/meshanthrope-core/src/{codec,crypto,reconcile,identity,persistence,power,conformance}.rs`

use meshanthrope_core::boards::BoardTarget;
use meshanthrope_core::codec::{
    decode_frame, encode_frame, encode_varint_u32, ChunkHeader, CodecError, DataBundleChunker,
    DataBundleHeader, DataBundleReassembler, FrameHeader, HeaderProfile, MsgType, SyncCursorReq,
    TransportAdapter, CHUNK_HDR_LEN, DATA_BUNDLE_HDR_LEN, FLAG_CHUNKED, MAX_INNER_MTU,
    MAX_LORA_PAYLOAD_BYTES,
};
use meshanthrope_core::conformance::{ConformanceAction, MeshConformanceCluster};
use meshanthrope_core::crypto::{
    authorize_crypto_envelope, open_frame_header, seal_frame_header, validate_suite_negotiation,
    CipherSuite, CryptoError, IngressDomain, KemHandshakeChunker, KemMessageKind, RebootNonceGuard,
    ScopeTag, KEM_INIT_BYTES, KEM_RESP_BYTES, SCOPED_AAD_LEN,
};
use meshanthrope_core::discovery::RendezvousPhase;
use meshanthrope_core::identity::{
    authorize_owner_command, authorize_owner_command_with_approvals, verify_sender_binding,
    ControlAction, DeterministicTestVerifier, DeviceCert, DeviceId, DeviceIdentityState,
    DeviceOwnerAcl, IdentityError, OwnerApproval, OwnerControlCmd, OwnerDeviceBinding, OwnerId,
    OwnerRole,
};
use meshanthrope_core::persistence::{
    restore_after_wake, ColdState, TtlLeaseMeta, WakeKind, WarmState, WorkingCellLease,
    MAX_WORKING_CELL_TTL_S,
};
use meshanthrope_core::power::{PowerState, SleepLockError, SleepLockKind, SleepLockTable};
use meshanthrope_core::reconcile::{
    decode_neg_mode1, decode_neg_mode2, split_prefix_mid, MicroAnchorProxyPolicy, MmrError, MmrLog,
    NegRangeFp, NegStepAction, NegentropyStore, NodeRoleKind, ProxyPolicyError, SyncItem,
};

fn sample_cold(dev: DeviceId) -> ColdState {
    ColdState {
        device_id: dev,
        device_cert: DeviceCert {
            device_id: dev,
            issuer_id: [0x99; 32],
            hw_class: BoardTarget::XiaoNrf52840Sx1262,
            valid_from_s: 0,
            valid_until_s: 100_000,
            serial_hash: [1; 8],
            cert_sig: [0; 64],
        },
        owner_acl: DeviceOwnerAcl::new(1),
        board_profile: BoardTarget::XiaoNrf52840Sx1262,
        trust_roots: [[0x99; 32], [0; 32], [0; 32], [0; 32]],
        min_allowed_suite: CipherSuite::X25519ChaCha20Poly1305,
        monotonic_reboot_epoch: 1,
        config_epoch_floor: 1,
    }
}

#[test]
fn aead_seal_open_roundtrip_all_profiles_and_kem_chunker() {
    // Spec: docs/04 §1.2; Kani: proof_crypto_scope_and_suite_boundaries
    let key = [0x42u8; 32];
    let mut guard = RebootNonceGuard::new(3);
    let hdr = FrameHeader {
        msg_type: MsgType::DataBundle as u8,
        proto_ver: 1,
        src_node: 0x1122_3344,
        dst_node: 0x5566_7788,
        epoch: 9,
        flags_suite: CipherSuite::X25519ChaCha20Poly1305 as u8,
        scope_id: Some(0xABCD_EF01),
    };

    let mut seen_4b_nonces = [[0u8; 4]; 4];
    for (i, prof) in [
        HeaderProfile::Baseline,
        HeaderProfile::FullAead,
        HeaderProfile::ScopedAead,
    ]
    .into_iter()
    .enumerate()
    {
        let prof_hdr = FrameHeader {
            scope_id: if matches!(prof, HeaderProfile::ScopedAead) {
                Some(0xABCD_EF01)
            } else {
                None
            },
            ..hdr
        };
        let nonce = guard.next_wire_nonce().unwrap();
        let mut buf = [0u8; MAX_INNER_MTU];
        let len = seal_frame_header(
            prof,
            &prof_hdr,
            nonce,
            &key,
            b"meshanthrope-payload",
            &mut buf,
            &meshanthrope_crypto::RustCryptoProvider,
        )
        .expect("seal must succeed");
        let mut pt = [0u8; MAX_INNER_MTU];
        let (dec_hdr, dec_nonce, dec_len) = open_frame_header(
            prof,
            &key,
            &buf[..len],
            &mut pt,
            &meshanthrope_crypto::RustCryptoProvider,
        )
        .expect("open must authenticate");
        assert_eq!(dec_hdr, prof_hdr);
        if matches!(prof, HeaderProfile::ScopedAead) {
            assert_eq!(dec_nonce, nonce);
        } else {
            seen_4b_nonces[i].copy_from_slice(&dec_nonce[0..4]);
            assert_eq!(&dec_nonce[4..8], &[0u8; 4]);
        }
        assert_eq!(&pt[..dec_len], b"meshanthrope-payload");
    }
    assert_ne!(seen_4b_nonces[0], seen_4b_nonces[1]);

    // Tampering any of the 25 AAD bytes in ScopedAead must fail authentication
    let nonce = guard.next_wire_nonce().unwrap();
    let mut scoped_buf = [0u8; MAX_INNER_MTU];
    let scoped_len = seal_frame_header(
        HeaderProfile::ScopedAead,
        &hdr,
        nonce,
        &key,
        b"aad",
        &mut scoped_buf,
        &meshanthrope_crypto::RustCryptoProvider,
    )
    .unwrap();
    for byte_idx in 0..SCOPED_AAD_LEN {
        let mut tampered = scoped_buf;
        let mut pt = [0u8; MAX_INNER_MTU];
        tampered[byte_idx] ^= 0x01;
        assert_eq!(
            open_frame_header(
                HeaderProfile::ScopedAead,
                &key,
                &tampered[..scoped_len],
                &mut pt,
                &meshanthrope_crypto::RustCryptoProvider,
            ),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    // KemHandshakeChunker frames (KEM_INIT 1280 B and KEM_RESP 1184 B) must open cleanly
    for (kind, len) in [
        (KemMessageKind::KemInit, KEM_INIT_BYTES),
        (KemMessageKind::KemResp, KEM_RESP_BYTES),
    ] {
        let data = vec![0xA5u8; len];
        for prof in [HeaderProfile::FullAead, HeaderProfile::ScopedAead] {
            let mut chunker = KemHandshakeChunker::new(kind, prof, 7, &data).unwrap();
            let mut out = [0u8; MAX_INNER_MTU];
            let mut pt = [0u8; MAX_INNER_MTU];
            let mut count = 0u8;
            while let Some(n) = chunker
                .next_frame(
                    1,
                    2,
                    1,
                    guard.next_wire_nonce().unwrap(),
                    &key,
                    &mut out,
                    &meshanthrope_crypto::RustCryptoProvider,
                )
                .unwrap()
            {
                assert!(n <= MAX_LORA_PAYLOAD_BYTES);
                let (h, _, plen) = open_frame_header(
                    prof,
                    &key,
                    &out[..n],
                    &mut pt,
                    &meshanthrope_crypto::RustCryptoProvider,
                )
                .unwrap();
                assert_eq!(h.msg_type, MsgType::KemHandshake as u8);
                assert_eq!(pt[..plen][0], kind as u8);
                count += 1;
            }
            assert_eq!(count, chunker.total_chunks());
        }
    }
}

#[test]
fn mmr_wraparound_and_oldest_minus_one_consistency() {
    // Spec: docs/01 §1.2; Kani: proof_mmr_wraparound_and_cursor_order_no_panic
    let mut mmr_wrap = MmrLog::<4>::new(1);
    mmr_wrap.head_seq = u32::MAX - 2;
    assert_eq!(
        mmr_wrap.append(
            SyncItem {
                ts_delta_ms: 10,
                id: [1; 16]
            },
            &meshanthrope_crypto::RustCryptoProvider,
        ),
        u32::MAX - 1
    );
    assert_eq!(
        mmr_wrap.append(
            SyncItem {
                ts_delta_ms: 20,
                id: [2; 16]
            },
            &meshanthrope_crypto::RustCryptoProvider,
        ),
        u32::MAX
    );
    assert_eq!(
        mmr_wrap.append(
            SyncItem {
                ts_delta_ms: 30,
                id: [3; 16]
            },
            &meshanthrope_crypto::RustCryptoProvider,
        ),
        0
    );
    assert_eq!(
        mmr_wrap.append(
            SyncItem {
                ts_delta_ms: 40,
                id: [4; 16]
            },
            &meshanthrope_crypto::RustCryptoProvider,
        ),
        1
    );
    assert_eq!(
        mmr_wrap.append(
            SyncItem {
                ts_delta_ms: 50,
                id: [5; 16]
            },
            &meshanthrope_crypto::RustCryptoProvider,
        ),
        2
    );
    assert_eq!(mmr_wrap.oldest_retained_seq(), Some(u32::MAX));

    let mut out = [SyncItem::EMPTY; 4];
    assert_eq!(
        mmr_wrap.deltas_since(u32::MAX - 2, &mut out),
        Err(MmrError::HistoryEvicted)
    );
    // oldest_seq.wrapping_sub(1) retrieves all 4 retained items in ascending order
    let cnt = mmr_wrap.deltas_since(u32::MAX - 1, &mut out).unwrap();
    assert_eq!(cnt, 4);
    assert_eq!(
        out[..cnt].iter().map(|x| x.ts_delta_ms).collect::<Vec<_>>(),
        vec![20, 30, 40, 50]
    );
    assert_eq!(mmr_wrap.deltas_since(2, &mut out), Ok(0));
    assert_eq!(
        mmr_wrap.deltas_since(3, &mut out),
        Err(MmrError::HistoryEvicted)
    );

    // Non-wrapped window MUST match wrapped semantics for oldest_seq.wrapping_sub(1)
    let mut mmr_nowrap = MmrLog::<4>::new(1);
    for i in 1..=5u32 {
        mmr_nowrap.append(
            SyncItem {
                ts_delta_ms: i * 10,
                id: [i as u8; 16],
            },
            &meshanthrope_crypto::RustCryptoProvider,
        );
    }
    assert_eq!(mmr_nowrap.oldest_retained_seq(), Some(2));
    assert_eq!(
        mmr_nowrap.deltas_since(0, &mut out),
        Err(MmrError::HistoryEvicted)
    );
    let cnt_nw = mmr_nowrap.deltas_since(1, &mut out).unwrap();
    assert_eq!(cnt_nw, 4);
    assert_eq!(
        out[..cnt_nw]
            .iter()
            .map(|x| x.ts_delta_ms)
            .collect::<Vec<_>>(),
        vec![20, 30, 40, 50]
    );

    let mut mmr0 = MmrLog::<0>::new(1);
    let _ = mmr0.append(SyncItem::EMPTY, &meshanthrope_crypto::RustCryptoProvider);
    assert_eq!(mmr0.deltas_since(0, &mut out), Err(MmrError::ZeroCapacity));
}

#[test]
fn negentropy_timestamp_tie_bounded_prefix_split_converges() {
    // Spec: docs/01 §1.2; Kani: proof_negentropy_range_split_terminates_and_fits_mtu
    let mut store_a = NegentropyStore::<64>::new();
    let mut store_b = NegentropyStore::<64>::new();
    // 15 items sharing exact ts_delta_ms = 500 AND all having id[0] < 0x80
    for i in 1..=15u8 {
        let mut id = [0u8; 16];
        id[0] = i;
        id[15] = i;
        let item = SyncItem {
            ts_delta_ms: 500,
            id,
        };
        store_a.insert(item);
        if i <= 10 {
            store_b.insert(item);
        }
    }

    // Recursively reconcile bounded [(lo_ts, lo_p), (hi_ts, hi_p)) using reconcile_step_bounded
    let mut queue = vec![(500u32, 501u32, [0u8; 4], [0xFFu8; 4])];
    let mut discovered_missing = Vec::new();
    let mut steps = 0usize;
    while let Some((lo_ts, hi_ts, lo_p, hi_p)) = queue.pop() {
        steps += 1;
        assert!(steps < 64, "prefix tie-splitting must terminate promptly");
        let peer_fp = store_b.fingerprint_range_bound(
            lo_ts,
            lo_p,
            hi_ts,
            hi_p,
            &meshanthrope_crypto::RustCryptoProvider,
        );
        let mut frame = [0u8; MAX_INNER_MTU];
        match store_a
            .reconcile_step_bounded(
                HeaderProfile::Baseline.max_payload(),
                lo_ts,
                hi_ts,
                lo_p,
                hi_p,
                &peer_fp,
                &mut frame,
                &meshanthrope_crypto::RustCryptoProvider,
            )
            .unwrap()
        {
            NegStepAction::Converged => {}
            NegStepAction::EmitMode1Ranges { count } => {
                assert_eq!(count, 2);
                let mut vbuf = [0u8; 4];
                let v0 = encode_varint_u32(lo_ts, &mut vbuf).unwrap();
                let v1 = encode_varint_u32(hi_ts - lo_ts, &mut vbuf).unwrap();
                let wire_len = 1 + (v0 + 21) + (v1 + 21);
                let mut ranges = [NegRangeFp::ZERO; 8];
                let dec_n = decode_neg_mode1(&frame[..wire_len], &mut ranges).unwrap();
                assert_eq!(dec_n, 2);
                assert_eq!(ranges[0].upper_ts_delta_ms, 500);
                assert!(ranges[0].id_prefix > lo_p);
                let _ = split_prefix_mid(lo_p, ranges[0].id_prefix);
                queue.push((500, 500, lo_p, ranges[0].id_prefix));
                queue.push((500, hi_ts, ranges[0].id_prefix, hi_p));
            }
            NegStepAction::EmitMode2Ids { count } => {
                let mut ids = [[0u8; 16]; 12];
                let (_, dec_cnt) = decode_neg_mode2(&frame[..9 + count * 16], &mut ids).unwrap();
                for id in &ids[..dec_cnt] {
                    if !store_b.contains_id(id) {
                        discovered_missing.push(*id);
                    }
                }
            }
        }
    }
    assert_eq!(discovered_missing.len(), 5);
    for id in discovered_missing {
        store_b.insert(SyncItem {
            ts_delta_ms: 500,
            id,
        });
    }
    assert_eq!(
        store_a.fingerprint_range(0, u32::MAX, &meshanthrope_crypto::RustCryptoProvider),
        store_b.fingerprint_range(0, u32::MAX, &meshanthrope_crypto::RustCryptoProvider)
    );
}

#[test]
fn databundle_chunker_reassembler_and_transport_adapter_boundaries() {
    // Spec: docs/01 §1.1, docs/13 §1.2; Kani: proof_databundle_chunk_reassembly_237b_bounds
    let mut f = [0u8; MAX_INNER_MTU];

    // 0-byte bundle
    let mut c0 = DataBundleChunker::new(
        HeaderProfile::Baseline,
        TransportAdapter::NativeLora,
        1,
        1,
        1,
        b"",
    )
    .unwrap();
    let n0 = c0.next_frame(1, 2, 1, 1, None, &mut f).unwrap().unwrap();
    let (_, b0) = decode_frame(HeaderProfile::Baseline, &f[..n0]).unwrap();
    let mut r0 = DataBundleReassembler::<128, 8>::new();
    assert_eq!(r0.ingest_body(b0), Ok(Some(0)));
    assert!(r0.reassembled_bytes().is_empty());

    // Exact 237 B frame (19 B Baseline + 13 B DataBundle/Chunk hdr + 205 B payload = 237 B)
    let p205 = [0x5Au8; 205];
    let mut c237 = DataBundleChunker::new(
        HeaderProfile::Baseline,
        TransportAdapter::NativeLora,
        1,
        1,
        2,
        &p205,
    )
    .unwrap();
    assert_eq!(c237.total_chunks(), 1);
    assert_eq!(
        c237.next_frame(1, 2, 1, 1, None, &mut f).unwrap().unwrap(),
        MAX_LORA_PAYLOAD_BYTES
    );

    // Oversized frame/payload rejections
    assert!(decode_frame(HeaderProfile::Baseline, &[0u8; 238]).is_err());
    assert!(encode_frame(
        HeaderProfile::Baseline,
        &FrameHeader {
            msg_type: 3,
            proto_ver: 1,
            src_node: 1,
            dst_node: 2,
            epoch: 1,
            flags_suite: 1,
            scope_id: None
        },
        &[0u8; 219],
        &mut f
    )
    .is_err());
    assert!(DataBundleChunker::new(
        HeaderProfile::ScopedAead,
        TransportAdapter::NativeLora,
        1,
        1,
        3,
        &[0u8; 60_000]
    )
    .is_err());

    // Oversized last chunk rejected (`last_chunk > chunk_stride`)
    let make_chunk = |bundle_id: u16, idx: u8, total: u8, payload: &[u8]| {
        let mut body = vec![0u8; DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN + payload.len()];
        DataBundleHeader {
            cell_id: 1,
            base_seq: 1,
            count: 1,
            flags: FLAG_CHUNKED,
        }
        .encode((&mut body[..DATA_BUNDLE_HDR_LEN]).try_into().unwrap());
        ChunkHeader {
            bundle_id,
            chunk_idx: idx,
            total_chunks: total,
        }
        .encode(
            (&mut body[DATA_BUNDLE_HDR_LEN..DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN])
                .try_into()
                .unwrap(),
        );
        body[DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN..].copy_from_slice(payload);
        body
    };

    let mut r_bad_last = DataBundleReassembler::<128, 4>::new();
    assert_eq!(
        r_bad_last.ingest_body(&make_chunk(99, 0, 2, &[1u8; 10])),
        Ok(None)
    );
    assert_eq!(
        r_bad_last.ingest_body(&make_chunk(99, 1, 2, &[2u8; 50])),
        Err(meshanthrope_core::codec::CodecError::ChunkBundleMismatch)
    );

    // Out-of-order stash checks: oversized last chunk rejected, and BufferTooSmall preserves state
    let mut r_small = DataBundleReassembler::<100, 4>::new();
    assert_eq!(
        r_small.ingest_body(&make_chunk(55, 1, 2, &[9u8; 80])),
        Ok(None)
    );
    assert_eq!(
        r_small.ingest_body(&make_chunk(55, 0, 2, &[8u8; 60])),
        Err(CodecError::ChunkBundleMismatch)
    );

    assert_eq!(
        r_small.ingest_body(&make_chunk(56, 1, 2, &[9u8; 50])),
        Ok(None)
    );
    assert_eq!(
        r_small.ingest_body(&make_chunk(56, 0, 2, &[8u8; 60])),
        Err(CodecError::BufferTooSmall)
    );
    // Valid chunk 0 (len = 50) still fits cleanly with stashed 50 B last chunk -> 100 B!
    assert_eq!(
        r_small.ingest_body(&make_chunk(56, 0, 2, &[8u8; 50])),
        Ok(Some(100))
    );

    // TransportAdapter MTU ceilings (237, 237, 227, 164) and P2 bulk policy
    let adapters = [
        (TransportAdapter::NativeLora, 237usize, true),
        (TransportAdapter::MeshtasticOpaquePsk, 237, false),
        (TransportAdapter::MeshtasticPrivateApp, 227, false),
        (TransportAdapter::MeshCoreRawCustom, 164, false),
    ];
    for (ad, mtu, p2) in adapters {
        assert_eq!(ad.max_inner_mtu(), mtu);
        assert_eq!(ad.allows_p2_bulk(), p2);
        for prof in [
            HeaderProfile::Baseline,
            HeaderProfile::FullAead,
            HeaderProfile::ScopedAead,
        ] {
            let mut ch = DataBundleChunker::new(prof, ad, 1, 1, 9, &[0x33u8; 320]).unwrap();
            while let Some(n) = ch.next_frame(1, 2, 1, 1, Some(1), &mut f).unwrap() {
                assert!(n <= mtu);
            }
        }
    }
}

#[test]
fn identity_anti_spoofing_multi_owner_downgrade_and_mqtt_isolation() {
    // Spec: docs/03 §1.1, docs/04 §1.1–§1.2; Alloy: DeviceIdDistinctFromOwnerId, LocalScopeNeverCrossesMqtt
    let dev = DeviceId([0x11; 32]);
    let owner_a = OwnerId([0xA1; 32]);
    let owner_b = OwnerId([0xB2; 32]);
    let owner_c = OwnerId([0xC3; 32]);
    let verifier = DeterministicTestVerifier;

    // Device impersonating owner fails everywhere
    let mut bad_bind = OwnerDeviceBinding {
        owner_id: OwnerId(dev.0),
        device_id: dev,
        role: OwnerRole::Admin,
        valid_until_s: 1000,
        binding_sig: [0; 64],
    };
    bad_bind.binding_sig = DeterministicTestVerifier::sign(&dev.0, &bad_bind.canonical_body());
    assert_eq!(
        bad_bind.verify(100, &verifier),
        Err(IdentityError::DeviceCannotSelfAuthorize)
    );

    let mut acl = DeviceOwnerAcl::<8>::new(1);
    assert_eq!(
        acl.add_owner(&dev, OwnerId(dev.0), OwnerRole::Admin),
        Err(IdentityError::DeviceCannotSelfAuthorize)
    );
    acl.add_owner(&dev, owner_a, OwnerRole::Admin).unwrap();
    acl.add_owner(&dev, owner_b, OwnerRole::Operator).unwrap();
    acl.add_owner(&dev, owner_c, OwnerRole::Viewer).unwrap();
    acl.set_threshold(2).unwrap();

    let mut st = DeviceIdentityState {
        device_id: dev,
        cert_valid: true,
        owner_acl: acl,
    };

    let make_cmd = |owner: OwnerId, epoch: u64, seq: u64, act: ControlAction| {
        let mut cmd = OwnerControlCmd {
            target_device: dev,
            owner_id: owner,
            acl_epoch: epoch,
            cmd_seq: seq,
            scope_id: 1,
            issued_at_s: 100,
            ttl_s: 60,
            action: act,
            sig: [0; 64],
        };
        cmd.sig = DeterministicTestVerifier::sign(&owner.0, &cmd.canonical_body());
        cmd
    };

    // Device spoof, stale acl_epoch, 1-of-2, duplicate/viewer/spoofed co-approvals all fail
    assert_eq!(
        authorize_owner_command(
            &make_cmd(
                OwnerId(dev.0),
                st.owner_acl.acl_epoch,
                1,
                ControlAction::StatusPing
            ),
            &mut st,
            110,
            &verifier
        ),
        Err(IdentityError::DeviceCannotSelfAuthorize)
    );
    assert_eq!(
        authorize_owner_command(
            &make_cmd(
                owner_a,
                st.owner_acl.acl_epoch - 1,
                1,
                ControlAction::StatusPing
            ),
            &mut st,
            110,
            &verifier
        ),
        Err(IdentityError::AclEpochMismatch)
    );

    let cmd = make_cmd(
        owner_a,
        st.owner_acl.acl_epoch,
        1,
        ControlAction::StageChannelPlan,
    );
    assert_eq!(
        authorize_owner_command(&cmd, &mut st, 110, &verifier),
        Err(IdentityError::InsufficientThresholdApprovals)
    );
    let dup_a = OwnerApproval {
        owner_id: owner_a,
        sig: cmd.sig,
    };
    let viewer_c = OwnerApproval {
        owner_id: owner_c,
        sig: DeterministicTestVerifier::sign(&owner_c.0, &cmd.canonical_body()),
    };
    assert_eq!(
        authorize_owner_command_with_approvals(&cmd, &[dup_a, viewer_c], &mut st, 110, &verifier),
        Err(IdentityError::InsufficientThresholdApprovals)
    );

    let appr_b = OwnerApproval {
        owner_id: owner_b,
        sig: DeterministicTestVerifier::sign(&owner_b.0, &cmd.canonical_body()),
    };
    assert!(
        authorize_owner_command_with_approvals(&cmd, &[appr_b], &mut st, 110, &verifier).is_ok()
    );
    assert_eq!(
        authorize_owner_command_with_approvals(&cmd, &[appr_b], &mut st, 110, &verifier),
        Err(IdentityError::StaleOrReplayedCmdSeq)
    );

    // Expired TTL and revoked owner rejected
    let cmd2 = make_cmd(
        owner_a,
        st.owner_acl.acl_epoch,
        2,
        ControlAction::StageChannelPlan,
    );
    let appr_b2 = OwnerApproval {
        owner_id: owner_b,
        sig: DeterministicTestVerifier::sign(&owner_b.0, &cmd2.canonical_body()),
    };
    assert_eq!(
        authorize_owner_command_with_approvals(&cmd2, &[appr_b2], &mut st, 161, &verifier),
        Err(IdentityError::ExpiredCommandTtl)
    );
    st.owner_acl.revoke_owner(owner_a).unwrap();
    let cmd3 = make_cmd(
        owner_a,
        st.owner_acl.acl_epoch,
        3,
        ControlAction::StatusPing,
    );
    assert_eq!(
        authorize_owner_command(&cmd3, &mut st, 110, &verifier),
        Err(IdentityError::OwnerRevoked)
    );

    // Spoofed src_node_uid vs AAD mismatch
    let uid = dev.node_uid(&meshanthrope_crypto::RustCryptoProvider);
    assert_eq!(
        verify_sender_binding(uid, &dev, true, &meshanthrope_crypto::RustCryptoProvider),
        Ok(())
    );
    assert_eq!(
        verify_sender_binding(
            uid ^ 1,
            &dev,
            true,
            &meshanthrope_crypto::RustCryptoProvider
        ),
        Err(IdentityError::SpoofedSender)
    );
    assert_eq!(
        verify_sender_binding(uid, &dev, false, &meshanthrope_crypto::RustCryptoProvider),
        Err(IdentityError::SpoofedSender)
    );

    // Downgrade to LegacyPskAesCtrHmac and LocalOnly MQTT leak rejected
    assert_eq!(
        authorize_crypto_envelope(true, 1, 1, CipherSuite::LegacyPskAesCtrHmac as u8),
        None
    );
    assert_eq!(
        validate_suite_negotiation(
            CipherSuite::X25519ChaCha20Poly1305,
            CipherSuite::LegacyPskAesCtrHmac as u8
        ),
        Err(CryptoError::SuiteDowngradeRejected)
    );
    assert!(!ScopeTag::LocalOnly.allows_mqtt_egress());
    assert!(!ScopeTag::CellCluster.allows_mqtt_egress());
    assert!(!IngressDomain::MqttOrigin.allows_mqtt_egress());

    let mut cluster = MeshConformanceCluster::new();
    cluster
        .step(
            ConformanceAction::ActOriginateEvent {
                src: 2,
                ev_id: 1,
                scope: ScopeTag::LocalOnly,
                is_p0: false,
            },
            &meshanthrope_crypto::RustCryptoProvider,
        )
        .unwrap();
    assert!(cluster
        .step(
            ConformanceAction::ActBridgeToMqtt { gw: 0, ev_id: 1 },
            &meshanthrope_crypto::RustCryptoProvider,
        )
        .is_err());
}

#[test]
fn warm_cold_ttl_amnesia_sleep_lock_and_micro_anchor_invariants() {
    // Spec: docs/05 §1.2, docs/06 §1.1–§1.3; Quint: inv_warm_ttl_bounded, inv_sleep_lock_min_needed_now, inv_micro_anchor_one_hop_and_no_beacon
    let meta = TtlLeaseMeta {
        issued_at_s: 100,
        ttl_s: 600,
    };
    assert!(meta.is_valid(true, 699, MAX_WORKING_CELL_TTL_S));
    assert!(!meta.is_valid(true, 700, MAX_WORKING_CELL_TTL_S)); // exact elapsed == ttl_s expires
    assert_eq!(meta.remaining_ttl_s(true, 700), 0);

    let mut cold = sample_cold(DeviceId([0x22; 32]));
    let mut warm = WarmState::empty();
    warm.cached_working_cell = Some(WorkingCellLease {
        cell_id: 2,
        working_freq_hz: 906_875_000,
        epoch: 1,
        meta,
    });

    let wake_exact = restore_after_wake(&mut cold, &mut warm, WakeKind::DeepSleepWake, true, 700);
    assert_eq!(wake_exact.next_phase, RendezvousPhase::UnkeyedDiscovery);
    assert!(!wake_exact.warm_working_valid);
    assert!(warm.cached_working_cell.is_none());
    assert_eq!(wake_exact.reboot_epoch, 2);

    // rtc_valid == false invalidates LocalWorkingSlot immediately
    warm.cached_working_cell = Some(WorkingCellLease {
        cell_id: 2,
        working_freq_hz: 906_875_000,
        epoch: 1,
        meta,
    });
    let wake_nortc = restore_after_wake(&mut cold, &mut warm, WakeKind::DeepSleepWake, false, 150);
    assert_eq!(wake_nortc.next_phase, RendezvousPhase::UnkeyedDiscovery);
    assert!(!wake_nortc.warm_working_valid);
    assert!(warm.cached_working_cell.is_none());

    // SleepLock auto-reap drops PowerState to minimum-needed-now
    let mut locks = SleepLockTable::<8>::new();
    locks
        .acquire(SleepLockKind::CadWorArmed, 100, 5_000, false)
        .unwrap();
    locks
        .acquire(SleepLockKind::RadioTxActive, 100, 500, false)
        .unwrap();
    assert_eq!(
        locks.evaluate_power_state(599, false, false, true),
        PowerState::Active
    );
    assert_eq!(
        locks.evaluate_power_state(600, false, false, true),
        PowerState::WarmSleep
    );
    assert_eq!(
        locks.evaluate_power_state(5_100, false, false, true),
        PowerState::DeepSleep
    );
    assert_eq!(
        locks.evaluate_power_state(5_100, false, false, false),
        PowerState::PowerDown
    );
    assert_eq!(
        locks.acquire(SleepLockKind::CadWorArmed, 5_100, 0, false),
        Err(SleepLockError::ZeroTtl)
    );

    // Micro-Anchor rejects MicroAnchor -> MicroAnchor forwarding, hop depth >= 1, broadcast flood, and beacons
    let ma = MicroAnchorProxyPolicy::new_micro_anchor(200, 1);
    assert!(!ma.emits_periodic_beacon());
    assert!(!ma.allows_flood_relay());
    assert!(!ma.holds_payload_keys);
    assert!(!NodeRoleKind::MicroAnchor.holds_payload_keys_as_relay());
    let cursor = SyncCursorReq {
        cell_id: 1,
        last_seq: 1,
        mmr_tip_trunc: 0x1111,
    };
    assert_eq!(
        ma.validate_unicast_pull(
            NodeRoleKind::MicroAnchor,
            0,
            MsgType::SyncCursorReq,
            false,
            Some(&cursor)
        ),
        Err(ProxyPolicyError::MultiHopMicroAnchorChainingForbidden)
    );
    assert_eq!(
        ma.validate_unicast_pull(
            NodeRoleKind::BatteryLeaf,
            1,
            MsgType::SyncCursorReq,
            false,
            Some(&cursor)
        ),
        Err(ProxyPolicyError::MultiHopMicroAnchorChainingForbidden)
    );
    assert_eq!(
        ma.validate_unicast_pull(
            NodeRoleKind::BatteryLeaf,
            0,
            MsgType::SyncCursorReq,
            true,
            Some(&cursor)
        ),
        Err(ProxyPolicyError::FloodRelayForbidden)
    );
    assert_eq!(
        ma.validate_unicast_pull(
            NodeRoleKind::BatteryLeaf,
            0,
            MsgType::Beacon,
            false,
            Some(&cursor)
        ),
        Err(ProxyPolicyError::WrongFrameTypeForPull)
    );
}
