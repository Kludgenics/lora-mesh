use super::*;
use crate::codec::SyncCursorReq;
use crate::discovery::{JoinAck, JoinReq, JOIN_ACK_WITH_HEAD_SEQ_LEN, JOIN_REQ_WITH_ROLE_LEN};
use crate::identity::DeterministicTestHash;
use crate::persistence::MAX_WORKING_CELL_TTL_S;
use crate::power::SleepLockKind;
use crate::regulatory::subband_or_ch_for_freq;
use crate::regulatory::TxLegalError;

#[test]
fn cursor_proof_fixture_matches_production_codec() {
    for (base, end, event, bundle) in [(0, 1, 10, 1), (1, 2, 11, 2)] {
        let fixture = kani_fixtures::databundle_72(base, end, event, bundle);
        let header = FrameHeader {
            msg_type: MsgType::DataBundle as u8,
            proto_ver: 1,
            src_node: 0xA000,
            dst_node: u32::MAX,
            epoch: 1,
            flags_suite: 1,
            scope_id: None,
        };
        let mut encoded = [0u8; MAX_INNER_MTU];
        let len = encode_frame(
            HeaderProfile::Baseline,
            &header,
            &fixture[15..],
            &mut encoded,
        )
        .unwrap();
        assert_eq!(len, fixture.len());
        assert_eq!(&encoded[..len], &fixture);
        let (idx, used) = RecordIndex::decode(&fixture[40..72]).unwrap();
        assert_eq!(used, 32);
        assert_eq!(idx.origin_uid, 0xA000);
        assert_eq!(idx.kind, 2);
        assert_eq!(idx.scope_id, 1);
    }
}

fn test_rec_idx(eid: u32, origin_uid: u32, ts_delta_ms: u32, body_len: usize) -> RecordIndex {
    let mut record_id = [0u8; 16];
    record_id[0..4].copy_from_slice(&eid.to_le_bytes());
    record_id[4..8].copy_from_slice(&origin_uid.to_le_bytes());
    RecordIndex {
        record_id,
        origin_uid,
        ts_delta_ms,
        kind: 2,
        scope_id: 1,
        key: 0,
        version: 0,
        recipient_tag: 0,
        flags: crate::records::RECORD_FLAG_INLINE_BODY,
        body_len: body_len as u16,
    }
}

fn make_agent(
    uid: u32,
    idx: u16,
    role: NodeRoleKind,
    region: SimRegime,
) -> AnchorBeaconedAgent<16, DeterministicTestHash> {
    let cfg = match region {
        SimRegime::Eu868 => AnchorAgentConfig::default_eu868(uid, idx, role),
        _ => AnchorAgentConfig::default_us915(uid, idx, role),
    };
    AnchorBeaconedAgent::new_unchecked(cfg, DeterministicTestHash)
}

fn complete_tx<const W: usize, H: CryptoHash + CryptoVerifier + AeadCipher, const R: usize>(
    agent: &mut AnchorBeaconedAgent<W, H, R>,
    now_ms: u64,
    out: &mut dyn OutputSink,
) {
    let tx_id = agent.active_tx_id().unwrap_or(TxId::from_sequence(0));
    agent.step(NodeInput::TxDone { now_ms, tx_id }, out);
}

#[test]
fn fail_closed_unknown_region_out_of_band_and_long_fast() {
    let mut out = AgentOutputBuf::<16>::new();

    // 1. Unknown region -> 0 RadioTx
    let mut cfg_unk = AnchorAgentConfig::default_us915(10, 1, NodeRoleKind::BatteryLeaf);
    cfg_unk.region = SimRegime::Unknown;
    let mut a_unk = AnchorBeaconedAgent::<8, _>::new_unchecked(cfg_unk, DeterministicTestHash);
    a_unk.step(
        NodeInput::RecordTx {
            now_ms: 100,
            event_id: 1,
            priority: Priority::P0Sos,
            dst: None,
            index: test_rec_idx(1, 10, 100, 3),
            body: b"sos",
        },
        &mut out,
    );
    assert!(!out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })));
    assert!(a_unk.telemetry_stats().legal_tx_blocked > 0);

    // 2. Out-of-band frequency -> 0 RadioTx
    out.clear();
    let mut cfg_oob = AnchorAgentConfig::default_us915(11, 2, NodeRoleKind::BatteryLeaf);
    cfg_oob.working_freq_hz = 433_920_000;
    let mut a_oob = AnchorBeaconedAgent::<8, _>::new_unchecked(cfg_oob, DeterministicTestHash);
    a_oob.step(
        NodeInput::RecordTx {
            now_ms: 100,
            event_id: 2,
            priority: Priority::P1Standard,
            dst: None,
            index: test_rec_idx(2, 11, 100, 3),
            body: b"msg",
        },
        &mut out,
    );
    assert!(!out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })));

    // 3. US915 1-ch LongFast -> 0 RadioTx
    out.clear();
    let mut cfg_lf = AnchorAgentConfig::default_us915(12, 3, NodeRoleKind::BatteryLeaf);
    cfg_lf.base_phy = PhyModulation::LONG_FAST;
    let mut a_lf = AnchorBeaconedAgent::<8, _>::new_unchecked(cfg_lf, DeterministicTestHash);
    a_lf.step(
        NodeInput::RecordTx {
            now_ms: 100,
            event_id: 3,
            priority: Priority::P1Standard,
            dst: None,
            index: test_rec_idx(3, 12, 100, 8),
            body: b"longfast",
        },
        &mut out,
    );
    assert!(!out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })));
}

#[test]
fn radio_tx_enforces_237b_mtu_and_valid_us915_fhss_freq() {
    let mut agent = make_agent(100, 1, NodeRoleKind::BatteryLeaf, SimRegime::Us915);
    let mut out = AgentOutputBuf::<16>::new();
    let big = [0x5Au8; 237];
    agent.step(
        NodeInput::RecordTx {
            now_ms: 500,
            event_id: 1,
            priority: Priority::P0Sos,
            dst: None,
            index: test_rec_idx(1, 100, 500, big.len()),
            body: &big,
        },
        &mut out,
    );
    let txs: [Option<(u32, usize)>; 16] = {
        let mut arr = [None; 16];
        for (idx, o) in out.iter().enumerate() {
            if let NodeOutput::RadioTx { freq_hz, len, .. } = o {
                arr[idx] = Some((*freq_hz, *len));
            }
        }
        arr
    };
    let mut count = 0usize;
    for item in txs.into_iter().flatten() {
        count += 1;
        let (freq_hz, len) = item;
        assert!(len > 0 && len <= MAX_INNER_MTU);
        assert!(subband_or_ch_for_freq(SimRegime::Us915, 250, 25, freq_hz).is_some());
    }
    assert_eq!(count, 1);
}

#[test]
fn ulp_silent_skip_and_sibling_overhearing_suppression() {
    let mut anchor = make_agent(0xA000, 0, NodeRoleKind::HilltopAnchor, SimRegime::Us915);
    let mut leaf = make_agent(0x1001, 1, NodeRoleKind::BatteryLeaf, SimRegime::Us915);
    let mut out_a = AgentOutputBuf::<16>::new();
    let mut out_l = AgentOutputBuf::<16>::new();

    // Anchor ingests 1 event and emits beacon 1
    anchor.step(
        NodeInput::RecordTx {
            now_ms: 100,
            event_id: 1,
            priority: Priority::P1Standard,
            dst: None,
            index: test_rec_idx(1, 0xA000, 100, 5),
            body: b"hello",
        },
        &mut out_a,
    );
    complete_tx(&mut anchor, 200, &mut out_a);
    out_a.clear();
    anchor.step(
        NodeInput::Timer {
            now_ms: 1_000,
            timer_id: TimerId::BeaconTick,
        },
        &mut out_a,
    );
    let mut bcn1 = None;
    for o in out_a.iter() {
        if let NodeOutput::RadioTx { bytes, len, .. } = o {
            bcn1 = Some((*bytes, *len));
        }
    }
    let (b1_bytes, b1_len) = bcn1.expect("anchor must emit beacon");

    // Leaf hears beacon 1 -> wakes main core, schedules LeafCursorSync
    leaf.step(
        NodeInput::RadioRx {
            now_ms: 1_040,
            freq_hz: 906_875_000,
            phy: PhyModulation::SHORT_FAST,
            rssi_dbm: -80,
            snr_db_x4: 40,
            bytes: &b1_bytes[..b1_len],
        },
        &mut out_l,
    );
    assert_eq!(leaf.telemetry_stats().ulp_main_wakes, 1);
    let mut sync_timer = None;
    for o in out_l.iter() {
        if let NodeOutput::SetTimer {
            at_ms,
            timer_id: TimerId::LeafCursorSync { peer_cell, attempt },
        } = o
        {
            sync_timer = Some((*at_ms, *peer_cell, *attempt));
        }
    }
    let (sync_at, peer_cell, attempt) = sync_timer.expect("leaf must schedule LeafCursorSync");

    // Anchor emits PostBeaconBroadcast before LeafCursorSync fires
    complete_tx(&mut anchor, 1_040, &mut out_a);
    let (at_ms, timer_id) = out_a
        .iter()
        .find_map(|event| match *event {
            NodeOutput::SetTimer {
                at_ms,
                timer_id: timer @ TimerId::PostBeaconBroadcast { .. },
            } => Some((at_ms, timer)),
            _ => None,
        })
        .expect("the completed beacon schedules its broadcast");
    out_a.clear();
    anchor.step(
        NodeInput::Timer {
            now_ms: at_ms,
            timer_id,
        },
        &mut out_a,
    );
    let mut bundle = None;
    for o in out_a.iter() {
        if let NodeOutput::RadioTx { bytes, len, .. } = o {
            bundle = Some((*bytes, *len));
        }
    }
    let (bnd_bytes, bnd_len) = bundle.expect("anchor must broadcast bundle");

    // Sibling DataBundle snooped -> delivers event 1 and advances cursor
    out_l.clear();
    leaf.step(
        NodeInput::RadioRx {
            now_ms: 1_200,
            freq_hz: 906_875_000,
            phy: PhyModulation::SHORT_FAST,
            rssi_dbm: -80,
            snr_db_x4: 40,
            bytes: &bnd_bytes[..bnd_len],
        },
        &mut out_l,
    );
    assert!(leaf.is_event_delivered(1));
    assert!(leaf.leaf_cursor(anchor.cell_id()) >= 1);

    // LeafCursorSync fires -> suppressed (0 RadioTx)!
    out_l.clear();
    leaf.step(
        NodeInput::Timer {
            now_ms: sync_at,
            timer_id: TimerId::LeafCursorSync { peer_cell, attempt },
        },
        &mut out_l,
    );
    assert!(!out_l
        .iter()
        .any(|o| matches!(o, NodeOutput::RadioTx { .. })));

    // Next beacon with unchanged fingerprint -> ULP silent skip (0 wakes, 0 RadioTx)
    complete_tx(&mut anchor, 1_300, &mut out_a);
    out_a.clear();
    anchor.step(
        NodeInput::Timer {
            now_ms: 56_000,
            timer_id: TimerId::BeaconTick,
        },
        &mut out_a,
    );
    let mut bcn2 = None;
    for o in out_a.iter() {
        if let NodeOutput::RadioTx { bytes, len, .. } = o {
            bcn2 = Some((*bytes, *len));
        }
    }
    let (b2_bytes, b2_len) = bcn2.expect("beacon 2");
    out_l.clear();
    leaf.step(
        NodeInput::RadioRx {
            now_ms: 56_040,
            freq_hz: 906_875_000,
            phy: PhyModulation::SHORT_FAST,
            rssi_dbm: -80,
            snr_db_x4: 40,
            bytes: &b2_bytes[..b2_len],
        },
        &mut out_l,
    );
    assert_eq!(leaf.telemetry_stats().ulp_silent_skips, 1);
    assert!(!out_l
        .iter()
        .any(|o| matches!(o, NodeOutput::RadioTx { .. })));
}

#[test]
fn alligator_failover_and_one_way_rx_progress() {
    let mut leaf = make_agent(0x1002, 2, NodeRoleKind::BatteryLeaf, SimRegime::Us915);
    let mut out = AgentOutputBuf::<16>::new();

    // Hear beacon from anchor cell 1 and anchor cell 2
    let b1 = BeaconFrame {
        ver_flags: 0x10 | FLAG_BEACON_POST_BCAST,
        cell_id: 1,
        beacon_seq: 1,
        epoch: 1,
        util_pct: 5,
        active_cnt: 2,
        cell_state_fp: 0x1111,
        mac_trunc: 0,
        ext_mailbox_bloom: None,
    };
    let mut bbuf = [0u8; BEACON_EXT_LEN];
    let blen = b1.encode(&mut bbuf);
    leaf.step(
        NodeInput::RadioRx {
            now_ms: 1_000,
            freq_hz: 906_875_000,
            phy: PhyModulation::SHORT_FAST,
            rssi_dbm: -70,
            snr_db_x4: 40,
            bytes: &bbuf[..blen],
        },
        &mut out,
    );
    assert_eq!(leaf.best_anchor_id(), Some(1));

    let b2 = BeaconFrame {
        cell_id: 2,
        cell_state_fp: 0x2222,
        ..b1
    };
    let blen2 = b2.encode(&mut bbuf);
    leaf.step(
        NodeInput::RadioRx {
            now_ms: 1_500,
            freq_hz: 906_875_000,
            phy: PhyModulation::SHORT_FAST,
            rssi_dbm: -85,
            snr_db_x4: 10,
            bytes: &bbuf[..blen2],
        },
        &mut out,
    );
    assert_eq!(leaf.best_anchor_id(), Some(1)); // hysteresis keeps cell 1

    // Repeated CursorSyncTimeout on cell 1 drops EWMA < 350 -> alligator cooldown + failover to cell 2!
    for att in 0..=2u8 {
        if let Some(a_idx) = leaf.find_anchor_idx(CellId(1)) {
            if let Some(slot) = leaf.cursor_handoff.slot_mut(a_idx) {
                slot.pending_cursor_tx = Some(TxId::from_sequence(2_000 + u64::from(att)));
            }
        }
        leaf.step(
            NodeInput::Timer {
                now_ms: 3_000 + att as u64 * 1_000,
                timer_id: TimerId::CursorSyncTimeout {
                    peer_cell: CellId(1),
                    request_tx: TxId::from_sequence(2_000 + u64::from(att)),
                    attempt: att,
                },
            },
            &mut out,
        );
    }
    assert!(leaf.uplink_ewma_permille(1) < 350);
    assert!(leaf.alligator_cooldown_until_ms(1) > 5_000);
    assert_eq!(leaf.best_anchor_id(), Some(2));

    // Even with cell 1 in cooldown (one-way RX-only), beacon from cell 1 still opens RxListen and delivers passive broadcast
    out.clear();
    leaf.step(
        NodeInput::RadioRx {
            now_ms: 6_000,
            freq_hz: 906_875_000,
            phy: PhyModulation::SHORT_FAST,
            rssi_dbm: -70,
            snr_db_x4: 40,
            bytes: &bbuf[..blen],
        },
        &mut out,
    );
    assert!(matches!(leaf.radio_mode(), RadioMode::RxListen { .. }));
}

#[test]
fn crystal_drift_and_cold_boot_amnesia_recovery() {
    let mut leaf = make_agent(0x1003, 3, NodeRoleKind::BatteryLeaf, SimRegime::Us915);
    let mut out = AgentOutputBuf::<16>::new();

    // Lock onto anchor 1
    let b1 = BeaconFrame {
        ver_flags: 0x10,
        cell_id: 1,
        beacon_seq: 1,
        epoch: 1,
        util_pct: 5,
        active_cnt: 0,
        cell_state_fp: 0xABCD,
        mac_trunc: 0,
        ext_mailbox_bloom: None,
    };
    let mut bbuf = [0u8; BEACON_EXT_LEN];
    let blen = b1.encode(&mut bbuf);
    leaf.step(
        NodeInput::RadioRx {
            now_ms: 1_000,
            freq_hz: 906_875_000,
            phy: PhyModulation::SHORT_FAST,
            rssi_dbm: -80,
            snr_db_x4: 30,
            bytes: &bbuf[..blen],
        },
        &mut out,
    );
    assert_eq!(leaf.phase(), RendezvousPhase::LocalWorkingSlot);

    // Long sleep interval causes drift overflow -> UnkeyedDiscovery scan
    out.clear();
    assert!(leaf.advance_crystal_drift_ms(2_000_000, 1_999, &mut out));
    assert_eq!(leaf.phase(), RendezvousPhase::UnkeyedDiscovery);
    assert!(leaf.telemetry_stats().drift_sync_losses >= 1);

    // Cold boot bumps reboot_epoch, clears warm lease, sets rtc_valid=false, forces UnkeyedDiscovery
    let prev_epoch = leaf.reboot_epoch();
    out.clear();
    leaf.cold_boot(2_005_000, &mut out);
    assert_eq!(leaf.reboot_epoch(), prev_epoch + 1);
    assert!(!leaf.rtc_valid());
    assert!(!leaf.warm_working_valid());
    assert_eq!(leaf.phase(), RendezvousPhase::UnkeyedDiscovery);
    assert_eq!(leaf.power_state(), PowerState::Active);
    assert!(matches!(leaf.radio_mode(), RadioMode::RxListen { .. }));
}

#[test]
fn micro_anchor_zero_beacons_no_chaining_and_eu868_discovery_timeshare() {
    let mut ma = make_agent(0x2001, 10, NodeRoleKind::MicroAnchor, SimRegime::Eu868);
    let mut ma2 = make_agent(0x2002, 11, NodeRoleKind::MicroAnchor, SimRegime::Eu868);
    let mut out = AgentOutputBuf::<16>::new();

    // MicroAnchor emits 0 BeaconFrames even if BeaconTick fires
    ma.step(
        NodeInput::Timer {
            now_ms: 1_000,
            timer_id: TimerId::BeaconTick,
        },
        &mut out,
    );
    assert!(!out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })));

    // EU868 DiscoveryBeaconTick switches RxListen to 868_100_000 (EuDefFast) temporarily
    ma.step(
        NodeInput::Timer {
            now_ms: 2_000,
            timer_id: TimerId::DiscoveryBeaconTick,
        },
        &mut out,
    );
    assert!(matches!(
        ma.radio_mode(),
        RadioMode::RxListen {
            freq_hz: 868_100_000,
            phy: PhyModulation::EU_DEF_FAST,
            ..
        }
    ));

    // MicroAnchor -> MicroAnchor JoinReq is rejected (0 JoinAck)
    let mut out2 = AgentOutputBuf::<16>::new();
    ma2.send_join_req_on_channel(2_050, 0, true, true, &mut out2);
    let mut req_frame = None;
    for o in out2.iter() {
        if let NodeOutput::RadioTx { bytes, len, .. } = o {
            req_frame = Some((*bytes, *len));
        }
    }
    let (rf, rlen) = req_frame.expect("join req");
    out.clear();
    ma.step(
        NodeInput::RadioRx {
            now_ms: 2_100,
            freq_hz: 868_100_000,
            phy: PhyModulation::EU_DEF_FAST,
            rssi_dbm: -70,
            snr_db_x4: 40,
            bytes: &rf[..rlen],
        },
        &mut out,
    );
    assert!(!out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })));

    // End of EU868 discovery window returns RxListen to 869_525_000
    ma.step(
        NodeInput::Timer {
            now_ms: 3_500,
            timer_id: TimerId::EndDiscoveryWindow {
                until_ms: ma.radio.discovery_until_ms().unwrap(),
            },
        },
        &mut out,
    );
    assert!(matches!(
        ma.radio_mode(),
        RadioMode::RxListen {
            freq_hz: 869_525_000,
            ..
        }
    ));
    let _ = TxLegalError::UnknownRegion;
}

#[test]
fn direct_p2p_and_1attempt_fallback() {
    let mut a = make_agent(0x3001, 4, NodeRoleKind::BatteryLeaf, SimRegime::Us915);
    let mut b = make_agent(0x3002, 5, NodeRoleKind::BatteryLeaf, SimRegime::Us915);
    let mut out_a = AgentOutputBuf::<16>::new();
    let mut out_b = AgentOutputBuf::<16>::new();

    // A learns B has high SNR (+15 dB = 60 x4) via a dummy frame
    a.record_neighbor(0x3002, false, 60, 1_000);
    a.step(
        NodeInput::RecordTx {
            now_ms: 2_000,
            event_id: 77,
            priority: Priority::P1Standard,
            dst: Some(0x3002),
            index: test_rec_idx(77, 0x3001, 2_000, 8),
            body: b"p2p-ping",
        },
        &mut out_a,
    );
    let mut tx = None;
    let mut p2p_gen = 1u32;
    for o in out_a.iter() {
        if let NodeOutput::RadioTx { bytes, len, .. } = o {
            tx = Some((*bytes, *len));
        }
        if let NodeOutput::SetTimer {
            timer_id: TimerId::P2pFallbackCheck { gen, .. },
            ..
        } = o
        {
            p2p_gen = *gen;
        }
    }
    let (bytes, len) = tx.expect("DirectP2p TX");
    let (hdr, body) = decode_frame(HeaderProfile::Baseline, &bytes[..len]).unwrap();
    assert_eq!(hdr.msg_type, MsgType::DirectP2p as u8);
    assert_eq!(body[0], DIRECT_P2P_SUBTYPE_DATA);

    // B receives DirectP2p -> emits RecordDeliver + 28 B LinkAck
    b.step(
        NodeInput::RadioRx {
            now_ms: 2_040,
            freq_hz: 906_875_000,
            phy: PhyModulation::SHORT_FAST,
            rssi_dbm: -70,
            snr_db_x4: 60,
            bytes: &bytes[..len],
        },
        &mut out_b,
    );
    assert!(b.is_event_delivered(77));
    let mut ack_len = 0usize;
    for o in out_b.iter() {
        if let NodeOutput::RadioTx { len, .. } = o {
            ack_len = *len;
        }
    }
    assert_eq!(ack_len, 28);

    // If ACK is missed and P2pFallbackCheck fires, A falls back once to anchor upload
    complete_tx(&mut a, 2_040, &mut out_a);
    out_a.clear();
    a.step(
        NodeInput::Timer {
            now_ms: 2_600,
            timer_id: TimerId::P2pFallbackCheck {
                event_id: 77,
                gen: p2p_gen,
            },
        },
        &mut out_a,
    );
    assert!(out_a
        .iter()
        .any(|o| matches!(o, NodeOutput::RadioTx { .. })));
}

#[test]
fn dtn_p2_suppression_deferral_and_drain() {
    let mut leaf = make_agent(0x4001, 6, NodeRoleKind::BatteryLeaf, SimRegime::Us915);
    let mut out = AgentOutputBuf::<16>::new();

    // High channel utilization (>= 40%) defers P2Backfill without dropping
    leaf.set_observed_util_pct(45);
    leaf.step(
        NodeInput::RecordTx {
            now_ms: 1_000,
            event_id: 101,
            priority: Priority::P2Backfill,
            dst: None,
            index: test_rec_idx(101, 0x4001, 1_000, 12),
            body: b"telemetry-p2",
        },
        &mut out,
    );
    assert!(!out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })));
    assert!(out.iter().any(|o| matches!(
        o,
        NodeOutput::SetTimer {
            timer_id: TimerId::DtnDrain,
            ..
        }
    )));

    // P0 SOS still admitted even under high util
    out.clear();
    leaf.step(
        NodeInput::RecordTx {
            now_ms: 1_100,
            event_id: 102,
            priority: Priority::P0Sos,
            dst: None,
            index: test_rec_idx(102, 0x4001, 1_100, 3),
            body: b"sos",
        },
        &mut out,
    );
    assert!(out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })));
    complete_tx(&mut leaf, 1_200, &mut out);

    // Once util recovers (< 37%) and backoff elapses, DtnDrain transmits deferred P2 item
    out.clear();
    leaf.set_observed_util_pct(10);
    let drain_at_ms = 1_000 + leaf.cfg.p2_defer_backoff_ms;
    leaf.step(
        NodeInput::Timer {
            now_ms: drain_at_ms,
            timer_id: TimerId::DtnDrain,
        },
        &mut out,
    );
    assert!(out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })));
    assert!(leaf.is_event_delivered(101));
}

#[test]
fn eu868_discovery_join_and_adaptive_phy_lease() {
    let mut cfg_ma = AnchorAgentConfig::default_eu868(0x5001, 12, NodeRoleKind::MicroAnchor);
    cfg_ma.enable_adaptive_phy = true;
    cfg_ma.enable_fsk_local = true;
    let mut ma = AnchorBeaconedAgent::<16, _>::new_unchecked(cfg_ma, DeterministicTestHash);
    // MicroAnchor learns upstream HilltopAnchor (cell_id = 1) via beacon
    let mut hilltop_bcn = [0u8; BEACON_EXT_LEN];
    let hb_len = BeaconFrame {
        ver_flags: 0x10,
        cell_id: 1,
        beacon_seq: 1,
        epoch: 1,
        util_pct: 5,
        active_cnt: 2,
        cell_state_fp: 0x9999,
        mac_trunc: 0,
        ext_mailbox_bloom: None,
    }
    .encode(&mut hilltop_bcn);
    let mut out_ma = AgentOutputBuf::<16>::new();
    ma.step(
        NodeInput::RadioRx {
            now_ms: 500,
            freq_hz: 869_525_000,
            phy: PhyModulation::EU_DEF_FAST,
            rssi_dbm: -75,
            snr_db_x4: 32,
            bytes: &hilltop_bcn[..hb_len],
        },
        &mut out_ma,
    );
    out_ma.clear();
    let idx1 = test_rec_idx(3001, 0xA000, 500, 0);
    let idx2 = test_rec_idx(3002, 0xA000, 600, 0);
    let _ = ma.record_store.insert(
        idx1,
        &[],
        StorePolicy::AppendOnly,
        crate::records::RecordRetentionTier::Standard,
    );
    let _ = ma.record_store.insert(
        idx2,
        &[],
        StorePolicy::AppendOnly,
        crate::records::RecordRetentionTier::Standard,
    );
    ma.record_item_in_mmr_with_record(
        3001,
        0xA000,
        500,
        Priority::P1Standard,
        false,
        Some(idx1.record_id),
    );
    ma.record_item_in_mmr_with_record(
        3002,
        0xA000,
        600,
        Priority::P1Standard,
        false,
        Some(idx2.record_id),
    );

    let mut cfg_leaf = AnchorAgentConfig::default_eu868(0x5002, 13, NodeRoleKind::BatteryLeaf);
    cfg_leaf.base_phy = PhyModulation::EU_DEF_FAST;
    cfg_leaf.enable_adaptive_phy = true;
    cfg_leaf.enable_fsk_local = true;
    cfg_leaf.adaptive_phy_snr_margin_qdb = 0;
    let mut leaf = AnchorBeaconedAgent::<16, _>::new_unchecked(cfg_leaf, DeterministicTestHash);

    let mut out_l = AgentOutputBuf::<16>::new();

    // Attempts 1 (868.1 MHz) and 2 (869.525 MHz) are hilltop-only: MicroAnchor yields (0 JoinAck).
    let mut scan_t = 1_050;
    for exp_freq in [868_100_000u32, 869_525_000u32] {
        out_l.clear();
        leaf.step(
            NodeInput::Timer {
                now_ms: scan_t,
                timer_id: TimerId::DiscoveryScan,
            },
            &mut out_l,
        );
        let (jb, jl) = out_l
            .iter()
            .find_map(|o| {
                if let NodeOutput::RadioTx {
                    freq_hz,
                    phy,
                    bytes,
                    len,
                    ..
                } = *o
                {
                    assert_eq!(freq_hz, exp_freq);
                    assert_eq!(phy, PhyModulation::EU_DEF_FAST);
                    Some((bytes, len))
                } else {
                    None
                }
            })
            .expect("initial hilltop-only JoinReq emitted");
        let next = out_l
            .iter()
            .find_map(|o| match o {
                NodeOutput::SetTimer {
                    at_ms,
                    timer_id: TimerId::DiscoveryScan,
                } => Some(*at_ms),
                _ => None,
            })
            .expect("follow-up scan scheduled");
        assert!(next > scan_t + 70);
        complete_tx(&mut leaf, scan_t + 70, &mut out_l);
        out_ma.clear();
        ma.step(
            NodeInput::RadioRx {
                now_ms: scan_t + 70,
                freq_hz: exp_freq,
                phy: PhyModulation::EU_DEF_FAST,
                rssi_dbm: -70,
                snr_db_x4: 52,
                bytes: &jb[..jl],
            },
            &mut out_ma,
        );
        assert!(
            !out_ma.iter().any(|o| matches!(
                o,
                NodeOutput::RadioTx { .. }
                    | NodeOutput::SetTimer {
                        timer_id: TimerId::PendingJoinAck(_),
                        ..
                    }
            )),
            "MicroAnchor must yield initial hilltop-only JoinReq on {exp_freq} Hz"
        );
        scan_t = next;
    }

    // MicroAnchor opens EU868 868.1 MHz discovery window
    ma.step(
        NodeInput::Timer {
            now_ms: scan_t - 50,
            timer_id: TimerId::DiscoveryBeaconTick,
        },
        &mut out_ma,
    );

    // Attempt 3 (868.1 MHz) escalates with CAP_JOIN_NEEDS_MICRO_ANCHOR -> MicroAnchor answers!
    out_l.clear();
    leaf.step(
        NodeInput::Timer {
            now_ms: scan_t,
            timer_id: TimerId::DiscoveryScan,
        },
        &mut out_l,
    );
    let mut join_req = None;
    for o in out_l.iter() {
        if let NodeOutput::RadioTx {
            freq_hz,
            phy,
            bytes,
            len,
            ..
        } = o
        {
            assert_eq!(*freq_hz, 868_100_000);
            assert_eq!(*phy, PhyModulation::EU_DEF_FAST);
            join_req = Some((*bytes, *len));
        }
    }
    let (jreq_b, jreq_l) = join_req.expect("JoinReq emitted");
    complete_tx(&mut leaf, scan_t + 70, &mut out_l);

    // MicroAnchor receives escalated EU868 JoinReq -> defers JoinAck (>= 580 ms) to yield
    // to any HilltopAnchor, then emits JoinAck on the exact same 868.1 MHz channel.
    out_ma.clear();
    ma.step(
        NodeInput::RadioRx {
            now_ms: scan_t + 70,
            freq_hz: 868_100_000,
            phy: PhyModulation::EU_DEF_FAST,
            rssi_dbm: -70,
            snr_db_x4: 52, // +13 dB -> selects Fsk50k
            bytes: &jreq_b[..jreq_l],
        },
        &mut out_ma,
    );
    let (ack_at_ms, ack_timer) = out_ma
        .iter()
        .find_map(|o| {
            if let NodeOutput::SetTimer { at_ms, timer_id } = *o {
                if matches!(timer_id, TimerId::PendingJoinAck(_)) {
                    return Some((at_ms, timer_id));
                }
            }
            None
        })
        .expect("MicroAnchor defers broadcast EU868 JoinAck");
    assert!(ack_at_ms >= scan_t + 70 + crate::discovery::MICRO_JOIN_ACK_MIN_DELAY_MS);
    out_ma.clear();
    ma.step(
        NodeInput::Timer {
            now_ms: ack_at_ms - 1,
            timer_id: ack_timer,
        },
        &mut out_ma,
    );
    assert_eq!(ma.discovery_join().active_pending_ack_count(), 1);
    assert!(!out_ma
        .iter()
        .any(|o| matches!(o, NodeOutput::RadioTx { .. })));
    out_ma.clear();
    ma.step(
        NodeInput::Timer {
            now_ms: ack_at_ms,
            timer_id: ack_timer,
        },
        &mut out_ma,
    );
    let mut join_ack = None;
    for o in out_ma.iter() {
        if let NodeOutput::RadioTx {
            freq_hz,
            phy,
            bytes,
            len,
            ..
        } = o
        {
            assert_eq!(*freq_hz, 868_100_000);
            assert_eq!(*phy, PhyModulation::EU_DEF_FAST);
            join_ack = Some((*bytes, *len));
        }
    }
    let (jack_b, jack_l) = join_ack.expect("JoinAck emitted");
    let ack_rx_ms = ack_at_ms + 60;
    complete_tx(&mut ma, ack_rx_ms, &mut out_ma);

    // Leaf receives JoinAck -> switches to LocalWorkingSlot, picks MicroAnchor
    out_l.clear();
    leaf.step(
        NodeInput::RadioRx {
            now_ms: ack_rx_ms,
            freq_hz: 868_100_000,
            phy: PhyModulation::EU_DEF_FAST,
            rssi_dbm: -70,
            snr_db_x4: 52, // +13 dB -> adaptive PHY selects FSK_50K for data burst
            bytes: &jack_b[..jack_l],
        },
        &mut out_l,
    );
    assert_eq!(leaf.phase(), RendezvousPhase::LocalWorkingSlot);
    assert_eq!(leaf.best_micro_anchor_id(), Some(ma.cell_id()));

    // Leaf sends MicroAnchorPull SyncCursorReq with FSK_50K hint; TxDone arms RxListen(FSK_50K)!
    let pull_ms = ack_rx_ms + 120;
    out_l.clear();
    leaf.step(
        NodeInput::Timer {
            now_ms: pull_ms,
            timer_id: TimerId::MicroAnchorPull {
                peer_cell: CellId(ma.cell_id()),
                attempt: 0,
                periodic: false,
            },
        },
        &mut out_l,
    );
    let mut req_tx = None;
    for o in out_l.iter() {
        if let NodeOutput::RadioTx {
            freq_hz,
            phy,
            bytes,
            len,
            ..
        } = o
        {
            assert_eq!(*freq_hz, 869_525_000);
            assert_eq!(*phy, PhyModulation::EU_DEF_FAST); // control stays on base_phy
            req_tx = Some((*bytes, *len));
        }
    }
    let (req_b, req_l) = req_tx.expect("SyncCursorReq emitted");
    out_l.clear();
    complete_tx(&mut leaf, pull_ms + 80, &mut out_l);
    assert!(matches!(
        leaf.radio_mode(),
        RadioMode::RxListen {
            freq_hz: 869_525_000,
            phy: PhyModulation::FSK_50K,
            ..
        }
    ));

    // MicroAnchor receives SyncCursorReq -> replies with DataBundle on FSK_50K
    ma.step(
        NodeInput::Timer {
            now_ms: pull_ms,
            timer_id: TimerId::EndDiscoveryWindow {
                until_ms: ma.radio.discovery_until_ms().unwrap(),
            },
        },
        &mut out_ma,
    );
    out_ma.clear();
    ma.step(
        NodeInput::RadioRx {
            now_ms: pull_ms + 80,
            freq_hz: 869_525_000,
            phy: PhyModulation::EU_DEF_FAST,
            rssi_dbm: -70,
            snr_db_x4: 52,
            bytes: &req_b[..req_l],
        },
        &mut out_ma,
    );
    let mut bundle_tx = None;
    for o in out_ma.iter() {
        if let NodeOutput::RadioTx {
            phy, bytes, len, ..
        } = o
        {
            assert_eq!(*phy, PhyModulation::FSK_50K);
            bundle_tx = Some((*bytes, *len));
        }
    }
    let (bnd_b, bnd_l) = bundle_tx.expect("FSK DataBundle emitted");

    // Leaf receives FSK DataBundle -> delivers event IDs (> 1350) cleanly!
    out_l.clear();
    leaf.step(
        NodeInput::RadioRx {
            now_ms: pull_ms + 110,
            freq_hz: 869_525_000,
            phy: PhyModulation::FSK_50K,
            rssi_dbm: -70,
            snr_db_x4: 52,
            bytes: &bnd_b[..bnd_l],
        },
        &mut out_l,
    );
    assert!(leaf.is_event_delivered(3001));
    assert!(leaf.is_event_delivered(3002));
    assert!(leaf.leaf_cursor(ma.cell_id()) >= 2);
}

#[test]
fn bounded_uplink_retries_never_exceed_limit() {
    let mut leaf = make_agent(0x6001, 14, NodeRoleKind::BatteryLeaf, SimRegime::Us915);
    let mut out = AgentOutputBuf::<16>::new();

    leaf.step(
        NodeInput::RecordTx {
            now_ms: 100,
            event_id: 55,
            priority: Priority::P1Standard,
            dst: None,
            index: test_rec_idx(55, 0x6001, 100, 10),
            body: b"retry-test",
        },
        &mut out,
    );
    let mut cur_gen = out
        .iter()
        .find_map(|o| match *o {
            NodeOutput::SetTimer {
                timer_id: TimerId::UplinkAckCheck { gen, .. },
                ..
            } => Some(gen),
            _ => None,
        })
        .expect("UplinkAckCheck scheduled");
    complete_tx(&mut leaf, 160, &mut out);

    let mut retries_scheduled = 0u8;
    let mut next_attempt = 0u8;
    let mut t = 400u64;
    for _ in 0..6 {
        out.clear();
        leaf.step(
            NodeInput::Timer {
                now_ms: t,
                timer_id: TimerId::UplinkAckCheck {
                    event_id: 55,
                    attempt: next_attempt,
                    gen: cur_gen,
                },
            },
            &mut out,
        );
        let mut scheduled = false;
        for o in out.iter() {
            if let NodeOutput::SetTimer {
                at_ms,
                timer_id: TimerId::AppOriginRetry { attempt, gen, .. },
            } = o
            {
                retries_scheduled += 1;
                next_attempt = *attempt;
                cur_gen = *gen;
                t = *at_ms;
                scheduled = true;
            }
        }
        if !scheduled {
            break;
        }
        out.clear();
        leaf.step(
            NodeInput::Timer {
                now_ms: t,
                timer_id: TimerId::AppOriginRetry {
                    event_id: 55,
                    attempt: next_attempt,
                    gen: cur_gen,
                },
            },
            &mut out,
        );
        complete_tx(&mut leaf, t + 60, &mut out);
        t += 350;
    }
    assert_eq!(retries_scheduled, leaf.config().uplink_retry_limit);
    assert!(leaf.pending_retry_count() <= leaf.config().uplink_retry_limit);
}

#[test]
fn eu868_discovery_negative_power_and_high_gain_fail_closed_no_panic() {
    let mut cfg_neg = AnchorAgentConfig::default_eu868(0x6101, 15, NodeRoleKind::BatteryLeaf);
    cfg_neg.tx_power_cb = -100;
    let mut leaf_neg = AnchorBeaconedAgent::<8, _>::new_unchecked(cfg_neg, DeterministicTestHash);
    let mut out = AgentOutputBuf::<16>::new();
    leaf_neg.step(
        NodeInput::Timer {
            now_ms: 1_000,
            timer_id: TimerId::DiscoveryScan,
        },
        &mut out,
    );
    assert!(!out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })));
    assert!(leaf_neg.telemetry_stats().legal_tx_blocked >= 1);

    let mut cfg_gain = AnchorAgentConfig::default_eu868(0x6102, 16, NodeRoleKind::BatteryLeaf);
    cfg_gain.tx_power_cb = 1_400;
    cfg_gain.antenna_gain_cb = 2_000;
    let mut leaf_gain = AnchorBeaconedAgent::<8, _>::new_unchecked(cfg_gain, DeterministicTestHash);
    out.clear();
    leaf_gain.step(
        NodeInput::Timer {
            now_ms: 1_000,
            timer_id: TimerId::DiscoveryScan,
        },
        &mut out,
    );
    assert!(!out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })));
    assert!(leaf_gain.telemetry_stats().legal_tx_blocked >= 1);
}

#[test]
fn reset_discards_pending_radio_work_before_opening_fresh_discovery() {
    for replace_config in [false, true] {
        let mut leaf = make_agent(10, 1, NodeRoleKind::BatteryLeaf, SimRegime::Eu868);
        // Suppress the new discovery solicitation to isolate outputs from stale work.
        leaf.cfg.sim.is_spammer = true;
        let cfg = leaf.cfg;
        let mut out = AgentOutputBuf::<16>::new();
        let ctx = leaf.power_eval_context();
        let _ = leaf.radio.ctrl.commit_tx_started(
            500,
            TxId::from_sequence(20),
            100,
            AnchorTxMeta {
                post_beacon: None,
                then_listen: Some(RxPhyLease {
                    freq_hz: cfg.working_freq_hz,
                    phy: PhyModulation::FSK_50K,
                    peer: NodeUid(20),
                    started_at_ms: 500,
                    until_ms: 3_090,
                    hard_ceiling_ms: 4_500,
                }),
            },
            PostTxRxPlan::PreservePrior,
            ctx,
            &mut out,
        );
        leaf.begin_burst(
            70,
            PhyLeaseToken::Base,
            false,
            false,
            BurstProgress::CursorReply {
                cur_base_seq: 0,
                target_end_seq: 1,
                remaining_cap: 1,
                scope_mask: crate::iblt::ScopeMask64::ALL,
            },
        );
        leaf.radio
            .ctrl_queue
            .set_slot_for_test(0, Some(QueuedCtrlTx::EMPTY));
        assert!(leaf
            .reg
            .enqueue_dtn(true, Priority::P2Backfill, 30, 33, 500));
        leaf.set_warm_working_lease(20, 0, 100);
        let epoch = leaf.reboot_epoch();
        let now_ms = 3_000;
        if replace_config {
            leaf.reset_cold_boot(
                cfg.into_validated().unwrap(),
                DeterministicTestHash,
                now_ms,
                &mut out,
            );
        } else {
            leaf.cold_boot(now_ms, &mut out);
            assert_eq!(leaf.reboot_epoch(), epoch + 1);
        }
        assert!(!leaf.warm_working_valid());
        assert!(leaf.reg.dtn_queue_is_empty());
        assert_eq!(leaf.phase(), RendezvousPhase::UnkeyedDiscovery);
        let mode = leaf.radio_mode();
        assert!(matches!(
            mode,
            RadioMode::RxListen { freq_hz, until_ms, .. }
                if freq_hz == cfg.discovery_freq_hz && until_ms > now_ms + 100
        ));
        assert!(out
            .iter()
            .any(|event| *event == NodeOutput::SetRadioMode(mode)));

        out.clear();
        leaf.step(
            NodeInput::TxDone {
                now_ms: now_ms + 50,
                tx_id: TxId::from_sequence(20),
            },
            &mut out,
        );
        for timer_id in [
            TimerId::CtrlPump,
            TimerId::BurstPump { burst: BurstId(1) },
            TimerId::EndDiscoveryWindow { until_ms: 3_090 },
        ] {
            leaf.step(
                NodeInput::Timer {
                    now_ms: now_ms + 100,
                    timer_id,
                },
                &mut out,
            );
        }
        assert_eq!(leaf.radio_mode(), mode);
        assert!(!out
            .iter()
            .any(|event| matches!(event, NodeOutput::RadioTx { .. })));
    }
}

#[test]
fn incomplete_bundle_extends_only_the_matching_rx_lease() {
    let mut leaf = make_agent(10, 1, NodeRoleKind::BatteryLeaf, SimRegime::Eu868);
    leaf.cfg.enable_cell_tdma = true;
    let mut out = AgentOutputBuf::<16>::new();
    let phy = PhyModulation::FSK_50K;
    let freq_hz = leaf.cfg.working_freq_hz;
    let ctx = leaf.power_eval_context();
    let _ = leaf.radio.ctrl.commit_tx_started(
        1_000,
        TxId::from_sequence(20),
        50,
        AnchorTxMeta {
            post_beacon: None,
            then_listen: Some(RxPhyLease {
                freq_hz,
                phy,
                peer: NodeUid(20),
                started_at_ms: 1_000,
                until_ms: 1_400,
                hard_ceiling_ms: 5_000,
            }),
        },
        PostTxRxPlan::PreservePrior,
        ctx,
        &mut out,
    );
    complete_tx(&mut leaf, 1_050, &mut out);
    let mut body = [0u8; crate::codec::DATA_BUNDLE_HDR_LEN + crate::codec::CHUNK_HDR_LEN + 1];
    DataBundleHeader {
        cell_id: 3,
        base_seq: 0,
        count: 1,
        flags: crate::codec::FLAG_CHUNKED,
    }
    .encode(
        (&mut body[..crate::codec::DATA_BUNDLE_HDR_LEN])
            .try_into()
            .unwrap(),
    );
    crate::codec::ChunkHeader {
        bundle_id: 1,
        chunk_idx: 0,
        total_chunks: 2,
    }
    .encode(
        (&mut body[crate::codec::DATA_BUNDLE_HDR_LEN..][..crate::codec::CHUNK_HDR_LEN])
            .try_into()
            .unwrap(),
    );
    let hdr = FrameHeader {
        msg_type: MsgType::DataBundle as u8,
        proto_ver: 1,
        src_node: 20,
        dst_node: 10,
        epoch: 1,
        flags_suite: FLAG_BUNDLE_MICRO_ANCHOR_PULL,
        scope_id: None,
    };
    let mut bytes = [0; MAX_INNER_MTU];
    let wrong_peer = FrameHeader {
        src_node: 21,
        ..hdr
    };
    let len = encode_frame(HeaderProfile::Baseline, &wrong_peer, &body, &mut bytes).unwrap();
    leaf.step_radio_rx(1_380, freq_hz, phy, -60, 50, &bytes[..len], &mut out);
    assert_eq!(leaf.body_transfer.rx_lease().unwrap().until_ms, 1_400);
    let len = encode_frame(HeaderProfile::Baseline, &hdr, &body, &mut bytes).unwrap();
    out.clear();
    leaf.step_radio_rx(1_390, freq_hz, phy, -60, 50, &bytes[..len], &mut out);
    let renewed = leaf
        .body_transfer
        .rx_lease()
        .expect("lease survives a partial bundle");
    assert!(renewed.until_ms > 1_400);
    assert!(
        matches!(leaf.radio_mode(), RadioMode::RxListen { phy: PhyModulation::FSK_50K, until_ms, .. } if until_ms >= renewed.until_ms)
    );
    assert!(!out
        .iter()
        .any(|event| matches!(event, NodeOutput::RecordDeliver { .. })));
}

#[test]
fn snr_mean_and_discovery_power_preserve_signed_extremes() {
    assert_eq!(
        SnrQuarterDb(i16::MIN).mean(SnrQuarterDb(i16::MIN)).0,
        i16::MIN
    );
    assert_eq!(
        SnrQuarterDb(i16::MAX).mean(SnrQuarterDb(i16::MAX)).0,
        i16::MAX
    );
    assert_eq!(SnrQuarterDb(i16::MIN).mean(SnrQuarterDb(i16::MAX)).0, 0);
    assert_eq!(
        Centibel(-100).eu868_discovery_power(Centibel(i32::MAX)).0,
        -100
    );
    assert_eq!(
        Centibel(1_400).eu868_discovery_power(Centibel(i32::MAX)).0,
        0
    );
    assert_eq!(
        Centibel(1_400).eu868_discovery_power(Centibel(i32::MIN)).0,
        1_400
    );
}

#[test]
fn queued_adaptive_request_arms_rx_on_its_own_tx_completion() {
    let mut leaf = make_agent(10, 1, NodeRoleKind::BatteryLeaf, SimRegime::Eu868);
    leaf.cfg.base_phy = PhyModulation::EU_DEF_FAST;
    leaf.cfg.enable_adaptive_phy = true;
    leaf.cfg.enable_fsk_local = true;
    leaf.cfg.adaptive_phy_snr_margin_qdb = 0;
    let idx = leaf.upsert_tracked_anchor(3, 20, true).unwrap();
    leaf.cursor_handoff.slot_mut(idx).unwrap().last_snr_db_x4 = SnrQuarterDb(52);
    let mut out = AgentOutputBuf::<16>::new();
    let ctx = leaf.power_eval_context();
    let _ = leaf.radio.ctrl.commit_tx_started(
        1_000,
        TxId::from_sequence(20),
        20,
        AnchorTxMeta {
            post_beacon: None,
            then_listen: None,
        },
        PostTxRxPlan::PreservePrior,
        ctx,
        &mut out,
    );
    leaf.send_sync_cursor_req(1_010, idx, 4, 0, true, &mut out);
    assert!(!out
        .iter()
        .any(|event| matches!(event, NodeOutput::RadioTx { .. })));

    out.clear();
    complete_tx(&mut leaf, 1_020, &mut out);
    assert!(out.iter().any(|event| matches!(
        event,
        NodeOutput::RadioTx {
            phy: PhyModulation::EU_DEF_FAST,
            ..
        }
    )));
    assert!(leaf.body_transfer.rx_lease().is_none());

    complete_tx(&mut leaf, 1_100, &mut out);
    let lease = leaf
        .body_transfer
        .rx_lease()
        .expect("queued request arms RX after air transmission");
    assert_eq!(lease.peer, NodeUid(20));
    assert_eq!(lease.phy, PhyModulation::FSK_50K);
}

#[test]
fn alternate_phy_cursor_request_must_address_the_responder() {
    let mut anchor = make_agent(10, 1, NodeRoleKind::HilltopAnchor, SimRegime::Eu868);
    anchor.record_item_in_mmr(31, 20, 1, Priority::P1Standard, false);
    let req = SyncCursorReq {
        cell_id: anchor.cell_id(),
        last_seq: 0,
        mmr_tip_trunc: 0,
    };
    let mut bytes = [0; MAX_INNER_MTU];
    let flags = FLAG_SYNC_MICRO_ANCHOR_PULL | phy_to_code(PhyModulation::FSK_50K);
    let len = req.encode_full(20, u32::MAX, 1, flags, &mut bytes).unwrap();
    let mut out = AgentOutputBuf::<16>::new();
    let cfg = *anchor.config();
    anchor.step_radio_rx(
        1_000,
        cfg.working_freq_hz,
        cfg.base_phy,
        -60,
        52,
        &bytes[..len],
        &mut out,
    );
    assert!(!out
        .iter()
        .any(|event| matches!(event, NodeOutput::RadioTx { .. })));
    assert_eq!(anchor.telemetry_stats().phy_lease_rejected, 1);

    let len = req
        .encode_full(20, cfg.node_uid, 1, flags, &mut bytes)
        .unwrap();
    anchor.step_radio_rx(
        1_001,
        cfg.working_freq_hz,
        cfg.base_phy,
        -60,
        52,
        &bytes[..len],
        &mut out,
    );
    assert!(out.iter().any(|event| matches!(
        event,
        NodeOutput::RadioTx {
            phy: PhyModulation::FSK_50K,
            ..
        }
    )));
}

#[test]
fn rejected_tx_leaves_queued_work_and_airtime_available_for_retry() {
    for region in [SimRegime::Eu868, SimRegime::Us915] {
        let mut agent = make_agent(10, 1, NodeRoleKind::HilltopAnchor, region);
        let mut out = AgentOutputBuf::<1>::new();
        let mut full = AgentOutputBuf::<0>::new();

        let transmit = |agent: &mut AnchorBeaconedAgent<16, DeterministicTestHash>,
                        out: &mut dyn OutputSink| {
            let ready = ReadyTxFrame::new(
                PhyLeaseToken::Base,
                TxTrafficClass::P1,
                None,
                PostTxRxIntent::PreservePrior,
                &[0; 16],
            )
            .unwrap();
            agent.try_transmit_or_queue_ctrl(1_000, ready, out)
        };
        assert!(transmit(&mut agent, &mut out).is_sent());
        assert_eq!(transmit(&mut agent, &mut out), TxSubmitOutcome::QueuedCtrl);
        let hop_cursor = agent.reg.fhss_hop_cursor();
        let telemetry = agent.last_tx_telemetry();
        let used_airtime = |agent: &AnchorBeaconedAgent<16, DeterministicTestHash>| {
            agent
                .reg
                .eu_buckets()
                .iter()
                .chain(agent.reg.us_dwell_buckets().iter())
                .map(|bucket| bucket.used_airtime_us)
                .sum::<u64>()
        };
        let charged = used_airtime(&agent);

        complete_tx(&mut agent, 1_001, &mut full);
        assert!(!agent.radio.tx_active());
        assert!(!agent.sleep_locks().has_lock(SleepLockKind::RadioTxActive));
        assert_eq!(agent.last_tx_telemetry(), telemetry);
        assert_eq!(agent.reg.fhss_hop_cursor(), hop_cursor);
        assert!(used_airtime(&agent) <= charged);
        assert!(agent.radio.ctrl_queue.slot(0).is_some());
        // 1 rejected SetRadioMode(RxListen) for rolling production RX horizon + 1 rejected RadioTx
        assert_eq!(agent.telemetry_stats().radio_output_rejected, 2);

        out.clear();
        agent.pump_queues(1_001, &mut out);
        assert!(matches!(
            out.iter().next(),
            Some(NodeOutput::RadioTx { .. })
        ));
        assert!(agent.radio.tx_active());
        assert!(agent.radio.ctrl_queue.slot(0).is_none());
        assert!(used_airtime(&agent) > charged);
    }
}

#[test]
fn rejected_app_tx_does_not_commit_delivery_or_spend_airtime() {
    let mut leaf = make_agent(10, 1, NodeRoleKind::BatteryLeaf, SimRegime::Eu868);
    let airtime = leaf.reg.dtn_bucket();
    let epoch = leaf.reboot_epoch();
    let mut full = AgentOutputBuf::<0>::new();
    leaf.step_record_tx(
        1_000,
        30,
        Priority::P1Standard,
        None,
        test_rec_idx(30, 10, 1_000, 1),
        &[1],
        &mut full,
    );
    assert!(!leaf.radio.tx_active());
    assert_eq!(leaf.reboot_epoch(), epoch);
    assert_eq!(leaf.reg.dtn_bucket(), airtime);
    assert!(leaf
        .reg
        .eu_buckets()
        .iter()
        .all(|bucket| bucket.used_airtime_us == 0));
    assert_eq!(leaf.last_tx_telemetry(), None);
    assert!(!leaf.is_event_delivered(30));
    assert_eq!(leaf.telemetry_stats().radio_output_rejected, 1);

    let mut out = AgentOutputBuf::<8>::new();
    leaf.step_record_tx(
        1_001,
        30,
        Priority::P1Standard,
        None,
        test_rec_idx(30, 10, 1_001, 1),
        &[1],
        &mut out,
    );
    assert!(leaf.radio.tx_active());
    assert!(out
        .iter()
        .any(|event| matches!(event, NodeOutput::RadioTx { .. })));
    assert!(leaf.is_event_delivered(30));
}

#[test]
fn rejected_radio_mode_leaves_rx_state_and_locks_intact() {
    let mut leaf = make_agent(10, 1, NodeRoleKind::BatteryLeaf, SimRegime::Eu868);
    let mut full = AgentOutputBuf::<0>::new();
    let mut out = AgentOutputBuf::<8>::new();
    let freq = leaf.cfg.working_freq_hz;
    let phy = leaf.cfg.base_phy;
    assert!(!leaf.open_rx_listen_kind(1_000, freq, phy, 1_400, RxKind::Ordinary, &mut full));
    assert_eq!(leaf.radio_mode(), RadioMode::Sleep);
    assert!(!leaf.sleep_locks().has_lock(SleepLockKind::RadioRxWindow));

    assert!(leaf.open_rx_listen_kind(1_000, freq, phy, 1_400, RxKind::Ordinary, &mut out));
    let accepted_mode = leaf.radio_mode();
    let accepted_locks = leaf.sleep_locks();
    assert!(!leaf.open_rx_listen_kind(1_100, freq, phy, 1_500, RxKind::Ordinary, &mut full));
    assert_eq!(leaf.radio_mode(), accepted_mode);
    assert_eq!(leaf.sleep_locks(), accepted_locks);

    leaf.finish_rx_listen(1_200, &mut full);
    assert_eq!(leaf.radio_mode(), accepted_mode);
    assert_eq!(leaf.sleep_locks(), accepted_locks);

    out.clear();
    leaf.finish_rx_listen(1_200, &mut out);
    assert_eq!(leaf.radio_mode(), RadioMode::Sleep);
    assert_eq!(
        out.iter().next(),
        Some(&NodeOutput::SetRadioMode(RadioMode::Sleep))
    );
    assert_eq!(leaf.telemetry_stats().radio_output_rejected, 3);
}

#[test]
fn cursor_timer_and_retry_keep_the_full_cell_id() {
    let low_cell = 7;
    let high_cell = 0x1_0007;
    let mut leaf = make_agent(90, 1, NodeRoleKind::BatteryLeaf, SimRegime::Us915);
    let low_idx = leaf.upsert_tracked_anchor(low_cell, 70, false).unwrap();
    leaf.cursor_handoff
        .slot_mut(low_idx)
        .unwrap()
        .pending_cursor_target_seq = 4;
    leaf.cursor_handoff
        .slot_mut(low_idx)
        .unwrap()
        .pending_cursor_tx = Some(TxId::from_sequence(900));
    let mut out = AgentOutputBuf::<16>::new();
    let mut bytes = [0u8; BEACON_EXT_LEN];
    let len = BeaconFrame {
        ver_flags: 0x10,
        cell_id: high_cell,
        beacon_seq: 1,
        epoch: 1,
        util_pct: 0,
        active_cnt: 4,
        cell_state_fp: 1,
        mac_trunc: 0,
        ext_mailbox_bloom: None,
    }
    .encode(&mut bytes);

    leaf.step_radio_rx(
        1_000,
        leaf.cfg.working_freq_hz,
        leaf.cfg.base_phy,
        -80,
        40,
        &bytes[..len],
        &mut out,
    );
    let (at_ms, timer_id) = out
        .iter()
        .find_map(|event| match *event {
            NodeOutput::SetTimer {
                at_ms,
                timer_id: timer @ TimerId::LeafCursorSync { .. },
            } => Some((at_ms, timer)),
            _ => None,
        })
        .expect("received beacon schedules a cursor pull");
    assert_eq!(
        timer_id,
        TimerId::LeafCursorSync {
            peer_cell: CellId::from_wire(high_cell),
            attempt: 0,
        }
    );

    out.clear();
    leaf.step(
        NodeInput::Timer {
            now_ms: at_ms,
            timer_id,
        },
        &mut out,
    );
    let (header, request) = out
        .iter()
        .find_map(|event| match event {
            NodeOutput::RadioTx { bytes, len, .. } => {
                let (header, body) = decode_frame(HeaderProfile::Baseline, &bytes[..*len]).unwrap();
                Some((header, SyncCursorReq::decode_body(body).unwrap()))
            }
            _ => None,
        })
        .expect("timer transmits a cursor request");
    assert_eq!(header.dst_node, high_cell);
    assert_eq!(request.cell_id, high_cell);
    let (timeout, timeout_id) = out
        .iter()
        .find_map(|event| match *event {
            NodeOutput::SetTimer {
                at_ms,
                timer_id:
                    timer @ TimerId::CursorSyncTimeout {
                        peer_cell,
                        attempt: 0,
                        ..
                    },
            } => {
                assert_eq!(peer_cell, CellId::from_wire(high_cell));
                Some((at_ms, timer))
            }
            _ => None,
        })
        .expect("cursor request schedules its own timeout");

    out.clear();
    complete_tx(&mut leaf, at_ms + 100, &mut out);
    out.clear();
    leaf.step(
        NodeInput::Timer {
            now_ms: timeout,
            timer_id: timeout_id,
        },
        &mut out,
    );
    assert_eq!(leaf.uplink_ewma_permille(high_cell), 375);
    assert_eq!(leaf.uplink_ewma_permille(low_cell), 750);
    assert_eq!(
        leaf.cursor_handoff.slot(low_idx).unwrap().pending_cursor_tx,
        Some(TxId::from_sequence(900))
    );
    assert!(out.iter().any(|event| matches!(
        event,
        NodeOutput::SetTimer {
            timer_id: TimerId::LeafCursorSync { peer_cell, attempt: 1 },
            ..
        } if *peer_cell == CellId::from_wire(high_cell)
    )));
}

#[test]
fn periodic_micro_anchor_pull_keeps_the_full_cell_id() {
    let high_cell = 0x1_0007;
    let mut leaf = make_agent(90, 1, NodeRoleKind::BatteryLeaf, SimRegime::Us915);
    leaf.upsert_tracked_anchor(7, 70, true).unwrap();
    leaf.upsert_tracked_anchor(high_cell, 71, true).unwrap();
    leaf.leaf_sync.set_best_micro_for_test(Some(high_cell));
    assert!(leaf.leaf_sync.arm_micro_pull(0, high_cell, 1_000));
    let mut out = AgentOutputBuf::<16>::new();
    let timer_id = TimerId::MicroAnchorPull {
        peer_cell: CellId::from_wire(high_cell),
        attempt: 0,
        periodic: true,
    };
    leaf.step(
        NodeInput::Timer {
            now_ms: 1_000,
            timer_id,
        },
        &mut out,
    );
    assert_eq!(leaf.last_tx_telemetry().and_then(|tx| tx.dst_uid), Some(71));
    assert!(out.iter().any(|event| matches!(
        event,
        NodeOutput::SetTimer { timer_id: scheduled, .. } if *scheduled == timer_id
    )));
    assert!(out.iter().any(|event| matches!(
        event,
        NodeOutput::SetTimer {
            timer_id: TimerId::CursorSyncTimeout { peer_cell, .. },
            ..
        } if *peer_cell == CellId::from_wire(high_cell)
    )));
}

#[test]
fn stale_tx_completion_cannot_finish_the_transmission_started_after_reset() {
    for cold_boot in [false, true] {
        let mut agent = make_agent(90, 1, NodeRoleKind::BatteryLeaf, SimRegime::Eu868);
        let mut out = AgentOutputBuf::<16>::new();
        agent.step_record_tx(
            1_000,
            1,
            Priority::P1Standard,
            None,
            test_rec_idx(1, 90, 1_000, 1),
            &[1],
            &mut out,
        );
        let old_tx = out
            .iter()
            .find_map(|event| match event {
                NodeOutput::RadioTx { tx_id, .. } => Some(*tx_id),
                _ => None,
            })
            .unwrap();

        out.clear();
        if cold_boot {
            // Keep the next application TX independent of the discovery solicitation.
            agent.cfg.sim.is_spammer = true;
            agent.cold_boot(2_000, &mut out);
        } else {
            agent.reset_with_config_unchecked(agent.cfg, DeterministicTestHash);
        }
        agent.cfg.sim.is_spammer = false;
        out.clear();
        agent.step_record_tx(
            3_000,
            2,
            Priority::P1Standard,
            None,
            test_rec_idx(2, 90, 3_000, 1),
            &[2],
            &mut out,
        );
        let new_tx = out
            .iter()
            .find_map(|event| match event {
                NodeOutput::RadioTx { tx_id, .. } => Some(*tx_id),
                _ => None,
            })
            .unwrap();
        assert_ne!(old_tx, new_tx);

        out.clear();
        agent.step(
            NodeInput::TxDone {
                now_ms: 3_100,
                tx_id: old_tx,
            },
            &mut out,
        );
        assert_eq!(agent.active_tx_id(), Some(new_tx));
        assert!(agent.sleep_locks().has_lock(SleepLockKind::RadioTxActive));
        assert!(out.is_empty());

        agent.step(
            NodeInput::TxDone {
                now_ms: 3_100,
                tx_id: new_tx,
            },
            &mut out,
        );
        assert_eq!(agent.active_tx_id(), None);
        assert!(!agent.sleep_locks().has_lock(SleepLockKind::RadioTxActive));
    }
}

#[test]
fn stale_cursor_timeout_does_not_penalize_a_replacement_request() {
    let mut leaf = make_agent(90, 1, NodeRoleKind::BatteryLeaf, SimRegime::Us915);
    let peer = leaf.upsert_tracked_anchor(7, 70, false).unwrap();
    let mut out = AgentOutputBuf::<16>::new();
    let mut timeouts = [(0, TimerId::CadPoll { wake_until_ms: 0 }); 2];

    for (slot, now_ms) in timeouts.iter_mut().zip([1_000, 1_300]) {
        out.clear();
        leaf.send_sync_cursor_req(now_ms, peer, 4, 0, false, &mut out);
        let tx_id = leaf.active_tx_id().expect("cursor request transmitted");
        *slot = out
            .iter()
            .find_map(|event| match *event {
                NodeOutput::SetTimer {
                    at_ms,
                    timer_id: timer @ TimerId::CursorSyncTimeout { .. },
                } => Some((at_ms, timer)),
                _ => None,
            })
            .unwrap();
        leaf.step(
            NodeInput::TxDone {
                now_ms: now_ms + 100,
                tx_id,
            },
            &mut out,
        );
    }
    assert_ne!(timeouts[0].1, timeouts[1].1);
    let current_request = leaf.cursor_handoff.slot(peer).unwrap().pending_cursor_tx;

    out.clear();
    let (now_ms, timer_id) = timeouts[0];
    leaf.step(NodeInput::Timer { now_ms, timer_id }, &mut out);
    assert!(out.is_empty());
    assert_eq!(leaf.uplink_ewma_permille(7), 750);
    assert_eq!(
        leaf.cursor_handoff.slot(peer).unwrap().pending_cursor_tx,
        current_request
    );

    let (now_ms, timer_id) = timeouts[1];
    leaf.step(NodeInput::Timer { now_ms, timer_id }, &mut out);
    assert_eq!(leaf.uplink_ewma_permille(7), 375);
}

#[test]
fn stale_burst_pump_cannot_start_the_burst_prepared_after_reset() {
    let mut anchor = make_agent(90, 1, NodeRoleKind::HilltopAnchor, SimRegime::Us915);
    let old_id = anchor
        .begin_burst(
            70,
            PhyLeaseToken::Base,
            false,
            false,
            BurstProgress::CursorReply {
                cur_base_seq: 0,
                target_end_seq: 1,
                remaining_cap: 1,
                scope_mask: crate::iblt::ScopeMask64::ALL,
            },
        )
        .expect("idle burst slot must accept initial burst");
    let old_timer = TimerId::BurstPump { burst: old_id };
    anchor.reset_with_config_unchecked(anchor.cfg, DeterministicTestHash);
    anchor.record_item_in_mmr(31, 90, 500, Priority::P1Standard, false);
    let current_id = anchor
        .begin_burst(
            70,
            PhyLeaseToken::Base,
            false,
            false,
            BurstProgress::CursorReply {
                cur_base_seq: 0,
                target_end_seq: 1,
                remaining_cap: 1,
                scope_mask: crate::iblt::ScopeMask64::ALL,
            },
        )
        .expect("reset burst slot must accept replacement burst");
    let current_timer = TimerId::BurstPump { burst: current_id };
    assert_ne!(old_timer, current_timer);

    let mut out = AgentOutputBuf::<16>::new();
    anchor.step(
        NodeInput::Timer {
            now_ms: 2_000,
            timer_id: old_timer,
        },
        &mut out,
    );
    assert!(out.is_empty());
    assert_eq!(anchor.active_tx_id(), None);
    anchor.step(
        NodeInput::Timer {
            now_ms: 2_000,
            timer_id: current_timer,
        },
        &mut out,
    );
    assert!(out
        .iter()
        .any(|event| matches!(event, NodeOutput::RadioTx { .. })));
}

#[test]
fn queued_beacon_advertisement_schedules_a_matching_broadcast_on_completion() {
    let mut anchor = make_agent(90, 1, NodeRoleKind::HilltopAnchor, SimRegime::Us915);
    anchor.cfg.enable_cell_tdma = true;
    let mut out = AgentOutputBuf::<16>::new();
    anchor.step_record_tx(
        1_000,
        1,
        Priority::P1Standard,
        None,
        test_rec_idx(1, 90, 1_000, 1),
        &[1],
        &mut out,
    );
    let blocking_tx = anchor.active_tx_id().unwrap();

    out.clear();
    anchor.step(
        NodeInput::Timer {
            now_ms: 1_010,
            timer_id: TimerId::BeaconTick,
        },
        &mut out,
    );
    assert!(!out
        .iter()
        .any(|event| matches!(event, NodeOutput::RadioTx { .. })));
    assert_eq!(anchor.beacons_emitted, 0);

    out.clear();
    anchor.step(
        NodeInput::TxDone {
            now_ms: 1_050,
            tx_id: blocking_tx,
        },
        &mut out,
    );
    let beacon_tx = out
        .iter()
        .find_map(|event| match event {
            NodeOutput::RadioTx {
                tx_id, bytes, len, ..
            } => {
                let beacon = BeaconFrame::decode(&bytes[..*len]).unwrap();
                assert_ne!(beacon.ver_flags & FLAG_BEACON_POST_BCAST, 0);
                Some(*tx_id)
            }
            _ => None,
        })
        .expect("queued beacon emitted");
    assert_eq!(anchor.beacons_emitted, 1);
    assert_eq!(anchor.next_beacon_seq, 2);
    assert!(anchor.radio.post_beacon.is_none());

    let mut full = AgentOutputBuf::<0>::new();
    anchor.step(
        NodeInput::TxDone {
            now_ms: 1_100,
            tx_id: beacon_tx,
        },
        &mut full,
    );
    assert!(matches!(
        anchor.radio.post_beacon,
        Some(PostBeaconState::AwaitingTimer(_))
    ));
    out.clear();
    anchor.step(
        NodeInput::Timer {
            now_ms: 1_101,
            timer_id: TimerId::CadPoll { wake_until_ms: 0 },
        },
        &mut out,
    );
    let (at_ms, timer_id) = out
        .iter()
        .find_map(|event| match *event {
            NodeOutput::SetTimer {
                at_ms,
                timer_id:
                    timer @ TimerId::PostBeaconBroadcast {
                        beacon_tx: scheduled,
                    },
            } => {
                assert_eq!(scheduled, beacon_tx);
                Some((at_ms, timer))
            }
            _ => None,
        })
        .expect("timer scheduled after sink accepts output");
    out.clear();
    anchor.step(
        NodeInput::Timer {
            now_ms: at_ms,
            timer_id,
        },
        &mut out,
    );
    assert!(out
        .iter()
        .any(|event| matches!(event, NodeOutput::RadioTx { .. })));
}

#[test]
fn coalesced_sync_flush_enforces_dwell_bucket_at_current_now_ms() {
    let mut anchor = make_agent(90, 1, NodeRoleKind::HilltopAnchor, SimRegime::Us915);
    let mut out = AgentOutputBuf::<16>::new();

    anchor.step_record_tx(
        900,
        1,
        Priority::P1Standard,
        None,
        test_rec_idx(1, 90, 900, 4),
        &[1, 2, 3, 4],
        &mut out,
    );
    complete_tx(&mut anchor, 950, &mut out);
    out.clear();

    let (next_ch, _) = select_tx_channel(
        SimRegime::Us915,
        false,
        anchor.cfg.base_phy.bw_khz() as u32,
        legal_fhss_channels_for_phy(SimRegime::Us915, anchor.cfg.base_phy),
        anchor.reg.fhss_hop_cursor(),
    );
    anchor
        .reg
        .set_us_dwell_used_for_test(next_ch, 1_000, 400_000);
    anchor
        .cursor_handoff
        .record_coalesce_pull(crate::agent::cursor_handoff::CoalesceRequest::simple(0), 0);
    let blocked_before = anchor.stats.legal_tx_blocked;

    anchor.step(
        NodeInput::Timer {
            now_ms: 1_000,
            timer_id: TimerId::FlushCoalescedSync,
        },
        &mut out,
    );

    assert!(!out
        .iter()
        .any(|event| matches!(event, NodeOutput::RadioTx { .. })));
    assert_eq!(anchor.stats.legal_tx_blocked, blocked_before + 1);
}

#[test]
fn s3_on_battery_arms_cad_wakes_on_activity_and_rearms_after_window() {
    let mut cfg = AnchorAgentConfig::default_us915(77, 2, NodeRoleKind::BatteryLeaf);
    cfg.board = BoardTarget::XiaoEsp32S3WioSx1262;
    cfg.power_source = PowerSource::Battery;
    cfg.enable_cad_wake = true;
    let mut leaf = AnchorBeaconedAgent::<16, _>::new_unchecked(cfg, DeterministicTestHash);
    let mut out = AgentOutputBuf::<16>::new();

    leaf.bootstrap(0, &mut out);
    assert_eq!(leaf.radio_mode(), RadioMode::Cad);
    assert_eq!(leaf.power_state(), PowerState::WarmSleep);
    assert!(leaf.sleep_locks().has_lock(SleepLockKind::CadWorArmed));
    assert!(out
        .iter()
        .any(|e| matches!(e, NodeOutput::SetRadioMode(RadioMode::Cad))));

    // Wake on RF activity -> transitions from Cad to bounded RxListen and schedules CadPoll.
    out.clear();
    let freq = cfg.working_freq_hz;
    let phy = cfg.base_phy;
    leaf.step(
        NodeInput::CadActivity {
            now_ms: 500,
            freq_hz: freq,
            phy,
        },
        &mut out,
    );
    assert!(matches!(
        leaf.radio_mode(),
        RadioMode::RxListen {
            freq_hz,
            phy: p,
            until_ms
        } if freq_hz == freq && p == phy && until_ms > 500
    ));
    // MCU stays in WarmSleep while SX1262 demodulates the incoming packet.
    assert_eq!(leaf.power_state(), PowerState::WarmSleep);
    assert!(leaf.sleep_locks().has_lock(SleepLockKind::CadWorArmed));

    let (poll_at, wake_until_ms) = out
        .iter()
        .find_map(|e| match *e {
            NodeOutput::SetTimer {
                at_ms,
                timer_id: TimerId::CadPoll { wake_until_ms },
            } => Some((at_ms, wake_until_ms)),
            _ => None,
        })
        .expect("CadPoll timer scheduled");

    // Early/stale CadPoll before wake_until_ms does not re-arm Cad.
    out.clear();
    leaf.step(
        NodeInput::Timer {
            now_ms: wake_until_ms - 1,
            timer_id: TimerId::CadPoll { wake_until_ms },
        },
        &mut out,
    );
    assert!(matches!(leaf.radio_mode(), RadioMode::RxListen { .. }));

    // Stale CadActivity while already in RxListen is ignored.
    out.clear();
    leaf.step(
        NodeInput::CadActivity {
            now_ms: 510,
            freq_hz: freq,
            phy,
        },
        &mut out,
    );
    assert!(out.is_empty());

    // After the wake window expires, CadPoll re-arms RadioMode::Cad.
    out.clear();
    leaf.step(
        NodeInput::Timer {
            now_ms: poll_at,
            timer_id: TimerId::CadPoll { wake_until_ms },
        },
        &mut out,
    );
    assert_eq!(leaf.radio_mode(), RadioMode::Cad);
    assert_eq!(leaf.power_state(), PowerState::WarmSleep);
    assert!(leaf.sleep_locks().has_lock(SleepLockKind::CadWorArmed));
}

#[test]
fn battery_powered_micro_anchor_behaves_like_battery_node() {
    let mut cfg = AnchorAgentConfig::default_us915(88, 3, NodeRoleKind::MicroAnchor);
    cfg.board = BoardTarget::XiaoEsp32S3WioSx1262;
    cfg.power_source = PowerSource::Battery;
    cfg.enable_cad_wake = true;
    let mut micro = AnchorBeaconedAgent::<16, _>::new_unchecked(cfg, DeterministicTestHash);
    let mut out = AgentOutputBuf::<16>::new();

    micro.bootstrap(0, &mut out);
    assert!(!micro.is_always_on());
    assert!(micro.is_infra_role());
    assert_eq!(micro.radio_mode(), RadioMode::Cad);
    assert_eq!(micro.power_state(), PowerState::WarmSleep);
    assert!(micro.sleep_locks().has_lock(SleepLockKind::CadWorArmed));
}

#[test]
fn s3_cad_output_rejection_does_not_commit_cad_wor_lock() {
    let mut cfg = AnchorAgentConfig::default_us915(89, 4, NodeRoleKind::BatteryLeaf);
    cfg.board = BoardTarget::XiaoEsp32S3WioSx1262;
    cfg.power_source = PowerSource::Battery;
    cfg.enable_cad_wake = true;
    let mut leaf = AnchorBeaconedAgent::<16, _>::new_unchecked(cfg, DeterministicTestHash);
    let mut full = AgentOutputBuf::<0>::new();

    leaf.bootstrap(0, &mut full);
    assert_ne!(leaf.radio_mode(), RadioMode::Cad);
    assert!(!leaf.sleep_locks().has_lock(SleepLockKind::CadWorArmed));

    let mut out = AgentOutputBuf::<16>::new();
    leaf.step(
        NodeInput::Timer {
            now_ms: 1,
            timer_id: TimerId::CadPoll { wake_until_ms: 1 },
        },
        &mut out,
    );
    assert_eq!(leaf.radio_mode(), RadioMode::Cad);
    assert!(leaf.sleep_locks().has_lock(SleepLockKind::CadWorArmed));
}

#[test]
fn cad_wake_disabled_keeps_battery_node_in_sleep() {
    let mut cfg = AnchorAgentConfig::default_us915(90, 5, NodeRoleKind::BatteryLeaf);
    cfg.board = BoardTarget::XiaoEsp32S3WioSx1262;
    cfg.power_source = PowerSource::Battery;
    cfg.enable_cad_wake = false;
    let mut leaf = AnchorBeaconedAgent::<16, _>::new_unchecked(cfg, DeterministicTestHash);
    let mut out = AgentOutputBuf::<16>::new();

    leaf.bootstrap(0, &mut out);
    assert_eq!(leaf.radio_mode(), RadioMode::Sleep);
    assert!(!leaf.sleep_locks().has_lock(SleepLockKind::CadWorArmed));
}

#[test]
fn record_tx_inline_and_body_req_chunk_end_to_end_via_anchor() {
    use crate::records::{RECORD_FLAG_HAS_KEY, RECORD_FLAG_HAS_RECIPIENT, RECORD_FLAG_LATEST_WINS};

    let mut anchor = make_agent(100, 0, NodeRoleKind::HilltopAnchor, SimRegime::Us915);
    let mut sender = make_agent(200, 1, NodeRoleKind::BatteryLeaf, SimRegime::Us915);
    let mut receiver = make_agent(300, 2, NodeRoleKind::BatteryLeaf, SimRegime::Us915);

    let mut out_a = AgentOutputBuf::<16>::new();
    let mut out_s = AgentOutputBuf::<16>::new();
    let mut out_r = AgentOutputBuf::<16>::new();

    anchor.bootstrap(0, &mut out_a);
    sender.bootstrap(0, &mut out_s);
    receiver.bootstrap(0, &mut out_r);
    out_a.clear();
    out_s.clear();
    out_r.clear();

    // 1. Sender emits a small inline record (<= 48 B) with scope_id, kind, key, version, recipient_tag
    let small_body = b"hello-scoped-mesh-record!";
    let idx_small = RecordIndex {
        record_id: [0u8; 16],
        origin_uid: 200,
        ts_delta_ms: 1_500,
        kind: 2,
        scope_id: 77,
        key: 11,
        version: 1,
        recipient_tag: 0xABCD_1234,
        flags: RECORD_FLAG_HAS_KEY | RECORD_FLAG_HAS_RECIPIENT | RECORD_FLAG_LATEST_WINS,
        body_len: small_body.len() as u16,
    };
    sender.step(
        NodeInput::RecordTx {
            now_ms: 1_500,
            event_id: 42,
            priority: Priority::P1Standard,
            dst: None,
            index: idx_small,
            body: small_body,
        },
        &mut out_s,
    );
    let uplink = out_s.iter().find_map(|o| match o {
        NodeOutput::RadioTx {
            bytes,
            len,
            freq_hz,
            phy,
            ..
        } => Some((*bytes, *len, *freq_hz, *phy)),
        _ => None,
    });
    let (up_bytes, up_len, up_freq, up_phy) = uplink.expect("sender emitted RecordTx AppUplink");
    complete_tx(&mut sender, 1_600, &mut out_s);

    // 2. Anchor receives AppUplink -> stores real payload & metadata in anchor.record_store()
    anchor.step(
        NodeInput::RadioRx {
            now_ms: 1_600,
            freq_hz: up_freq,
            phy: up_phy,
            rssi_dbm: -80,
            snr_db_x4: 24,
            bytes: &up_bytes[..up_len],
        },
        &mut out_a,
    );
    let (stored_idx, stored_body) = anchor
        .record_store()
        .get_latest(200, 2, 77, 11)
        .expect("anchor must preserve record payload and metadata");
    assert_eq!(stored_body, small_body);
    assert_eq!(stored_idx.scope_id, 77);
    assert_eq!(stored_idx.recipient_tag, 0xABCD_1234);
    let stored_rid = stored_idx.record_id;
    out_a.clear();

    // 3. Anchor also stores a larger record (> 160 B inline threshold) and serves BODY_REQ -> BODY_CHUNK to receiver
    let big_body = [0x5Au8; 176];
    let idx_big = RecordIndex {
        record_id: RecordIndex::compute_record_id(200, 3, 77, 22, 1, &DeterministicTestHash),
        origin_uid: 200,
        ts_delta_ms: 2_000,
        kind: 3,
        scope_id: 77,
        key: 22,
        version: 1,
        recipient_tag: 0,
        flags: RECORD_FLAG_HAS_KEY | RECORD_FLAG_LATEST_WINS,
        body_len: big_body.len() as u16,
    };
    anchor.step(
        NodeInput::RecordTx {
            now_ms: 2_000,
            event_id: 43,
            priority: Priority::P1Standard,
            dst: None,
            index: idx_big,
            body: &big_body,
        },
        &mut out_a,
    );
    complete_tx(&mut anchor, 2_100, &mut out_a);
    out_a.clear();

    // Anchor bursts both records to receiver via DataBundle
    assert!(anchor.start_bundle_burst(
        2_200,
        0,
        anchor.mmr.head_seq,
        4,
        300,
        PhyLeaseToken::Base,
        false,
        crate::iblt::ScopeMask64::ALL,
        &mut out_a,
    ));
    let bundle_tx = out_a.iter().find_map(|o| match o {
        NodeOutput::RadioTx {
            bytes,
            len,
            freq_hz,
            phy,
            ..
        } => Some((*bytes, *len, *freq_hz, *phy)),
        _ => None,
    });
    let (b_bytes, b_len, b_freq, b_phy) = bundle_tx.expect("anchor emitted DataBundle");
    complete_tx(&mut anchor, 2_300, &mut out_a);
    out_a.clear();

    // Receiver ingests DataBundle -> immediately delivers small inline record AND emits BODY_REQ for big record
    receiver.step(
        NodeInput::RadioRx {
            now_ms: 2_300,
            freq_hz: b_freq,
            phy: b_phy,
            rssi_dbm: -80,
            snr_db_x4: 24,
            bytes: &b_bytes[..b_len],
        },
        &mut out_r,
    );
    let delivered_small = out_r.iter().find_map(|o| match o {
        NodeOutput::RecordDeliver { event_id, envelope } if *event_id == 42 => Some(*envelope),
        _ => None,
    });
    let env_small = delivered_small.expect("receiver delivered inline RecordDeliver");
    assert_eq!(env_small.index.record_id, stored_rid);
    assert_eq!(env_small.index.scope_id, 77);
    assert_eq!(env_small.index.recipient_tag, 0xABCD_1234);
    assert_eq!(env_small.body_slice(), small_body);

    let body_req_tx = out_r.iter().find_map(|o| match o {
        NodeOutput::RadioTx {
            bytes,
            len,
            freq_hz,
            phy,
            ..
        } => Some((*bytes, *len, *freq_hz, *phy)),
        _ => None,
    });
    let (rq_bytes, rq_len, rq_freq, rq_phy) = body_req_tx.expect("receiver emitted BODY_REQ");
    complete_tx(&mut receiver, 2_400, &mut out_r);
    out_r.clear();

    // Anchor serves BODY_REQ -> emits BODY_CHUNK
    anchor.step(
        NodeInput::RadioRx {
            now_ms: 2_400,
            freq_hz: rq_freq,
            phy: rq_phy,
            rssi_dbm: -80,
            snr_db_x4: 24,
            bytes: &rq_bytes[..rq_len],
        },
        &mut out_a,
    );
    let chunk_tx = out_a.iter().find_map(|o| match o {
        NodeOutput::RadioTx {
            bytes,
            len,
            freq_hz,
            phy,
            ..
        } => Some((*bytes, *len, *freq_hz, *phy)),
        _ => None,
    });
    let (ch_bytes, ch_len, ch_freq, ch_phy) = chunk_tx.expect("anchor emitted BODY_CHUNK");

    // Receiver ingests BODY_CHUNK -> delivers full 96 B record!
    receiver.step(
        NodeInput::RadioRx {
            now_ms: 2_500,
            freq_hz: ch_freq,
            phy: ch_phy,
            rssi_dbm: -80,
            snr_db_x4: 24,
            bytes: &ch_bytes[..ch_len],
        },
        &mut out_r,
    );
    let delivered_big = out_r.iter().find_map(|o| match o {
        NodeOutput::RecordDeliver { event_id, envelope } if *event_id == 43 => Some(*envelope),
        _ => None,
    });
    let env_big = delivered_big.expect("receiver delivered chunked RecordDeliver");
    assert_eq!(env_big.body_slice(), &big_body);
}

#[test]
fn scoped_aead_opaque_anchor_and_join_pow_admission() {
    use crate::identity::DeterministicTestVerifier;
    use crate::records::{RECORD_FLAG_ENCRYPTED, RECORD_FLAG_HAS_KEY};

    let mut anchor = make_agent(10, 0, NodeRoleKind::HilltopAnchor, SimRegime::Us915);
    let mut alice = make_agent(20, 1, NodeRoleKind::BatteryLeaf, SimRegime::Us915);
    let mut bob = make_agent(30, 2, NodeRoleKind::BatteryLeaf, SimRegime::Us915);
    let mut out_a = AgentOutputBuf::<16>::new();
    let mut out_al = AgentOutputBuf::<16>::new();
    let mut out_b = AgentOutputBuf::<16>::new();

    anchor.bootstrap(0, &mut out_a);
    alice.bootstrap(0, &mut out_al);
    bob.bootstrap(0, &mut out_b);
    out_a.clear();
    out_al.clear();
    out_b.clear();

    // 1. ScopedAead: Alice and Bob share scope 99 key; opaque Anchor does NOT.
    let scope_key = [0x3Cu8; 32];
    assert!(alice.register_scope_key(99, scope_key));
    assert!(bob.register_scope_key(99, scope_key));

    // Seed neighbor SNR so Alice uses DirectP2p ScopedAead to Bob
    alice.record_neighbor(30, false, 48, 1_000);
    let secret = b"top-secret-board-message";
    let idx = RecordIndex {
        record_id: [0u8; 16],
        origin_uid: 20,
        ts_delta_ms: 1_000,
        kind: 2,
        scope_id: 99,
        key: 1,
        version: 1,
        recipient_tag: 0,
        flags: RECORD_FLAG_HAS_KEY | RECORD_FLAG_ENCRYPTED,
        body_len: secret.len() as u16,
    };
    alice.step(
        NodeInput::RecordTx {
            now_ms: 1_000,
            event_id: 500,
            priority: Priority::P1Standard,
            dst: Some(30),
            index: idx,
            body: secret,
        },
        &mut out_al,
    );
    let (wire, wlen, freq, phy) = out_al
        .iter()
        .find_map(|o| match o {
            NodeOutput::RadioTx {
                bytes,
                len,
                freq_hz,
                phy,
                ..
            } => Some((*bytes, *len, *freq_hz, *phy)),
            _ => None,
        })
        .expect("alice emitted ScopedAead DirectP2p");

    // Verify ciphertext does NOT contain cleartext secret
    assert!(!wire[..wlen].windows(secret.len()).any(|w| w == secret));

    // Opaque anchor fails closed (0 RecordDeliver)
    anchor.step(
        NodeInput::RadioRx {
            now_ms: 1_100,
            freq_hz: freq,
            phy,
            rssi_dbm: -75,
            snr_db_x4: 32,
            bytes: &wire[..wlen],
        },
        &mut out_a,
    );
    assert!(!out_a
        .iter()
        .any(|o| matches!(o, NodeOutput::RecordDeliver { .. })));

    // Bob opens ScopedAead frame and receives plaintext!
    bob.step(
        NodeInput::RadioRx {
            now_ms: 1_100,
            freq_hz: freq,
            phy,
            rssi_dbm: -75,
            snr_db_x4: 32,
            bytes: &wire[..wlen],
        },
        &mut out_b,
    );
    let env = out_b
        .iter()
        .find_map(|o| match o {
            NodeOutput::RecordDeliver { envelope, .. } => Some(*envelope),
            _ => None,
        })
        .expect("bob decrypted ScopedAead record");
    assert_eq!(env.body_slice(), secret);

    // Replay of exact same ScopedAead frame is rejected by Bob's ReplayWindow
    out_b.clear();
    let before_rejects = bob.telemetry_stats().spam_rejected;
    bob.step(
        NodeInput::RadioRx {
            now_ms: 1_200,
            freq_hz: freq,
            phy,
            rssi_dbm: -75,
            snr_db_x4: 32,
            bytes: &wire[..wlen],
        },
        &mut out_b,
    );
    assert_eq!(bob.telemetry_stats().spam_rejected, before_rejects + 1);
    assert!(!out_b
        .iter()
        .any(|o| matches!(o, NodeOutput::RecordDeliver { .. })));

    // 2. SignedDiscoveryAdvert Ed25519 signature verification
    let anchor_pk = [0x77u8; 32];
    assert!(bob.register_peer_pubkey(10, anchor_pk));
    let mut bad_adv = SignedDiscoveryAdvert {
        repeater_id: 1,
        working_freq_hz: 906_875_000,
        working_phy: 2,
        tdma_phase_ms: 10_000,
        frame_len_ms: 55_000,
        epoch: 1,
        pow_bits: 8,
        epoch_challenge: [1, 2, 3],
        cap_bitmap: 0x01,
        ed25519_sig: [0xEE; 64], // invalid sig
    };
    let mut adv_body = [0u8; SIGNED_DISCOVERY_ADVERT_LEN];
    bad_adv.encode(&mut adv_body);
    let adv_hdr = FrameHeader {
        msg_type: MsgType::DiscoveryAdvert as u8,
        proto_ver: PROTO_VER_BASELINE,
        src_node: 10,
        dst_node: u32::MAX,
        epoch: 1,
        flags_suite: 0x01,
        scope_id: None,
    };
    let mut adv_frame = [0u8; MAX_INNER_MTU];
    let adv_len =
        encode_frame(HeaderProfile::Baseline, &adv_hdr, &adv_body, &mut adv_frame).unwrap();
    let rejects_before = bob.telemetry_stats().spam_rejected;
    bob.step(
        NodeInput::RadioRx {
            now_ms: 1_300,
            freq_hz: freq,
            phy,
            rssi_dbm: -80,
            snr_db_x4: 24,
            bytes: &adv_frame[..adv_len],
        },
        &mut out_b,
    );
    assert_eq!(bob.telemetry_stats().spam_rejected, rejects_before + 1);

    // Valid signature passes
    let mut raw_body = [0u8; crate::discovery::SIGNED_DISCOVERY_BODY_LEN];
    bad_adv.encode_body(&mut raw_body);
    bad_adv.ed25519_sig = DeterministicTestVerifier::sign(&anchor_pk, &raw_body);
    bad_adv.encode(&mut adv_body);
    let adv_len2 =
        encode_frame(HeaderProfile::Baseline, &adv_hdr, &adv_body, &mut adv_frame).unwrap();
    bob.step(
        NodeInput::RadioRx {
            now_ms: 1_400,
            freq_hz: freq,
            phy,
            rssi_dbm: -80,
            snr_db_x4: 24,
            bytes: &adv_frame[..adv_len2],
        },
        &mut out_b,
    );
    assert_eq!(bob.telemetry_stats().spam_rejected, rejects_before + 1);

    // 3. JoinReq PoW admission derives RepTier::PowBacked in JoinAdmissionTable
    assert_eq!(anchor.join_admission.lookup_tier(20), RepTier::Unverified);
    complete_tx(&mut alice, 1_500, &mut out_al);
    out_al.clear();
    alice.send_join_req_on_channel(1_600, anchor.cfg.node_uid, true, false, &mut out_al);
    let (jbytes, jlen, jfreq, jphy) = out_al
        .iter()
        .find_map(|o| match o {
            NodeOutput::RadioTx {
                bytes,
                len,
                freq_hz,
                phy,
                ..
            } => Some((*bytes, *len, *freq_hz, *phy)),
            _ => None,
        })
        .expect("alice emitted PoW-solved JoinReq");
    out_a.clear();
    anchor.step(
        NodeInput::RadioRx {
            now_ms: 1_700,
            freq_hz: jfreq,
            phy: jphy,
            rssi_dbm: -75,
            snr_db_x4: 24,
            bytes: &jbytes[..jlen],
        },
        &mut out_a,
    );
    assert_eq!(anchor.join_admission.lookup_tier(20), RepTier::PowBacked);
}

#[test]
fn leaf_stays_awake_for_body_chunk_and_anchor_waits_to_advertise_until_body_arrives() {
    let mut cfg_a1 = AnchorAgentConfig::default_us915(10, 0, NodeRoleKind::HilltopAnchor);
    cfg_a1.enable_cell_tdma = false;
    let mut anchor1: AnchorBeaconedAgent<32, crate::identity::DeterministicTestHash> =
        AnchorBeaconedAgent::new_unchecked(cfg_a1, crate::identity::DeterministicTestHash);
    let mut cfg_a2 = AnchorAgentConfig::default_us915(11, 1, NodeRoleKind::HilltopAnchor);
    cfg_a2.enable_cell_tdma = false;
    let mut anchor2: AnchorBeaconedAgent<32, crate::identity::DeterministicTestHash> =
        AnchorBeaconedAgent::new_unchecked(cfg_a2, crate::identity::DeterministicTestHash);
    let mut cfg_leaf = AnchorAgentConfig::default_us915(20, 2, NodeRoleKind::BatteryLeaf);
    cfg_leaf.enable_cell_tdma = false;
    let mut leaf: AnchorBeaconedAgent<32, crate::identity::DeterministicTestHash> =
        AnchorBeaconedAgent::new_unchecked(cfg_leaf, crate::identity::DeterministicTestHash);

    let mut out = AgentOutputBuf::<16>::new();
    anchor1.bootstrap(0, &mut out);
    out.clear();
    anchor2.bootstrap(0, &mut out);
    out.clear();
    leaf.bootstrap(0, &mut out);

    // Originate a 110 B (> INLINE_BODY_MAX_LEN = 48 B) record at anchor1
    let large_body = [0xABu8; 176];
    let idx = RecordIndex {
        record_id: RecordIndex::compute_record_id(
            10,
            1,
            7,
            10,
            1,
            &crate::identity::DeterministicTestHash,
        ),
        origin_uid: 10,
        ts_delta_ms: 1_000,
        kind: 1,
        scope_id: 7,
        key: 10,
        version: 1,
        recipient_tag: 0,
        flags: crate::records::RECORD_FLAG_HAS_KEY | crate::records::RECORD_FLAG_LATEST_WINS,
        body_len: large_body.len() as u16,
    };
    out.clear();
    anchor1.step(
        NodeInput::RecordTx {
            now_ms: 1_000,
            event_id: 501,
            priority: Priority::P1Standard,
            dst: None,
            index: idx,
            body: &large_body,
        },
        &mut out,
    );
    let tx_id = out
        .iter()
        .find_map(|o| match *o {
            NodeOutput::RadioTx { tx_id, .. } => Some(tx_id),
            _ => None,
        })
        .expect("anchor1 transmitted RecordTx");
    out.clear();
    anchor1.step(
        NodeInput::TxDone {
            now_ms: 1_050,
            tx_id,
        },
        &mut out,
    );

    // Simulate anchor1 sending an at_head DataBundle burst (index-only for >48 B) to leaf
    out.clear();
    let started = anchor1.start_bundle_burst(
        1_100,
        0,
        anchor1.mmr.head_seq,
        4,
        20,
        PhyLeaseToken::Base,
        false,
        crate::iblt::ScopeMask64::ALL,
        &mut out,
    );
    assert!(started);
    let (bundle_bytes, bundle_len, b_tx_id, b_freq, b_phy) = out
        .iter()
        .find_map(|o| match *o {
            NodeOutput::RadioTx {
                tx_id,
                freq_hz,
                phy,
                tx_power_cb: _,
                bytes,
                len,
            } => Some((bytes, len, tx_id, freq_hz, phy)),
            _ => None,
        })
        .expect("anchor1 emitted index-only DataBundle");
    out.clear();
    anchor1.step(
        NodeInput::TxDone {
            now_ms: 1_150,
            tx_id: b_tx_id,
        },
        &mut out,
    );

    // Leaf receives index-only DataBundle: MUST emit BODY_REQ and MUST stay in RxListen (NOT Sleep!)
    let mut out_leaf = AgentOutputBuf::<16>::new();
    leaf.step(
        NodeInput::RadioRx {
            now_ms: 1_160,
            freq_hz: b_freq,
            phy: b_phy,
            rssi_dbm: -70,
            snr_db_x4: 32,
            bytes: &bundle_bytes[..bundle_len],
        },
        &mut out_leaf,
    );
    let (req_bytes, req_len, req_tx_id, req_freq, req_phy) = out_leaf
        .iter()
        .find_map(|o| match *o {
            NodeOutput::RadioTx {
                tx_id,
                freq_hz,
                phy,
                tx_power_cb: _,
                bytes,
                len,
            } => Some((bytes, len, tx_id, freq_hz, phy)),
            _ => None,
        })
        .expect("leaf emitted BODY_REQ");
    out_leaf.clear();
    leaf.step(
        NodeInput::TxDone {
            now_ms: 1_200,
            tx_id: req_tx_id,
        },
        &mut out_leaf,
    );
    assert!(
        matches!(leaf.radio_mode(), RadioMode::RxListen { .. }),
        "leaf must remain in RxListen awaiting BODY_CHUNK, got {:?}",
        leaf.radio_mode()
    );

    // Anchor1 responds with BODY_CHUNK -> leaf receives full 110 B RecordDeliver
    out.clear();
    anchor1.step(
        NodeInput::RadioRx {
            now_ms: 1_210,
            freq_hz: req_freq,
            phy: req_phy,
            rssi_dbm: -70,
            snr_db_x4: 32,
            bytes: &req_bytes[..req_len],
        },
        &mut out,
    );
    let (chk_bytes, chk_len, chk_freq, chk_phy) = out
        .iter()
        .find_map(|o| match *o {
            NodeOutput::RadioTx {
                freq_hz,
                phy,
                bytes,
                len,
                ..
            } => Some((bytes, len, freq_hz, phy)),
            _ => None,
        })
        .expect("anchor1 emitted BODY_CHUNK");
    out_leaf.clear();
    leaf.step(
        NodeInput::RadioRx {
            now_ms: 1_250,
            freq_hz: chk_freq,
            phy: chk_phy,
            rssi_dbm: -70,
            snr_db_x4: 32,
            bytes: &chk_bytes[..chk_len],
        },
        &mut out_leaf,
    );
    let delivered = out_leaf.iter().find_map(|o| match o {
        NodeOutput::RecordDeliver { envelope, .. } => Some(*envelope),
        _ => None,
    });
    let env = delivered.expect("leaf delivered full 110 B record after BODY_CHUNK");
    assert_eq!(env.body_slice(), &large_body);

    // Anchor2 receiving the same index-only DataBundle MUST NOT advance mmr.head_seq until BODY_CHUNK arrives
    let mut out_a2 = AgentOutputBuf::<16>::new();
    anchor2.step(
        NodeInput::RadioRx {
            now_ms: 1_160,
            freq_hz: b_freq,
            phy: b_phy,
            rssi_dbm: -70,
            snr_db_x4: 32,
            bytes: &bundle_bytes[..bundle_len],
        },
        &mut out_a2,
    );
    assert_eq!(
        anchor2.mmr.head_seq, 0,
        "anchor2 must not advertise >48 B record in MMR before BODY_CHUNK arrives"
    );
    let a2_req_tx = out_a2
        .iter()
        .find_map(|o| match *o {
            NodeOutput::RadioTx { tx_id, .. } => Some(tx_id),
            _ => None,
        })
        .expect("anchor2 emitted BODY_REQ");
    out_a2.clear();
    anchor2.step(
        NodeInput::TxDone {
            now_ms: 1_200,
            tx_id: a2_req_tx,
        },
        &mut out_a2,
    );
    // Deliver BODY_CHUNK to anchor2 -> now anchor2 stores body AND advances mmr.head_seq!
    let mut a2_chk_hdr = FrameHeader {
        msg_type: MsgType::DirectP2p as u8,
        proto_ver: PROTO_VER_BASELINE,
        src_node: 10,
        dst_node: 11,
        epoch: 1,
        flags_suite: 0x01,
        scope_id: None,
    };
    let (_, raw_chk_body) = decode_frame(HeaderProfile::Baseline, &chk_bytes[..chk_len]).unwrap();
    let mut a2_chk_frame = [0u8; MAX_INNER_MTU];
    let a2_chk_len = encode_frame(
        HeaderProfile::Baseline,
        &a2_chk_hdr,
        raw_chk_body,
        &mut a2_chk_frame,
    )
    .unwrap();
    a2_chk_hdr.epoch = 1;
    let _ = a2_chk_hdr;
    out_a2.clear();
    anchor2.step(
        NodeInput::RadioRx {
            now_ms: 1_260,
            freq_hz: chk_freq,
            phy: chk_phy,
            rssi_dbm: -70,
            snr_db_x4: 32,
            bytes: &a2_chk_frame[..a2_chk_len],
        },
        &mut out_a2,
    );
    assert_eq!(
        anchor2.mmr.head_seq, 1,
        "anchor2 must advance MMR once BODY_CHUNK is stored"
    );
    assert_eq!(
        anchor2.record_store().get(&idx.record_id).map(|(_, b)| b),
        Some(large_body.as_slice())
    );
}

#[test]
fn require_signed_discovery_fails_closed_for_unknown_peers() {
    let mut leaf: AnchorBeaconedAgent<16, crate::identity::DeterministicTestHash> =
        AnchorBeaconedAgent::new_unchecked(
            AnchorAgentConfig::default_us915(20, 1, NodeRoleKind::BatteryLeaf),
            crate::identity::DeterministicTestHash,
        );
    leaf.set_require_signed_discovery(true);

    let adv = SignedDiscoveryAdvert {
        repeater_id: 1,
        working_freq_hz: 906_875_000,
        working_phy: 2,
        tdma_phase_ms: 10_000,
        frame_len_ms: 60_000,
        epoch: 1,
        pow_bits: 8,
        epoch_challenge: [1, 2, 3],
        cap_bitmap: 0x01,
        ed25519_sig: [0x5A; 64],
    };
    let mut body = [0u8; SIGNED_DISCOVERY_ADVERT_LEN];
    adv.encode(&mut body);
    let hdr = FrameHeader {
        msg_type: MsgType::DiscoveryAdvert as u8,
        proto_ver: PROTO_VER_BASELINE,
        src_node: 999, // unregistered peer
        dst_node: u32::MAX,
        epoch: 1,
        flags_suite: 0x01,
        scope_id: None,
    };
    let mut frame = [0u8; MAX_INNER_MTU];
    let len = encode_frame(HeaderProfile::Baseline, &hdr, &body, &mut frame).unwrap();

    let mut out = AgentOutputBuf::<16>::new();
    leaf.step(
        NodeInput::RadioRx {
            now_ms: 500,
            freq_hz: 906_875_000,
            phy: PhyModulation::SHORT_FAST,
            rssi_dbm: -70,
            snr_db_x4: 28,
            bytes: &frame[..len],
        },
        &mut out,
    );
    assert_eq!(leaf.stats.spam_rejected, 1);
    assert!(leaf.leaf_sync.best_anchor_cell_id().is_none());
    let mut hill = make_agent(0x3300, 0, NodeRoleKind::HilltopAnchor, SimRegime::Us915);
    hill.set_require_signed_discovery(true);
    hill.step_radio_rx(
        500,
        906_875_000,
        PhyModulation::SHORT_FAST,
        -70,
        28,
        &frame[..len],
        &mut out,
    );
    assert_eq!(hill.stats.spam_rejected, 1);
    assert!(hill.lookup_neighbor_snr_x4(hdr.src_node, 500).is_none());
}

#[test]
fn active_chat_window_holds_rx_listen_and_returns_to_deep_sleep_on_expiry_and_reset() {
    let mut cfg = AnchorAgentConfig::default_us915(0x3001, 1, NodeRoleKind::BatteryLeaf);
    cfg.active_chat_hold_ms = 30_000;
    let mut leaf =
        AnchorBeaconedAgent::<16, DeterministicTestHash>::new_unchecked(cfg, DeterministicTestHash);
    let mut out = AgentOutputBuf::<16>::new();

    // Initially a battery leaf starts in sleep.
    assert!(!leaf.is_active_chat(1_000));
    assert_eq!(leaf.radio_mode(), RadioMode::Sleep);

    // Explicit enter_active_chat opens RxListen and schedules ActiveChatEnd.
    leaf.enter_active_chat(1_000, 30_000, &mut out);
    assert!(leaf.is_active_chat(1_000));
    assert!(matches!(leaf.radio_mode(), RadioMode::RxListen { .. }));
    let end_timer = out
        .iter()
        .find_map(|o| match *o {
            NodeOutput::SetTimer {
                at_ms,
                timer_id: t @ TimerId::ActiveChatEnd { .. },
            } => Some((at_ms, t)),
            _ => None,
        })
        .expect("enter_active_chat must schedule ActiveChatEnd");
    assert_eq!(end_timer.0, 31_000);

    // ActiveChatEnd fires -> clears active chat and returns battery leaf to Sleep.
    out.clear();
    leaf.step(
        NodeInput::Timer {
            now_ms: end_timer.0,
            timer_id: end_timer.1,
        },
        &mut out,
    );
    assert!(!leaf.is_active_chat(31_000));
    assert_eq!(leaf.radio_mode(), RadioMode::Sleep);

    // Sending a RecordTx while active_chat_hold_ms > 0 auto-arms Active Chat.
    out.clear();
    let idx = RecordIndex {
        record_id: [0x42; 16],
        origin_uid: 0x3001,
        ts_delta_ms: 40_000,
        kind: 2, // Chat
        scope_id: 1,
        key: 0,
        version: 0,
        recipient_tag: 0,
        flags: 0,
        body_len: 5,
    };
    leaf.step(
        NodeInput::RecordTx {
            now_ms: 40_000,
            event_id: 99,
            index: idx,
            body: b"hello",
            priority: Priority::P1Standard,
            dst: None,
        },
        &mut out,
    );
    assert!(leaf.is_active_chat(40_000));

    // Hard reset clears active chat hold atomically.
    leaf.reset_with_config_unchecked(cfg, DeterministicTestHash);
    assert!(!leaf.is_active_chat(40_000));
    assert_eq!(leaf.radio_mode(), RadioMode::Sleep);
}

#[test]
fn local_group_schedule_wakes_with_calibrated_rc_under_one_percent_and_resyncs_phase() {
    use crate::rtc_margin::{ClockSource, RC_CALIBRATED_FLOOR_PPM, RC_STOCK_FALLBACK_PPM};

    let mut cfg = AnchorAgentConfig::default_us915(0x3002, 2, NodeRoleKind::BatteryLeaf);
    cfg.clock_source = ClockSource::UncalibratedRc;
    let mut leaf =
        AnchorBeaconedAgent::<16, DeterministicTestHash>::new_unchecked(cfg, DeterministicTestHash);
    let mut out = AgentOutputBuf::<16>::new();

    // Uncalibrated RC starts at stock 7% fallback (70,000 ppm).
    assert_eq!(
        leaf.effective_clock_source().effective_ppm(),
        RC_STOCK_FALLBACK_PPM
    );

    // Join a 60-second local group schedule (scope 7, slot offset 10s, 250ms active window).
    assert!(leaf.join_local_group_schedule(1_000, 7, 60_000, 10_000, 250, &mut out));
    let uncal_wake = out
        .iter()
        .find_map(|o| match *o {
            NodeOutput::SetTimer {
                at_ms,
                timer_id: TimerId::LocalGroupWake { scope_id: 7 },
            } => Some(at_ms),
            _ => None,
        })
        .expect("join_local_group_schedule must schedule LocalGroupWake");
    // Uncalibrated RC 7% two-sided drift over 60s = 8,402ms guard -> wakes early (~1,598ms).
    assert!(
        uncal_wake <= 6_000,
        "uncalibrated RC guard must be wide: wake={uncal_wake}"
    );

    // Feed 4 clean RC calibrations (~1500 ppm drift, ~0.15%) -> estimator converges to 0.5% (< 1%)!
    let mut period = 1_000_000u32;
    for i in 0..4u32 {
        let next_period = period + 1_500;
        let est = leaf.observe_rc_calibration(10_000 + i * 20_000, period, next_period);
        period = next_period;
        if i == 3 {
            assert_eq!(est.fast_ppm, Some(RC_CALIBRATED_FLOOR_PPM));
        }
    }
    let cal_ppm = leaf.effective_clock_source().effective_ppm();
    assert!(
        cal_ppm < 10_000,
        "calibrated RC must converge under 1% (10,000 ppm), got {cal_ppm}"
    );
    assert_eq!(cal_ppm, RC_CALIBRATED_FLOOR_PPM);

    // Fire LocalGroupWake at uncal_wake -> now calibrated, re-tightens onto the 10_000 ms slot
    // (`10_000 - 602 = 9_398 ms`), and firing at `9_398 ms` advances to the 70_000 ms slot (`69_398 ms`).
    out.clear();
    leaf.step(
        NodeInput::Timer {
            now_ms: uncal_wake,
            timer_id: TimerId::LocalGroupWake { scope_id: 7 },
        },
        &mut out,
    );
    assert!(matches!(leaf.radio_mode(), RadioMode::RxListen { .. }));
    let tightened_wake = out
        .iter()
        .find_map(|o| match *o {
            NodeOutput::SetTimer {
                at_ms,
                timer_id: TimerId::LocalGroupWake { scope_id: 7 },
            } => Some(at_ms),
            _ => None,
        })
        .expect("LocalGroupWake must reschedule next wake");
    assert!(
        (9_000..10_000).contains(&tightened_wake),
        "calibrated RC should tighten onto nominal 10_000 ms slot, got {tightened_wake}"
    );

    out.clear();
    leaf.step(
        NodeInput::Timer {
            now_ms: tightened_wake,
            timer_id: TimerId::LocalGroupWake { scope_id: 7 },
        },
        &mut out,
    );
    let next_wake = out
        .iter()
        .find_map(|o| match *o {
            NodeOutput::SetTimer {
                at_ms,
                timer_id: TimerId::LocalGroupWake { scope_id: 7 },
            } => Some(at_ms),
            _ => None,
        })
        .expect("LocalGroupWake must reschedule next period");
    assert!(
        (69_000..70_000).contains(&next_wake),
        "calibrated RC next-period wake should be within ~1% of 70_000 ms slot, got {next_wake}"
    );

    // Phase resync pulls schedule back onto a peer's slightly shifted timeslot (+180 ms).
    leaf.resync_local_group_phase(7, 70_180);
    let sched = leaf.local_group_schedule(7).expect("schedule still active");
    assert_eq!(sched.last_phase_sync_ms, 70_180);
    assert_eq!(sched.phase_offset_correction_ms, 180);

    // An RC outlier glitch (>= 62,000 ppm) fails closed back to 7% stock fallback!
    leaf.observe_rc_calibration(90_000, period, period + 70_000);
    assert_eq!(
        leaf.effective_clock_source().effective_ppm(),
        RC_STOCK_FALLBACK_PPM
    );
}

#[test]
fn missing_part_ui_feedback_hooks_emit_history_gap_body_missing_and_uplink_status() {
    // 1. UplinkStatus::Failed when retries are exhausted without a LinkAck,
    //    and UplinkStatus::Acked when a LinkAck arrives (deduplicated on duplicate acks).
    let mut cfg = AnchorAgentConfig::default_us915(0x4001, 1, NodeRoleKind::BatteryLeaf);
    cfg.uplink_retry_limit = 1;
    let mut leaf =
        AnchorBeaconedAgent::<16, DeterministicTestHash>::new_unchecked(cfg, DeterministicTestHash);
    let mut out = AgentOutputBuf::<16>::new();

    leaf.step(
        NodeInput::RecordTx {
            now_ms: 1_000,
            event_id: 77,
            priority: Priority::P1Standard,
            dst: None,
            index: test_rec_idx(77, 0x4001, 1_000, 4),
            body: b"ping",
        },
        &mut out,
    );
    let gen77 = out
        .iter()
        .find_map(|o| match *o {
            NodeOutput::SetTimer {
                timer_id: TimerId::UplinkAckCheck { gen, .. },
                ..
            } => Some(gen),
            _ => None,
        })
        .expect("UplinkAckCheck scheduled for event 77");
    complete_tx(&mut leaf, 1_100, &mut out);
    // Attempt 0 times out -> schedules retry attempt 1 -> attempt 1 times out -> UplinkStatus::Failed.
    out.clear();
    leaf.step(
        NodeInput::Timer {
            now_ms: 2_000,
            timer_id: TimerId::UplinkAckCheck {
                event_id: 77,
                attempt: 0,
                gen: gen77,
            },
        },
        &mut out,
    );
    out.clear();
    leaf.step(
        NodeInput::Timer {
            now_ms: 3_500,
            timer_id: TimerId::AppOriginRetry {
                event_id: 77,
                attempt: 1,
                gen: gen77,
            },
        },
        &mut out,
    );
    complete_tx(&mut leaf, 3_600, &mut out);
    out.clear();
    leaf.step(
        NodeInput::Timer {
            now_ms: 5_000,
            timer_id: TimerId::UplinkAckCheck {
                event_id: 77,
                attempt: 1,
                gen: gen77,
            },
        },
        &mut out,
    );
    assert!(out.iter().any(|o| matches!(
        o,
        NodeOutput::UplinkStatus {
            event_id: 77,
            status: UplinkDeliveryStatus::Failed
        }
    )));

    // Second uplink gets confirmed by a LinkAck -> emits UplinkStatus::Acked exactly once.
    out.clear();
    leaf.step(
        NodeInput::RecordTx {
            now_ms: 10_000,
            event_id: 78,
            priority: Priority::P1Standard,
            dst: None,
            index: test_rec_idx(78, 0x4001, 10_000, 6),
            body: b"ack-me",
        },
        &mut out,
    );
    complete_tx(&mut leaf, 10_100, &mut out);
    let mut ack_body = [0u8; 9];
    ack_body[0] = DIRECT_P2P_SUBTYPE_LINK_ACK;
    ack_body[1..5].copy_from_slice(&78u32.to_le_bytes());
    ack_body[5..9].copy_from_slice(&1u32.to_le_bytes());
    let ack_hdr = FrameHeader {
        msg_type: MsgType::DirectP2p as u8,
        proto_ver: PROTO_VER_BASELINE,
        src_node: 0xA000,
        dst_node: 0x4001,
        epoch: 1,
        flags_suite: 0x01,
        scope_id: None,
    };
    let mut ack_frame = [0u8; MAX_INNER_MTU];
    let ack_len =
        encode_frame(HeaderProfile::Baseline, &ack_hdr, &ack_body, &mut ack_frame).unwrap();
    out.clear();
    leaf.step(
        NodeInput::RadioRx {
            now_ms: 10_200,
            freq_hz: 906_875_000,
            phy: PhyModulation::SHORT_FAST,
            rssi_dbm: -70,
            snr_db_x4: 32,
            bytes: &ack_frame[..ack_len],
        },
        &mut out,
    );
    assert!(out.iter().any(|o| matches!(
        o,
        NodeOutput::UplinkStatus {
            event_id: 78,
            status: UplinkDeliveryStatus::Acked
        }
    )));
    // Duplicate LinkAck must NOT emit a second UplinkStatus::Acked.
    out.clear();
    leaf.step(
        NodeInput::RadioRx {
            now_ms: 10_300,
            freq_hz: 906_875_000,
            phy: PhyModulation::SHORT_FAST,
            rssi_dbm: -70,
            snr_db_x4: 32,
            bytes: &ack_frame[..ack_len],
        },
        &mut out,
    );
    assert!(!out
        .iter()
        .any(|o| matches!(o, NodeOutput::UplinkStatus { .. })));

    // 2. HistoryGap emitted when a targeted sparse-fallback DataBundle skips pruned history
    //    (e.g., leaf cursor = 0, anchor oldest_seq = 50 -> base_seq = 50).
    let bh = DataBundleHeader {
        cell_id: 0xA000,
        base_seq: 50,
        count: 1,
        flags: crate::codec::FLAG_CHUNKED,
    };
    let ch = crate::codec::ChunkHeader {
        bundle_id: 9,
        chunk_idx: 0,
        total_chunks: 1,
    };
    let mut b_body = [0u8; crate::codec::DATA_BUNDLE_HDR_LEN + crate::codec::CHUNK_HDR_LEN + 7];
    let mut bh_bytes = [0u8; crate::codec::DATA_BUNDLE_HDR_LEN];
    bh.encode(&mut bh_bytes);
    b_body[0..crate::codec::DATA_BUNDLE_HDR_LEN].copy_from_slice(&bh_bytes);
    let mut ch_bytes = [0u8; crate::codec::CHUNK_HDR_LEN];
    ch.encode(&mut ch_bytes);
    b_body[crate::codec::DATA_BUNDLE_HDR_LEN
        ..crate::codec::DATA_BUNDLE_HDR_LEN + crate::codec::CHUNK_HDR_LEN]
        .copy_from_slice(&ch_bytes);
    let off = crate::codec::DATA_BUNDLE_HDR_LEN + crate::codec::CHUNK_HDR_LEN;
    b_body[off..off + 4].copy_from_slice(&51u32.to_le_bytes()); // batch_end_seq = 51
    b_body[off + 4..off + 6].copy_from_slice(&0u16.to_le_bytes()); // cnt = 0
    b_body[off + 6] = BUNDLE_PAD_RECORD_V1; // canonical indexed bundle pad
    let b_hdr = FrameHeader {
        msg_type: MsgType::DataBundle as u8,
        proto_ver: PROTO_VER_BASELINE,
        src_node: 0xA000,
        dst_node: 0x4001,
        epoch: 1,
        flags_suite: 0x01 | FLAG_BUNDLE_SPARSE_FALLBACK | FLAG_BUNDLE_AT_HEAD,
        scope_id: None,
    };
    let mut b_frame = [0u8; MAX_INNER_MTU];
    let b_len = encode_frame(HeaderProfile::Baseline, &b_hdr, &b_body, &mut b_frame).unwrap();
    out.clear();
    leaf.step(
        NodeInput::RadioRx {
            now_ms: 15_000,
            freq_hz: 906_875_000,
            phy: PhyModulation::SHORT_FAST,
            rssi_dbm: -70,
            snr_db_x4: 32,
            bytes: &b_frame[..b_len],
        },
        &mut out,
    );
    assert!(out.iter().any(|o| matches!(
        o,
        NodeOutput::HistoryGap {
            cell_id: 0xA000,
            skipped_from_seq: 0,
            skipped_to_seq: 50
        }
    )));
    assert_eq!(leaf.leaf_cursor(0xA000), 51);
    assert_eq!(leaf.pending_gap_count(), 0);

    // 3. RecordBodyMissing emitted when a >160 B body fetch times out after retry exhaustion.
    let missing_idx = RecordIndex {
        record_id: [0x99; 16],
        origin_uid: 0x5555,
        ts_delta_ms: 20_000,
        kind: 3,
        scope_id: 1,
        key: 42,
        version: 1,
        recipient_tag: 0,
        flags: crate::records::RECORD_FLAG_HAS_KEY,
        body_len: 200,
    };
    leaf.body_transfer
        .set_in_flight_for_test(0, 0xA000, 88, missing_idx, 2, 20_000, 2, 200);
    out.clear();
    leaf.step(
        NodeInput::Timer {
            now_ms: 22_500,
            timer_id: TimerId::BodyFetchTimeout { slot_idx: 0 },
        },
        &mut out,
    );
    assert!(out.iter().any(|o| matches!(
        o,
        NodeOutput::RecordBodyMissing { index } if *index == missing_idx
    )));
}

#[test]
fn sleepy_leaf_missed_beacon_triggers_proactive_cursor_sync_and_bounded_failover() {
    let mut cfg = AnchorAgentConfig::default_us915(0x5001, 7, NodeRoleKind::BatteryLeaf);
    cfg.beacon_interval_s = 30;
    let mut leaf =
        AnchorBeaconedAgent::<16, DeterministicTestHash>::new_unchecked(cfg, DeterministicTestHash);
    let mut out = AgentOutputBuf::<16>::new();

    // Lock leaf onto hilltop anchor 0xA000 via an initial beacon at t = 1_000 ms.
    let bcn = BeaconFrame {
        ver_flags: 0x10,
        cell_id: 0xA000,
        beacon_seq: 1,
        epoch: 1,
        util_pct: 5,
        active_cnt: 3,
        cell_state_fp: 0x1122_3344,
        mac_trunc: 0xA5A5_5A5A,
        ext_mailbox_bloom: None,
    };
    let mut b_body = [0u8; BEACON_EXT_LEN];
    let b_body_len = bcn.encode(&mut b_body);
    leaf.step(
        NodeInput::RadioRx {
            now_ms: 1_000,
            freq_hz: cfg.working_freq_hz,
            phy: cfg.base_phy,
            rssi_dbm: -70,
            snr_db_x4: 40,
            bytes: &b_body[..b_body_len],
        },
        &mut out,
    );
    assert_eq!(leaf.phase(), RendezvousPhase::LocalWorkingSlot);
    assert_eq!(leaf.leaf_sync.missed_beacons(), 0);

    // Miss #1 at t = 31_500 ms (> 30 s since last_sync_ms):
    // Must increment missed_beacons, schedule proactive LeafCursorSync, and reschedule BeaconTick.
    out.clear();
    leaf.step(
        NodeInput::Timer {
            now_ms: 31_500,
            timer_id: TimerId::BeaconTick,
        },
        &mut out,
    );
    assert_eq!(leaf.phase(), RendezvousPhase::LocalWorkingSlot);
    assert_eq!(leaf.leaf_sync.missed_beacons(), 1);
    assert!(
        out.iter().any(|o| matches!(
            o,
            NodeOutput::SetTimer {
                timer_id: TimerId::LeafCursorSync {
                    peer_cell: CellId(0xA000),
                    attempt: 0
                },
                ..
            }
        )),
        "missed beacon #1 must schedule proactive fallback LeafCursorSync"
    );
    assert!(
        out.iter().any(|o| matches!(
            o,
            NodeOutput::SetTimer {
                timer_id: TimerId::BeaconTick,
                ..
            }
        )),
        "missed beacon #1 must schedule next BeaconTick"
    );

    // Miss #2 at t = 61_500 ms -> still in LocalWorkingSlot, proactive recovery again,
    // and drift_accum_ms grows linearly (not quadratically!).
    let drift_after_1 = leaf.leaf_sync.drift_accum_ms();
    out.clear();
    leaf.step(
        NodeInput::Timer {
            now_ms: 61_500,
            timer_id: TimerId::BeaconTick,
        },
        &mut out,
    );
    assert_eq!(leaf.leaf_sync.missed_beacons(), 2);
    assert!(
        leaf.leaf_sync.drift_accum_ms() <= drift_after_1.saturating_mul(2).saturating_add(4),
        "drift must grow linearly across consecutive wakes, not quadratically"
    );

    // Miss #3 at t = 91_500 ms (= MAX_MISSED_BEACONS_BEFORE_FALLBACK) ->
    // transitions to UnkeyedDiscovery failover and schedules DiscoveryScan.
    out.clear();
    leaf.step(
        NodeInput::Timer {
            now_ms: 91_500,
            timer_id: TimerId::BeaconTick,
        },
        &mut out,
    );
    assert_eq!(leaf.phase(), RendezvousPhase::UnkeyedDiscovery);
    assert_eq!(leaf.stats.drift_sync_losses, 1);
    assert!(out.iter().any(|o| matches!(
        o,
        NodeOutput::SetTimer {
            timer_id: TimerId::DiscoveryScan,
            ..
        }
    )));
}

#[test]
fn beacon_rx_right_after_beacon_tick_relocks_without_drift_double_count() {
    let mut cfg = AnchorAgentConfig::default_us915(0x5011, 8, NodeRoleKind::BatteryLeaf);
    cfg.beacon_interval_s = 30;
    let mut leaf =
        AnchorBeaconedAgent::<16, DeterministicTestHash>::new_unchecked(cfg, DeterministicTestHash);
    let mut out = AgentOutputBuf::<16>::new();

    let send_bcn = |agent: &mut AnchorBeaconedAgent<16, DeterministicTestHash>,
                    seq: u16,
                    at_ms: u64,
                    buf: &mut AgentOutputBuf<16>| {
        let bcn = BeaconFrame {
            ver_flags: 0x10,
            cell_id: 0xA000,
            beacon_seq: seq,
            epoch: 1,
            util_pct: 5,
            active_cnt: seq,
            cell_state_fp: 0x1234_5678,
            mac_trunc: 0xA5A5_5A5A,
            ext_mailbox_bloom: None,
        };
        let mut raw = [0u8; BEACON_EXT_LEN];
        let n = bcn.encode(&mut raw);
        agent.step(
            NodeInput::RadioRx {
                now_ms: at_ms,
                freq_hz: cfg.working_freq_hz,
                phy: cfg.base_phy,
                rssi_dbm: -70,
                snr_db_x4: 40,
                bytes: &raw[..n],
            },
            buf,
        );
    };

    // Initial lock at 1_000 ms, then a BeaconTick at 31_000 ms followed 40 ms later by the
    // valid hilltop BeaconFrame at 31_040 ms. Must NOT double-count drift or enter discovery.
    send_bcn(&mut leaf, 1, 1_000, &mut out);
    assert_eq!(leaf.phase(), RendezvousPhase::LocalWorkingSlot);

    out.clear();
    leaf.step(
        NodeInput::Timer {
            now_ms: 31_000,
            timer_id: TimerId::BeaconTick,
        },
        &mut out,
    );
    out.clear();
    send_bcn(&mut leaf, 2, 31_040, &mut out);
    assert_eq!(leaf.phase(), RendezvousPhase::LocalWorkingSlot);
    assert_eq!(leaf.stats.drift_sync_losses, 0);
    assert_eq!(leaf.leaf_sync.drift_accum_ms(), 0);
    assert_eq!(leaf.leaf_sync.missed_beacons(), 0);
}

#[test]
fn leaf_with_hilltop_and_micro_anchor_recovers_from_discovery_join_ack_without_coma() {
    let mut cfg = AnchorAgentConfig::default_us915(0x5022, 9, NodeRoleKind::BatteryLeaf);
    cfg.beacon_interval_s = 30;
    cfg.upstream_sync_interval_s = 20;
    let mut leaf =
        AnchorBeaconedAgent::<16, DeterministicTestHash>::new_unchecked(cfg, DeterministicTestHash);
    let mut out = AgentOutputBuf::<16>::new();

    // 1. Lock onto hilltop anchor 0xA000 and record a MicroAnchor 0xB000.
    let bcn = BeaconFrame {
        ver_flags: 0x10,
        cell_id: 0xA000,
        beacon_seq: 1,
        epoch: 1,
        util_pct: 5,
        active_cnt: 2,
        cell_state_fp: 0x1111_2222,
        mac_trunc: 0xA5A5_5A5A,
        ext_mailbox_bloom: None,
    };
    let mut b_raw = [0u8; BEACON_EXT_LEN];
    let b_len = bcn.encode(&mut b_raw);
    leaf.step(
        NodeInput::RadioRx {
            now_ms: 1_000,
            freq_hz: cfg.working_freq_hz,
            phy: cfg.base_phy,
            rssi_dbm: -70,
            snr_db_x4: 40,
            bytes: &b_raw[..b_len],
        },
        &mut out,
    );
    leaf.leaf_sync.set_best_micro_for_test(Some(0xB000));
    let _ = leaf.upsert_tracked_anchor(0xB000, 0xB000, true);

    // 2. Three missed beacons force FailoverToDiscovery (clearing scheduled_beacon_wake_ms).
    for miss_t in [31_500u64, 61_500, 91_500] {
        out.clear();
        leaf.step(
            NodeInput::Timer {
                now_ms: miss_t,
                timer_id: TimerId::BeaconTick,
            },
            &mut out,
        );
    }
    assert_eq!(leaf.phase(), RendezvousPhase::UnkeyedDiscovery);
    assert_eq!(leaf.leaf_sync.scheduled_beacon_wake_ms(), 0);
    // Complete the FailoverToDiscovery JoinReq TX so radio is free for MicroAnchorPull below.
    complete_tx(&mut leaf, 91_600, &mut out);

    // 3. A MicroAnchor JoinAck arrives while the hilltop remains silent.
    let ack = JoinAck {
        repeater_id: 0xB000,
        working_freq_hz: cfg.working_freq_hz,
        working_phy: phy_to_code(cfg.base_phy) as u16,
        tdma_phase_ms: 15_000,
        active_epoch: 1,
        lease_ttl_s: 3_600,
    };
    let mut ack_body = [0u8; JOIN_ACK_WITH_HEAD_SEQ_LEN];
    ack.encode_with_head_seq(2, &mut ack_body);
    let hdr = FrameHeader {
        msg_type: MsgType::JoinAck as u8,
        proto_ver: PROTO_VER_BASELINE,
        src_node: 0xB000,
        dst_node: cfg.node_uid,
        epoch: 1,
        flags_suite: 0x01 | FLAG_SYNC_SENDER_MICRO_ANCHOR,
        scope_id: None,
    };
    let mut frame = [0u8; MAX_INNER_MTU];
    let flen = encode_frame(HeaderProfile::Baseline, &hdr, &ack_body, &mut frame).unwrap();
    out.clear();
    leaf.step(
        NodeInput::RadioRx {
            now_ms: 92_000,
            freq_hz: cfg.discovery_freq_hz,
            phy: cfg.base_phy,
            rssi_dbm: -65,
            snr_db_x4: 48,
            bytes: &frame[..flen],
        },
        &mut out,
    );
    assert_eq!(leaf.phase(), RendezvousPhase::LocalWorkingSlot);
    let ma_at = out
        .iter()
        .find_map(|o| match *o {
            NodeOutput::SetTimer {
                at_ms,
                timer_id:
                    TimerId::MicroAnchorPull {
                        peer_cell: CellId(0xB000),
                        periodic: true,
                        ..
                    },
            } => Some(at_ms),
            _ => None,
        })
        .expect("MicroAnchor JoinAck must schedule periodic MicroAnchorPull even when best_micro_cell_id was already set");
    assert!(
        out.iter().any(|o| matches!(
            o,
            NodeOutput::SetTimer {
                timer_id: TimerId::BeaconTick,
                ..
            }
        )),
        "MicroAnchor JoinAck must also reschedule BeaconTick for tracked hilltop"
    );

    // 4. Fire the periodic MicroAnchorPull while hilltop is unscheduled/stale -> must emit SyncCursorReq.
    leaf.leaf_sync.clear_beacon_wake();
    out.clear();
    leaf.step(
        NodeInput::Timer {
            now_ms: ma_at,
            timer_id: TimerId::MicroAnchorPull {
                peer_cell: CellId(0xB000),
                attempt: 0,
                periodic: true,
            },
        },
        &mut out,
    );
    assert!(
        out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })),
        "MicroAnchorPull must actually transmit SyncCursorReq when hilltop beacon sync is inactive"
    );
}

#[test]
fn simultaneous_micro_anchor_join_acks_preserve_periodic_pull_liveness() {
    let mut cfg = AnchorAgentConfig::default_us915(0x5033, 10, NodeRoleKind::BatteryLeaf);
    cfg.beacon_interval_s = 70;
    cfg.upstream_sync_interval_s = 16;
    let mut leaf =
        AnchorBeaconedAgent::<16, DeterministicTestHash>::new_unchecked(cfg, DeterministicTestHash);
    let mut out = AgentOutputBuf::<16>::new();

    let send_ma_ack = |agent: &mut AnchorBeaconedAgent<16, DeterministicTestHash>,
                       cell: u32,
                       snr_x4: i16,
                       at_ms: u64,
                       buf: &mut AgentOutputBuf<16>| {
        let ack = JoinAck {
            repeater_id: cell,
            working_freq_hz: cfg.working_freq_hz,
            working_phy: phy_to_code(cfg.base_phy) as u16,
            tdma_phase_ms: 15_000,
            active_epoch: 1,
            lease_ttl_s: 3_600,
        };
        let mut ack_body = [0u8; JOIN_ACK_WITH_HEAD_SEQ_LEN];
        ack.encode_with_head_seq(0, &mut ack_body);
        let hdr = FrameHeader {
            msg_type: MsgType::JoinAck as u8,
            proto_ver: PROTO_VER_BASELINE,
            src_node: cell,
            dst_node: cfg.node_uid,
            epoch: 1,
            flags_suite: 0x01 | FLAG_SYNC_SENDER_MICRO_ANCHOR,
            scope_id: None,
        };
        let mut frame = [0u8; MAX_INNER_MTU];
        let flen = encode_frame(HeaderProfile::Baseline, &hdr, &ack_body, &mut frame).unwrap();
        agent.step(
            NodeInput::RadioRx {
                now_ms: at_ms,
                freq_hz: cfg.discovery_freq_hz,
                phy: cfg.base_phy,
                rssi_dbm: -65,
                snr_db_x4: snr_x4,
                bytes: &frame[..flen],
            },
            buf,
        );
    };

    // Three simultaneous MicroAnchor JoinAcks arrive (even with increasing SNR).
    send_ma_ack(&mut leaf, 0xB001, 20, 10_826, &mut out);
    let first_pull_at = out
        .iter()
        .find_map(|o| match *o {
            NodeOutput::SetTimer {
                at_ms,
                timer_id:
                    TimerId::MicroAnchorPull {
                        peer_cell: CellId(0xB001),
                        periodic: true,
                        ..
                    },
            } => Some(at_ms),
            _ => None,
        })
        .expect("first MicroAnchor JoinAck must schedule periodic MicroAnchorPull");
    assert_eq!(leaf.leaf_sync.best_micro_cell_id(), Some(0xB001));

    out.clear();
    send_ma_ack(&mut leaf, 0xB002, 48, 10_826, &mut out);
    out.clear();
    send_ma_ack(&mut leaf, 0xB003, 60, 10_826, &mut out);
    assert_eq!(
        leaf.leaf_sync.best_micro_cell_id(),
        Some(0xB001),
        "fresh best_micro_cell_id must not churn on simultaneous JoinAcks"
    );

    // Firing a stale MicroAnchorPull timer for 0xB002 must NOT clear 0xB001's schedule.
    out.clear();
    leaf.step(
        NodeInput::Timer {
            now_ms: first_pull_at.saturating_sub(1_000),
            timer_id: TimerId::MicroAnchorPull {
                peer_cell: CellId(0xB002),
                attempt: 0,
                periodic: true,
            },
        },
        &mut out,
    );
    assert_eq!(
        leaf.leaf_sync.scheduled_micro_pull().map(|s| s.cell_id),
        Some(0xB001)
    );

    // Active periodic MicroAnchorPull for 0xB001 fires, re-arms itself, and transmits.
    out.clear();
    leaf.step(
        NodeInput::Timer {
            now_ms: first_pull_at,
            timer_id: TimerId::MicroAnchorPull {
                peer_cell: CellId(0xB001),
                attempt: 0,
                periodic: true,
            },
        },
        &mut out,
    );
    assert!(out.iter().any(|o| matches!(
        o,
        NodeOutput::SetTimer {
            timer_id: TimerId::MicroAnchorPull {
                peer_cell: CellId(0xB001),
                periodic: true,
                ..
            },
            ..
        }
    )));
    assert!(out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })));
}

#[test]
fn leaf_recovers_dropped_first_chunk_via_rlnc_and_xor_fec_parity_chunks() {
    for use_rlnc in [false, true] {
        let mut cfg_a = AnchorAgentConfig::default_us915(0xA000, 0, NodeRoleKind::HilltopAnchor);
        let mut cfg_l = AnchorAgentConfig::default_us915(0x1001, 1, NodeRoleKind::BatteryLeaf);
        let parity = if use_rlnc {
            ChunkParityMode::RlncBroadcast
        } else {
            ChunkParityMode::XorFec
        };
        cfg_a.chunk_parity_mode = parity;
        cfg_l.chunk_parity_mode = parity;

        let mut anchor = AnchorBeaconedAgent::<16, DeterministicTestHash>::new_unchecked(
            cfg_a,
            DeterministicTestHash,
        );
        let mut leaf = AnchorBeaconedAgent::<16, DeterministicTestHash>::new_unchecked(
            cfg_l,
            DeterministicTestHash,
        );
        let mut out_a = AgentOutputBuf::<16>::new();
        let mut out_l = AgentOutputBuf::<16>::new();

        // Ingest two large inline P1 records (120 B body each -> ~300 B bundle > 209 B)
        // so the anchor emits a 2-chunk DataBundle plus parity chunk 2.
        let p1 = [0xA1u8; 120];
        let p2 = [0xB2u8; 120];
        let idx1 = RecordIndex {
            record_id: [0u8; 16],
            origin_uid: 0xA000,
            ts_delta_ms: 100,
            kind: 2,
            scope_id: 1,
            key: 1,
            version: 1,
            recipient_tag: 0,
            flags: crate::records::RECORD_FLAG_HAS_KEY,
            body_len: p1.len() as u16,
        };
        let idx2 = RecordIndex {
            key: 2,
            ts_delta_ms: 200,
            ..idx1
        };
        anchor.step(
            NodeInput::RecordTx {
                now_ms: 100,
                event_id: 701,
                index: idx1,
                body: &p1,
                priority: Priority::P1Standard,
                dst: None,
            },
            &mut out_a,
        );
        complete_tx(&mut anchor, 160, &mut out_a);
        out_a.clear();
        anchor.step(
            NodeInput::RecordTx {
                now_ms: 200,
                event_id: 702,
                index: idx2,
                body: &p2,
                priority: Priority::P1Standard,
                dst: None,
            },
            &mut out_a,
        );
        complete_tx(&mut anchor, 260, &mut out_a);
        out_a.clear();

        // Emit beacon -> capture frames emitted by PostBeaconBroadcast.
        anchor.step(
            NodeInput::Timer {
                now_ms: 1_000,
                timer_id: TimerId::BeaconTick,
            },
            &mut out_a,
        );
        complete_tx(&mut anchor, 1_050, &mut out_a);
        let post_at = out_a
            .iter()
            .find_map(|e| match *e {
                NodeOutput::SetTimer {
                    at_ms,
                    timer_id: timer @ TimerId::PostBeaconBroadcast { .. },
                } => Some((at_ms, timer)),
                _ => None,
            })
            .expect("beacon must schedule PostBeaconBroadcast");
        out_a.clear();
        anchor.step(
            NodeInput::Timer {
                now_ms: post_at.0,
                timer_id: post_at.1,
            },
            &mut out_a,
        );

        let mut chunks: [Option<([u8; MAX_INNER_MTU], usize, u32)>; 4] = [None; 4];
        let mut chunk_count = 0usize;
        let mut t = post_at.0;
        for _ in 0..8 {
            if let Some((bytes, len, freq_hz)) = out_a.iter().find_map(|o| match *o {
                NodeOutput::RadioTx {
                    bytes,
                    len,
                    freq_hz,
                    ..
                } => Some((bytes, len, freq_hz)),
                _ => None,
            }) {
                if let Ok((hdr, body)) = decode_frame(HeaderProfile::Baseline, &bytes[..len]) {
                    if MsgType::from_u8(hdr.msg_type) == Some(MsgType::DataBundle) {
                        let bh = DataBundleHeader::decode(body).unwrap();
                        if (bh.flags & crate::codec::FLAG_CHUNKED) != 0 && chunk_count < 4 {
                            let ch = crate::codec::ChunkHeader::decode(
                                &body[crate::codec::DATA_BUNDLE_HDR_LEN..],
                            )
                            .unwrap();
                            assert_eq!(ch.total_chunks, 2);
                            assert_eq!(ch.chunk_idx as usize, chunk_count);
                            if use_rlnc && ch.chunk_idx == ch.total_chunks {
                                assert_ne!(bh.flags & crate::codec::FLAG_CHUNK_RLNC, 0);
                            }
                            chunks[chunk_count] = Some((bytes, len, freq_hz));
                            chunk_count += 1;
                        }
                    }
                }
            }
            if anchor.active_tx_id().is_none() {
                break;
            }
            t += 150;
            out_a.clear();
            complete_tx(&mut anchor, t, &mut out_a);
        }
        assert_eq!(
            chunk_count, 3,
            "expected chunk 0, chunk 1, and parity chunk 2 (rlnc={use_rlnc})"
        );

        // Orphan parity chunk arriving before any systematic chunk must not allocate/evict a slot.
        let (p_bytes, p_len, p_freq) = chunks[2].unwrap();
        leaf.step(
            NodeInput::RadioRx {
                now_ms: 1_900,
                freq_hz: p_freq,
                phy: cfg_l.base_phy,
                rssi_dbm: -70,
                snr_db_x4: 32,
                bytes: &p_bytes[..p_len],
            },
            &mut out_l,
        );
        assert_eq!(
            leaf.body_transfer.active_reasm_count(),
            0,
            "orphan parity chunk must not allocate a reassembler slot"
        );

        // Drop chunk 0 over RF; deliver only chunk 1 (stashed) and parity chunk 2.
        let (c1_bytes, c1_len, c1_freq) = chunks[1].unwrap();
        out_l.clear();
        leaf.step(
            NodeInput::RadioRx {
                now_ms: 2_000,
                freq_hz: c1_freq,
                phy: cfg_l.base_phy,
                rssi_dbm: -70,
                snr_db_x4: 32,
                bytes: &c1_bytes[..c1_len],
            },
            &mut out_l,
        );
        assert!(!leaf.is_event_delivered(701));
        out_l.clear();
        leaf.step(
            NodeInput::RadioRx {
                now_ms: 2_100,
                freq_hz: p_freq,
                phy: cfg_l.base_phy,
                rssi_dbm: -70,
                snr_db_x4: 32,
                bytes: &p_bytes[..p_len],
            },
            &mut out_l,
        );
        assert!(
            leaf.is_event_delivered(701) && leaf.is_event_delivered(702),
            "leaf must recover dropped chunk 0 via parity chunk 2 (rlnc={use_rlnc})"
        );
    }
}

#[test]
fn pump_burst_frame_while_tx_active_never_duplicates_chunk_zero_into_ctrl_queue() {
    let mut cfg = AnchorAgentConfig::default_us915(0xA000, 0, NodeRoleKind::HilltopAnchor);
    cfg.chunk_parity_mode = ChunkParityMode::None;
    let mut anchor =
        AnchorBeaconedAgent::<16, DeterministicTestHash>::new_unchecked(cfg, DeterministicTestHash);
    let mut out = AgentOutputBuf::<16>::new();

    // Seed two 120 B inline records so the bundle spans 2 chunks.
    let p1 = [0x11u8; 120];
    let p2 = [0x22u8; 120];
    let idx1 = RecordIndex {
        record_id: [0u8; 16],
        origin_uid: 0xA000,
        ts_delta_ms: 100,
        kind: 2,
        scope_id: 1,
        key: 1,
        version: 1,
        recipient_tag: 0,
        flags: crate::records::RECORD_FLAG_HAS_KEY,
        body_len: p1.len() as u16,
    };
    let idx2 = RecordIndex {
        key: 2,
        ts_delta_ms: 200,
        ..idx1
    };
    anchor.step(
        NodeInput::RecordTx {
            now_ms: 100,
            event_id: 801,
            index: idx1,
            body: &p1,
            priority: Priority::P1Standard,
            dst: None,
        },
        &mut out,
    );
    complete_tx(&mut anchor, 160, &mut out);
    out.clear();
    anchor.step(
        NodeInput::RecordTx {
            now_ms: 200,
            event_id: 802,
            index: idx2,
            body: &p2,
            priority: Priority::P1Standard,
            dst: None,
        },
        &mut out,
    );
    // Keep the radio busy (`tx_active == true`) while starting a 2-chunk DataBundle burst.
    assert!(anchor.active_tx_id().is_some());
    out.clear();
    assert!(!anchor.start_bundle_burst(
        210,
        0,
        2,
        4,
        u32::MAX,
        PhyLeaseToken::Base,
        false,
        crate::iblt::ScopeMask64::ALL,
        &mut out
    ));
    assert!(
        anchor.radio.ctrl_queue.is_empty(),
        "DataBundle chunk 0 must never leak into ctrl_queue while radio is TX-active"
    );

    // Completing the active TX must pump chunk 0 ONCE and chunk 1 ONCE (zero duplicate chunk 0s).
    let mut chunk_indices = [u8::MAX; 4];
    let mut n_chunks = 0usize;
    let mut t = 260u64;
    for _ in 0..6 {
        out.clear();
        complete_tx(&mut anchor, t, &mut out);
        if let Some((bytes, len)) = out.iter().find_map(|o| match *o {
            NodeOutput::RadioTx { bytes, len, .. } => Some((bytes, len)),
            _ => None,
        }) {
            if let Ok((hdr, body)) = decode_frame(HeaderProfile::Baseline, &bytes[..len]) {
                if MsgType::from_u8(hdr.msg_type) == Some(MsgType::DataBundle) {
                    let ch = crate::codec::ChunkHeader::decode(
                        &body[crate::codec::DATA_BUNDLE_HDR_LEN..],
                    )
                    .unwrap();
                    chunk_indices[n_chunks] = ch.chunk_idx;
                    n_chunks += 1;
                }
            }
        }
        if anchor.active_tx_id().is_none() {
            break;
        }
        t += 200;
    }
    assert_eq!(n_chunks, 2, "must emit exactly chunk 0 and chunk 1");
    assert_eq!(&chunk_indices[..2], &[0, 1]);
}

#[test]
fn busy_radio_uplinks_and_cursor_sync_never_duplicate_into_ctrl_queue() {
    // 1. Busy-radio RecordTx must schedule AppOriginRetry WITHOUT leaking into ctrl_queue.
    let mut cfg = AnchorAgentConfig::default_us915(71, 2, NodeRoleKind::BatteryLeaf);
    cfg.enable_uplink_ack = true;
    cfg.uplink_retry_limit = 2;
    let mut leaf = AnchorBeaconedAgent::<16, _>::new_unchecked(cfg, DeterministicTestHash);
    let mut out = AgentOutputBuf::<16>::new();
    let ctx = leaf.power_eval_context();
    let _ = leaf.radio.ctrl.commit_tx_started(
        1_000,
        TxId::from_sequence(1),
        100,
        AnchorTxMeta {
            then_listen: None,
            post_beacon: None,
        },
        PostTxRxPlan::PreservePrior,
        ctx,
        &mut out,
    );

    let idx_rec = RecordIndex {
        kind: 2,
        scope_id: 7,
        ..RecordIndex::EMPTY
    };
    leaf.step_record_tx(
        1_020,
        43,
        Priority::P1Standard,
        None,
        idx_rec,
        b"hi",
        &mut out,
    );
    assert!(
        leaf.radio.ctrl_queue.is_empty(),
        "handle_record_tx must not leak into ctrl_queue while scheduling AppOriginRetry"
    );
    assert!(
        out.iter().any(|o| matches!(
            o,
            NodeOutput::SetTimer {
                timer_id: TimerId::AppOriginRetry { event_id: 43, .. },
                ..
            }
        )),
        "busy handle_record_tx must schedule AppOriginRetry"
    );

    // 2. Busy-radio send_sync_cursor_req queues into ctrl_queue with `TxPurpose::CursorSync`
    //    and arms `CursorSyncTimeout` at the exact moment `pump_queues` transmits it on TxDone
    //    (zero duplicate retry timers while queued!).
    out.clear();
    let aidx = leaf.upsert_tracked_anchor(9, 99, false).unwrap();
    leaf.send_sync_cursor_req(1_030, aidx, 4, 0, false, &mut out);
    assert!(
        !leaf.radio.ctrl_queue.is_empty(),
        "send_sync_cursor_req should enqueue into ctrl_queue when TX-active"
    );
    assert!(
        !out.iter().any(|o| matches!(
            o,
            NodeOutput::SetTimer {
                timer_id: TimerId::LeafCursorSync { .. } | TimerId::MicroAnchorPull { .. },
                ..
            }
        )),
        "QueuedCtrl send_sync_cursor_req must NOT schedule a duplicate retry timer"
    );
    out.clear();
    complete_tx(&mut leaf, 1_100, &mut out);
    assert!(
        out.iter().any(|o| matches!(
            o,
            NodeOutput::SetTimer {
                timer_id: TimerId::CursorSyncTimeout {
                    peer_cell,
                    attempt: 0,
                    ..
                },
                ..
            } if *peer_cell == CellId::from_wire(9)
        )),
        "deferred ctrl_queue emission of SyncCursorReq MUST arm CursorSyncTimeout via TxPurpose::CursorSync"
    );
}

#[test]
fn scoped_sync_filters_anchor_cursor_reply_and_advances_past_out_of_scope_seqs() {
    use crate::iblt::ScopeMask64;
    use crate::records::{RecordIndex, StorePolicy, RECORD_FLAG_INLINE_BODY};

    let mut cfg = AnchorAgentConfig::default_us915(10, 0, NodeRoleKind::HilltopAnchor);
    cfg.enable_scoped_sync = true;
    cfg.enable_cell_tdma = false;
    let mut anchor = AnchorBeaconedAgent::<32, _>::new_unchecked(cfg, DeterministicTestHash);
    let mut out = AgentOutputBuf::<16>::new();
    anchor.bootstrap(0, &mut out);
    out.clear();

    // Anchor stores two records: event 101 in scope 101 (Squad 1), event 102 in scope 102 (Squad 2).
    let mut idx1 = RecordIndex {
        record_id: [1u8; 16],
        origin_uid: 50,
        kind: 1,
        scope_id: 101,
        key: 0,
        version: 0,
        ts_delta_ms: 100,
        recipient_tag: 0,
        body_len: 4,
        flags: RECORD_FLAG_INLINE_BODY,
    };
    idx1.record_id = RecordIndex::compute_record_id(50, 1, 101, 0, 0, &DeterministicTestHash);
    anchor
        .record_store
        .insert(
            idx1,
            b"sq1!",
            StorePolicy::AppendOnly,
            crate::records::RecordRetentionTier::Standard,
        )
        .unwrap();
    anchor.record_item_in_mmr_with_record(
        101,
        50,
        100,
        Priority::P1Standard,
        false,
        Some(idx1.record_id),
    );

    let mut idx2 = RecordIndex {
        record_id: [2u8; 16],
        origin_uid: 51,
        kind: 1,
        scope_id: 102,
        key: 0,
        version: 0,
        ts_delta_ms: 200,
        recipient_tag: 0,
        body_len: 4,
        flags: RECORD_FLAG_INLINE_BODY,
    };
    idx2.record_id = RecordIndex::compute_record_id(51, 1, 102, 0, 0, &DeterministicTestHash);
    anchor
        .record_store
        .insert(
            idx2,
            b"sq2!",
            StorePolicy::AppendOnly,
            crate::records::RecordRetentionTier::Standard,
        )
        .unwrap();
    anchor.record_item_in_mmr_with_record(
        102,
        51,
        200,
        Priority::P1Standard,
        false,
        Some(idx2.record_id),
    );

    // Squad 1 leaf sends scoped SyncCursorReq (`18 B` body carrying ScopeMask64::from_scope(101)).
    let mut req_frame = [0u8; MAX_INNER_MTU];
    let req_len = crate::codec::SyncCursorReqBuilder::new(anchor.cell_id.0, 0, 0)
        .with_scope(ScopeMask64::from_scope(101))
        .encode_frame(200, 10, 1, 0x20, &mut req_frame)
        .unwrap();
    anchor.step(
        NodeInput::RadioRx {
            now_ms: 500,
            freq_hz: cfg.working_freq_hz,
            phy: cfg.base_phy,
            rssi_dbm: -80,
            snr_db_x4: 40,
            bytes: &req_frame[..req_len],
        },
        &mut out,
    );

    // Anchor must learn scope 101 in `cell_scope_mask` and emit a DataBundle carrying ONLY 1 item (scope 101).
    assert!(anchor.cell_scope_mask.contains(101));
    assert!(!anchor.cell_scope_mask.contains(102));
    let bundle = out.iter().find_map(|o| match o {
        NodeOutput::RadioTx { bytes, len, .. } => {
            let (hdr, body) = decode_frame(HeaderProfile::Baseline, &bytes[..*len]).ok()?;
            (hdr.msg_type == MsgType::DataBundle as u8).then_some(body.to_vec())
        }
        _ => None,
    });
    let body = bundle.expect("anchor must emit scoped DataBundle reply");
    let bh = crate::codec::DataBundleHeader::decode(&body).unwrap();
    assert_eq!(bh.count, 1, "out-of-scope Squad 2 record must be omitted");
    // Cursor end_seq must advance to 2 (past the skipped Squad 2 record) so the leaf never stalls!
    let payload_off = if (bh.flags & crate::codec::FLAG_CHUNKED) != 0 {
        crate::codec::DATA_BUNDLE_HDR_LEN + crate::codec::CHUNK_HDR_LEN
    } else {
        crate::codec::DATA_BUNDLE_HDR_LEN
    };
    let end_seq = u32::from_le_bytes([
        body[payload_off],
        body[payload_off + 1],
        body[payload_off + 2],
        body[payload_off + 3],
    ]);
    assert_eq!(
        end_seq, 2,
        "batch_end_seq must advance past skipped out-of-scope seq"
    );
}

#[test]
fn rateless_iblt_inter_anchor_reconciles_over_rf_and_respects_scope_mask() {
    use crate::iblt::ScopeMask64;
    use crate::records::{RecordIndex, StorePolicy, RECORD_FLAG_INLINE_BODY};

    let mut cfg_a = AnchorAgentConfig::default_us915(10, 0, NodeRoleKind::HilltopAnchor);
    cfg_a.enable_scoped_sync = true;
    cfg_a.reconcile_mode = InterAnchorReconcileMode::RatelessIblt;
    let mut cfg_b = AnchorAgentConfig::default_us915(20, 1, NodeRoleKind::HilltopAnchor);
    cfg_b.enable_scoped_sync = true;
    cfg_b.reconcile_mode = InterAnchorReconcileMode::RatelessIblt;

    let mut anchor_a = AnchorBeaconedAgent::<32, _>::new_unchecked(cfg_a, DeterministicTestHash);
    let mut anchor_b = AnchorBeaconedAgent::<32, _>::new_unchecked(cfg_b, DeterministicTestHash);
    let mut out_a = AgentOutputBuf::<16>::new();
    let mut out_b = AgentOutputBuf::<16>::new();
    anchor_a.bootstrap(0, &mut out_a);
    anchor_b.bootstrap(0, &mut out_b);
    out_a.clear();
    out_b.clear();

    // Anchor A has Squad 101 event 501 + Squad 102 event 502; Anchor B wants only Squad 101.
    for (eid, scope) in [(501u32, 101u32), (502u32, 102u32)] {
        let mut idx = RecordIndex {
            record_id: [0u8; 16],
            origin_uid: 99,
            kind: 1,
            scope_id: scope,
            key: 0,
            version: 0,
            ts_delta_ms: 100,
            recipient_tag: 0,
            body_len: 4,
            flags: RECORD_FLAG_INLINE_BODY,
        };
        idx.record_id = RecordIndex::compute_record_id(99, 1, scope, 0, 0, &DeterministicTestHash);
        anchor_a
            .record_store
            .insert(
                idx,
                b"test",
                StorePolicy::AppendOnly,
                crate::records::RecordRetentionTier::Standard,
            )
            .unwrap();
        anchor_a.record_item_in_mmr_with_record(
            eid,
            99,
            100,
            Priority::P1Standard,
            false,
            Some(idx.record_id),
        );
    }

    // Anchor B sends initial 8-symbol Rateless IBLT (93 B body) for scope 101 to Anchor A.
    anchor_b.send_rateless_iblt_batch(
        1_000,
        10,
        ScopeMask64::from_scope(101),
        0,
        0,
        crate::rateless_iblt::RATELESS_INIT_SYMS,
        &mut out_b,
    );
    let frame = out_b.iter().find_map(|o| match o {
        NodeOutput::RadioTx { bytes, len, .. } => Some(bytes[..*len].to_vec()),
        _ => None,
    });
    let frame = frame.expect("anchor_b must emit 0x65 Rateless IBLT batch");
    let (hdr, body) = decode_frame(HeaderProfile::Baseline, &frame).unwrap();
    assert_eq!(hdr.msg_type, MsgType::NegSyncFrame as u8);
    assert_eq!(body[0], crate::rateless_iblt::NEG_SUBTYPE_RATELESS_IBLT);
    assert_eq!(body.len(), 21 + 8 * 9);

    // Anchor A receives 0x65, peels diff={501} (ignoring out-of-scope 502), and pushes DataBundle!
    anchor_a.step(
        NodeInput::RadioRx {
            now_ms: 1_100,
            freq_hz: cfg_a.working_freq_hz,
            phy: cfg_a.base_phy,
            rssi_dbm: -75,
            snr_db_x4: 48,
            bytes: &frame,
        },
        &mut out_a,
    );
    let pushed = out_a.iter().find_map(|o| match o {
        NodeOutput::RadioTx { bytes, len, .. } => {
            let (h, b) = decode_frame(HeaderProfile::Baseline, &bytes[..*len]).ok()?;
            (h.msg_type == MsgType::DataBundle as u8).then_some(b.to_vec())
        }
        _ => None,
    });
    let pbody = pushed.expect("anchor_a must peel Rateless IBLT and push missing Squad 101 item");
    let pbh = crate::codec::DataBundleHeader::decode(&pbody).unwrap();
    assert_eq!(
        pbh.count, 1,
        "only the in-scope Squad 101 item should be pushed"
    );
}

#[test]
fn rateless_iblt_eviction_watermark_prevents_repush_of_evicted_history() {
    use crate::iblt::ScopeMask64;
    use crate::rateless_iblt::{RatelessIbltHeader, RatelessSymbol, NEG_SUBTYPE_RATELESS_IBLT};

    let mut cfg_a = AnchorAgentConfig::default_us915(10, 0, NodeRoleKind::HilltopAnchor);
    cfg_a.enable_scoped_sync = true;
    cfg_a.reconcile_mode = InterAnchorReconcileMode::RatelessIblt;
    let mut cfg_b = AnchorAgentConfig::default_us915(20, 1, NodeRoleKind::HilltopAnchor);
    cfg_b.enable_scoped_sync = true;
    cfg_b.reconcile_mode = InterAnchorReconcileMode::RatelessIblt;

    let mut anchor_a = AnchorBeaconedAgent::<32, _>::new_unchecked(cfg_a, DeterministicTestHash);
    let mut anchor_b = AnchorBeaconedAgent::<32, _>::new_unchecked(cfg_b, DeterministicTestHash);
    let mut out_a = AgentOutputBuf::<16>::new();
    let mut out_b = AgentOutputBuf::<16>::new();
    anchor_a.bootstrap(0, &mut out_a);
    anchor_b.bootstrap(0, &mut out_b);
    out_a.clear();
    out_b.clear();

    // Anchor A still retains an old item at ts=50 (not full -> watermark 0); Anchor B fills its
    // 32-slot NegentropyStore (`ts=100..=131`, then `ts=500`) so ts=100 is evicted and its
    // eviction watermark rises to `101`.
    anchor_a.record_item_in_mmr_with_record(501, 99, 50, Priority::P1Standard, false, None);
    for i in 0..32u32 {
        anchor_b.record_item_in_mmr_with_record(
            600 + i,
            99,
            100 + i,
            Priority::P1Standard,
            false,
            None,
        );
    }
    anchor_b.record_item_in_mmr_with_record(700, 99, 500, Priority::P1Standard, false, None);
    assert_eq!(anchor_a.neg.eviction_watermark_ts_ms(), 0);
    assert_eq!(anchor_b.neg.eviction_watermark_ts_ms(), 101);

    // Anchor A sends a Rateless IBLT sketch with min_ts_ms=0 (older than Anchor B's watermark 101).
    anchor_a.send_rateless_iblt_batch(
        1_000,
        20,
        ScopeMask64::ALL,
        0,
        0,
        crate::rateless_iblt::RATELESS_INIT_SYMS,
        &mut out_a,
    );
    let frame = out_a
        .iter()
        .find_map(|o| match o {
            NodeOutput::RadioTx { bytes, len, .. } => Some(bytes[..*len].to_vec()),
            _ => None,
        })
        .expect("anchor_a must emit 0x65 batch");

    // Anchor B must NOT try to peel/re-request evicted ts<101 items; instead it replies with a
    // fresh 0x65 sketch anchored at its own eviction watermark min_ts_ms=101.
    anchor_b.step(
        NodeInput::RadioRx {
            now_ms: 1_100,
            freq_hz: cfg_b.working_freq_hz,
            phy: cfg_b.base_phy,
            rssi_dbm: -75,
            snr_db_x4: 48,
            bytes: &frame,
        },
        &mut out_b,
    );
    let reply = out_b
        .iter()
        .find_map(|o| match o {
            NodeOutput::RadioTx { bytes, len, .. } => {
                let (h, b) = decode_frame(HeaderProfile::Baseline, &bytes[..*len]).ok()?;
                (h.msg_type == MsgType::NegSyncFrame as u8
                    && b.first().copied() == Some(NEG_SUBTYPE_RATELESS_IBLT))
                .then_some(b.to_vec())
            }
            _ => None,
        })
        .expect("anchor_b must reply with watermark-raised 0x65 sketch");
    let mut dec_syms = [RatelessSymbol::ZERO; crate::rateless_iblt::RATELESS_MAX_PER_FRAME];
    let rhdr = RatelessIbltHeader::decode_frame(&reply, &mut dec_syms).unwrap();
    assert_eq!(rhdr.min_ts_ms, 101);
    assert_eq!(rhdr.start_sym, 0);
}

#[test]
fn sack_driven_gf256_coded_repair_heals_two_complementary_leaves_in_one_broadcast() {
    use crate::iblt::ScopeMask64;
    use crate::records::{RecordIndex, StorePolicy, RECORD_FLAG_HAS_KEY, RECORD_FLAG_INLINE_BODY};

    let mut anchor_cfg = AnchorAgentConfig::default_us915(10, 0, NodeRoleKind::HilltopAnchor);
    anchor_cfg.enable_scoped_sync = true;
    anchor_cfg.enable_sack_rlnc = true;
    anchor_cfg.enable_cell_tdma = true;
    let mut anchor = AnchorBeaconedAgent::<32, _>::new_unchecked(anchor_cfg, DeterministicTestHash);
    let mut out_a = AgentOutputBuf::<16>::new();
    anchor.bootstrap(0, &mut out_a);
    complete_tx(&mut anchor, 100, &mut out_a);
    out_a.clear();

    let mut leaf1_cfg = AnchorAgentConfig::default_us915(101, 1, NodeRoleKind::BatteryLeaf);
    leaf1_cfg.enable_scoped_sync = true;
    leaf1_cfg.enable_sack_rlnc = true;
    leaf1_cfg.local_scope_mask = ScopeMask64::from_scope(1);
    let mut leaf1 = AnchorBeaconedAgent::<32, _>::new_unchecked(leaf1_cfg, DeterministicTestHash);
    let mut out_1 = AgentOutputBuf::<16>::new();
    leaf1.bootstrap(0, &mut out_1);
    out_1.clear();

    let mut leaf2_cfg = AnchorAgentConfig::default_us915(102, 2, NodeRoleKind::BatteryLeaf);
    leaf2_cfg.enable_scoped_sync = true;
    leaf2_cfg.enable_sack_rlnc = true;
    leaf2_cfg.local_scope_mask = ScopeMask64::from_scope(1);
    let mut leaf2 = AnchorBeaconedAgent::<32, _>::new_unchecked(leaf2_cfg, DeterministicTestHash);
    let mut out_2 = AgentOutputBuf::<16>::new();
    leaf2.bootstrap(0, &mut out_2);
    out_2.clear();

    // Anchor has 2 distinct-length large records (`96 B` and `112 B` bodies -> canonical lengths
    // `~134 B` and `~150 B`, sum `~284 B > SINGLE_FRAME_BUNDLE_PAYLOAD_MAX = 209 B`) at seq=1 and
    // seq=2 that physically cannot fit together in 1 uncoded DataBundle, so 1 GF(256) coded repair
    // frame strictly replaces 2 uncoded DataBundles!
    let body_a = [0x41u8; 96];
    let body_b = [0x42u8; 112];
    let items: [(u32, &[u8]); 2] = [(1001, &body_a), (1002, &body_b)];
    for (eid, body) in items {
        let mut idx = RecordIndex {
            record_id: [0u8; 16],
            origin_uid: 99,
            kind: 1,
            scope_id: 1,
            key: eid,
            version: 0,
            ts_delta_ms: eid,
            recipient_tag: 0,
            body_len: body.len() as u16,
            flags: RECORD_FLAG_INLINE_BODY | RECORD_FLAG_HAS_KEY,
        };
        idx.record_id = RecordIndex::compute_record_id(99, 1, 1, eid, 0, &DeterministicTestHash);
        anchor
            .record_store
            .insert(
                idx,
                body,
                StorePolicy::AppendOnly,
                crate::records::RecordRetentionTier::Standard,
            )
            .unwrap();
        anchor.record_item_in_mmr_with_record(
            eid,
            99,
            eid,
            Priority::P1Standard,
            false,
            Some(idx.record_id),
        );
    }

    // Seed Leaf 1 with seq=1 only (`leaf_cursor = 1, sack_bits = 0`).
    let mut idx1 = RecordIndex {
        record_id: [0u8; 16],
        origin_uid: 99,
        kind: 1,
        scope_id: 1,
        key: 1001,
        version: 0,
        ts_delta_ms: 1001,
        recipient_tag: 0,
        body_len: items[0].1.len() as u16,
        flags: RECORD_FLAG_INLINE_BODY | RECORD_FLAG_HAS_KEY,
    };
    idx1.record_id = RecordIndex::compute_record_id(99, 1, 1, 1001, 0, &DeterministicTestHash);
    leaf1
        .record_store
        .insert(
            idx1,
            items[0].1,
            StorePolicy::AppendOnly,
            crate::records::RecordRetentionTier::Standard,
        )
        .unwrap();
    leaf1.cache_leaf_item_meta(CompactItemMeta {
        event_id: 1001,
        origin_uid: 99,
        ts_delta_ms: 1001,
        priority_flags: 1,
        occupied: true,
        record_id: Some(idx1.record_id),
    });
    let a1 = leaf1
        .upsert_tracked_anchor(anchor.cell_id.0, anchor_cfg.node_uid, false)
        .unwrap();
    leaf1.cursor_handoff.slot_mut(a1).unwrap().sack = crate::rlnc::SackWindow::new(1);

    // Seed Leaf 2 with seq=2 only (`leaf_cursor = 0, sack_bits = 0b10` -> has seq=2, needs seq=1).
    let mut idx2 = RecordIndex {
        record_id: [0u8; 16],
        origin_uid: 99,
        kind: 1,
        scope_id: 1,
        key: 1002,
        version: 0,
        ts_delta_ms: 1002,
        recipient_tag: 0,
        body_len: items[1].1.len() as u16,
        flags: RECORD_FLAG_INLINE_BODY | RECORD_FLAG_HAS_KEY,
    };
    idx2.record_id = RecordIndex::compute_record_id(99, 1, 1, 1002, 0, &DeterministicTestHash);
    leaf2
        .record_store
        .insert(
            idx2,
            items[1].1,
            StorePolicy::AppendOnly,
            crate::records::RecordRetentionTier::Standard,
        )
        .unwrap();
    leaf2.cache_leaf_item_meta(CompactItemMeta {
        event_id: 1002,
        origin_uid: 99,
        ts_delta_ms: 1002,
        priority_flags: 1,
        occupied: true,
        record_id: Some(idx2.record_id),
    });
    let a2 = leaf2
        .upsert_tracked_anchor(anchor.cell_id.0, anchor_cfg.node_uid, false)
        .unwrap();
    {
        let mut sw = crate::rlnc::SackWindow::new(0);
        sw.record_seq(2); // seq = 0 + 1 + 1 = 2 held!
        leaf2.cursor_handoff.slot_mut(a2).unwrap().sack = sw;
    }

    // Both leaves send SyncCursorReq into the anchor's 350 ms coalescing window.
    let req_flags = (phy_to_code(anchor_cfg.base_phy) & 0x07) | 0x20;
    let mut f1 = [0u8; MAX_INNER_MTU];
    let l1 = crate::codec::SyncCursorReqBuilder::new(anchor.cell_id.0, 1, 0)
        .with_scope(ScopeMask64::from_scope(1))
        .encode_frame(101, anchor_cfg.node_uid, 1, req_flags, &mut f1)
        .unwrap();
    let mut f2 = [0u8; MAX_INNER_MTU];
    let l2 = crate::codec::SyncCursorReqBuilder::new(anchor.cell_id.0, 0, 0)
        .with_scope_and_sack(ScopeMask64::from_scope(1), 0b10)
        .encode_frame(102, anchor_cfg.node_uid, 1, req_flags, &mut f2)
        .unwrap();
    assert_eq!(l1, 37);
    assert_eq!(l2, 45);

    anchor.step(
        NodeInput::RadioRx {
            now_ms: 1_000,
            freq_hz: anchor_cfg.working_freq_hz,
            phy: anchor_cfg.base_phy,
            rssi_dbm: -70,
            snr_db_x4: 40,
            bytes: &f1[..l1],
        },
        &mut out_a,
    );
    anchor.step(
        NodeInput::RadioRx {
            now_ms: 1_050,
            freq_hz: anchor_cfg.working_freq_hz,
            phy: anchor_cfg.base_phy,
            rssi_dbm: -70,
            snr_db_x4: 40,
            bytes: &f2[..l2],
        },
        &mut out_a,
    );
    assert_eq!(anchor.cursor_handoff.coalesce_window().len(), 2);
    out_a.clear();

    // Flush coalescing window -> anchor MUST emit 1 GF(256) Coded Repair DataBundle!
    anchor.step(
        NodeInput::Timer {
            now_ms: 1_350,
            timer_id: TimerId::FlushCoalescedSync,
        },
        &mut out_a,
    );
    assert_eq!(anchor.stats.sack_repairs_sent, 1);
    let coded_frame = out_a
        .iter()
        .find_map(|o| match o {
            NodeOutput::RadioTx { bytes, len, .. } => Some(bytes[..*len].to_vec()),
            _ => None,
        })
        .expect("anchor must emit 1 GF(256) coded repair broadcast");

    let (chdr, cbody) = decode_frame(HeaderProfile::Baseline, &coded_frame).unwrap();
    assert_eq!(chdr.msg_type, MsgType::DataBundle as u8);
    assert_eq!(chdr.dst_node, u32::MAX);
    let bh = crate::codec::DataBundleHeader::decode(cbody).unwrap();
    assert_eq!(bh.flags, crate::codec::FLAG_CHUNK_RLNC);
    assert_eq!(bh.count, 2);

    // Deliver the SINGLE coded broadcast to BOTH Leaf 1 and Leaf 2!
    leaf1.step(
        NodeInput::RadioRx {
            now_ms: 1_450,
            freq_hz: leaf1_cfg.working_freq_hz,
            phy: leaf1_cfg.base_phy,
            rssi_dbm: -70,
            snr_db_x4: 40,
            bytes: &coded_frame,
        },
        &mut out_1,
    );
    leaf2.step(
        NodeInput::RadioRx {
            now_ms: 1_450,
            freq_hz: leaf2_cfg.working_freq_hz,
            phy: leaf2_cfg.base_phy,
            rssi_dbm: -70,
            snr_db_x4: 40,
            bytes: &coded_frame,
        },
        &mut out_2,
    );

    assert_eq!(leaf1.stats.sack_repairs_decoded, 1);
    assert_eq!(leaf2.stats.sack_repairs_decoded, 1);
    assert_eq!(leaf1.cursor_handoff.slot(a1).unwrap().leaf_cursor(), 2);
    assert_eq!(leaf1.cursor_handoff.slot(a1).unwrap().sack_bits(), 0);
    assert_eq!(leaf2.cursor_handoff.slot(a2).unwrap().leaf_cursor(), 2);
    assert_eq!(leaf2.cursor_handoff.slot(a2).unwrap().sack_bits(), 0);

    // Verify exact recovered record payloads on both leaves!
    assert_eq!(
        leaf1.record_store.get(&idx2.record_id).map(|(_, b)| b),
        Some(items[1].1)
    );
    assert_eq!(
        leaf2.record_store.get(&idx1.record_id).map(|(_, b)| b),
        Some(items[0].1)
    );
}

#[test]
fn always_on_micro_anchor_reaps_off_phy_lease_and_split_freq_matches_leaf() {
    // 1. Always-on MicroAnchor opening a ShortFast RxPhyLease MUST arm SleepLockReap and return
    //    to (working_freq_hz, EU_DEF_FAST) when the lease expires (never stranded off-PHY).
    let mut ma = make_agent(20, 2, NodeRoleKind::MicroAnchor, SimRegime::Eu868);
    ma.cfg.base_phy = PhyModulation::EU_DEF_FAST;
    ma.cfg.enable_eu_sf7_upshift = true;
    let mut out = AgentOutputBuf::<16>::new();
    ma.bootstrap(0, &mut out);
    out.clear();

    let ctx = ma.power_eval_context();
    let _ = ma.radio.ctrl.commit_tx_started(
        1_000,
        TxId::from_sequence(5),
        80,
        AnchorTxMeta {
            post_beacon: None,
            then_listen: Some(RxPhyLease {
                freq_hz: ma.cfg.working_freq_hz,
                phy: PhyModulation::SHORT_FAST,
                peer: NodeUid(1),
                started_at_ms: 1_000,
                until_ms: 1_540,
                hard_ceiling_ms: u64::MAX,
            }),
        },
        PostTxRxPlan::PreservePrior,
        ctx,
        &mut out,
    );
    complete_tx(&mut ma, 1_080, &mut out);
    assert!(
        out.iter().any(|ev| matches!(
            ev,
            NodeOutput::SetTimer {
                timer_id: TimerId::SleepLockReap,
                at_ms: 1_541,
            }
        )),
        "always-on node opening off-PHY RxPhyLease must arm SleepLockReap"
    );
    assert!(matches!(
        ma.radio_mode(),
        RadioMode::RxListen {
            phy: PhyModulation::SHORT_FAST,
            ..
        }
    ));

    out.clear();
    ma.step(
        NodeInput::Timer {
            now_ms: 1_541,
            timer_id: TimerId::SleepLockReap,
        },
        &mut out,
    );
    assert!(
        matches!(
            ma.radio_mode(),
            RadioMode::RxListen {
                freq_hz,
                phy: PhyModulation::EU_DEF_FAST,
                ..
            } if freq_hz == ma.cfg.working_freq_hz
        ),
        "SleepLockReap must restore always-on node to (working_freq_hz, base_phy)"
    );

    // 2. EU868 dual-channel split: TxDone opens RxListen on lease.freq_hz (869_462_500 Hz for even uid=20).
    let mut leaf = make_agent(10, 1, NodeRoleKind::BatteryLeaf, SimRegime::Eu868);
    leaf.cfg.channel_plan = RegionalChannelPlan::Eu868H17MaSplit125k;
    let split_freq = micro_anchor_reply_freq_hz(
        SimRegime::Eu868,
        leaf.cfg.working_freq_hz,
        PhyModulation::EU_DEF_FAST,
        20,
        true,
    );
    assert_eq!(split_freq, EU868_MA_SPLIT_FREQ_A_HZ);
    out.clear();
    let lctx = leaf.power_eval_context();
    let _ = leaf.radio.ctrl.commit_tx_started(
        2_000,
        TxId::from_sequence(6),
        80,
        AnchorTxMeta {
            post_beacon: None,
            then_listen: Some(RxPhyLease {
                freq_hz: split_freq,
                phy: PhyModulation::EU_DEF_FAST,
                peer: NodeUid(20),
                started_at_ms: 2_000,
                until_ms: 2_800,
                hard_ceiling_ms: 6_000,
            }),
        },
        PostTxRxPlan::PreservePrior,
        lctx,
        &mut out,
    );
    complete_tx(&mut leaf, 2_080, &mut out);
    assert!(matches!(
        leaf.radio_mode(),
        RadioMode::RxListen {
            freq_hz,
            phy: PhyModulation::EU_DEF_FAST,
            ..
        } if freq_hz == EU868_MA_SPLIT_FREQ_A_HZ
    ));
}

#[test]
fn zombie_periodic_timers_are_fenced_across_rediscovery_and_early_reschedule() {
    let mut cfg = AnchorAgentConfig::default_eu868(0x5099, 12, NodeRoleKind::BatteryLeaf);
    cfg.sim.skip_join_pow = true;
    cfg.sim.sim_duration_ms = 3_600_000;
    let mut leaf =
        AnchorBeaconedAgent::<16, DeterministicTestHash>::new_unchecked(cfg, DeterministicTestHash);
    let mut out = AgentOutputBuf::<16>::new();

    let send_ma_ack = |agent: &mut AnchorBeaconedAgent<16, DeterministicTestHash>,
                       at_ms: u64,
                       buf: &mut AgentOutputBuf<16>| {
        let ack = JoinAck {
            repeater_id: 0xB044,
            working_freq_hz: cfg.working_freq_hz,
            working_phy: phy_to_code(cfg.base_phy) as u16,
            tdma_phase_ms: 15_000,
            active_epoch: 1,
            lease_ttl_s: 3_600,
        };
        let mut ack_body = [0u8; JOIN_ACK_WITH_HEAD_SEQ_LEN];
        ack.encode_with_head_seq(0, &mut ack_body);
        let hdr = FrameHeader {
            msg_type: MsgType::JoinAck as u8,
            proto_ver: PROTO_VER_BASELINE,
            src_node: 0xB044,
            dst_node: cfg.node_uid,
            epoch: 1,
            flags_suite: 0x01 | FLAG_SYNC_SENDER_MICRO_ANCHOR,
            scope_id: None,
        };
        let mut frame = [0u8; MAX_INNER_MTU];
        let flen = encode_frame(HeaderProfile::Baseline, &hdr, &ack_body, &mut frame).unwrap();
        agent.step(
            NodeInput::RadioRx {
                now_ms: at_ms,
                freq_hz: cfg.working_freq_hz,
                phy: cfg.base_phy,
                rssi_dbm: -65,
                snr_db_x4: 48,
                bytes: &frame[..flen],
            },
            buf,
        );
    };

    // 1. Initial MicroAnchor JoinAck arms periodic pull chain #1 at t1.
    send_ma_ack(&mut leaf, 10_000, &mut out);
    let t1 = out
        .iter()
        .find_map(|o| {
            if let NodeOutput::SetTimer {
                at_ms,
                timer_id:
                    TimerId::MicroAnchorPull {
                        peer_cell: CellId(0xB044),
                        periodic: true,
                        ..
                    },
            } = *o
            {
                Some(at_ms)
            } else {
                None
            }
        })
        .expect("periodic MicroAnchorPull armed");

    // 2. Leaf enters discovery scan (leaving t1 in flight in host queue), then re-joins at t1 - 5_000.
    //    New periodic pull chain #2 is armed at t2 > t1.
    out.clear();
    leaf.start_discovery_scan(t1 - 6_000, &mut out);
    complete_tx(&mut leaf, t1 - 5_800, &mut out);
    out.clear();
    send_ma_ack(&mut leaf, t1 - 5_000, &mut out);
    let t2 = out
        .iter()
        .find_map(|o| {
            if let NodeOutput::SetTimer {
                at_ms,
                timer_id:
                    TimerId::MicroAnchorPull {
                        peer_cell: CellId(0xB044),
                        periodic: true,
                        ..
                    },
            } = *o
            {
                Some(at_ms)
            } else {
                None
            }
        })
        .expect("replacement periodic MicroAnchorPull armed");
    assert!(t2 > t1);

    // 3. Stale chain #1 fires at t1 (< t2) -> MUST be fenced (0 TX, 0 re-arm)!
    out.clear();
    leaf.step(
        NodeInput::Timer {
            now_ms: t1,
            timer_id: TimerId::MicroAnchorPull {
                peer_cell: CellId(0xB044),
                attempt: 0,
                periodic: true,
            },
        },
        &mut out,
    );
    assert!(
        out.is_empty(),
        "stale periodic MicroAnchorPull must produce zero TX and zero re-arm"
    );

    // 4. Legitimate chain #2 fires at t2 -> emits SyncCursorReq and re-arms once.
    out.clear();
    leaf.step(
        NodeInput::Timer {
            now_ms: t2,
            timer_id: TimerId::MicroAnchorPull {
                peer_cell: CellId(0xB044),
                attempt: 0,
                periodic: true,
            },
        },
        &mut out,
    );
    assert!(out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })));
    assert!(out.iter().any(|o| matches!(
        o,
        NodeOutput::SetTimer {
            timer_id: TimerId::MicroAnchorPull { periodic: true, .. },
            ..
        }
    )));
}

#[test]
fn cross_anchor_sync_watermark_skips_pre_watermark_history_without_history_gap() {
    let mut cfg_b = AnchorAgentConfig::default_eu868(0xA002, 1, NodeRoleKind::HilltopAnchor);
    cfg_b.enable_cell_tdma = false; // direct reply for deterministic single-RTT test
    cfg_b.beacon_interval_s = 60;
    let mut anchor_b = AnchorBeaconedAgent::<16, DeterministicTestHash>::new_unchecked(
        cfg_b,
        DeterministicTestHash,
    );
    let mut out_b = AgentOutputBuf::<16>::new();

    // Seed Anchor B with 3 old events (t = 10s, 20s, 30s) and 1 recent event (t = 500s).
    for (eid, ts) in [(1u32, 10_000u64), (2, 20_000), (3, 30_000), (4, 500_000)] {
        out_b.clear();
        anchor_b.step(
            NodeInput::RecordTx {
                now_ms: ts,
                event_id: eid,
                priority: Priority::P1Standard,
                dst: None,
                index: test_rec_idx(eid, 0xA002, ts as u32, 3),
                body: b"msg",
            },
            &mut out_b,
        );
        complete_tx(&mut anchor_b, ts + 60, &mut out_b);
    }
    assert_eq!(anchor_b.mmr.head_seq, 4);

    // Leaf already caught up on Anchor A at t = 450_000 ms (overlap = 120_000 -> since_ts_ms = 330_000).
    let mut cfg_l = AnchorAgentConfig::default_eu868(0x1055, 5, NodeRoleKind::BatteryLeaf);
    cfg_l.beacon_interval_s = 60;
    let mut leaf = AnchorBeaconedAgent::<16, DeterministicTestHash>::new_unchecked(
        cfg_l,
        DeterministicTestHash,
    );
    leaf.leaf_sync.advance_mesh_sync_watermark(450_000);
    let a_idx = leaf
        .upsert_tracked_anchor(anchor_b.cell_id(), anchor_b.cfg.node_uid, false)
        .unwrap();
    assert_eq!(leaf.leaf_cursor(anchor_b.cell_id()), 0);

    let mut out_l = AgentOutputBuf::<16>::new();
    leaf.send_sync_cursor_req(505_000, a_idx, 4, 0, false, &mut out_l);
    let (req_bytes, req_len) = out_l
        .iter()
        .find_map(|o| {
            if let NodeOutput::RadioTx { bytes, len, .. } = *o {
                Some((bytes, len))
            } else {
                None
            }
        })
        .expect("watermarked SyncCursorReq emitted");
    complete_tx(&mut leaf, 505_080, &mut out_l);

    // Anchor B receives the watermarked SyncCursorReq -> skips seq 1..=3 and replies starting at base_seq = 3!
    out_b.clear();
    anchor_b.step(
        NodeInput::RadioRx {
            now_ms: 505_080,
            freq_hz: cfg_b.working_freq_hz,
            phy: cfg_b.base_phy,
            rssi_dbm: -70,
            snr_db_x4: 40,
            bytes: &req_bytes[..req_len],
        },
        &mut out_b,
    );
    let (bndl_bytes, bndl_len) = out_b
        .iter()
        .find_map(|o| {
            if let NodeOutput::RadioTx { bytes, len, .. } = *o {
                Some((bytes, len))
            } else {
                None
            }
        })
        .expect("Anchor B DataBundle emitted");
    let (_, bndl_body) = decode_frame(HeaderProfile::Baseline, &bndl_bytes[..bndl_len]).unwrap();
    let bh = DataBundleHeader::decode(bndl_body).unwrap();
    assert_eq!(
        bh.base_seq, 3,
        "Anchor B must skip pre-watermark seq 1..=3 and start at base_seq = 3"
    );

    // Leaf ingests the handoff DataBundle -> advances leaf_cursor to 4 with ZERO HistoryGap!
    out_l.clear();
    leaf.step(
        NodeInput::RadioRx {
            now_ms: 505_200,
            freq_hz: cfg_b.working_freq_hz,
            phy: cfg_b.base_phy,
            rssi_dbm: -70,
            snr_db_x4: 40,
            bytes: &bndl_bytes[..bndl_len],
        },
        &mut out_l,
    );
    assert_eq!(leaf.leaf_cursor(anchor_b.cell_id()), 4);
    assert!(
        !out_l
            .iter()
            .any(|o| matches!(o, NodeOutput::HistoryGap { .. })),
        "planned cross-anchor watermark handoff must not emit false HistoryGap"
    );
    assert!(out_l
        .iter()
        .any(|o| matches!(o, NodeOutput::RecordDeliver { event_id: 4, .. })));
}

#[test]
fn pending_join_ack_tier_isolation_blocks_unverified_spray_and_preserves_pow_backed() {
    struct AcceptAllSink;
    impl OutputSink for AcceptAllSink {
        fn push(&mut self, _output: NodeOutput) -> bool {
            true
        }
    }

    let mut fsm = DiscoveryJoinFsm::new();
    let mut sink = AcceptAllSink;
    let base_req = |dst_uid: u32, tier: RepTier| JoinAckScheduleRequest {
        region: SimRegime::Eu868,
        role: NodeRoleKind::HilltopAnchor,
        snr_db_x4: 48,
        node_idx: 0,
        is_explicit_target: false,
        dst_uid,
        channel: JoinAckChannel::WorkingChannel,
        tier,
    };

    // Fill 1 Unverified + 3 PowBacked slots
    assert!(matches!(
        fsm.schedule_join_ack_into_sink(1_000, base_req(101, RepTier::Unverified), &mut sink),
        JoinAckScheduleDecision::Scheduled { slot_idx: 0, .. }
    ));
    assert!(matches!(
        fsm.schedule_join_ack_into_sink(1_001, base_req(102, RepTier::PowBacked), &mut sink),
        JoinAckScheduleDecision::Scheduled { slot_idx: 1, .. }
    ));
    assert!(matches!(
        fsm.schedule_join_ack_into_sink(1_002, base_req(103, RepTier::PowBacked), &mut sink),
        JoinAckScheduleDecision::Scheduled { slot_idx: 2, .. }
    ));
    assert!(matches!(
        fsm.schedule_join_ack_into_sink(1_003, base_req(104, RepTier::PowBacked), &mut sink),
        JoinAckScheduleDecision::Scheduled { slot_idx: 3, .. }
    ));

    // Unverified spray when queue is full MUST be rejected without mutating any slot or gen
    let before = fsm;
    assert_eq!(
        fsm.schedule_join_ack_into_sink(1_010, base_req(201, RepTier::Unverified), &mut sink),
        JoinAckScheduleDecision::QueueFullRejected
    );
    assert_eq!(fsm, before);

    // PowBacked arrival evicts the sole Unverified slot (slot 0)
    assert!(matches!(
        fsm.schedule_join_ack_into_sink(1_020, base_req(202, RepTier::PowBacked), &mut sink),
        JoinAckScheduleDecision::Scheduled { slot_idx: 0, .. }
    ));
    assert!(fsm.pending_ack_for(101).is_none());
    assert!(fsm.pending_ack_for(202).is_some());

    // Now all 4 slots are PowBacked -> another PowBacked MUST be rejected (strict `<`)
    let before_pow = fsm;
    assert_eq!(
        fsm.schedule_join_ack_into_sink(1_030, base_req(203, RepTier::PowBacked), &mut sink),
        JoinAckScheduleDecision::QueueFullRejected
    );
    assert_eq!(fsm, before_pow);

    // Allowlisted arrival evicts oldest PowBacked (slot 1, uid 102, queued_at_ms = 1_001)
    assert!(matches!(
        fsm.schedule_join_ack_into_sink(1_040, base_req(301, RepTier::Allowlisted), &mut sink),
        JoinAckScheduleDecision::Scheduled { slot_idx: 1, .. }
    ));
    assert!(fsm.pending_ack_for(102).is_none());
    assert_eq!(fsm.pending_ack_for(301).unwrap().tier, RepTier::Allowlisted);

    // Same dst_uid dedup NEVER downgrades Allowlisted -> Unverified and fences old token
    let old_tok = JoinAckTimerToken {
        dst_uid: 301,
        gen: fsm.pending_ack_for(301).unwrap().gen,
    };
    assert!(matches!(
        fsm.schedule_join_ack_into_sink(1_050, base_req(301, RepTier::Unverified), &mut sink),
        JoinAckScheduleDecision::Scheduled { slot_idx: 1, .. }
    ));
    assert_eq!(fsm.pending_ack_for(301).unwrap().tier, RepTier::Allowlisted);
    assert!(fsm.take_due_join_ack(old_tok, u64::MAX).is_none());

    // End-to-end AnchorBeaconedAgent test: 1 PoW-verified leaf + 4 zero-PoW sprays
    // under skip_join_pow = true must NEVER evict or overwrite the PoW-verified leaf!
    let mut ht_cfg = AnchorAgentConfig::default_eu868(0xA001, 0, NodeRoleKind::HilltopAnchor);
    ht_cfg.sim.skip_join_pow = true;
    let mut ht = AnchorBeaconedAgent::<16, DeterministicTestHash>::new_unchecked(
        ht_cfg,
        DeterministicTestHash,
    );
    let mut out = AgentOutputBuf::<16>::new();
    let mut pow_req = JoinReq {
        repeater_id: 0,
        src_pubkey: [0x11; 32],
        cert_digest: [0x22; 8],
        epoch_challenge: [1, 2, 3],
        pow_nonce: 0,
        cap_bitmap: 0x0F,
    };
    assert!(crate::discovery::solve_join_pow(
        &mut pow_req,
        8,
        4_096,
        &DeterministicTestHash
    ));
    let mut body = [0u8; JOIN_REQ_WITH_ROLE_LEN];
    pow_req.encode_with_role(NodeRoleKind::BatteryLeaf as u8, &mut body);
    let hdr = FrameHeader {
        msg_type: MsgType::JoinReq as u8,
        proto_ver: PROTO_VER_BASELINE,
        src_node: 0x1001,
        dst_node: u32::MAX,
        epoch: 1,
        flags_suite: 0x01,
        scope_id: None,
    };
    let mut frame = [0u8; MAX_INNER_MTU];
    let flen = encode_frame(HeaderProfile::Baseline, &hdr, &body, &mut frame).unwrap();
    ht.step(
        NodeInput::RadioRx {
            now_ms: 2_000,
            freq_hz: ht_cfg.working_freq_hz,
            phy: ht_cfg.base_phy,
            rssi_dbm: -70,
            snr_db_x4: 48,
            bytes: &frame[..flen],
        },
        &mut out,
    );
    assert_eq!(
        ht.discovery_join().pending_ack_for(0x1001).unwrap().tier,
        RepTier::PowBacked
    );

    // Now spray 6 zero-PoW JoinReqs
    for spray_uid in 0x2001u32..=0x2006 {
        let bad_req = JoinReq {
            repeater_id: 0,
            src_pubkey: [spray_uid as u8; 32],
            cert_digest: [0; 8],
            epoch_challenge: [1, 2, 3],
            pow_nonce: 0,
            cap_bitmap: 0x0F,
        };
        if crate::discovery::verify_join_pow(&bad_req, 8, &DeterministicTestHash) {
            continue;
        }
        bad_req.encode_with_role(NodeRoleKind::BatteryLeaf as u8, &mut body);
        let shdr = FrameHeader {
            src_node: spray_uid,
            ..hdr
        };
        let slen = encode_frame(HeaderProfile::Baseline, &shdr, &body, &mut frame).unwrap();
        out.clear();
        ht.step(
            NodeInput::RadioRx {
                now_ms: 2_010 + (spray_uid as u64 - 0x2001),
                freq_hz: ht_cfg.working_freq_hz,
                phy: ht_cfg.base_phy,
                rssi_dbm: -70,
                snr_db_x4: 48,
                bytes: &frame[..slen],
            },
            &mut out,
        );
    }
    assert_eq!(
        ht.discovery_join().pending_ack_for(0x1001).unwrap().tier,
        RepTier::PowBacked,
        "zero-PoW spray must never evict PowBacked PendingJoinAck"
    );
}

#[test]
fn pending_join_ack_set_timer_rollback_restores_slot_and_generation() {
    struct RejectSink;
    impl OutputSink for RejectSink {
        fn push(&mut self, _output: NodeOutput) -> bool {
            false
        }
    }
    struct AcceptSink;
    impl OutputSink for AcceptSink {
        fn push(&mut self, _output: NodeOutput) -> bool {
            true
        }
    }

    let mut fsm = DiscoveryJoinFsm::new();
    let req = |dst_uid: u32, tier: RepTier| JoinAckScheduleRequest {
        region: SimRegime::Eu868,
        role: NodeRoleKind::HilltopAnchor,
        snr_db_x4: 48,
        node_idx: 0,
        is_explicit_target: false,
        dst_uid,
        channel: JoinAckChannel::DiscoveryChannel,
        tier,
    };

    // Rejection on empty slot restores both slot and next_ack_gen
    let before_empty = fsm;
    assert_eq!(
        fsm.schedule_join_ack_into_sink(500, req(0x1111, RepTier::Unverified), &mut RejectSink),
        JoinAckScheduleDecision::SinkRejected
    );
    assert_eq!(fsm, before_empty);
    assert_eq!(
        fsm.next_ack_generation(),
        before_empty.next_ack_generation()
    );

    // Fill slot 0 with Unverified, then reject replacement by PowBacked -> slot 0 & gen preserved
    assert!(matches!(
        fsm.schedule_join_ack_into_sink(500, req(0x1111, RepTier::Unverified), &mut AcceptSink),
        JoinAckScheduleDecision::Scheduled { slot_idx: 0, .. }
    ));
    let before_replace = fsm;
    assert_eq!(
        fsm.schedule_join_ack_into_sink(600, req(0x1111, RepTier::PowBacked), &mut RejectSink),
        JoinAckScheduleDecision::SinkRejected
    );
    assert_eq!(fsm, before_replace);
}

#[test]
fn pending_join_ack_hilltop_overhear_requires_matching_channel_and_fences_reset() {
    let mut ma_cfg = AnchorAgentConfig::default_eu868(0xB001, 0, NodeRoleKind::MicroAnchor);
    ma_cfg.sim.skip_join_pow = true;
    let mut ma = AnchorBeaconedAgent::<16, DeterministicTestHash>::new_unchecked(
        ma_cfg,
        DeterministicTestHash,
    );
    let mut out = AgentOutputBuf::<16>::new();

    let req = JoinReq {
        repeater_id: 0,
        src_pubkey: [0x33; 32],
        cert_digest: [0; 8],
        epoch_challenge: [1, 2, 3],
        pow_nonce: 0,
        cap_bitmap: 0x0F | crate::discovery::CAP_JOIN_NEEDS_MICRO_ANCHOR,
    };
    let mut body = [0u8; JOIN_REQ_WITH_ROLE_LEN];
    req.encode_with_role(NodeRoleKind::BatteryLeaf as u8, &mut body);
    let hdr = FrameHeader {
        msg_type: MsgType::JoinReq as u8,
        proto_ver: PROTO_VER_BASELINE,
        src_node: 0x1007,
        dst_node: u32::MAX,
        epoch: 1,
        flags_suite: 0x01,
        scope_id: None,
    };
    let mut req_frame = [0u8; MAX_INNER_MTU];
    let flen = encode_frame(HeaderProfile::Baseline, &hdr, &body, &mut req_frame).unwrap();

    // Leaf sent JoinReq on WorkingChannel -> MicroAnchor queues on WorkingChannel
    ma.step(
        NodeInput::RadioRx {
            now_ms: 1_000,
            freq_hz: ma_cfg.working_freq_hz,
            phy: ma_cfg.base_phy,
            rssi_dbm: -70,
            snr_db_x4: 48,
            bytes: &req_frame[..flen],
        },
        &mut out,
    );
    let (timer_at, timer_id) = out
        .iter()
        .find_map(|o| {
            if let NodeOutput::SetTimer { at_ms, timer_id } = *o {
                if matches!(timer_id, TimerId::PendingJoinAck(_)) {
                    return Some((at_ms, timer_id));
                }
            }
            None
        })
        .expect("JoinAck timer scheduled");
    assert_eq!(ma.discovery_join().active_pending_ack_count(), 1);

    // Hilltop JoinAck overheard on DiscoveryChannel MUST NOT cancel WorkingChannel entry
    let ack = JoinAck {
        repeater_id: 1,
        working_freq_hz: ma_cfg.working_freq_hz,
        working_phy: 2,
        tdma_phase_ms: 10_000,
        active_epoch: 1,
        lease_ttl_s: MAX_WORKING_CELL_TTL_S,
    };
    let mut abody = [0u8; JOIN_ACK_WITH_HEAD_SEQ_LEN];
    ack.encode_with_head_seq(0, &mut abody);
    let ahdr = FrameHeader {
        msg_type: MsgType::JoinAck as u8,
        proto_ver: PROTO_VER_BASELINE,
        src_node: 0xA001,
        dst_node: 0x1007,
        epoch: 1,
        flags_suite: 0x01,
        scope_id: None,
    };
    let mut ack_frame = [0u8; MAX_INNER_MTU];
    let alen = encode_frame(HeaderProfile::Baseline, &ahdr, &abody, &mut ack_frame).unwrap();
    out.clear();
    ma.step(
        NodeInput::RadioRx {
            now_ms: 1_100,
            freq_hz: ma_cfg.discovery_freq_hz,
            phy: PhyModulation::EU_DEF_FAST,
            rssi_dbm: -70,
            snr_db_x4: 48,
            bytes: &ack_frame[..alen],
        },
        &mut out,
    );
    assert_eq!(
        ma.discovery_join().active_pending_ack_count(),
        1,
        "wrong-channel hilltop overhear must not cancel WorkingChannel pending JoinAck"
    );

    // An unrelated channel must not alias WorkingChannel. A zero sender
    // must never suppress a reply, even on the correct channel.
    for (src_node, freq) in [(ahdr.src_node, 868_300_000), (0, ma_cfg.working_freq_hz)] {
        let mut invalid = [0u8; MAX_INNER_MTU];
        let n = encode_frame(
            HeaderProfile::Baseline,
            &FrameHeader { src_node, ..ahdr },
            &abody,
            &mut invalid,
        )
        .unwrap();
        ma.step_radio_rx(
            1_150,
            freq,
            ma_cfg.base_phy,
            -70,
            48,
            &invalid[..n],
            &mut out,
        );
        assert_eq!(ma.discovery_join().active_pending_ack_count(), 1);
    }

    // Cold boot clears slot and bumps generation, fencing stale timer_id
    let gen_before = ma.discovery_join().next_ack_generation();
    out.clear();
    ma.cold_boot(1_200, &mut out);
    assert_eq!(ma.discovery_join().active_pending_ack_count(), 0);
    assert_ne!(ma.discovery_join().next_ack_generation(), gen_before);
    out.clear();
    ma.step(
        NodeInput::Timer {
            now_ms: timer_at,
            timer_id,
        },
        &mut out,
    );
    assert!(
        !out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })),
        "stale JoinAck timer from pre-cold_boot generation must be fenced"
    );

    // Matching-channel hilltop overhear cancels WorkingChannel entry
    out.clear();
    ma.step(
        NodeInput::RadioRx {
            now_ms: 2_000,
            freq_hz: ma_cfg.working_freq_hz,
            phy: ma_cfg.base_phy,
            rssi_dbm: -70,
            snr_db_x4: 48,
            bytes: &req_frame[..flen],
        },
        &mut out,
    );
    assert_eq!(ma.discovery_join().active_pending_ack_count(), 1);
    out.clear();
    ma.step(
        NodeInput::RadioRx {
            now_ms: 2_100,
            freq_hz: ma_cfg.working_freq_hz,
            phy: ma_cfg.base_phy,
            rssi_dbm: -70,
            snr_db_x4: 48,
            bytes: &ack_frame[..alen],
        },
        &mut out,
    );
    assert_eq!(ma.discovery_join().active_pending_ack_count(), 0);
}

#[test]
fn tracked_anchor_active_uplink_protection_blocks_churn_role_flip_and_uid_hijack() {
    let mut leaf = make_agent(0x1055, 5, NodeRoleKind::BatteryLeaf, SimRegime::Eu868);
    let mut out = AgentOutputBuf::<16>::new();

    // 1. Leaf hears Hilltop Beacon (cell_id = 1, peer_uid initialized to cell_id = 1, beacon-backed)
    let bcn = BeaconFrame {
        ver_flags: 0x10,
        cell_id: 1,
        beacon_seq: 7,
        epoch: 1,
        util_pct: 5,
        active_cnt: 3,
        cell_state_fp: 0x1234,
        mac_trunc: 0xA5A5_5A5A,
        ext_mailbox_bloom: None,
    };
    let mut bbuf = [0u8; BEACON_EXT_LEN];
    let blen = bcn.encode(&mut bbuf);
    leaf.step(
        NodeInput::RadioRx {
            now_ms: 1_000,
            freq_hz: leaf.cfg.working_freq_hz,
            phy: leaf.cfg.base_phy,
            rssi_dbm: -70,
            snr_db_x4: 40,
            bytes: &bbuf[..blen],
        },
        &mut out,
    );
    assert_eq!(leaf.best_anchor_id(), Some(1));
    assert_eq!(leaf.phase(), RendezvousPhase::LocalWorkingSlot);
    let a1_idx = leaf.find_anchor_idx(CellId(1)).unwrap();
    let slot_a1 = leaf.cursor_handoff.slot(a1_idx).unwrap();
    assert_eq!(slot_a1.peer_uid, 1);
    assert!(!slot_a1.is_micro_anchor);
    assert_eq!(slot_a1.last_heard_ms, 1_000);

    // 2. Spoofed DiscoveryAdvert / JoinAck attempts UID hijack AND role flip on cell_id = 1 -> blocked!
    let spoof_adv = SignedDiscoveryAdvert {
        repeater_id: 1,
        working_freq_hz: 869_525_000,
        working_phy: 2,
        tdma_phase_ms: 5_000,
        frame_len_ms: 60_000,
        epoch: 1,
        pow_bits: 8,
        epoch_challenge: [1, 2, 3],
        cap_bitmap: 0x02, // claims MicroAnchor!
        ed25519_sig: [0; 64],
    };
    let mut adv_body = [0u8; SIGNED_DISCOVERY_ADVERT_LEN];
    spoof_adv.encode(&mut adv_body);
    let spoof_hdr = FrameHeader {
        msg_type: MsgType::DiscoveryAdvert as u8,
        proto_ver: PROTO_VER_BASELINE,
        src_node: 0xBAD1,
        dst_node: u32::MAX,
        epoch: 1,
        flags_suite: 0x01,
        scope_id: None,
    };
    let mut frame = [0u8; MAX_INNER_MTU];
    let flen = encode_frame(HeaderProfile::Baseline, &spoof_hdr, &adv_body, &mut frame).unwrap();
    out.clear();
    leaf.step(
        NodeInput::RadioRx {
            now_ms: 2_000,
            freq_hz: leaf.cfg.discovery_freq_hz,
            phy: PhyModulation::EU_DEF_FAST,
            rssi_dbm: -40,
            snr_db_x4: 60,
            bytes: &frame[..flen],
        },
        &mut out,
    );
    let slot_a1 = leaf.cursor_handoff.slot(a1_idx).unwrap();
    assert_eq!(slot_a1.peer_uid, 1);
    assert!(!slot_a1.is_micro_anchor);
    assert_eq!(
        slot_a1.last_heard_ms, 1_000,
        "post-upsert fencing must reject spoofed DiscoveryAdvert metadata mutation"
    );

    // 3. Secondary MicroAnchor JoinAck while Hilltop-locked preserves primary lock & working_freq_hz
    //    while still registering/arming the backup MicroAnchor pull.
    let ma_ack = JoinAck {
        repeater_id: 90,
        working_freq_hz: EU868_MA_SPLIT_FREQ_A_HZ,
        working_phy: 2,
        tdma_phase_ms: 5_000,
        active_epoch: 1,
        lease_ttl_s: MAX_WORKING_CELL_TTL_S,
    };
    let mut abody = [0u8; JOIN_ACK_WITH_HEAD_SEQ_LEN];
    ma_ack.encode_with_head_seq(50, &mut abody);
    let ma_hdr = FrameHeader {
        msg_type: MsgType::JoinAck as u8,
        proto_ver: PROTO_VER_BASELINE,
        src_node: 0xB090,
        dst_node: 0x1055,
        epoch: 1,
        flags_suite: 0x01 | FLAG_SYNC_SENDER_MICRO_ANCHOR,
        scope_id: None,
    };
    let mut ack_frame = [0u8; MAX_INNER_MTU];
    let alen = encode_frame(HeaderProfile::Baseline, &ma_hdr, &abody, &mut ack_frame).unwrap();
    out.clear();
    leaf.step(
        NodeInput::RadioRx {
            now_ms: 2_500,
            freq_hz: leaf.cfg.working_freq_hz,
            phy: leaf.cfg.base_phy,
            rssi_dbm: -50,
            snr_db_x4: 52,
            bytes: &ack_frame[..alen],
        },
        &mut out,
    );
    assert_eq!(leaf.leaf_sync.primary_cell_id(), Some(1));
    assert_eq!(leaf.best_anchor_id(), Some(1));
    assert_eq!(leaf.cfg.working_freq_hz, 869_525_000);
    assert_eq!(leaf.best_micro_anchor_id(), Some(90));
    assert!(out.iter().any(|o| matches!(
        o,
        NodeOutput::SetTimer {
            timer_id: TimerId::MicroAnchorPull {
                peer_cell: CellId(90),
                ..
            },
            ..
        }
    )));

    // 4. Fill remaining 14 TrackedAnchor slots via unauthenticated DiscoveryAdverts (cells 100..=113),
    //    then spray 20 more cells (200..=219) -> cell 1 (best_anchor) and cell 90 (best_micro) survive!
    for cid in 100u32..114 {
        let adv = SignedDiscoveryAdvert {
            repeater_id: cid,
            working_freq_hz: 869_525_000,
            working_phy: 2,
            tdma_phase_ms: 5_000,
            frame_len_ms: 60_000,
            epoch: 1,
            pow_bits: 8,
            epoch_challenge: [1, 2, 3],
            cap_bitmap: 0x01,
            ed25519_sig: [0; 64],
        };
        adv.encode(&mut adv_body);
        let h = FrameHeader {
            src_node: 0xC000 + cid,
            ..spoof_hdr
        };
        let l = encode_frame(HeaderProfile::Baseline, &h, &adv_body, &mut frame).unwrap();
        out.clear();
        leaf.step(
            NodeInput::RadioRx {
                now_ms: 3_000 + cid as u64,
                freq_hz: leaf.cfg.discovery_freq_hz,
                phy: PhyModulation::EU_DEF_FAST,
                rssi_dbm: -70,
                snr_db_x4: 20,
                bytes: &frame[..l],
            },
            &mut out,
        );
    }
    for cid in 200u32..220 {
        let adv = SignedDiscoveryAdvert {
            repeater_id: cid,
            working_freq_hz: 869_525_000,
            working_phy: 2,
            tdma_phase_ms: 5_000,
            frame_len_ms: 60_000,
            epoch: 1,
            pow_bits: 8,
            epoch_challenge: [1, 2, 3],
            cap_bitmap: 0x01,
            ed25519_sig: [0; 64],
        };
        adv.encode(&mut adv_body);
        let h = FrameHeader {
            src_node: 0xD000 + cid,
            ..spoof_hdr
        };
        let l = encode_frame(HeaderProfile::Baseline, &h, &adv_body, &mut frame).unwrap();
        out.clear();
        leaf.step(
            NodeInput::RadioRx {
                now_ms: 4_000 + cid as u64,
                freq_hz: leaf.cfg.discovery_freq_hz,
                phy: PhyModulation::EU_DEF_FAST,
                rssi_dbm: -70,
                snr_db_x4: 20,
                bytes: &frame[..l],
            },
            &mut out,
        );
    }
    assert!(
        leaf.find_anchor_idx(CellId(1)).is_some(),
        "active best_anchor must survive 100% discovery churn"
    );
    assert!(
        leaf.find_anchor_idx(CellId(90)).is_some(),
        "active best_micro must survive 100% discovery churn"
    );

    // 5. After FailoverToDiscovery (UnkeyedDiscovery), a MicroAnchor JoinAck DOES lock cleanly
    leaf.start_discovery_scan(5_000, &mut out);
    assert_eq!(leaf.phase(), RendezvousPhase::UnkeyedDiscovery);
    out.clear();
    leaf.step(
        NodeInput::RadioRx {
            now_ms: 5_100,
            freq_hz: leaf.cfg.discovery_freq_hz,
            phy: PhyModulation::EU_DEF_FAST,
            rssi_dbm: -50,
            snr_db_x4: 52,
            bytes: &ack_frame[..alen],
        },
        &mut out,
    );
    assert_eq!(leaf.phase(), RendezvousPhase::LocalWorkingSlot);
    assert_eq!(leaf.best_micro_anchor_id(), Some(90));
}

#[test]
fn join_admission_table_option_slots_prevent_tier_downgrade_on_refresh() {
    let mut table = JoinAdmissionTable::<4>::new();
    assert_eq!(table.active_count(), 0);
    assert!(table.admit(0x1001, RepTier::Allowlisted, 10, 0x0F));
    assert_eq!(table.active_count(), 1);
    assert_eq!(table.lookup_tier(0x1001), RepTier::Allowlisted);
    // Within 60s cooldown -> rejected
    assert!(!table.admit(0x1001, RepTier::Unverified, 30, 0x0F));
    // After 60s cooldown -> refreshed WITHOUT downgrading Allowlisted -> Unverified
    assert!(table.admit(0x1001, RepTier::Unverified, 75, 0x0F));
    assert_eq!(table.lookup_tier(0x1001), RepTier::Allowlisted);
}

#[test]
fn join_admission_table_none_first_and_anti_dos_tier_protection() {
    let mut table = JoinAdmissionTable::<4>::new();
    // Slot 0 is an old/expired Allowlisted entry, slots 1..4 are free (None).
    assert!(table.admit(0xA001, RepTier::Allowlisted, 10, 0x0F));
    // At t = 100 (>= 60 s later), an Unverified arrival MUST pick free slot 1, leaving Allowlisted intact!
    assert!(table.admit(0x0001, RepTier::Unverified, 100, 0x0F));
    assert_eq!(table.lookup_tier(0xA001), RepTier::Allowlisted);
    assert_eq!(table.lookup_tier(0x0001), RepTier::Unverified);

    // Fill slots 2..4 with PowBacked at t = 100
    assert!(table.admit(0xB001, RepTier::PowBacked, 100, 0x0F));
    assert!(table.admit(0xB002, RepTier::PowBacked, 101, 0x0F));

    // Table is now full: [Allowlisted(10), Unverified(100), PowBacked(100), PowBacked(101)].
    // Another Unverified arrival at t = 105 CANNOT evict unexpired Unverified(100) or Allowlisted(10)!
    assert!(!table.admit(0x0002, RepTier::Unverified, 105, 0x0F));
    assert_eq!(table.lookup_tier(0xA001), RepTier::Allowlisted);
    assert_eq!(table.lookup_tier(0x0001), RepTier::Unverified);

    // PowBacked arrival at t = 106 MUST evict strictly-lower Unverified(100), NOT expired Allowlisted(10)!
    assert!(table.admit(0xB003, RepTier::PowBacked, 106, 0x0F));
    assert_eq!(table.lookup_tier(0x0001), RepTier::Unverified); // evicted -> default Unverified
    assert_eq!(table.lookup_tier(0xA001), RepTier::Allowlisted);
    assert_eq!(table.lookup_tier(0xB003), RepTier::PowBacked);

    // Now table is [Allowlisted(10), PowBacked(106), PowBacked(100), PowBacked(101)].
    // Unexpired equal-tier PowBacked flood at t = 120 (< 60s elapsed on all PowBacked) MUST be rejected!
    assert!(!table.admit(0xB004, RepTier::PowBacked, 120, 0x0F));
    assert_eq!(table.lookup_tier(0xB004), RepTier::Unverified);

    // After 60s elapses on PowBacked(100) (t = 160), PowBacked(0xB004) replaces expired PowBacked(0xB001)!
    assert!(table.admit(0xB004, RepTier::PowBacked, 160, 0x0F));
    assert_eq!(table.lookup_tier(0xB001), RepTier::Unverified);
    assert_eq!(table.lookup_tier(0xB004), RepTier::PowBacked);
    assert_eq!(table.lookup_tier(0xA001), RepTier::Allowlisted);
}

#[test]
fn micro_anchor_ignored_join_req_does_not_pollute_admission_or_neighbors() {
    let mut ma_cfg = AnchorAgentConfig::default_eu868(0xB001, 0, NodeRoleKind::MicroAnchor);
    ma_cfg.sim.skip_join_pow = true;
    let mut ma = AnchorBeaconedAgent::<16, DeterministicTestHash>::new_unchecked(
        ma_cfg,
        DeterministicTestHash,
    );
    let mut out = AgentOutputBuf::<16>::new();

    // Broadcast JoinReq WITHOUT CAP_JOIN_NEEDS_MICRO_ANCHOR -> MicroAnchor ignores before admission/neighbor
    let req = JoinReq {
        repeater_id: 0,
        src_pubkey: [0x55; 32],
        cert_digest: [0; 8],
        epoch_challenge: [1, 2, 3],
        pow_nonce: 0,
        cap_bitmap: 0x0F,
    };
    let mut body = [0u8; JOIN_REQ_WITH_ROLE_LEN];
    req.encode_with_role(NodeRoleKind::BatteryLeaf as u8, &mut body);
    let hdr = FrameHeader {
        msg_type: MsgType::JoinReq as u8,
        proto_ver: PROTO_VER_BASELINE,
        src_node: 0x1099,
        dst_node: u32::MAX,
        epoch: 1,
        flags_suite: 0x01,
        scope_id: None,
    };
    let mut frame = [0u8; MAX_INNER_MTU];
    let flen = encode_frame(HeaderProfile::Baseline, &hdr, &body, &mut frame).unwrap();
    ma.step(
        NodeInput::RadioRx {
            now_ms: 1_000,
            freq_hz: ma_cfg.discovery_freq_hz,
            phy: PhyModulation::EU_DEF_FAST,
            rssi_dbm: -70,
            snr_db_x4: 48,
            bytes: &frame[..flen],
        },
        &mut out,
    );
    assert_eq!(ma.join_admission.active_count(), 0);
    assert!(ma.lookup_neighbor_snr_x4(0x1099, 1_000).is_none());
    assert_eq!(ma.discovery_join().active_pending_ack_count(), 0);
}

#[test]
fn on_rx_join_ack_protects_primary_lock_blocks_src_zero_and_resolves_authenticated_advert() {
    let mut leaf = make_agent(0x1055, 5, NodeRoleKind::BatteryLeaf, SimRegime::Eu868);
    let pub_ht1 = [0xA1u8; 32];
    assert!(leaf.register_peer_pubkey(0xA001, pub_ht1));
    let mut out = AgentOutputBuf::<16>::new();

    // 1. Lock onto Hilltop 1 via BeaconFrame (peer_uid initialized to placeholder cell_id = 1)
    let bcn = BeaconFrame {
        ver_flags: 0x10,
        cell_id: 1,
        beacon_seq: 1,
        epoch: 1,
        util_pct: 5,
        active_cnt: 1,
        cell_state_fp: 0x1111,
        mac_trunc: 0xA5A5_5A5A,
        ext_mailbox_bloom: None,
    };
    let mut bbuf = [0u8; BEACON_EXT_LEN];
    let blen = bcn.encode(&mut bbuf);
    leaf.step(
        NodeInput::RadioRx {
            now_ms: 1_000,
            freq_hz: leaf.cfg.working_freq_hz,
            phy: leaf.cfg.base_phy,
            rssi_dbm: -70,
            snr_db_x4: 40,
            bytes: &bbuf[..blen],
        },
        &mut out,
    );
    assert_eq!(leaf.best_anchor_id(), Some(1));
    assert_eq!(leaf.leaf_sync.primary_cell_id(), Some(1));

    // 2. Secondary !is_ma JoinAck (cell_id = 2) MUST NOT hijack rendezvous/warm/cfg.working_freq_hz
    let mut sec_cfg = leaf.cfg;
    sec_cfg.channel_plan = RegionalChannelPlan::Eu868H17DualCell125k;
    sec_cfg.base_phy = PhyModulation::EU_DEF_FAST;
    let mut dual_leaf = AnchorBeaconedAgent::<16, DeterministicTestHash>::new_unchecked(
        sec_cfg,
        DeterministicTestHash,
    );
    let _ = dual_leaf.register_peer_pubkey(0xA001, pub_ht1);
    dual_leaf.step(
        NodeInput::RadioRx {
            now_ms: 1_000,
            freq_hz: sec_cfg.working_freq_hz,
            phy: sec_cfg.base_phy,
            rssi_dbm: -70,
            snr_db_x4: 40,
            bytes: &bbuf[..blen],
        },
        &mut out,
    );
    let orig_freq = dual_leaf.cfg.working_freq_hz;
    let ht2_ack = JoinAck {
        repeater_id: 2,
        working_freq_hz: EU868_MA_SPLIT_FREQ_B_HZ,
        working_phy: 4,
        tdma_phase_ms: 5_000,
        active_epoch: 2,
        lease_ttl_s: MAX_WORKING_CELL_TTL_S,
    };
    let mut abody = [0u8; JOIN_ACK_WITH_HEAD_SEQ_LEN];
    ht2_ack.encode_with_head_seq(10, &mut abody);
    let ht2_hdr = FrameHeader {
        msg_type: MsgType::JoinAck as u8,
        proto_ver: PROTO_VER_BASELINE,
        src_node: 0xA002,
        dst_node: 0x1055,
        epoch: 1,
        flags_suite: 0x01,
        scope_id: None,
    };
    let mut frame = [0u8; MAX_INNER_MTU];
    let flen = encode_frame(HeaderProfile::Baseline, &ht2_hdr, &abody, &mut frame).unwrap();
    out.clear();
    dual_leaf.step(
        NodeInput::RadioRx {
            now_ms: 1_500,
            freq_hz: sec_cfg.working_freq_hz,
            phy: sec_cfg.base_phy,
            rssi_dbm: -60,
            snr_db_x4: 44,
            bytes: &frame[..flen],
        },
        &mut out,
    );
    assert_eq!(dual_leaf.leaf_sync.primary_cell_id(), Some(1));
    assert_eq!(dual_leaf.best_anchor_id(), Some(1));
    assert_eq!(dual_leaf.ulp_cache.cell_id, 1);
    assert_eq!(dual_leaf.leaf_sync.working_lease().unwrap().cell_id, 1);
    assert_eq!(dual_leaf.cfg.working_freq_hz, orig_freq);

    // 3. hdr.src_node == 0 JoinAck MUST NOT mutate known best_anchor metadata
    let zero_hdr = FrameHeader {
        src_node: 0,
        ..ht2_hdr
    };
    let z_ack = JoinAck {
        repeater_id: 1,
        ..ht2_ack
    };
    z_ack.encode_with_head_seq(99, &mut abody);
    let zlen = encode_frame(HeaderProfile::Baseline, &zero_hdr, &abody, &mut frame).unwrap();
    out.clear();
    dual_leaf.step(
        NodeInput::RadioRx {
            now_ms: 2_000,
            freq_hz: sec_cfg.working_freq_hz,
            phy: sec_cfg.base_phy,
            rssi_dbm: -40,
            snr_db_x4: 60,
            bytes: &frame[..zlen],
        },
        &mut out,
    );
    let a1_idx = dual_leaf.find_anchor_idx(CellId(1)).unwrap();
    assert_eq!(
        dual_leaf.cursor_handoff.slot(a1_idx).unwrap().last_heard_ms,
        1_000
    );
    assert_eq!(
        dual_leaf
            .cursor_handoff
            .slot(a1_idx)
            .unwrap()
            .last_known_head_seq,
        1
    );

    let unknown = JoinAck {
        repeater_id: 77,
        ..z_ack
    };
    unknown.encode_with_head_seq(99, &mut abody);
    let n = encode_frame(HeaderProfile::Baseline, &zero_hdr, &abody, &mut frame).unwrap();
    dual_leaf.step_radio_rx(
        2_100,
        sec_cfg.working_freq_hz,
        sec_cfg.base_phy,
        -40,
        60,
        &frame[..n],
        &mut out,
    );
    assert!(dual_leaf.find_anchor_idx(CellId(77)).is_none());

    // 4. Authenticated SignedDiscoveryAdvert (Ed25519 verified) resolves peer_uid on beacon placeholder
    let mut auth_adv = SignedDiscoveryAdvert {
        repeater_id: 1,
        working_freq_hz: sec_cfg.working_freq_hz,
        working_phy: 4,
        tdma_phase_ms: 5_000,
        frame_len_ms: 60_000,
        epoch: 1,
        pow_bits: 8,
        epoch_challenge: [1, 2, 3],
        cap_bitmap: 0x01,
        ed25519_sig: [0; 64],
    };
    let mut adv_body_sig = [0u8; crate::discovery::SIGNED_DISCOVERY_BODY_LEN];
    auth_adv.encode_body(&mut adv_body_sig);
    auth_adv.ed25519_sig =
        crate::identity::DeterministicTestVerifier::sign(&pub_ht1, &adv_body_sig);
    let mut adv_wire = [0u8; SIGNED_DISCOVERY_ADVERT_LEN];
    auth_adv.encode(&mut adv_wire);
    let adv_hdr = FrameHeader {
        msg_type: MsgType::DiscoveryAdvert as u8,
        proto_ver: PROTO_VER_BASELINE,
        src_node: 0xA001,
        dst_node: u32::MAX,
        epoch: 1,
        flags_suite: 0x01,
        scope_id: None,
    };
    let alen = encode_frame(HeaderProfile::Baseline, &adv_hdr, &adv_wire, &mut frame).unwrap();
    out.clear();
    dual_leaf.step(
        NodeInput::RadioRx {
            now_ms: 2_500,
            freq_hz: sec_cfg.discovery_freq_hz,
            phy: PhyModulation::EU_DEF_FAST,
            rssi_dbm: -65,
            snr_db_x4: 42,
            bytes: &frame[..alen],
        },
        &mut out,
    );
    let dual_a1 = dual_leaf.cursor_handoff.slot(a1_idx).unwrap();
    assert_eq!(dual_a1.peer_uid, 0xA001);
    assert_eq!(dual_a1.last_heard_ms, 2_500);
    assert!(!dual_a1.is_micro_anchor);
}

#[test]
fn discovery_scan_survives_a_long_outage_without_losing_escalation() {
    let mut fsm = LeafSyncFsm::new();
    let mut ulp = RtcBeaconCache::EMPTY;
    for n in 1..=520u16 {
        let (phase, odd_before) = fsm.begin_discovery_scan(&mut ulp);
        let plan = DiscoveryJoinFsm::plan_leaf_scan(
            SimRegime::Eu868,
            869_525_000,
            868_100_000,
            PhyModulation::SHORT_FAST,
            PhyModulation::EU_DEF_FAST,
            1_400,
            phase,
            odd_before,
            0,
        );
        assert_eq!(plan.is_discovery_ch, n % 2 == 1);
        assert_eq!(plan.solicit_micro, n >= 3);
        assert_eq!(
            plan.retry_delay_ms,
            plan.dwell_ms as u64 + 4000 + u64::from(n.min(5)) * 3000
        );
    }
    fsm.reset_disc_attempts();
    assert_eq!(fsm.begin_discovery_scan(&mut ulp), (1, false));
}

#[test]
fn discovery_scan_retries_rejected_timer_and_ignores_early_callback() {
    let mut leaf = make_agent(0x5010, 1, NodeRoleKind::BatteryLeaf, SimRegime::Eu868);
    leaf.bootstrap(0, &mut AgentOutputBuf::<0>::new());
    assert_eq!(leaf.stats.radio_output_rejected, 1);
    let mut out = AgentOutputBuf::<16>::new();
    let scan = |now_ms| NodeInput::Timer {
        now_ms,
        timer_id: TimerId::DiscoveryScan,
    };
    leaf.step(scan(1), &mut out);
    let at = out
        .iter()
        .find_map(|o| match o {
            NodeOutput::SetTimer {
                at_ms,
                timer_id: TimerId::DiscoveryScan,
            } => Some(*at_ms),
            _ => None,
        })
        .expect("rejected bootstrap timer retried on next input");
    assert_eq!(leaf.leaf_sync.disc_attempts(), 0);
    out.clear();
    leaf.step(scan(at - 1), &mut out);
    assert!(out.is_empty());
    assert_eq!(leaf.leaf_sync.disc_attempts(), 0);
    leaf.step(scan(at), &mut out);
    assert_eq!(leaf.leaf_sync.disc_attempts(), 1);
    assert!(out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })));
}

#[test]
fn discovery_beacon_tick_set_timer_rejection_does_not_arm_timer() {
    struct RejectSink;
    impl OutputSink for RejectSink {
        fn push(&mut self, _output: NodeOutput) -> bool {
            false
        }
    }

    let mut fsm = DiscoveryJoinFsm::new();
    assert!(fsm.arm_discovery_beacon_timer(2_000));
    let mut reject = RejectSink;
    let plan = fsm
        .on_discovery_beacon_tick(
            2_000,
            NodeRoleKind::HilltopAnchor,
            SimRegime::Eu868,
            false,
            60,
            1_400,
            0,
            &mut reject,
        )
        .expect("armed infra tick evaluates");
    assert_eq!(plan.next_tick_at_ms, None);
    assert_eq!(
        fsm.discovery_beacon_timer().armed_at_ms(),
        None,
        "rejected SetTimer must leave discovery_beacon_timer disarmed"
    );
}

#[test]
fn closed_loop_single_radio_tpc_step_down_p0_bypass_miss_restore_and_cold_boot() {
    use crate::agent::link_tpc::{decode_single_radio_tpc_snr_qdb, TPC_ADR_TIER_BASE};

    // 1. Setup EU868 single-radio anchor (UID=10) + leaf (UID=20), both with enable_tpc = true.
    let mut anchor_cfg = AnchorAgentConfig::default_eu868(10, 0, NodeRoleKind::HilltopAnchor);
    anchor_cfg.enable_tpc = true;
    anchor_cfg.tx_power_cb = 1_400;
    let mut anchor = AnchorBeaconedAgent::<16, _>::new(
        anchor_cfg.into_validated().unwrap(),
        DeterministicTestHash,
    );

    let mut leaf_cfg = AnchorAgentConfig::default_eu868(20, 1, NodeRoleKind::BatteryLeaf);
    leaf_cfg.enable_tpc = true;
    leaf_cfg.tx_power_cb = 1_400;
    leaf_cfg.enable_cell_tdma = false;
    let mut leaf = AnchorBeaconedAgent::<16, _>::new(
        leaf_cfg.into_validated().unwrap(),
        DeterministicTestHash,
    );

    let mut out_a = AgentOutputBuf::<32>::new();
    let mut out_l = AgentOutputBuf::<32>::new();
    anchor.bootstrap(0, &mut out_a);
    leaf.bootstrap(0, &mut out_l);

    // Deliver a hilltop beacon from anchor -> leaf so leaf locks onto anchor (cell_id = 1, uid = 10).
    let bcn = BeaconFrame {
        ver_flags: 0x10,
        epoch: 1,
        cell_id: 1,
        beacon_seq: 1,
        cell_state_fp: 0,
        active_cnt: 0,
        util_pct: 5,
        mac_trunc: 0,
        ext_mailbox_bloom: None,
    };
    let mut bcn_bytes = [0u8; BEACON_EXT_LEN];
    let bcn_len = bcn.encode(&mut bcn_bytes);
    out_l.clear();
    leaf.step(
        NodeInput::RadioRx {
            now_ms: 1_000,
            freq_hz: leaf_cfg.working_freq_hz,
            phy: leaf_cfg.base_phy,
            rssi_dbm: -75,
            snr_db_x4: 28, // +7.0 dB
            bytes: &bcn_bytes[..bcn_len],
        },
        &mut out_l,
    );
    // Register anchor peer_uid so LinkAck resolves cleanly.
    if let Some(a_idx) = leaf.find_anchor_idx(CellId(1)) {
        if let Some(anchor) = leaf.cursor_handoff.slot_mut(a_idx) {
            anchor.peer_uid = 10;
        }
    }

    // 2. Drive 4 +7.0 dB (28 qdb: >= 24 base threshold, < 40 fast threshold) P1 uplinks ->
    //    anchor replies with 10-byte LinkAck carrying adr_tpc_byte -> leaf steps down 1400 -> 1200 cb.
    let mut now_ms = 5_000u64;
    for eid in 1u32..=4 {
        out_l.clear();
        let idx = test_rec_idx(eid, 20, now_ms as u32, 4);
        leaf.step(
            NodeInput::RecordTx {
                now_ms,
                event_id: eid,
                priority: Priority::P1Standard,
                dst: None,
                index: idx,
                body: b"ping",
            },
            &mut out_l,
        );
        let (tx_id, tx_power_cb, frame_bytes, frame_len) = out_l
            .iter()
            .find_map(|o| match *o {
                NodeOutput::RadioTx {
                    tx_id,
                    tx_power_cb,
                    bytes,
                    len,
                    ..
                } => Some((tx_id, tx_power_cb, bytes, len)),
                _ => None,
            })
            .unwrap_or_else(|| {
                panic!(
                    "leaf must emit AppUplink RadioTx (eid={eid}, best={:?}, stats={:?}, out_len={})",
                    leaf.best_anchor_id(),
                    leaf.stats,
                    out_l.len()
                )
            });
        assert_eq!(tx_power_cb, 1_400, "full power before 4th qualifying ACK");

        out_l.clear();
        leaf.step(
            NodeInput::TxDone {
                now_ms: now_ms + 50,
                tx_id,
            },
            &mut out_l,
        );

        // Anchor receives uplink at +7.0 dB SNR (28 qdb) and emits single-radio LinkAck with adr_tpc_byte.
        out_a.clear();
        anchor.step(
            NodeInput::RadioRx {
                now_ms: now_ms + 60,
                freq_hz: anchor_cfg.working_freq_hz,
                phy: anchor_cfg.base_phy,
                rssi_dbm: -75,
                snr_db_x4: 28,
                bytes: &frame_bytes[..frame_len],
            },
            &mut out_a,
        );
        let (ack_tx_id, ack_bytes, ack_len) = out_a
            .iter()
            .find_map(|o| match *o {
                NodeOutput::RadioTx {
                    tx_id, bytes, len, ..
                } => Some((tx_id, bytes, len)),
                _ => None,
            })
            .expect("anchor must emit single-radio LinkAck");
        let (_, ack_body) =
            decode_frame(HeaderProfile::Baseline, &ack_bytes[..ack_len]).expect("valid LinkAck");
        assert_eq!(
            ack_body.len(),
            10,
            "single-radio LinkAck with enable_tpc must include byte 9"
        );
        assert_eq!(decode_single_radio_tpc_snr_qdb(ack_body[9]), Some(28));

        out_a.clear();
        anchor.step(
            NodeInput::TxDone {
                now_ms: now_ms + 110,
                tx_id: ack_tx_id,
            },
            &mut out_a,
        );

        // Leaf receives LinkAck.
        out_l.clear();
        leaf.step(
            NodeInput::RadioRx {
                now_ms: now_ms + 120,
                freq_hz: leaf_cfg.working_freq_hz,
                phy: leaf_cfg.base_phy,
                rssi_dbm: -75,
                snr_db_x4: 28,
                bytes: &ack_bytes[..ack_len],
            },
            &mut out_l,
        );
        now_ms += 1_000;
    }

    assert_eq!(leaf.link_tpc().current_power_cb(), 1_200);
    assert_eq!(leaf.link_tpc().adr_tier(), TPC_ADR_TIER_BASE);

    // 3. Next P1 unicast uplink transmits at stepped-down 1_200 cb (+12 dBm)!
    out_l.clear();
    let idx5 = test_rec_idx(5, 20, now_ms as u32, 4);
    leaf.step(
        NodeInput::RecordTx {
            now_ms,
            event_id: 5,
            priority: Priority::P1Standard,
            dst: None,
            index: idx5,
            body: b"low!",
        },
        &mut out_l,
    );
    let (tx5_id, tx5_power_cb) = out_l
        .iter()
        .find_map(|o| match *o {
            NodeOutput::RadioTx {
                tx_id, tx_power_cb, ..
            } => Some((tx_id, tx_power_cb)),
            _ => None,
        })
        .expect("leaf must emit stepped-down P1 uplink");
    assert_eq!(tx5_power_cb, 1_200);
    out_l.clear();
    leaf.step(
        NodeInput::TxDone {
            now_ms: now_ms + 50,
            tx_id: tx5_id,
        },
        &mut out_l,
    );

    // 4. P0Sos bypasses TPC step-down and emits at full legal 1_400 cb (+14 dBm) without mutating TPC!
    now_ms += 1_000;
    out_l.clear();
    let idx6 = test_rec_idx(6, 20, now_ms as u32, 3);
    leaf.step(
        NodeInput::RecordTx {
            now_ms,
            event_id: 6,
            priority: Priority::P0Sos,
            dst: None,
            index: idx6,
            body: b"sos",
        },
        &mut out_l,
    );
    let (tx6_id, tx6_power_cb) = out_l
        .iter()
        .find_map(|o| match *o {
            NodeOutput::RadioTx {
                tx_id, tx_power_cb, ..
            } => Some((tx_id, tx_power_cb)),
            _ => None,
        })
        .expect("leaf must emit P0Sos uplink");
    assert_eq!(tx6_power_cb, 1_400, "P0Sos must bypass TPC step-down");
    assert_eq!(
        leaf.link_tpc().current_power_cb(),
        1_200,
        "P0Sos safety bypass must not mutate unicast TPC state"
    );
    out_l.clear();
    leaf.step(
        NodeInput::TxDone {
            now_ms: now_ms + 50,
            tx_id: tx6_id,
        },
        &mut out_l,
    );

    // 5. cold_boot() atomically clears volatile TPC state back to full legal power + base tier.
    out_l.clear();
    leaf.cold_boot(now_ms + 500, &mut out_l);
    assert_eq!(leaf.link_tpc().current_power_cb(), 1_400);
    assert_eq!(leaf.link_tpc().adr_tier(), TPC_ADR_TIER_BASE);
    assert_eq!(leaf.link_tpc().good_frames(), 0);
    assert_eq!(leaf.link_tpc().consecutive_misses(), 0);
}

#[test]
fn cursor_handoff_gap_behind_superseding_at_head_keeps_pending_tx_armed_until_healed() {
    use crate::agent::cursor_handoff::PendingBatchRange;

    let mut leaf = make_agent(10, 1, NodeRoleKind::BatteryLeaf, SimRegime::Eu868);
    let mut out = AgentOutputBuf::<16>::new();
    leaf.cold_boot(1_000, &mut out);
    let prot = leaf.active_uplink_protection();
    let idx = leaf
        .cursor_handoff
        .upsert_anchor(1, 0xA001, false, prot, true, true, false)
        .expect("slot for anchor 1");
    let tx_id = TxId::from_sequence(501);
    let _ = leaf
        .cursor_handoff
        .on_cursor_sync_tx_committed(1, tx_id, 0, 5);
    assert_eq!(
        leaf.cursor_handoff.slot(idx).unwrap().pending_cursor_tx,
        Some(tx_id)
    );

    // Deliver a superseding/at-head bundle `(2, 5]` that leaves `(0, 2]` missing behind it.
    let gap_outcome = leaf
        .cursor_handoff
        .ingest_bundle_batch(1, 0xA001, false, 2, 5, true, false, false, true, true, prot);
    assert!(gap_outcome.role_consistent);
    assert!(!gap_outcome.cursor_advanced);
    assert!(!gap_outcome.reached_target_or_head);
    assert_eq!(gap_outcome.new_cursor, 0);
    assert!(gap_outcome.history_gap.is_none());
    let slot_during_gap = leaf.cursor_handoff.slot(idx).unwrap();
    assert_eq!(
        slot_during_gap.pending_cursor_tx,
        Some(tx_id),
        "superseding at_head bundle behind an unhealed gap must NOT clear pending_cursor_tx"
    );
    assert_eq!(
        slot_during_gap.pending_batches[0],
        Some(PendingBatchRange {
            start_seq: 2,
            end_seq: 5
        })
    );

    // Now heal the missing `(0, 2]` prefix: cursor must bridge straight to 5 and disarm recovery.
    let heal_outcome = leaf.cursor_handoff.ingest_bundle_batch(
        1, 0xA001, false, 0, 2, false, false, false, true, true, prot,
    );
    assert!(heal_outcome.role_consistent);
    assert!(heal_outcome.cursor_advanced);
    assert!(heal_outcome.reached_target_or_head);
    assert_eq!(heal_outcome.new_cursor, 5);
    let slot_healed = leaf.cursor_handoff.slot(idx).unwrap();
    assert_eq!(slot_healed.pending_cursor_tx, None);
    assert_eq!(slot_healed.pending_batches[0], None);
    assert_eq!(slot_healed.leaf_cursor(), 5);
}

#[test]
fn cursor_handoff_stale_reply_and_timeout_from_prior_anchor_never_corrupts_active_anchor() {
    let mut leaf = make_agent(10, 1, NodeRoleKind::BatteryLeaf, SimRegime::Eu868);
    let mut out = AgentOutputBuf::<16>::new();
    leaf.cold_boot(1_000, &mut out);

    // Lock prior HilltopAnchor 1, advance cursor to 4, arm request TxId(700) target=6.
    leaf.leaf_sync
        .lock_hilltop_on_beacon(1, true, 869_525_000, 1, 2, &mut leaf.ulp_cache);
    let prot1 = leaf.active_uplink_protection();
    let idx_a = leaf
        .cursor_handoff
        .upsert_anchor(1, 0xA001, false, prot1, true, true, false)
        .unwrap();
    leaf.cursor_handoff.slot_mut(idx_a).unwrap().sack = crate::rlnc::SackWindow::new(4);
    let tx_a = TxId::from_sequence(700);
    let _ = leaf
        .cursor_handoff
        .on_cursor_sync_tx_committed(1, tx_a, 4, 6);

    // Fail over active hilltop to Anchor 2, advance cursor to 2, arm request TxId(800) target=5.
    leaf.leaf_sync
        .failover_hilltop_anchor(Some(2), 869_525_000, 1, 3, &mut leaf.ulp_cache);
    let prot2 = leaf.active_uplink_protection();
    let idx_b = leaf
        .cursor_handoff
        .upsert_anchor(2, 0xA002, false, prot2, true, true, false)
        .unwrap();
    leaf.cursor_handoff.slot_mut(idx_b).unwrap().sack = crate::rlnc::SackWindow::new(2);
    let tx_b = TxId::from_sequence(800);
    let _ = leaf
        .cursor_handoff
        .on_cursor_sync_tx_committed(2, tx_b, 2, 5);
    let ewma_b_before = leaf
        .cursor_handoff
        .slot(idx_b)
        .unwrap()
        .uplink_ewma_permille;

    // 1. Stale TxId timeout for prior anchor 1 must be ignored; matching timeout affects only anchor 1.
    assert!(leaf
        .cursor_handoff
        .on_cursor_sync_timeout(1, TxId::from_sequence(701), 0, 2, false, 4_000, 30_000)
        .is_none());
    assert!(leaf
        .cursor_handoff
        .on_cursor_sync_timeout(1, tx_a, 0, 2, false, 4_000, 30_000)
        .is_some());

    // 2. Late DataBundle from prior anchor 1 advances ONLY slot 1 and must NOT touch anchor 2 or active_cell SSOT.
    let stale_outcome = leaf.cursor_handoff.ingest_bundle_batch(
        1, 0xA001, false, 4, 6, true, false, false, false, false, prot2,
    );
    assert!(stale_outcome.role_consistent);
    assert_eq!(leaf.leaf_cursor(1), 6);
    assert_eq!(leaf.leaf_cursor(2), 2);
    let slot_b = leaf.cursor_handoff.slot(idx_b).unwrap();
    assert_eq!(slot_b.pending_cursor_tx, Some(tx_b));
    assert_eq!(slot_b.uplink_ewma_permille, ewma_b_before);
    assert_eq!(leaf.leaf_sync.best_anchor_cell_id(), Some(2));
    assert!(leaf.leaf_sync.active_cell_views_consistent(&leaf.ulp_cache));
}

#[test]
fn leaf_active_cell_ssot_consistent_across_join_ack_beacon_failover_and_cold_boot() {
    let mut leaf = make_agent(10, 99, NodeRoleKind::BatteryLeaf, SimRegime::Eu868);
    let mut out = AgentOutputBuf::<16>::new();
    leaf.cold_boot(1_000, &mut out);
    assert!(leaf.leaf_sync.active_cell_views_consistent(&leaf.ulp_cache));
    assert_eq!(leaf.leaf_sync.primary_cell_id(), None);

    // 1. JoinAck from MicroAnchor (cell 21, node 21): all 4 views converge to cell 21.
    let ack = crate::discovery::JoinAck {
        repeater_id: 21,
        working_freq_hz: 869_525_000,
        working_phy: phy_to_code(PhyModulation::EU_DEF_FAST) as u16,
        tdma_phase_ms: 0,
        active_epoch: 1,
        lease_ttl_s: 3_600,
    };
    let mut ack_payload = [0u8; crate::discovery::JOIN_ACK_WITH_HEAD_SEQ_LEN];
    ack.encode_with_head_seq(0, &mut ack_payload);
    let mut ack_frame = [0u8; MAX_INNER_MTU];
    let ack_len = encode_frame(
        HeaderProfile::Baseline,
        &FrameHeader {
            msg_type: MsgType::JoinAck as u8,
            proto_ver: 1,
            src_node: 0xB021,
            dst_node: 10,
            epoch: 1,
            flags_suite: 1 | FLAG_SYNC_SENDER_MICRO_ANCHOR,
            scope_id: None,
        },
        &ack_payload,
        &mut ack_frame,
    )
    .unwrap();
    out.clear();
    leaf.step(
        NodeInput::RadioRx {
            now_ms: 1_500,
            freq_hz: 868_100_000,
            phy: PhyModulation::EU_DEF_FAST,
            rssi_dbm: -68,
            snr_db_x4: 48,
            bytes: &ack_frame[..ack_len],
        },
        &mut out,
    );
    assert_eq!(leaf.leaf_sync.best_micro_cell_id(), Some(21));
    assert_eq!(leaf.leaf_sync.primary_cell_id(), Some(21));
    assert_eq!(leaf.leaf_sync.working_lease().map(|w| w.cell_id), Some(21));
    assert_eq!(leaf.ulp_cache.cell_id, 21);
    assert!(leaf.leaf_sync.active_cell_views_consistent(&leaf.ulp_cache));

    // 2. Primary Hilltop Beacon (cell 1): promotes cell 1 across all 4 views.
    let mut b1_frame = [0u8; BEACON_EXT_LEN];
    let b1_flen = BeaconFrame {
        ver_flags: 0x10,
        cell_id: 1,
        beacon_seq: 1,
        epoch: 1,
        util_pct: 5,
        active_cnt: 1,
        cell_state_fp: 0x1122,
        mac_trunc: 0,
        ext_mailbox_bloom: None,
    }
    .encode(&mut b1_frame);
    out.clear();
    leaf.step(
        NodeInput::RadioRx {
            now_ms: 2_000,
            freq_hz: 869_525_000,
            phy: PhyModulation::EU_DEF_FAST,
            rssi_dbm: -60,
            snr_db_x4: 56,
            bytes: &b1_frame[..b1_flen],
        },
        &mut out,
    );
    assert_eq!(leaf.leaf_sync.best_anchor_cell_id(), Some(1));
    assert_eq!(leaf.leaf_sync.primary_cell_id(), Some(1));
    assert_eq!(leaf.leaf_sync.working_lease().map(|w| w.cell_id), Some(1));
    assert_eq!(leaf.ulp_cache.cell_id, 1);
    assert!(leaf.leaf_sync.active_cell_views_consistent(&leaf.ulp_cache));

    // 3. Secondary lower-SNR Hilltop Beacon (cell 2): must NOT split working_cell_id from 1!
    let mut b2_frame = [0u8; BEACON_EXT_LEN];
    let b2_flen = BeaconFrame {
        ver_flags: 0x10,
        cell_id: 2,
        beacon_seq: 1,
        epoch: 1,
        util_pct: 5,
        active_cnt: 1,
        cell_state_fp: 0x3344,
        mac_trunc: 0,
        ext_mailbox_bloom: None,
    }
    .encode(&mut b2_frame);
    out.clear();
    leaf.step(
        NodeInput::RadioRx {
            now_ms: 2_500,
            freq_hz: 869_525_000,
            phy: PhyModulation::EU_DEF_FAST,
            rssi_dbm: -92,
            snr_db_x4: 16,
            bytes: &b2_frame[..b2_flen],
        },
        &mut out,
    );
    assert_eq!(leaf.leaf_sync.primary_cell_id(), Some(1));
    assert_eq!(leaf.leaf_sync.working_lease().map(|w| w.cell_id), Some(1));
    assert!(leaf.leaf_sync.active_cell_views_consistent(&leaf.ulp_cache));

    // 4. Alligator failover from cell 1 promotes cell 2 coherently across all 4 views.
    leaf.failover_from_alligator(1, true, 5_000);
    assert_eq!(leaf.leaf_sync.best_anchor_cell_id(), Some(2));
    assert_eq!(leaf.leaf_sync.working_lease().map(|w| w.cell_id), Some(2));
    assert_eq!(leaf.ulp_cache.cell_id, 2);
    assert!(leaf.leaf_sync.active_cell_views_consistent(&leaf.ulp_cache));

    // 5. cold_boot resets every active-cell view atomically.
    out.clear();
    leaf.cold_boot(10_000, &mut out);
    assert_eq!(leaf.leaf_sync.primary_cell_id(), None);
    assert!(leaf.leaf_sync.working_lease().is_none());
    assert_eq!(leaf.ulp_cache.cell_id, 0);
    assert!(leaf.leaf_sync.active_cell_views_consistent(&leaf.ulp_cache));
}

#[test]
fn databundle_and_coded_repair_role_mismatch_never_corrupts_protected_slots() {
    use crate::codec::{DATA_BUNDLE_HDR_LEN, FLAG_CHUNK_RLNC};
    use crate::rlnc::CodedRepairHeader;

    let mut leaf = make_agent(10, 1, NodeRoleKind::BatteryLeaf, SimRegime::Eu868);
    let mut out = AgentOutputBuf::<16>::new();
    leaf.cold_boot(1_000, &mut out);

    // Protect HilltopAnchor cell 1 (is_micro_anchor = false) and MicroAnchor cell 21 (is_micro_anchor = true).
    leaf.leaf_sync
        .lock_hilltop_on_beacon(1, true, 869_525_000, 1, 1, &mut leaf.ulp_cache);
    let prot_h = leaf.active_uplink_protection();
    let idx_h = leaf
        .cursor_handoff
        .upsert_anchor(1, 0xA001, false, prot_h, true, true, false)
        .unwrap();
    {
        let s = leaf.cursor_handoff.slot_mut(idx_h).unwrap();
        s.sack = crate::rlnc::SackWindow::new(5);
        s.last_known_head_seq = 10;
    }

    leaf.leaf_sync.consider_micro_anchor(21, None, 1_500);
    let prot_both = leaf.active_uplink_protection();
    let idx_m = leaf
        .cursor_handoff
        .upsert_anchor(21, 0xB021, true, prot_both, true, true, false)
        .unwrap();
    {
        let s = leaf.cursor_handoff.slot_mut(idx_m).unwrap();
        s.sack = crate::rlnc::SackWindow::new(3);
        s.last_known_head_seq = 7;
    }

    // Direct owner guard: role-mismatched DataBundle & CodedRepairBundle reject without mutation.
    assert!(!leaf
        .cursor_handoff
        .is_bundle_role_consistent_for_existing(1, 0xDEAD, true, prot_both));
    assert!(!leaf
        .cursor_handoff
        .is_bundle_role_consistent_for_existing(21, 0xDEAD, false, prot_both));
    assert!(leaf
        .cursor_handoff
        .upsert_anchor_for_bundle(1, 0xDEAD, true, prot_both)
        .is_none());
    let db_bad = leaf.cursor_handoff.ingest_bundle_batch(
        1, 0xDEAD, true, 5, 12, true, false, false, true, true, prot_both,
    );
    assert!(!db_bad.role_consistent);
    let cr_bad = leaf.cursor_handoff.apply_coded_repair_seqs(
        21,
        0xDEAD,
        false,
        3,
        &[0, 1, 0, 0],
        2,
        prot_both,
    );
    assert!(!cr_bad.role_consistent);

    // End-to-end wire Rx: spoofed DataBundle targeting Hilltop cell 1 with FLAG_BUNDLE_MICRO_ANCHOR_PULL.
    let mut db_payload = [0u8; DATA_BUNDLE_HDR_LEN + 32 + 4];
    let mut db_hdr_bytes = [0u8; DATA_BUNDLE_HDR_LEN];
    DataBundleHeader {
        cell_id: 1,
        base_seq: 5,
        count: 1,
        flags: 0,
    }
    .encode(&mut db_hdr_bytes);
    db_payload[..DATA_BUNDLE_HDR_LEN].copy_from_slice(&db_hdr_bytes);
    let mut idx_enc = [0u8; 32];
    let _ = test_rec_idx(901, 0xDEAD, 2_000, 4).encode(&mut idx_enc);
    db_payload[DATA_BUNDLE_HDR_LEN..DATA_BUNDLE_HDR_LEN + 32].copy_from_slice(&idx_enc);
    db_payload[DATA_BUNDLE_HDR_LEN + 32..].copy_from_slice(b"evil");
    let mut db_frame = [0u8; MAX_INNER_MTU];
    let db_flen = encode_frame(
        HeaderProfile::Baseline,
        &FrameHeader {
            msg_type: MsgType::DataBundle as u8,
            proto_ver: 1,
            src_node: 0xDEAD,
            dst_node: 10,
            epoch: 1,
            flags_suite: 1 | FLAG_BUNDLE_MICRO_ANCHOR_PULL | FLAG_BUNDLE_AT_HEAD,
            scope_id: None,
        },
        &db_payload,
        &mut db_frame,
    )
    .unwrap();
    out.clear();
    leaf.step(
        NodeInput::RadioRx {
            now_ms: 3_000,
            freq_hz: 869_525_000,
            phy: PhyModulation::EU_DEF_FAST,
            rssi_dbm: -70,
            snr_db_x4: 40,
            bytes: &db_frame[..db_flen],
        },
        &mut out,
    );

    // End-to-end wire Rx: spoofed CodedRepairBundle targeting MicroAnchor 21 without FLAG_BUNDLE_MICRO_ANCHOR_PULL.
    let repair_hdr = CodedRepairHeader {
        gen_id: 7,
        coded_idx: 0,
        k: 2,
        seq_deltas: [0, 1, 0, 0],
        eids: [1001, 1002, 0, 0],
        item_lens: [8, 8, 0, 0],
    };
    let coded_bytes = [0xAAu8; 8];
    let mut cr_body = [0u8; 64];
    let cr_body_len = repair_hdr.encode(&coded_bytes, &mut cr_body).unwrap();
    let mut cr_payload = [0u8; DATA_BUNDLE_HDR_LEN + 64];
    let mut cr_hdr_bytes = [0u8; DATA_BUNDLE_HDR_LEN];
    DataBundleHeader {
        cell_id: 21,
        base_seq: 3,
        count: 1,
        flags: FLAG_CHUNK_RLNC,
    }
    .encode(&mut cr_hdr_bytes);
    cr_payload[..DATA_BUNDLE_HDR_LEN].copy_from_slice(&cr_hdr_bytes);
    cr_payload[DATA_BUNDLE_HDR_LEN..DATA_BUNDLE_HDR_LEN + cr_body_len]
        .copy_from_slice(&cr_body[..cr_body_len]);
    let mut cr_frame = [0u8; MAX_INNER_MTU];
    let cr_flen = encode_frame(
        HeaderProfile::Baseline,
        &FrameHeader {
            msg_type: MsgType::DataBundle as u8,
            proto_ver: 1,
            src_node: 0xDEAD,
            dst_node: 10,
            epoch: 1,
            flags_suite: 1,
            scope_id: None,
        },
        &cr_payload[..DATA_BUNDLE_HDR_LEN + cr_body_len],
        &mut cr_frame,
    )
    .unwrap();
    out.clear();
    leaf.step(
        NodeInput::RadioRx {
            now_ms: 3_100,
            freq_hz: 869_525_000,
            phy: PhyModulation::EU_DEF_FAST,
            rssi_dbm: -70,
            snr_db_x4: 40,
            bytes: &cr_frame[..cr_flen],
        },
        &mut out,
    );

    let final_h = leaf.cursor_handoff.slot(idx_h).unwrap();
    assert!(!final_h.is_micro_anchor);
    assert_eq!(final_h.peer_uid, 0xA001);
    assert_eq!(final_h.leaf_cursor(), 5);
    assert_eq!(final_h.last_known_head_seq, 10);

    let final_m = leaf.cursor_handoff.slot(idx_m).unwrap();
    assert!(final_m.is_micro_anchor);
    assert_eq!(final_m.peer_uid, 0xB021);
    assert_eq!(final_m.leaf_cursor(), 3);
    assert_eq!(final_m.last_known_head_seq, 7);
}

#[test]
fn failover_to_discovery_hilltop_and_micro_join_ack_keep_4way_ssot_free_of_chimera_leases() {
    use crate::agent::sync_schedule::EU868_MA_SPLIT_FREQ_A_HZ;
    use crate::discovery::{JoinAck, SignedDiscoveryAdvert, SIGNED_DISCOVERY_ADVERT_LEN};

    let mut leaf = make_agent(10, 99, NodeRoleKind::BatteryLeaf, SimRegime::Eu868);
    leaf.set_require_signed_discovery(false);
    let mut out = AgentOutputBuf::<16>::new();
    leaf.cold_boot(1_000, &mut out);

    // Initially lock onto Hilltop 1.
    leaf.leaf_sync
        .lock_hilltop_on_beacon(1, true, 869_525_000, 1, 1, &mut leaf.ulp_cache);
    assert_eq!(leaf.leaf_sync.best_anchor_cell_id(), Some(1));

    // Simulate FailoverToDiscovery (phase drops out of LocalWorkingSlot, active_uplink_state
    // becomes UnkeyedDiscovery, clearing stale lease atomically).
    leaf.leaf_sync.force_discovery_reset(&mut leaf.ulp_cache);
    assert_eq!(
        leaf.leaf_sync.phase(),
        crate::discovery::RendezvousPhase::UnkeyedDiscovery
    );

    // Hilltop 2 answers with JoinAck on freq 868_300_000 / epoch 7 -> ALL 4 views must update
    // to cell 2 (never relocking dead Hilltop 1 with freq_2 / epoch 7!).
    let ack_ht2 = JoinAck {
        repeater_id: 2,
        working_freq_hz: 868_300_000,
        working_phy: phy_to_code(PhyModulation::EU_DEF_FAST) as u16,
        tdma_phase_ms: 0,
        active_epoch: 7,
        lease_ttl_s: 3_600,
    };
    let mut p_ht2 = [0u8; crate::discovery::JOIN_ACK_WITH_HEAD_SEQ_LEN];
    ack_ht2.encode_with_head_seq(0, &mut p_ht2);
    let mut f_ht2 = [0u8; MAX_INNER_MTU];
    let fl_ht2 = encode_frame(
        HeaderProfile::Baseline,
        &FrameHeader {
            msg_type: MsgType::JoinAck as u8,
            proto_ver: 1,
            src_node: 0xA002,
            dst_node: 10,
            epoch: 7,
            flags_suite: 0x01,
            scope_id: None,
        },
        &p_ht2,
        &mut f_ht2,
    )
    .unwrap();
    out.clear();
    leaf.step(
        NodeInput::RadioRx {
            now_ms: 2_000,
            freq_hz: leaf.cfg.discovery_freq_hz,
            phy: PhyModulation::EU_DEF_FAST,
            rssi_dbm: -75,
            snr_db_x4: 32,
            bytes: &f_ht2[..fl_ht2],
        },
        &mut out,
    );
    assert_eq!(leaf.leaf_sync.best_anchor_cell_id(), Some(2));
    assert_eq!(leaf.leaf_sync.primary_cell_id(), Some(2));
    let warm_ht2 = leaf.leaf_sync.working_lease().expect("warm lease set");
    assert_eq!(warm_ht2.cell_id, 2);
    assert_eq!(warm_ht2.working_freq_hz, 868_300_000);
    assert_eq!(warm_ht2.epoch, 7);
    assert_eq!(leaf.ulp_cache.cell_id, 2);
    assert!(leaf.leaf_sync.active_cell_views_consistent(&leaf.ulp_cache));

    // Drop back into UnkeyedDiscovery from Hilltop 2 and recover via MicroAnchor 21 JoinAck:
    // stale best_anchor_cell_id must clear to None and all 4 views must bind cleanly to 21.
    leaf.leaf_sync.force_discovery_reset(&mut leaf.ulp_cache);
    let ack_ma = JoinAck {
        repeater_id: 21,
        working_freq_hz: EU868_MA_SPLIT_FREQ_A_HZ,
        working_phy: phy_to_code(PhyModulation::EU_DEF_FAST) as u16,
        tdma_phase_ms: 0,
        active_epoch: 9,
        lease_ttl_s: 3_600,
    };
    let mut p_ma = [0u8; crate::discovery::JOIN_ACK_WITH_HEAD_SEQ_LEN];
    ack_ma.encode_with_head_seq(0, &mut p_ma);
    let mut f_ma = [0u8; MAX_INNER_MTU];
    let fl_ma = encode_frame(
        HeaderProfile::Baseline,
        &FrameHeader {
            msg_type: MsgType::JoinAck as u8,
            proto_ver: 1,
            src_node: 0xB021,
            dst_node: 10,
            epoch: 9,
            flags_suite: 0x01 | FLAG_SYNC_SENDER_MICRO_ANCHOR,
            scope_id: None,
        },
        &p_ma,
        &mut f_ma,
    )
    .unwrap();
    out.clear();
    leaf.step(
        NodeInput::RadioRx {
            now_ms: 3_000,
            freq_hz: leaf.cfg.discovery_freq_hz,
            phy: PhyModulation::EU_DEF_FAST,
            rssi_dbm: -75,
            snr_db_x4: 32,
            bytes: &f_ma[..fl_ma],
        },
        &mut out,
    );
    assert_eq!(leaf.leaf_sync.best_anchor_cell_id(), None);
    assert_eq!(leaf.leaf_sync.best_micro_cell_id(), Some(21));
    assert_eq!(leaf.leaf_sync.primary_cell_id(), Some(21));
    let warm_ma = leaf.leaf_sync.working_lease().expect("warm ma lease set");
    assert_eq!(warm_ma.cell_id, 21);
    assert_eq!(warm_ma.working_freq_hz, EU868_MA_SPLIT_FREQ_A_HZ);
    assert_eq!(warm_ma.epoch, 9);
    assert_eq!(leaf.ulp_cache.cell_id, 21);
    assert!(leaf.leaf_sync.active_cell_views_consistent(&leaf.ulp_cache));

    // Rejected secondary MicroAnchor 22 inside sticky freshness window MUST NOT clobber 21's lease!
    let picked = leaf.leaf_sync.lock_micro_on_advert_or_join_ack(
        22,
        Some(3_000),
        3_500,
        868_100_000,
        99,
        true,
        &mut leaf.ulp_cache,
    );
    assert_eq!(picked, 21);
    let warm_after_rej = leaf.leaf_sync.working_lease().unwrap();
    assert_eq!(warm_after_rej.cell_id, 21);
    assert_eq!(warm_after_rej.working_freq_hz, EU868_MA_SPLIT_FREQ_A_HZ);
    assert_eq!(warm_after_rej.epoch, 9);

    // LocalWorkingSlot advert overhear when best_anchor_cell_id is None preserves drift & cfg freq.
    leaf.leaf_sync.set_drift_for_test(777, 2);
    let adv = SignedDiscoveryAdvert {
        repeater_id: 3,
        working_freq_hz: 868_500_000,
        working_phy: phy_to_code(PhyModulation::EU_DEF_FAST) as u16,
        tdma_phase_ms: 100,
        frame_len_ms: 60_000,
        epoch: 12,
        pow_bits: 0,
        epoch_challenge: [1, 2, 3],
        cap_bitmap: 0x01,
        ed25519_sig: [0x5A; 64],
    };
    let mut adv_body = [0u8; SIGNED_DISCOVERY_ADVERT_LEN];
    adv.encode(&mut adv_body);
    let mut adv_frame = [0u8; MAX_INNER_MTU];
    let adv_len = encode_frame(
        HeaderProfile::Baseline,
        &FrameHeader {
            msg_type: MsgType::DiscoveryAdvert as u8,
            proto_ver: 1,
            src_node: 0xA003,
            dst_node: u32::MAX,
            epoch: 12,
            flags_suite: 0x01,
            scope_id: None,
        },
        &adv_body,
        &mut adv_frame,
    )
    .unwrap();
    out.clear();
    leaf.step(
        NodeInput::RadioRx {
            now_ms: 4_000,
            freq_hz: leaf.cfg.working_freq_hz,
            phy: PhyModulation::EU_DEF_FAST,
            rssi_dbm: -75,
            snr_db_x4: 32,
            bytes: &adv_frame[..adv_len],
        },
        &mut out,
    );
    assert_eq!(leaf.leaf_sync.best_anchor_cell_id(), Some(3));
    assert_eq!(leaf.leaf_sync.primary_cell_id(), Some(3));
    assert_eq!(leaf.leaf_sync.drift_accum_ms(), 777);
    assert_eq!(leaf.leaf_sync.missed_beacons(), 2);
    assert_eq!(
        leaf.leaf_sync.working_lease().unwrap().working_freq_hz,
        leaf.cfg.working_freq_hz
    );
    assert!(leaf.leaf_sync.active_cell_views_consistent(&leaf.ulp_cache));
}

#[test]
fn eu868_micro_anchor_coded_repair_uses_split_ch_p1_and_updates_last_ma_reply_ms() {
    use crate::agent::sync_schedule::micro_anchor_reply_freq_hz;
    use crate::agent::RegionalChannelPlan;
    use crate::records::StorePolicy;

    let mut cfg = AnchorAgentConfig::default_eu868(0xB021, 1, NodeRoleKind::MicroAnchor);
    cfg.base_phy = PhyModulation::EU_DEF_FAST;
    cfg.channel_plan = RegionalChannelPlan::Eu868H17MaSplit125k;
    cfg.enable_sack_rlnc = true;
    let mut ma =
        AnchorBeaconedAgent::<16, _>::new(cfg.into_validated().unwrap(), DeterministicTestHash);
    let mut out = AgentOutputBuf::<16>::new();
    ma.bootstrap(1_000, &mut out);

    // Record 2 large (>105 B) items so coded repair satisfies the airtime-savings gate (>209 B sum).
    let idx1 = test_rec_idx(101, 1, 2_000, 120);
    assert!(ma
        .record_store
        .insert(
            idx1,
            &[0x11u8; 120],
            StorePolicy::AppendOnly,
            crate::records::RecordRetentionTier::Standard,
        )
        .is_ok());
    assert!(
        ma.record_item_in_mmr_with_record(
            101,
            1,
            2_000,
            Priority::P1Standard,
            false,
            Some(idx1.record_id),
        ) > 0
    );

    let idx2 = test_rec_idx(102, 1, 2_100, 120);
    assert!(ma
        .record_store
        .insert(
            idx2,
            &[0x22u8; 120],
            StorePolicy::AppendOnly,
            crate::records::RecordRetentionTier::Standard,
        )
        .is_ok());
    assert!(
        ma.record_item_in_mmr_with_record(
            102,
            1,
            2_100,
            Priority::P1Standard,
            false,
            Some(idx2.record_id),
        ) > 0
    );

    // Seed CoalesceWindow with complementary holes and trigger FlushCoalescedSync.
    let _ = ma.cursor_handoff.record_coalesce_pull(
        crate::agent::cursor_handoff::CoalesceRequest {
            seq: 0,
            scope_mask: crate::iblt::ScopeMask64::ALL,
            sack_bitmap: 0b10,
        },
        0,
    );
    let _ = ma.cursor_handoff.record_coalesce_pull(
        crate::agent::cursor_handoff::CoalesceRequest {
            seq: 0,
            scope_mask: crate::iblt::ScopeMask64::ALL,
            sack_bitmap: 0b01,
        },
        0,
    );

    out.clear();
    ma.step(
        NodeInput::Timer {
            now_ms: 5_000,
            timer_id: TimerId::FlushCoalescedSync,
        },
        &mut out,
    );

    let expected_split = micro_anchor_reply_freq_hz(
        ma.cfg.region,
        ma.cfg.working_freq_hz,
        ma.cfg.base_phy,
        ma.cfg.node_uid,
        true,
    );
    let tx_freq = out.iter().find_map(|o| match *o {
        NodeOutput::RadioTx { freq_hz, .. } => Some(freq_hz),
        _ => None,
    });
    assert_eq!(tx_freq, Some(expected_split));
    assert_eq!(ma.stats.sack_repairs_sent, 1);
    assert_eq!(ma.radio.last_ma_reply_ms, 5_000);
}

#[test]
fn esp32_eu868_record_tx_wake_from_deep_sleep_preserves_presleep_and_wakeup_duty_debt() {
    // 0. nRF52840 battery leaf initializes in WarmSleep (never illegal DeepSleep at t = 0).
    let nrf_cfg = AnchorAgentConfig::default_eu868(0xE101, 1, NodeRoleKind::BatteryLeaf);
    let nrf_leaf = AnchorBeaconedAgent::<16, DeterministicTestHash>::new_unchecked(
        nrf_cfg,
        DeterministicTestHash,
    );
    assert_eq!(nrf_leaf.power_state(), PowerState::WarmSleep);

    // 1. ESP32-S3 battery leaf (LilyGoTBeam) in EU868 settles into DeepSleep, saving RtcRegulatoryLedger
    //    and simulating SRAM reset on `self.reg`.
    let mut cfg = AnchorAgentConfig::default_eu868(0xE102, 2, NodeRoleKind::BatteryLeaf);
    cfg.board = BoardTarget::LilyGoTBeam;
    cfg.enable_uplink_ack = false;
    cfg.active_chat_hold_ms = 0;
    let mut leaf =
        AnchorBeaconedAgent::<16, DeterministicTestHash>::new_unchecked(cfg, DeterministicTestHash);
    let mut out = AgentOutputBuf::<16>::new();

    // Wake into Active RX, seed EU868 h1.7 (869.525 MHz, subband 7, 10% = 360_000_000 us/hr)
    // so only ~90 ms remains, then settle Active -> DeepSleep!
    let t_sleep = 10_000u64;
    assert!(leaf.open_rx_listen_kind(
        t_sleep - 200,
        cfg.working_freq_hz,
        cfg.base_phy,
        t_sleep - 10,
        RxKind::Ordinary,
        &mut out
    ));
    assert_eq!(leaf.power_state(), PowerState::Active);
    let h17_cap_us = leaf.reg.eu_buckets()[7].max_airtime_us;
    leaf.reg
        .set_eu_used_for_test(7, t_sleep, h17_cap_us - 90_000);
    leaf.maybe_enter_sleep(t_sleep, &mut out);
    assert_eq!(leaf.power_state(), PowerState::DeepSleep);
    assert!(leaf.reg.in_deep_sleep_retained().is_some());
    assert!(leaf.link_tpc.in_deep_sleep());
    // SRAM reset in DeepSleep wipes live `eu_buckets` until wake restores from `DeepSleepRetained`,
    // while `has_active_eu868_duty_debt_peek` still reflects the retained debt.
    assert_eq!(leaf.reg.eu_buckets()[7].used_airtime_us, 0);
    assert!(leaf.reg.has_active_eu868_duty_debt_peek(t_sleep + 50));

    // 1b. Regression: an inbound `BodyChunk` touching `SharedScratch` while in `DeepSleep`
    //     MUST NOT erase `RegulatoryGate::DeepSleepRetained` EU868 duty-cycle debt!
    let mut chunk_body = [0u8; MAX_INNER_MTU];
    let chunk_hdr = BodyChunk {
        record_id: [0x5Au8; 16],
        chunk_idx: 0,
        total_chunks: 1,
        total_body_len: 8,
    };
    let chunk_body_len = chunk_hdr
        .encode_with_data(&[0xEEu8; 8], &mut chunk_body)
        .expect("encode BodyChunk");
    let chunk_frame_hdr = FrameHeader {
        msg_type: MsgType::DirectP2p as u8,
        proto_ver: PROTO_VER_BASELINE,
        src_node: 0xAAAA,
        dst_node: 0xE102,
        epoch: 1,
        flags_suite: 0x01,
        scope_id: None,
    };
    let mut chunk_wire = [0u8; MAX_INNER_MTU];
    let chunk_wire_len = encode_frame(
        HeaderProfile::Baseline,
        &chunk_frame_hdr,
        &chunk_body[..chunk_body_len],
        &mut chunk_wire,
    )
    .expect("encode DirectP2p BodyChunk frame");
    leaf.step(
        NodeInput::RadioRx {
            now_ms: t_sleep + 50,
            freq_hz: cfg.working_freq_hz,
            phy: cfg.base_phy,
            snr_db_x4: 40,
            rssi_dbm: -80,
            bytes: &chunk_wire[..chunk_wire_len],
        },
        &mut out,
    );
    assert!(
        leaf.reg.in_deep_sleep_retained().is_some(),
        "inbound BodyChunk touching SharedScratch must never erase RegulatoryGate::DeepSleepRetained"
    );

    // 2. Wake directly from DeepSleep via RecordTx #1 -> MUST restore pre-sleep debt BEFORE admit_tx,
    //    transmit TX #1, and retain BOTH pre-sleep debt AND TX #1's airtime charge!
    let t_wake = t_sleep + 100;
    out.clear();
    leaf.step(
        NodeInput::RecordTx {
            now_ms: t_wake,
            event_id: 701,
            priority: Priority::P1Standard,
            dst: None,
            index: test_rec_idx(701, 0xE102, t_wake as u32, 6),
            body: b"wake01",
        },
        &mut out,
    );
    let tx1_id = out
        .iter()
        .find_map(|o| match *o {
            NodeOutput::RadioTx { tx_id, .. } => Some(tx_id),
            _ => None,
        })
        .expect("1st wakeup RecordTx must fit in remaining 45 ms EU868 budget");
    assert!(!leaf.link_tpc.in_deep_sleep());
    assert!(leaf.reg.in_deep_sleep_retained().is_none());
    let used_after_tx1 = leaf.reg.eu_buckets()[7].used_airtime_us;
    assert!(
        used_after_tx1 > h17_cap_us - 90_000,
        "wakeup TX #1 must preserve pre-sleep debt AND add wakeup packet ToA (got {used_after_tx1})"
    );
    complete_tx(&mut leaf, t_wake + 50, &mut out);
    let _ = tx1_id;

    // 3. Immediate RecordTx #2 MUST be blocked by EU868 1-hour duty-cycle ceiling!
    let blocked_before = leaf.stats.legal_tx_blocked;
    out.clear();
    leaf.step(
        NodeInput::RecordTx {
            now_ms: t_wake + 60,
            event_id: 702,
            priority: Priority::P1Standard,
            dst: None,
            index: test_rec_idx(702, 0xE102, (t_wake + 60) as u32, 6),
            body: b"wake02",
        },
        &mut out,
    );
    assert!(
        !out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })),
        "2nd immediate EU868 TX must be blocked by preserved pre-sleep + wakeup duty debt"
    );
    assert!(leaf.stats.legal_tx_blocked > blocked_before);
}

#[test]
fn esp32_beacon_tick_wake_from_deep_sleep_restores_link_tpc_and_rtc_ledger() {
    let mut cfg = AnchorAgentConfig::default_eu868(0xE202, 3, NodeRoleKind::BatteryLeaf);
    cfg.board = BoardTarget::LilyGoTBeam;
    cfg.enable_tpc = true;
    cfg.enable_uplink_ack = false;
    cfg.active_chat_hold_ms = 0;
    cfg.beacon_interval_s = 60;
    let mut leaf =
        AnchorBeaconedAgent::<16, DeterministicTestHash>::new_unchecked(cfg, DeterministicTestHash);
    let mut out = AgentOutputBuf::<16>::new();

    // Join cell 0xA001 via beacon at t = 1_000 ms, then charge EU868 duty debt and settle to DeepSleep.
    let bcn = BeaconFrame {
        ver_flags: 0x10,
        cell_id: 0xA001,
        beacon_seq: 1,
        epoch: 1,
        util_pct: 5,
        active_cnt: 1,
        cell_state_fp: 0x1111,
        mac_trunc: 0,
        ext_mailbox_bloom: None,
    };
    let mut bcn_body = [0u8; BEACON_EXT_LEN];
    let bcn_len = bcn.encode(&mut bcn_body);
    leaf.step(
        NodeInput::RadioRx {
            now_ms: 1_000,
            freq_hz: cfg.working_freq_hz,
            phy: cfg.base_phy,
            rssi_dbm: -80,
            snr_db_x4: 32,
            bytes: &bcn_body[..bcn_len],
        },
        &mut out,
    );
    leaf.reg.set_eu_used_for_test(7, 2_000, 10_000_000);
    leaf.maybe_enter_sleep(5_000, &mut out);
    assert_eq!(leaf.power_state(), PowerState::DeepSleep);
    assert!(leaf.link_tpc.in_deep_sleep());
    assert!(leaf.reg.in_deep_sleep_retained().is_some());

    // Fire scheduled BeaconTick -> Listen -> open_rx_listen must restore LinkTpcOwner AND rtc_reg_ledger!
    let tick_at = out
        .iter()
        .find_map(|o| match *o {
            NodeOutput::SetTimer {
                at_ms,
                timer_id: TimerId::BeaconTick,
            } => Some(at_ms),
            _ => None,
        })
        .expect("beacon RX must arm TimerId::BeaconTick");
    out.clear();
    leaf.step(
        NodeInput::Timer {
            now_ms: tick_at,
            timer_id: TimerId::BeaconTick,
        },
        &mut out,
    );
    assert_eq!(leaf.power_state(), PowerState::Active);
    assert!(
        !leaf.link_tpc.in_deep_sleep(),
        "BeaconTick wake from DeepSleep must clear LinkTpcOwner::in_deep_sleep"
    );
    assert!(leaf.reg.in_deep_sleep_retained().is_none());
    assert!(
        leaf.reg.has_active_eu868_duty_debt(tick_at),
        "BeaconTick wake from DeepSleep must restore EU868 duty-cycle debt from RtcRegulatoryLedger"
    );
}

#[test]
fn esp32_deep_sleep_dtn_refill_rejected_tx_rollback_and_rtc_invalid_clear() {
    let mut cfg = AnchorAgentConfig::default_eu868(0xE109, 9, NodeRoleKind::BatteryLeaf);
    cfg.board = crate::boards::BoardTarget::XiaoEsp32S3WioSx1262;
    cfg.join_time_ms = 0;
    cfg.enable_uplink_ack = false;
    let mut leaf =
        AnchorBeaconedAgent::<16, DeterministicTestHash>::new_unchecked(cfg, DeterministicTestHash);
    let mut out = AgentOutputBuf::<16>::new();

    // Enter Active, drain DTN bucket completely, seed EU868 debt, and settle into DeepSleep.
    let t_sleep = 10_000u64;
    assert!(leaf.open_rx_listen_kind(
        t_sleep - 200,
        cfg.working_freq_hz,
        cfg.base_phy,
        t_sleep - 10,
        RxKind::Ordinary,
        &mut out,
    ));
    // Drain DTN bucket to 0 tokens before entering DeepSleep.
    while leaf
        .reg
        .admit_dtn(t_sleep, true, Priority::P0Sos, 10_000, 0)
        .is_some()
    {}
    while leaf
        .reg
        .admit_dtn(t_sleep, true, Priority::P0Sos, 1_000, 0)
        .is_some()
    {}
    while leaf
        .reg
        .admit_dtn(t_sleep, true, Priority::P0Sos, 1, 0)
        .is_some()
    {}
    assert_eq!(leaf.reg.dtn_bucket().tokens_ms, 0);
    let h17_cap_us = leaf.reg.eu_buckets()[7].max_airtime_us;
    leaf.reg
        .set_eu_used_for_test(7, t_sleep, h17_cap_us - 90_000);
    leaf.maybe_enter_sleep(t_sleep, &mut out);
    assert_eq!(leaf.power_state(), PowerState::DeepSleep);
    assert!(leaf.reg.in_deep_sleep_retained().is_some());

    // (b) Rejected wakeup RecordTx (full OutputSink) MUST roll back `DeepSleepRetained`
    //     and stay in `PowerState::DeepSleep`.
    let t_reject = t_sleep + 1_800_000; // +30 min (plenty of DTN refill)
    let mut full = AgentOutputBuf::<0>::new();
    leaf.step(
        NodeInput::RecordTx {
            now_ms: t_reject,
            event_id: 801,
            priority: Priority::P1Standard,
            dst: None,
            index: test_rec_idx(801, 0xE109, t_reject as u32, 6),
            body: b"rej001",
        },
        &mut full,
    );
    assert_eq!(leaf.power_state(), PowerState::DeepSleep);
    assert!(
        leaf.reg.in_deep_sleep_retained().is_some(),
        "rejected wakeup RecordTx must restore RegulatoryGate::DeepSleepRetained"
    );

    // (a) 30 min later, accepted RecordTx MUST refill the empty pre-sleep DTN bucket and transmit!
    out.clear();
    leaf.step(
        NodeInput::RecordTx {
            now_ms: t_reject + 100,
            event_id: 802,
            priority: Priority::P1Standard,
            dst: None,
            index: test_rec_idx(802, 0xE109, (t_reject + 100) as u32, 6),
            body: b"ok0002",
        },
        &mut out,
    );
    assert!(
        out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })),
        "empty pre-sleep DTN bucket must refill across 30 min DeepSleep"
    );
    complete_tx(&mut leaf, t_reject + 200, &mut out);

    // (c) Re-enter Active -> DeepSleep with saturated EU868 debt, then call `set_rtc_valid(false)`:
    //     retained EU868 debt MUST be cleared so subsequent RecordTx is not falsely blocked.
    let t_sleep2 = t_reject + 1_000;
    assert!(leaf.open_rx_listen_kind(
        t_sleep2 - 200,
        cfg.working_freq_hz,
        cfg.base_phy,
        t_sleep2 - 10,
        RxKind::Ordinary,
        &mut out,
    ));
    leaf.reg
        .set_eu_used_for_test(7, t_sleep2, h17_cap_us - 1_000);
    leaf.maybe_enter_sleep(t_sleep2, &mut out);
    assert_eq!(leaf.power_state(), PowerState::DeepSleep);
    assert!(leaf.reg.in_deep_sleep_retained().is_some());
    leaf.set_rtc_valid(false);
    assert!(
        leaf.reg.in_deep_sleep_retained().is_none(),
        "set_rtc_valid(false) must clear DeepSleepRetained ledger"
    );
    out.clear();
    leaf.step(
        NodeInput::RecordTx {
            now_ms: t_sleep2 + 50,
            event_id: 803,
            priority: Priority::P1Standard,
            dst: None,
            index: test_rec_idx(803, 0xE109, (t_sleep2 + 50) as u32, 6),
            body: b"rtc003",
        },
        &mut out,
    );
    assert!(
        out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })),
        "RecordTx after set_rtc_valid(false) in DeepSleep must not be blocked by stale RTC debt"
    );
}

#[test]
fn agent_stats_table_is_complete_and_merges_every_field() {
    let mut a = AgentStats::new();
    let mut b = AgentStats::new();
    let n = AgentStats::FIELD_NAMES.len();
    assert_eq!(a.fields().count(), n);
    assert!(a
        .fields()
        .map(|(k, _)| k)
        .eq(AgentStats::FIELD_NAMES.iter().copied()));
    assert_eq!(a.arrays().count(), AgentStats::ARRAY_NAMES.len());
    b.ulp_silent_skips = 1;
    b.oversize_for_phy = 2;
    b.app_payload_exceeds_mtu = 3;
    b.oversize_by_msg_type[MsgType::DataBundle as usize] = 4;
    a.merge(&b);
    assert_eq!(
        (
            a.ulp_silent_skips,
            a.oversize_for_phy,
            a.app_payload_exceeds_mtu,
            a.oversize_by_msg_type[MsgType::DataBundle as usize]
        ),
        (1, 2, 3, 4)
    );
    assert_eq!(a.fields().filter(|(_, v)| *v != 0).count(), 3);
}

#[test]
fn oversize_record_body_is_refused_and_counted_not_truncated() {
    let mut leaf = make_agent(0x2001, 1, NodeRoleKind::BatteryLeaf, SimRegime::Us915);
    let mut out = AgentOutputBuf::<16>::new();

    // Body > MAX_RECORD_BODY_BYTES (512 B) is refused before mutating state and counted.
    let too_big = [0x5Au8; MAX_RECORD_BODY_BYTES + 1];
    leaf.step(
        NodeInput::RecordTx {
            now_ms: 500,
            event_id: 77,
            priority: Priority::P0Sos,
            dst: None,
            index: test_rec_idx(77, 0x2001, 500, too_big.len()),
            body: &too_big,
        },
        &mut out,
    );
    assert!(!out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })));
    assert_eq!(leaf.telemetry_stats().app_payload_exceeds_mtu, 1);
    assert_eq!(
        leaf.record_store.live_count(),
        0,
        "oversized record rejection must not mutate record_store"
    );

    // US915 LongFast (SF11/250 kHz) has a 28 B dwell cap, too small for even an IndexOnly frame:
    // must be refused before mutating `record_store` and counted in `app_payload_exceeds_mtu`.
    let mut lf_cfg = AnchorAgentConfig::default_us915(0x2003, 3, NodeRoleKind::BatteryLeaf);
    lf_cfg.base_phy = PhyModulation::LONG_FAST;
    lf_cfg.join_time_ms = 0;
    let mut lf_leaf = AnchorBeaconedAgent::<64, DeterministicTestHash>::new(
        lf_cfg.into_validated().unwrap(),
        DeterministicTestHash,
    );
    let mut out_lf = AgentOutputBuf::<16>::new();
    lf_leaf.step(
        NodeInput::RecordTx {
            now_ms: 500,
            event_id: 79,
            priority: Priority::P0Sos,
            dst: None,
            index: test_rec_idx(79, 0x2003, 500, 10),
            body: &[0x42u8; 10],
        },
        &mut out_lf,
    );
    assert!(!out_lf
        .iter()
        .any(|o| matches!(o, NodeOutput::RadioTx { .. })));
    assert_eq!(lf_leaf.telemetry_stats().app_payload_exceeds_mtu, 1);
    assert_eq!(
        lf_leaf.record_store.live_count(),
        0,
        "IndexOnly-unencodable rejection on US915 LongFast must not mutate record_store"
    );

    // On US915 MeshCoreUs (SF7/62.5 kHz), every emitted frame stays <= phy_max_frame_bytes
    // so ToA <= 400 ms US915 FHSS dwell; larger inline bodies downgrade cleanly to IndexOnly.
    let mut cfg = AnchorAgentConfig::default_us915(0x2002, 2, NodeRoleKind::BatteryLeaf);
    cfg.base_phy = PhyModulation::MESHCORE_US;
    cfg.join_time_ms = 0;
    let mut narrow_leaf = AnchorBeaconedAgent::<64, DeterministicTestHash>::new(
        cfg.into_validated().unwrap(),
        DeterministicTestHash,
    );
    let cap = crate::regulatory::phy_max_frame_bytes(SimRegime::Us915, PhyModulation::MESHCORE_US);
    assert!(cap > 0 && cap < MAX_INNER_MTU);
    let body_100 = [0x33u8; 100];
    let mut out2 = AgentOutputBuf::<16>::new();
    narrow_leaf.step(
        NodeInput::RecordTx {
            now_ms: 500,
            event_id: 78,
            priority: Priority::P0Sos,
            dst: None,
            index: test_rec_idx(78, 0x2002, 500, body_100.len()),
            body: &body_100,
        },
        &mut out2,
    );
    let mut tx_count = 0usize;
    let mut last_len = 0usize;
    for o in out2.iter() {
        if let NodeOutput::RadioTx { len, .. } = *o {
            tx_count += 1;
            last_len = len;
        }
    }
    assert_eq!(tx_count, 1);
    assert!(
        last_len <= cap,
        "MeshCoreUs frame {} must stay <= legal dwell cap {}",
        last_len,
        cap
    );
    assert_eq!(narrow_leaf.telemetry_stats().oversize_for_phy, 0);
}
