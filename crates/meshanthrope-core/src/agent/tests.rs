use super::*;
use crate::identity::DeterministicTestHash;
use crate::regulatory::TxLegalError;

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
    AnchorBeaconedAgent::new(cfg, DeterministicTestHash)
}

fn complete_tx<const W: usize, H: CryptoHash>(
    agent: &mut AnchorBeaconedAgent<W, H>,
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
    let mut a_unk = AnchorBeaconedAgent::<8, _>::new(cfg_unk, DeterministicTestHash);
    a_unk.step(
        NodeInput::AppTx {
            now_ms: 100,
            event_id: 1,
            priority: Priority::P0Sos,
            dst: None,
            payload: b"sos",
        },
        &mut out,
    );
    assert!(!out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })));
    assert!(a_unk.telemetry_stats().legal_tx_blocked > 0);

    // 2. Out-of-band frequency -> 0 RadioTx
    out.clear();
    let mut cfg_oob = AnchorAgentConfig::default_us915(11, 2, NodeRoleKind::BatteryLeaf);
    cfg_oob.working_freq_hz = 433_920_000;
    let mut a_oob = AnchorBeaconedAgent::<8, _>::new(cfg_oob, DeterministicTestHash);
    a_oob.step(
        NodeInput::AppTx {
            now_ms: 100,
            event_id: 2,
            priority: Priority::P1Standard,
            dst: None,
            payload: b"msg",
        },
        &mut out,
    );
    assert!(!out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })));

    // 3. US915 1-ch LongFast -> 0 RadioTx
    out.clear();
    let mut cfg_lf = AnchorAgentConfig::default_us915(12, 3, NodeRoleKind::BatteryLeaf);
    cfg_lf.base_phy = PhyModulation::LONG_FAST;
    let mut a_lf = AnchorBeaconedAgent::<8, _>::new(cfg_lf, DeterministicTestHash);
    a_lf.step(
        NodeInput::AppTx {
            now_ms: 100,
            event_id: 3,
            priority: Priority::P1Standard,
            dst: None,
            payload: b"longfast",
        },
        &mut out,
    );
    assert!(!out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })));
}

#[test]
fn radio_tx_enforces_237b_mtu_and_valid_us915_fhss_freq() {
    let mut agent = make_agent(100, 1, NodeRoleKind::BatteryLeaf, SimRegime::Us915);
    let mut out = AgentOutputBuf::<16>::new();

    // An app payload that cannot fit one frame is refused and counted, never truncated.
    let too_big = [0x5Au8; 237];
    agent.step(
        NodeInput::AppTx {
            now_ms: 500,
            event_id: 1,
            priority: Priority::P0Sos,
            dst: None,
            payload: &too_big,
        },
        &mut out,
    );
    assert!(!out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })));
    assert_eq!(agent.telemetry_stats().app_payload_exceeds_mtu, 1);

    // A maximal payload that fits is sent as exactly one in-MTU frame on a legal FHSS channel.
    let mut out = AgentOutputBuf::<16>::new();
    let fits = [0x5Au8; 200];
    agent.step(
        NodeInput::AppTx {
            now_ms: 600,
            event_id: 2,
            priority: Priority::P0Sos,
            dst: None,
            payload: &fits,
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
        NodeInput::AppTx {
            now_ms: 100,
            event_id: 1,
            priority: Priority::P1Standard,
            dst: None,
            payload: b"hello",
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
            leaf.tracked_anchors[a_idx].pending_cursor_tx =
                Some(TxId::from_sequence(2_000 + u64::from(att)));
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
    ma2.send_join_req(2_050, 0, &mut out2);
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
                until_ms: ma.radio.discovery_until_ms.unwrap(),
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
        NodeInput::AppTx {
            now_ms: 2_000,
            event_id: 77,
            priority: Priority::P1Standard,
            dst: Some(0x3002),
            payload: b"p2p-ping",
        },
        &mut out_a,
    );
    let mut tx = None;
    for o in out_a.iter() {
        if let NodeOutput::RadioTx { bytes, len, .. } = o {
            tx = Some((*bytes, *len));
        }
    }
    let (bytes, len) = tx.expect("DirectP2p TX");
    let (hdr, body) = decode_frame(HeaderProfile::Baseline, &bytes[..len]).unwrap();
    assert_eq!(hdr.msg_type, MsgType::DirectP2p as u8);
    assert_eq!(body[0], DIRECT_P2P_SUBTYPE_DATA);

    // B receives DirectP2p -> emits AppDeliver + 30 B LinkAck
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
            timer_id: TimerId::P2pFallbackCheck { event_id: 77 },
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
        NodeInput::AppTx {
            now_ms: 1_000,
            event_id: 101,
            priority: Priority::P2Backfill,
            dst: None,
            payload: b"telemetry-p2",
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
        NodeInput::AppTx {
            now_ms: 1_100,
            event_id: 102,
            priority: Priority::P0Sos,
            dst: None,
            payload: b"sos",
        },
        &mut out,
    );
    assert!(out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })));
    complete_tx(&mut leaf, 1_200, &mut out);

    // Once util recovers (< 37%), DtnDrain transmits deferred P2 item
    out.clear();
    leaf.set_observed_util_pct(10);
    leaf.step(
        NodeInput::Timer {
            now_ms: 3_000,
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
    let mut ma = AnchorBeaconedAgent::<16, _>::new(cfg_ma, DeterministicTestHash);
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
    ma.record_item_in_mmr(3001, 0xA000, 500, Priority::P1Standard, false);
    ma.record_item_in_mmr(3002, 0xA000, 600, Priority::P1Standard, false);

    let mut cfg_leaf = AnchorAgentConfig::default_eu868(0x5002, 13, NodeRoleKind::BatteryLeaf);
    cfg_leaf.enable_adaptive_phy = true;
    cfg_leaf.enable_fsk_local = true;
    let mut leaf = AnchorBeaconedAgent::<16, _>::new(cfg_leaf, DeterministicTestHash);

    let mut out_l = AgentOutputBuf::<16>::new();

    // MicroAnchor opens EU868 868.1 MHz discovery window
    ma.step(
        NodeInput::Timer {
            now_ms: 1_000,
            timer_id: TimerId::DiscoveryBeaconTick,
        },
        &mut out_ma,
    );

    // Leaf enters DiscoveryScan -> sends JoinReq on 868.1 MHz
    leaf.step(
        NodeInput::Timer {
            now_ms: 1_050,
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
    complete_tx(&mut leaf, 1_120, &mut out_l);

    // MicroAnchor receives JoinReq -> emits JoinAck on 868.1 MHz
    out_ma.clear();
    ma.step(
        NodeInput::RadioRx {
            now_ms: 1_120,
            freq_hz: 868_100_000,
            phy: PhyModulation::EU_DEF_FAST,
            rssi_dbm: -70,
            snr_db_x4: 52, // +13 dB -> selects Fsk50k
            bytes: &jreq_b[..jreq_l],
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
    complete_tx(&mut ma, 1_180, &mut out_ma);

    // Leaf receives JoinAck -> switches to LocalWorkingSlot, picks MicroAnchor
    out_l.clear();
    leaf.step(
        NodeInput::RadioRx {
            now_ms: 1_180,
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
    out_l.clear();
    leaf.step(
        NodeInput::Timer {
            now_ms: 1_300,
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
    complete_tx(&mut leaf, 1_380, &mut out_l);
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
            now_ms: 2_300,
            timer_id: TimerId::EndDiscoveryWindow {
                until_ms: ma.radio.discovery_until_ms.unwrap(),
            },
        },
        &mut out_ma,
    );
    out_ma.clear();
    ma.step(
        NodeInput::RadioRx {
            now_ms: 2_350,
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
            now_ms: 2_380,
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
        NodeInput::AppTx {
            now_ms: 100,
            event_id: 55,
            priority: Priority::P1Standard,
            dst: None,
            payload: b"retry-test",
        },
        &mut out,
    );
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
                },
            },
            &mut out,
        );
        let mut scheduled = false;
        for o in out.iter() {
            if let NodeOutput::SetTimer {
                at_ms,
                timer_id: TimerId::AppOriginRetry { attempt, .. },
            } = o
            {
                retries_scheduled += 1;
                next_attempt = *attempt;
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
    let mut leaf_neg = AnchorBeaconedAgent::<8, _>::new(cfg_neg, DeterministicTestHash);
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
    let mut leaf_gain = AnchorBeaconedAgent::<8, _>::new(cfg_gain, DeterministicTestHash);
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
        leaf.cfg.is_spammer = true;
        let cfg = leaf.cfg;
        let mut out = AgentOutputBuf::<16>::new();
        let ctx = leaf.power_eval_context();
        leaf.radio.ctrl.commit_tx_started(
            500,
            TxId::from_sequence(20),
            100,
            AnchorTxMeta {
                post_beacon: None,
                then_listen: Some(RxPhyLease {
                    phy: PhyModulation::FSK_50K,
                    peer: NodeUid(20),
                    until_ms: 3_090,
                }),
            },
            ctx,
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
                is_sparse_fallback: false,
            },
        );
        leaf.radio.ctrl_queue[0].occupied = true;
        assert!(leaf.dtn_queue.enqueue(Priority::P2Backfill, 30, 33, 500));
        leaf.set_warm_working_lease(20, 0, 100);
        let epoch = leaf.reboot_epoch();
        let now_ms = 3_000;
        if replace_config {
            leaf.reset_cold_boot(cfg, DeterministicTestHash, now_ms, &mut out);
        } else {
            leaf.cold_boot(now_ms, &mut out);
            assert_eq!(leaf.reboot_epoch(), epoch + 1);
        }
        assert!(!leaf.warm_working_valid());
        assert!(leaf.dtn_queue.is_empty());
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
            TimerId::Custom {
                tag: TIMER_TAG_CTRL_PUMP,
                arg: 0,
            },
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
    leaf.radio.ctrl.commit_tx_started(
        1_000,
        TxId::from_sequence(20),
        50,
        AnchorTxMeta {
            post_beacon: None,
            then_listen: Some(RxPhyLease {
                phy,
                peer: NodeUid(20),
                until_ms: 1_400,
            }),
        },
        ctx,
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
    assert_eq!(leaf.radio.rx_lease().unwrap().until_ms, 1_400);
    let len = encode_frame(HeaderProfile::Baseline, &hdr, &body, &mut bytes).unwrap();
    out.clear();
    leaf.step_radio_rx(1_390, freq_hz, phy, -60, 50, &bytes[..len], &mut out);
    let renewed = leaf
        .radio
        .rx_lease()
        .expect("lease survives a partial bundle");
    assert!(renewed.until_ms > 1_400);
    assert!(
        matches!(leaf.radio_mode(), RadioMode::RxListen { phy: PhyModulation::FSK_50K, until_ms, .. } if until_ms >= renewed.until_ms)
    );
    assert!(!out
        .iter()
        .any(|event| matches!(event, NodeOutput::AppDeliver { .. })));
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
    leaf.cfg.enable_fsk_local = true;
    let idx = leaf.upsert_tracked_anchor(3, 20, true).unwrap();
    leaf.tracked_anchors[idx].last_snr_db_x4 = SnrQuarterDb(52);
    let mut out = AgentOutputBuf::<16>::new();
    let ctx = leaf.power_eval_context();
    leaf.radio.ctrl.commit_tx_started(
        1_000,
        TxId::from_sequence(20),
        20,
        AnchorTxMeta {
            post_beacon: None,
            then_listen: None,
        },
        ctx,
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
    assert!(leaf.radio.rx_lease().is_none());

    complete_tx(&mut leaf, 1_100, &mut out);
    let lease = leaf
        .radio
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
            agent.try_transmit_frame(
                1_000,
                PhyLeaseToken::Base,
                false,
                false,
                TxTrafficClass::P1,
                None,
                &[0; 16],
                out,
            )
        };
        assert!(transmit(&mut agent, &mut out).is_ok());
        assert_eq!(transmit(&mut agent, &mut out), Err(TxError::Blocked));
        let hop_cursor = agent.fhss_hop_cursor;
        let telemetry = agent.last_tx_telemetry();
        let used_airtime = |agent: &AnchorBeaconedAgent<16, DeterministicTestHash>| {
            agent
                .eu_buckets
                .iter()
                .chain(agent.us_dwell_buckets.iter())
                .map(|bucket| bucket.used_airtime_us)
                .sum::<u64>()
        };
        let charged = used_airtime(&agent);

        complete_tx(&mut agent, 1_001, &mut full);
        assert!(!agent.radio.tx_active());
        assert!(!agent.sleep_locks().has_lock(SleepLockKind::RadioTxActive));
        assert_eq!(agent.last_tx_telemetry(), telemetry);
        assert_eq!(agent.fhss_hop_cursor, hop_cursor);
        assert!(used_airtime(&agent) <= charged);
        assert!(agent.radio.ctrl_queue[0].occupied);
        assert_eq!(agent.telemetry_stats().radio_output_rejected, 1);

        out.clear();
        agent.pump_queues(1_001, &mut out);
        assert!(matches!(
            out.iter().next(),
            Some(NodeOutput::RadioTx { .. })
        ));
        assert!(agent.radio.tx_active());
        assert!(!agent.radio.ctrl_queue[0].occupied);
        assert!(used_airtime(&agent) > charged);
    }
}

#[test]
fn rejected_app_tx_does_not_commit_delivery_or_spend_airtime() {
    let mut leaf = make_agent(10, 1, NodeRoleKind::BatteryLeaf, SimRegime::Eu868);
    let airtime = leaf.dtn_bucket;
    let epoch = leaf.reboot_epoch();
    let mut full = AgentOutputBuf::<0>::new();
    leaf.step_app_tx(1_000, 30, Priority::P1Standard, None, &[1], &mut full);
    assert!(!leaf.radio.tx_active());
    assert_eq!(leaf.reboot_epoch(), epoch);
    assert_eq!(leaf.dtn_bucket, airtime);
    assert!(leaf
        .eu_buckets
        .iter()
        .all(|bucket| bucket.used_airtime_us == 0));
    assert_eq!(leaf.last_tx_telemetry(), None);
    assert!(!leaf.is_event_delivered(30));
    assert_eq!(leaf.telemetry_stats().radio_output_rejected, 1);

    let mut out = AgentOutputBuf::<8>::new();
    leaf.step_app_tx(1_001, 30, Priority::P1Standard, None, &[1], &mut out);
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
    assert!(!leaf.open_rx_listen(1_000, freq, phy, 1_400, false, &mut full));
    assert_eq!(leaf.radio_mode(), RadioMode::Sleep);
    assert!(!leaf.sleep_locks().has_lock(SleepLockKind::RadioRxWindow));

    assert!(leaf.open_rx_listen(1_000, freq, phy, 1_400, false, &mut out));
    let accepted_mode = leaf.radio_mode();
    let accepted_locks = leaf.sleep_locks();
    assert!(!leaf.open_rx_listen(1_100, freq, phy, 1_500, false, &mut full));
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
    leaf.tracked_anchors[low_idx].pending_cursor_target_seq = 4;
    leaf.tracked_anchors[low_idx].pending_cursor_tx = Some(TxId::from_sequence(900));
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
        leaf.tracked_anchors[low_idx].pending_cursor_tx,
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
    leaf.best_micro_cell_id = Some(high_cell);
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
        agent.step_app_tx(1_000, 1, Priority::P1Standard, None, &[1], &mut out);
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
            agent.cfg.is_spammer = true;
            agent.cold_boot(2_000, &mut out);
        } else {
            agent.reset_with_config(agent.cfg, DeterministicTestHash);
        }
        agent.cfg.is_spammer = false;
        out.clear();
        agent.step_app_tx(3_000, 2, Priority::P1Standard, None, &[2], &mut out);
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
    let current_request = leaf.tracked_anchors[peer].pending_cursor_tx;

    out.clear();
    let (now_ms, timer_id) = timeouts[0];
    leaf.step(NodeInput::Timer { now_ms, timer_id }, &mut out);
    assert!(out.is_empty());
    assert_eq!(leaf.uplink_ewma_permille(7), 750);
    assert_eq!(
        leaf.tracked_anchors[peer].pending_cursor_tx,
        current_request
    );

    let (now_ms, timer_id) = timeouts[1];
    leaf.step(NodeInput::Timer { now_ms, timer_id }, &mut out);
    assert_eq!(leaf.uplink_ewma_permille(7), 375);
}

#[test]
fn stale_burst_pump_cannot_start_the_burst_prepared_after_reset() {
    let mut anchor = make_agent(90, 1, NodeRoleKind::HilltopAnchor, SimRegime::Us915);
    let old_id = anchor.begin_burst(
        70,
        PhyLeaseToken::Base,
        false,
        false,
        BurstProgress::CursorReply {
            cur_base_seq: 0,
            target_end_seq: 1,
            remaining_cap: 1,
            is_sparse_fallback: false,
        },
    );
    let old_timer = TimerId::BurstPump { burst: old_id };
    anchor.reset_with_config(anchor.cfg, DeterministicTestHash);
    anchor.record_item_in_mmr(31, 90, 500, Priority::P1Standard, false);
    let current_id = anchor.begin_burst(
        70,
        PhyLeaseToken::Base,
        false,
        false,
        BurstProgress::CursorReply {
            cur_base_seq: 0,
            target_end_seq: 1,
            remaining_cap: 1,
            is_sparse_fallback: false,
        },
    );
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
    anchor.step_app_tx(1_000, 1, Priority::P1Standard, None, &[1], &mut out);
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

    anchor.step_app_tx(900, 1, Priority::P1Standard, None, &[1, 2, 3, 4], &mut out);
    complete_tx(&mut anchor, 950, &mut out);
    out.clear();

    let (next_ch, _) = select_tx_channel(
        SimRegime::Us915,
        false,
        anchor.cfg.base_phy.bw_khz() as u32,
        legal_fhss_channels_for_phy(SimRegime::Us915, anchor.cfg.base_phy),
        anchor.fhss_hop_cursor,
    );
    anchor.us_dwell_last_update_ms[next_ch] = 1_000;
    anchor.us_dwell_buckets[next_ch].used_airtime_us = 400_000;
    anchor.radio.pending_coalesce = Some((0, 42));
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
    let mut leaf = AnchorBeaconedAgent::<16, _>::new(cfg, DeterministicTestHash);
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
    let mut micro = AnchorBeaconedAgent::<16, _>::new(cfg, DeterministicTestHash);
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
    let mut leaf = AnchorBeaconedAgent::<16, _>::new(cfg, DeterministicTestHash);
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
    let mut leaf = AnchorBeaconedAgent::<16, _>::new(cfg, DeterministicTestHash);
    let mut out = AgentOutputBuf::<16>::new();

    leaf.bootstrap(0, &mut out);
    assert_eq!(leaf.radio_mode(), RadioMode::Sleep);
    assert!(!leaf.sleep_locks().has_lock(SleepLockKind::CadWorArmed));
}

#[test]
fn agent_stats_table_is_complete_and_merges_every_field() {
    let mut a = AgentStats::new();
    let mut b = AgentStats::new();
    let n = AgentStats::FIELD_NAMES.len();
    assert_eq!(a.fields().count(), n);
    assert!(a.fields().map(|(k, _)| k).eq(AgentStats::FIELD_NAMES.iter().copied()));
    // Setting every counter to a distinct non-zero value must survive a merge for every field.
    b.ulp_silent_skips = 1;
    b.oversize_for_phy = 2;
    a.merge(&b);
    assert_eq!((a.ulp_silent_skips, a.oversize_for_phy), (1, 2));
    assert!(a.fields().filter(|(_, v)| *v != 0).count() == 2);
}
