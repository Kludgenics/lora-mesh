//! Challenger empirical boundary, edge-case, and protocol-integrity probes
//! for `meshanthrope_core::agent::AnchorBeaconedAgent` (`NodeAgent::step`).

use meshanthrope_core::agent::{
    AgentOutputBuf, AnchorAgentConfig, AnchorBeaconedAgent, CellId, NodeAgent, NodeInput,
    NodeOutput, OutputSink, RadioMode, TimerId, TxId, FLAG_BEACON_POST_BCAST,
    MAX_ACTIVE_REASSEMBLERS,
};
use meshanthrope_core::codec::{
    encode_frame, BeaconFrame, ChunkHeader, DataBundleHeader, FrameHeader, HeaderProfile, MsgType,
    BEACON_EXT_LEN, BEACON_MIN_LEN, CHUNK_HDR_LEN, DATA_BUNDLE_HDR_LEN, FLAG_CHUNKED,
    MAX_INNER_MTU,
};
use meshanthrope_core::discovery::RendezvousPhase;
use meshanthrope_core::dtn::Priority;
use meshanthrope_core::reconcile::NodeRoleKind;
use meshanthrope_core::regulatory::{
    check_tx_legal, default_eu868_buckets, default_us915_dwell_buckets,
    legal_fhss_channels_for_phy, subband_or_ch_for_freq, SimRegime,
};
use meshanthrope_core::toa::{phy_toa_us, PhyModulation};
use meshanthrope_crypto::RustCryptoProvider;

fn make_agent(
    uid: u32,
    idx: u16,
    role: NodeRoleKind,
    region: SimRegime,
) -> AnchorBeaconedAgent<16, RustCryptoProvider> {
    let cfg = match region {
        SimRegime::Eu868 => AnchorAgentConfig::default_eu868(uid, idx, role),
        _ => AnchorAgentConfig::default_us915(uid, idx, role),
    };
    AnchorBeaconedAgent::new(cfg, RustCryptoProvider)
}

fn assert_outputs_valid<const N: usize>(
    cfg: &AnchorAgentConfig,
    out: &AgentOutputBuf<N>,
    eu_buckets: &mut [meshanthrope_core::regulatory::AirtimeTokenBucket; 8],
    us_buckets: &mut [meshanthrope_core::regulatory::AirtimeTokenBucket; 50],
) {
    for o in out.iter() {
        if let NodeOutput::RadioTx {
            freq_hz,
            phy,
            bytes,
            len,
            ..
        } = o
        {
            assert!(*len > 0 && *len <= MAX_INNER_MTU, "invalid len {len}");
            let _ = bytes[*len - 1];
            let bw_khz = phy.bw_khz();
            let num_fhss = legal_fhss_channels_for_phy(cfg.region, *phy);
            let subband_or_ch =
                subband_or_ch_for_freq(cfg.region, bw_khz as u32, num_fhss, *freq_hz)
                    .expect("emitted RadioTx freq_hz must map to valid subband/ch");
            let eff_pwr = if cfg.region == SimRegime::Eu868
                && *freq_hz == cfg.discovery_freq_hz
                && cfg.tx_power_cb <= 2_700
            {
                (1_615 - cfg.antenna_gain_cb).clamp(0, cfg.tx_power_cb)
            } else {
                cfg.tx_power_cb
            };
            let res = check_tx_legal(
                cfg.region,
                *freq_hz,
                subband_or_ch,
                num_fhss as u16,
                bw_khz,
                phy_toa_us(*phy, *len),
                eff_pwr,
                cfg.antenna_gain_cb,
                0,
                false,
                eu_buckets,
                us_buckets,
            );
            assert!(
                res.is_ok(),
                "emitted RadioTx failed check_tx_legal: {res:?} (freq={freq_hz}, phy={phy:?}, len={len})"
            );
        }
    }
}

#[test]
fn probe_boundary_malformed_and_truncated_radio_rx_zero_panics() {
    let roles = [
        NodeRoleKind::HilltopAnchor,
        NodeRoleKind::MicroAnchor,
        NodeRoleKind::MobileFerry,
        NodeRoleKind::BatteryLeaf,
    ];
    let regions = [SimRegime::Us915, SimRegime::Eu868];

    // Construct adversarial malformed frames
    let mut bad_frames: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x00],
        vec![0x10],
        vec![0xFF; 15],
        vec![0x10; 16], // 16B beacon prefix with garbage
        vec![0x1F; 24], // 24B beacon prefix with garbage
        vec![0x1A; 32], // 32B beacon prefix with garbage
        vec![0x00; 21], // unknown MsgType 0x00
        vec![0xFF; 21], // unknown MsgType 0xFF
        vec![0x55; 237],
        vec![0x55; 238],  // oversized > 237 B
        vec![0xAA; 1024], // heavily oversized
    ];

    // All MsgTypes with empty / 1-byte / garbage bodies
    for mt in [
        MsgType::Beacon,
        MsgType::SyncCursorReq,
        MsgType::DataBundle,
        MsgType::NegSyncFrame,
        MsgType::DiscoveryAdvert,
        MsgType::MailboxIndex,
        MsgType::DirectP2p,
        MsgType::JoinReq,
        MsgType::JoinAck,
        MsgType::ConfigEpoch,
        MsgType::PhyLease,
        MsgType::OwnerControl,
        MsgType::KemHandshake,
    ] {
        for body_len in [0usize, 1, 6, 7, 13, 24, 60, 216] {
            let hdr = FrameHeader {
                msg_type: mt as u8,
                proto_ver: 1,
                src_node: 0x9999,
                dst_node: u32::MAX,
                epoch: 1,
                flags_suite: 0xFF,
                scope_id: None,
            };
            let body = vec![0xFFu8; body_len];
            let mut out_buf = [0u8; MAX_INNER_MTU];
            if let Ok(len) = encode_frame(HeaderProfile::Baseline, &hdr, &body, &mut out_buf) {
                bad_frames.push(out_buf[..len].to_vec());
            }
        }
    }

    // Malformed DataBundle chunks: total_chunks = 0, chunk_idx >= total_chunks, total_chunks = 255, oversized > 384 B
    for (total_chunks, chunk_idx, payload_fill) in [
        (0u8, 0u8, 20usize),
        (2, 2, 20),
        (255, 0, 20),
        (3, 0, 190),
        (3, 1, 190),
        (3, 2, 10),
    ] {
        let mut body = vec![0u8; DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN + payload_fill];
        let bh = DataBundleHeader {
            cell_id: 1,
            base_seq: 0,
            count: 255,
            flags: FLAG_CHUNKED,
        };
        let mut bh_b = [0u8; DATA_BUNDLE_HDR_LEN];
        bh.encode(&mut bh_b);
        body[..DATA_BUNDLE_HDR_LEN].copy_from_slice(&bh_b);
        let ch = ChunkHeader {
            bundle_id: 77,
            chunk_idx,
            total_chunks,
        };
        let mut ch_b = [0u8; CHUNK_HDR_LEN];
        ch.encode(&mut ch_b);
        body[DATA_BUNDLE_HDR_LEN..DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN].copy_from_slice(&ch_b);
        if payload_fill >= 7 {
            body[DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN + 6] = 255; // extreme pad=255
        }
        let hdr = FrameHeader {
            msg_type: MsgType::DataBundle as u8,
            proto_ver: 1,
            src_node: 0x8888,
            dst_node: u32::MAX,
            epoch: 1,
            flags_suite: 0x01,
            scope_id: None,
        };
        let mut frame = [0u8; MAX_INNER_MTU];
        if let Ok(len) = encode_frame(HeaderProfile::Baseline, &hdr, &body, &mut frame) {
            bad_frames.push(frame[..len].to_vec());
        }
    }

    // Test across all roles and regions without panicking
    for &region in &regions {
        for &role in &roles {
            let mut agent = make_agent(0x7001, 7, role, region);
            let cfg = *agent.config();
            let mut out = AgentOutputBuf::<16>::new();
            let mut eu = default_eu868_buckets();
            let mut us = default_us915_dwell_buckets();
            agent.bootstrap(0, &mut out);
            assert_outputs_valid(&cfg, &out, &mut eu, &mut us);

            for (i, raw) in bad_frames.iter().enumerate() {
                out.clear();
                let now_ms = 1_000 + (i as u64) * 50;
                agent.step(
                    NodeInput::RadioRx {
                        now_ms,
                        freq_hz: cfg.working_freq_hz,
                        phy: cfg.base_phy,
                        rssi_dbm: -120,
                        snr_db_x4: -40,
                        bytes: raw,
                    },
                    &mut out,
                );
                assert_outputs_valid(&cfg, &out, &mut eu, &mut us);
                agent.step(
                    NodeInput::TxDone {
                        now_ms: now_ms + 10,
                        tx_id: agent.active_tx_id().unwrap_or(TxId::from_sequence(0)),
                    },
                    &mut out,
                );
                assert_outputs_valid(&cfg, &out, &mut eu, &mut us);
            }
        }
    }
    let _ = MAX_ACTIVE_REASSEMBLERS;
}

#[test]
fn probe_extreme_snr_bounds_no_overflow_panic() {
    // Test snr_db_x4 = i16::MIN and i16::MAX across enable_cell_tdma = false / true and LoRa / FSK PHYs
    for enable_tdma in [false, true] {
        for phy in [
            PhyModulation::SHORT_FAST,
            PhyModulation::EU_DEF_FAST,
            PhyModulation::FSK_50K,
        ] {
            for snr in [i16::MIN, i16::MAX] {
                let mut cfg = if phy == PhyModulation::EU_DEF_FAST {
                    AnchorAgentConfig::default_eu868(0x1010, 1, NodeRoleKind::BatteryLeaf)
                } else {
                    AnchorAgentConfig::default_us915(0x1010, 1, NodeRoleKind::BatteryLeaf)
                };
                cfg.base_phy = phy;
                cfg.enable_cell_tdma = enable_tdma;

                let mut leaf = AnchorBeaconedAgent::<8, _>::new(cfg, RustCryptoProvider);
                let mut out = AgentOutputBuf::<16>::new();
                let mut bbuf = [0u8; BEACON_EXT_LEN];
                let blen = BeaconFrame {
                    ver_flags: 0x10 | FLAG_BEACON_POST_BCAST,
                    cell_id: 1,
                    beacon_seq: 1,
                    epoch: 1,
                    util_pct: 5,
                    active_cnt: 3,
                    cell_state_fp: 0x1234,
                    mac_trunc: 0,
                    ext_mailbox_bloom: None,
                }
                .encode(&mut bbuf);

                leaf.step(
                    NodeInput::RadioRx {
                        now_ms: 1_000,
                        freq_hz: cfg.working_freq_hz,
                        phy,
                        rssi_dbm: -90,
                        snr_db_x4: snr,
                        bytes: &bbuf[..blen],
                    },
                    &mut out,
                );
                if !enable_tdma && snr == i16::MAX {
                    if let Some(at_ms) = out.iter().find_map(|o| match o {
                        NodeOutput::SetTimer {
                            at_ms,
                            timer_id: TimerId::LeafCursorSync { .. },
                        } => Some(*at_ms),
                        _ => None,
                    }) {
                        assert!(
                            at_ms <= 1_000 + cfg.cursor_backoff_base_ms + 700,
                            "snr=i16::MAX must yield minimal backoff (not wrapped overflow), got at_ms={at_ms}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn probe_near_u64_max_timestamps_no_overflow_panic() {
    let near_max = u64::MAX - 1_000;

    // 1. HilltopAnchor BeaconTick, DiscoveryBeaconTick, InterAnchorSync near u64::MAX
    let mut cfg_a = AnchorAgentConfig::default_us915(0xA001, 0, NodeRoleKind::HilltopAnchor);
    cfg_a.sim_duration_ms = 300_000;
    let mut anchor = AnchorBeaconedAgent::<8, _>::new(cfg_a, RustCryptoProvider);
    let mut out = AgentOutputBuf::<16>::new();

    anchor.step(
        NodeInput::AppTx {
            now_ms: near_max - 500,
            event_id: 1,
            priority: Priority::P1Standard,
            dst: None,
            payload: b"edge-ts",
        },
        &mut out,
    );
    anchor.step(
        NodeInput::TxDone {
            now_ms: near_max - 400,
            tx_id: anchor.active_tx_id().unwrap_or(TxId::from_sequence(0)),
        },
        &mut out,
    );
    out.clear();
    anchor.step(
        NodeInput::Timer {
            now_ms: near_max,
            timer_id: TimerId::BeaconTick,
        },
        &mut out,
    );
    assert!(
        !out.iter().any(|o| matches!(
            o,
            NodeOutput::SetTimer {
                timer_id: TimerId::BeaconTick,
                ..
            }
        )),
        "now_ms near u64::MAX must not wrap past sim_duration_ms and schedule BeaconTick"
    );
    anchor.step(
        NodeInput::TxDone {
            now_ms: near_max + 50,
            tx_id: anchor.active_tx_id().unwrap_or(TxId::from_sequence(0)),
        },
        &mut out,
    );
    anchor.step(
        NodeInput::Timer {
            now_ms: near_max + 100,
            timer_id: TimerId::DiscoveryBeaconTick,
        },
        &mut out,
    );
    anchor.step(
        NodeInput::TxDone {
            now_ms: near_max + 150,
            tx_id: anchor.active_tx_id().unwrap_or(TxId::from_sequence(0)),
        },
        &mut out,
    );
    anchor.step(
        NodeInput::Timer {
            now_ms: near_max + 200,
            timer_id: TimerId::InterAnchorSync,
        },
        &mut out,
    );

    // 2. MobileFerry FerrySync near u64::MAX
    let mut cfg_f = AnchorAgentConfig::default_us915(0xF001, 2, NodeRoleKind::MobileFerry);
    cfg_f.sim_duration_ms = 300_000;
    let mut ferry = AnchorBeaconedAgent::<8, _>::new(cfg_f, RustCryptoProvider);
    ferry.step(
        NodeInput::Timer {
            now_ms: near_max,
            timer_id: TimerId::FerrySync,
        },
        &mut out,
    );

    // 3. BatteryLeaf DtnDrain & MicroAnchorPull near u64::MAX
    let mut cfg_l = AnchorAgentConfig::default_us915(0xB001, 3, NodeRoleKind::BatteryLeaf);
    cfg_l.sim_duration_ms = 300_000;
    let mut leaf = AnchorBeaconedAgent::<8, _>::new(cfg_l, RustCryptoProvider);
    leaf.set_observed_util_pct(60);
    leaf.step(
        NodeInput::AppTx {
            now_ms: near_max - 100,
            event_id: 2,
            priority: Priority::P2Backfill,
            dst: None,
            payload: b"p2-deferred",
        },
        &mut out,
    );
    leaf.step(
        NodeInput::Timer {
            now_ms: near_max,
            timer_id: TimerId::DtnDrain,
        },
        &mut out,
    );

    // Also test JoinAck from MicroAnchor near u64::MAX
    let mut ack_body = [0u8; 24];
    ack_body[0..4].copy_from_slice(&5u32.to_le_bytes());
    ack_body[4..8].copy_from_slice(&906_875_000u32.to_le_bytes());
    ack_body[14..16].copy_from_slice(&1u16.to_le_bytes());
    ack_body[20..24].copy_from_slice(&1u32.to_le_bytes());
    let ack_hdr = FrameHeader {
        msg_type: MsgType::JoinAck as u8,
        proto_ver: 1,
        src_node: 0xC005,
        dst_node: 0xB001,
        epoch: 1,
        flags_suite: 0x01 | 0x10, // FLAG_SYNC_SENDER_MICRO_ANCHOR
        scope_id: None,
    };
    let mut ack_frame = [0u8; MAX_INNER_MTU];
    let ack_len =
        encode_frame(HeaderProfile::Baseline, &ack_hdr, &ack_body, &mut ack_frame).unwrap();
    leaf.step(
        NodeInput::RadioRx {
            now_ms: near_max + 50,
            freq_hz: 906_875_000,
            phy: PhyModulation::SHORT_FAST,
            rssi_dbm: -70,
            snr_db_x4: 40,
            bytes: &ack_frame[..ack_len],
        },
        &mut out,
    );
    leaf.step(
        NodeInput::Timer {
            now_ms: near_max + 100,
            timer_id: TimerId::MicroAnchorPull {
                peer_cell: CellId::from_wire(5),
                attempt: 0,
                periodic: true,
            },
        },
        &mut out,
    );
}

#[test]
fn probe_oversized_app_tx_max_event_id_and_cold_boot_mid_tx() {
    let mut leaf = make_agent(0x1005, 5, NodeRoleKind::BatteryLeaf, SimRegime::Us915);
    let mut out = AgentOutputBuf::<16>::new();

    // Oversized > 237 B AppTx payload with event_id = u32::MAX at now_ms = 0
    let big_payload = [0xABu8; 512];
    leaf.step(
        NodeInput::AppTx {
            now_ms: 0,
            event_id: u32::MAX,
            priority: Priority::P0Sos,
            dst: None,
            payload: &big_payload,
        },
        &mut out,
    );
    // Oversized payloads are refused and counted, never truncated or sent.
    assert!(!leaf.is_event_delivered(u32::MAX));
    assert!(!out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })));
    assert_eq!(leaf.telemetry_stats().app_payload_exceeds_mtu, 1);

    // The same max event_id with a payload that fits is sent as exactly one in-MTU frame.
    let fitting = [0xABu8; 100];
    leaf.step(
        NodeInput::AppTx {
            now_ms: 0,
            event_id: u32::MAX,
            priority: Priority::P0Sos,
            dst: None,
            payload: &fitting,
        },
        &mut out,
    );
    assert!(leaf.is_event_delivered(u32::MAX));
    let tx_count = out
        .iter()
        .filter(|o| match o {
            NodeOutput::RadioTx { len, .. } => {
                assert!(*len > 0 && *len <= MAX_INNER_MTU);
                true
            }
            _ => false,
        })
        .count();
    assert_eq!(tx_count, 1);

    // Cold boot immediately mid-TX (before TxDone arrives!)
    let prev_epoch = leaf.reboot_epoch();
    out.clear();
    leaf.cold_boot(5, &mut out);
    assert_eq!(leaf.reboot_epoch(), prev_epoch + 1);
    assert_eq!(leaf.phase(), RendezvousPhase::UnkeyedDiscovery);
    assert!(!leaf.rtc_valid());
    assert!(!leaf.warm_working_valid());
    assert!(matches!(leaf.radio_mode(), RadioMode::RxListen { .. }));
    // Cold boot should emit a fresh JoinReq RadioTx immediately (not stuck behind pre-reboot tx_busy_until_ms!)
    assert!(
        out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })),
        "cold_boot mid-TX must clear pre-reboot tx_busy_until_ms so JoinReq transmits immediately"
    );
}

#[test]
fn probe_now_ms_zero_beacon_and_minimal_16b_beacon_handling() {
    let mut leaf = make_agent(0x1006, 6, NodeRoleKind::BatteryLeaf, SimRegime::Us915);
    let mut out = AgentOutputBuf::<16>::new();

    let mut min_buf = [0u8; BEACON_MIN_LEN];
    let min_len = BeaconFrame {
        ver_flags: 0x10,
        cell_id: 9,
        beacon_seq: 1,
        epoch: 0,
        util_pct: 12,
        active_cnt: 0,
        cell_state_fp: 0x5555_6666_7777_8888,
        mac_trunc: 0,
        ext_mailbox_bloom: None,
    }
    .encode_minimal(&mut min_buf);

    leaf.step(
        NodeInput::RadioRx {
            now_ms: 0,
            freq_hz: 906_875_000,
            phy: PhyModulation::SHORT_FAST,
            rssi_dbm: -80,
            snr_db_x4: 20,
            bytes: &min_buf[..min_len],
        },
        &mut out,
    );
    assert_eq!(leaf.phase(), RendezvousPhase::LocalWorkingSlot);
    assert_eq!(leaf.best_anchor_id(), Some(9));
}

#[test]
fn probe_output_sink_capacity_exhaustion_never_panics() {
    struct ZeroSink;
    impl OutputSink for ZeroSink {
        fn push(&mut self, _output: NodeOutput) -> bool {
            false
        }
    }
    let mut anchor = make_agent(0xA099, 1, NodeRoleKind::HilltopAnchor, SimRegime::Eu868);
    let mut sink = ZeroSink;
    anchor.bootstrap(0, &mut sink);
    anchor.step(
        NodeInput::Timer {
            now_ms: 1_000,
            timer_id: TimerId::BeaconTick,
        },
        &mut sink,
    );
    anchor.step(
        NodeInput::TxDone {
            now_ms: 1_100,
            tx_id: anchor.active_tx_id().unwrap_or(TxId::from_sequence(0)),
        },
        &mut sink,
    );
    anchor.step(
        NodeInput::Timer {
            now_ms: 2_000,
            timer_id: TimerId::DiscoveryBeaconTick,
        },
        &mut sink,
    );
}
