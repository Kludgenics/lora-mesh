//! Strict, zero-wildcard Quint ITF trace conformance replay for
//! `formal/quint/uplink_fallback.qnt` against production `AnchorBeaconedAgent`.
//!
//! Verifies that the real `DirectP2p` -> `P2pFallbackCheck` -> `AppUplink` ->
//! `UplinkAckCheck` -> `AppOriginRetry` -> `LinkAck` / `UplinkStatus::Failed`
//! lifecycle matches the exhaustive Quint model with zero silent drops.

use meshanthrope_core::agent::{
    AgentOutputBuf, AnchorAgentConfig, AnchorBeaconedAgent, NodeAgent, NodeInput, NodeOutput,
    TimerId, UplinkDeliveryStatus,
};
use meshanthrope_core::codec::{decode_frame, HeaderProfile, MsgType};
use meshanthrope_core::dtn::Priority;
use meshanthrope_core::reconcile::NodeRoleKind;
use meshanthrope_core::records::{RecordIndex, RECORD_FLAG_INLINE_BODY};
use meshanthrope_crypto::RustCryptoProvider;
use serde_json::Value;
use std::collections::BTreeSet;

const TRACE_JSON: &str = include_str!("../../../formal/quint/traces/uplink_fallback.itf.json");

const EXPECTED_VARS: &[&str] = &[
    "ackCheckArmed",
    "airLinkAckInFlight",
    "airP2pInFlight",
    "airUplinkInFlight",
    "anchorDelivered",
    "lastAction",
    "outcome",
    "p2pFallbackArmed",
    "peerDelivered",
    "retryArmed",
    "slotAcked",
    "slotAttempt",
    "slotDstIsPeer",
    "slotIsDirectP2p",
    "slotOccupied",
];

fn parse_itf_int(v: &Value) -> i64 {
    if let Some(n) = v.as_i64() {
        return n;
    }
    if let Some(obj) = v.as_object() {
        if let Some(s) = obj.get("#bigint").and_then(|x| x.as_str()) {
            return s.parse::<i64>().expect("valid #bigint");
        }
    }
    panic!("expected ITF integer, got {v}");
}

fn parse_itf_bool(v: &Value) -> bool {
    v.as_bool().expect("expected ITF bool")
}

fn parse_variant_tag(v: &Value) -> &str {
    v.get("tag")
        .and_then(|t| t.as_str())
        .expect("expected ITF variant tag")
}

struct ReplayRig {
    leaf: AnchorBeaconedAgent<16, RustCryptoProvider, 4096>,
    peer: AnchorBeaconedAgent<16, RustCryptoProvider, 4096>,
    anchor: AnchorBeaconedAgent<16, RustCryptoProvider, 4096>,
    now_ms: u64,
    event_id: u32,
    in_flight_p2p: Option<(u32, Vec<u8>)>,
    in_flight_uplink: Option<(u32, Vec<u8>)>,
    in_flight_link_ack: Option<(u32, Vec<u8>)>,
    last_uplink_status: Option<UplinkDeliveryStatus>,
    p2p_fallback_at_ms: Option<u64>,
    ack_check_timer: Option<(u64, u8)>,
    retry_timer: Option<(u64, u8)>,
}

impl ReplayRig {
    fn new() -> Self {
        let mut leaf_cfg = AnchorAgentConfig::default_us915(10, 10, NodeRoleKind::BatteryLeaf);
        leaf_cfg.sim.skip_join_pow = true;
        leaf_cfg.enable_uplink_ack = true;
        leaf_cfg.uplink_retry_limit = 2;
        leaf_cfg.enable_adaptive_phy = false;

        let mut peer_cfg = AnchorAgentConfig::default_us915(20, 20, NodeRoleKind::MicroAnchor);
        peer_cfg.sim.skip_join_pow = true;
        peer_cfg.enable_adaptive_phy = false;

        let mut anchor_cfg = AnchorAgentConfig::default_us915(1, 0, NodeRoleKind::HilltopAnchor);
        anchor_cfg.sim.skip_join_pow = true;
        anchor_cfg.enable_uplink_ack = true;
        anchor_cfg.enable_adaptive_phy = false;

        let mut rig = Self {
            leaf: AnchorBeaconedAgent::new(leaf_cfg.into_validated().unwrap(), RustCryptoProvider),
            peer: AnchorBeaconedAgent::new(peer_cfg.into_validated().unwrap(), RustCryptoProvider),
            anchor: AnchorBeaconedAgent::new(
                anchor_cfg.into_validated().unwrap(),
                RustCryptoProvider,
            ),
            now_ms: 10_000,
            event_id: 500,
            in_flight_p2p: None,
            in_flight_uplink: None,
            in_flight_link_ack: None,
            last_uplink_status: None,
            p2p_fallback_at_ms: None,
            ack_check_timer: None,
            retry_timer: None,
        };
        rig.seed_connectivity();
        rig
    }

    fn seed_connectivity(&mut self) {
        let mut out = AgentOutputBuf::<64>::new();
        self.anchor.cold_boot(0, &mut out);
        let mut anc_bcn_at = 1_000u64;
        for o in out.iter() {
            if let NodeOutput::SetTimer {
                at_ms,
                timer_id: TimerId::BeaconTick,
            } = *o
            {
                anc_bcn_at = at_ms;
            }
            if let NodeOutput::RadioTx { tx_id, .. } = *o {
                let mut done_out = AgentOutputBuf::<64>::new();
                self.anchor
                    .step(NodeInput::TxDone { now_ms: 80, tx_id }, &mut done_out);
            }
        }
        out.clear();
        self.peer.cold_boot(0, &mut out);
        for o in out.iter() {
            if let NodeOutput::RadioTx { tx_id, .. } = *o {
                let mut done_out = AgentOutputBuf::<64>::new();
                self.peer
                    .step(NodeInput::TxDone { now_ms: 80, tx_id }, &mut done_out);
            }
        }
        out.clear();
        self.now_ms = 0;
        self.leaf.cold_boot(0, &mut out);
        self.drain_leaf_outputs(&out);

        self.now_ms = anc_bcn_at + 50;
        // Seed anchor beacon and direct neighbor SNR to peer (uid=20) so leaf uses DirectP2p.
        let mut bcn_out = AgentOutputBuf::<64>::new();
        self.anchor.step(
            NodeInput::Timer {
                now_ms: anc_bcn_at,
                timer_id: TimerId::BeaconTick,
            },
            &mut bcn_out,
        );
        for o in bcn_out.iter() {
            if let NodeOutput::RadioTx {
                tx_id,
                freq_hz,
                phy,
                bytes,
                len,
                ..
            } = *o
            {
                let mut rx_out = AgentOutputBuf::<64>::new();
                self.leaf.step(
                    NodeInput::RadioRx {
                        now_ms: anc_bcn_at + 50,
                        freq_hz,
                        phy,
                        rssi_dbm: -80,
                        snr_db_x4: 40,
                        bytes: &bytes[..len],
                    },
                    &mut rx_out,
                );
                self.drain_leaf_outputs(&rx_out);
                let mut done_out = AgentOutputBuf::<64>::new();
                self.anchor.step(
                    NodeInput::TxDone {
                        now_ms: anc_bcn_at + 80,
                        tx_id,
                    },
                    &mut done_out,
                );
            }
        }
        assert!(
            self.leaf.best_anchor_id().is_some(),
            "leaf must lock onto anchor before replay"
        );
        // Feed a high-SNR frame from peer (uid=20) so leaf records peer in its direct-P2P neighbor table.
        let p2p_seed_hdr = meshanthrope_core::codec::FrameHeader {
            msg_type: MsgType::DirectP2p as u8,
            proto_ver: 1,
            src_node: 20,
            dst_node: 10,
            epoch: 1,
            flags_suite: 1,
            scope_id: None,
        };
        let mut seed_frame = [0u8; meshanthrope_core::codec::MAX_INNER_MTU];
        let seed_len = meshanthrope_core::codec::encode_frame(
            HeaderProfile::Baseline,
            &p2p_seed_hdr,
            &[0x01, 1, 0, 0, 0, 0, 0, 0, 0, 0],
            &mut seed_frame,
        )
        .expect("encode seed DirectP2p");
        self.now_ms = anc_bcn_at + 500;
        let mut rx_out = AgentOutputBuf::<64>::new();
        self.leaf.step(
            NodeInput::RadioRx {
                now_ms: anc_bcn_at + 500,
                freq_hz: 906_875_000,
                phy: meshanthrope_core::toa::PhyModulation::SHORT_FAST,
                rssi_dbm: -70,
                snr_db_x4: 60,
                bytes: &seed_frame[..seed_len],
            },
            &mut rx_out,
        );
        self.drain_leaf_outputs(&rx_out);
        self.in_flight_p2p = None;
        self.in_flight_uplink = None;
        self.in_flight_link_ack = None;
        self.now_ms = anc_bcn_at + 2_000;
    }

    fn drain_leaf_outputs(&mut self, out: &AgentOutputBuf<64>) {
        let mut tx_ids = Vec::new();
        for o in out.iter() {
            match *o {
                NodeOutput::RadioTx {
                    tx_id,
                    freq_hz,
                    bytes,
                    len,
                    ..
                } => {
                    tx_ids.push(tx_id);
                    let (hdr, _) = decode_frame(HeaderProfile::Baseline, &bytes[..len])
                        .expect("valid baseline frame from leaf");
                    if hdr.msg_type == MsgType::DirectP2p as u8 {
                        self.in_flight_p2p = Some((freq_hz, bytes[..len].to_vec()));
                    } else if hdr.msg_type == MsgType::AppUplink as u8 {
                        self.in_flight_uplink = Some((freq_hz, bytes[..len].to_vec()));
                    }
                }
                NodeOutput::SetTimer { at_ms, timer_id } => {
                    if let TimerId::P2pFallbackCheck { event_id } = timer_id {
                        if event_id == self.event_id {
                            self.p2p_fallback_at_ms = Some(at_ms);
                        }
                    } else if let TimerId::UplinkAckCheck { event_id, attempt } = timer_id {
                        if event_id == self.event_id {
                            self.ack_check_timer = Some((at_ms, attempt));
                        }
                    } else if let TimerId::AppOriginRetry { event_id, attempt } = timer_id {
                        if event_id == self.event_id {
                            self.retry_timer = Some((at_ms, attempt));
                        }
                    }
                }
                NodeOutput::UplinkStatus { event_id, status } if event_id == self.event_id => {
                    self.last_uplink_status = Some(status);
                }
                NodeOutput::SetRadioMode(_)
                | NodeOutput::AppDeliver { .. }
                | NodeOutput::RecordDeliver { .. }
                | NodeOutput::HistoryGap { .. }
                | NodeOutput::RecordBodyMissing { .. }
                | NodeOutput::UplinkStatus { .. } => {}
            }
        }
        // Complete leaf TX immediately so subsequent fallback/retry timers find radio idle.
        for tx_id in tx_ids {
            let mut done_out = AgentOutputBuf::<64>::new();
            self.leaf.step(
                NodeInput::TxDone {
                    now_ms: self.now_ms + 80,
                    tx_id,
                },
                &mut done_out,
            );
        }
    }
}

#[test]
fn replay_uplink_fallback_itf_trace_strict() {
    let root: Value = serde_json::from_str(TRACE_JSON).expect("parse uplink_fallback ITF JSON");

    // 1. Exact `vars` header verification
    let vars_arr = root
        .get("vars")
        .and_then(|v| v.as_array())
        .expect("ITF vars array");
    let actual_vars: Vec<&str> = vars_arr
        .iter()
        .map(|v| v.as_str().expect("var name string"))
        .collect();
    assert_eq!(actual_vars, EXPECTED_VARS, "ITF vars header mismatch");

    let states = root
        .get("states")
        .and_then(|v| v.as_array())
        .expect("ITF states array");
    assert!(states.len() >= 10, "ITF trace must be non-trivial");

    let mut rig = ReplayRig::new();
    let mut seen_actions: BTreeSet<String> = BTreeSet::new();

    for (idx, st) in states.iter().enumerate() {
        let action_tag = parse_variant_tag(st.get("lastAction").expect("lastAction"));
        seen_actions.insert(action_tag.to_string());

        let expected_outcome = parse_variant_tag(st.get("outcome").expect("outcome"));
        let expected_attempt = parse_itf_int(st.get("slotAttempt").expect("slotAttempt")) as u8;
        let expected_ack_armed = parse_itf_bool(st.get("ackCheckArmed").expect("ackCheckArmed"));
        let expected_retry_armed = parse_itf_bool(st.get("retryArmed").expect("retryArmed"));

        match action_tag {
            "ActInit" => {
                assert_eq!(idx, 0);
            }
            "ActOriginateP2p" => {
                rig.now_ms += 2_000;
                let body = b"owner-telem-resp";
                let index = RecordIndex {
                    record_id: [0u8; 16],
                    origin_uid: 10,
                    kind: 0x05,
                    scope_id: 1,
                    key: 0,
                    version: 0,
                    ts_delta_ms: rig.now_ms as u32,
                    body_len: body.len() as u16,
                    flags: RECORD_FLAG_INLINE_BODY,
                    recipient_tag: 0,
                };
                let mut out = AgentOutputBuf::<64>::new();
                rig.leaf.step(
                    NodeInput::RecordTx {
                        now_ms: rig.now_ms,
                        event_id: rig.event_id,
                        priority: Priority::P1Standard,
                        dst: Some(20),
                        index,
                        body,
                    },
                    &mut out,
                );
                rig.drain_leaf_outputs(&out);
                assert!(
                    rig.in_flight_p2p.is_some(),
                    "step {idx}: ActOriginateP2p must emit DirectP2p (in_flight_uplink={:?}, out_len={})",
                    rig.in_flight_uplink.is_some(),
                    out.iter().count()
                );
                assert!(
                    rig.p2p_fallback_at_ms.is_some(),
                    "step {idx}: ActOriginateP2p must arm P2pFallbackCheck"
                );
            }
            "ActP2pDrop" => {
                assert!(rig.in_flight_p2p.take().is_some());
            }
            "ActPeerRxP2pAndAck" => {
                let (freq_hz, frame) = rig.in_flight_p2p.take().expect("in_flight_p2p");
                let mut peer_out = AgentOutputBuf::<64>::new();
                rig.peer.step(
                    NodeInput::RadioRx {
                        now_ms: rig.now_ms + 100,
                        freq_hz,
                        phy: meshanthrope_core::toa::PhyModulation::SHORT_FAST,
                        rssi_dbm: -70,
                        snr_db_x4: 60,
                        bytes: &frame,
                    },
                    &mut peer_out,
                );
                for o in peer_out.iter() {
                    if let NodeOutput::RadioTx {
                        tx_id,
                        freq_hz,
                        bytes,
                        len,
                        ..
                    } = *o
                    {
                        rig.in_flight_link_ack = Some((freq_hz, bytes[..len].to_vec()));
                        let mut done_out = AgentOutputBuf::<64>::new();
                        rig.peer.step(
                            NodeInput::TxDone {
                                now_ms: rig.now_ms + 140,
                                tx_id,
                            },
                            &mut done_out,
                        );
                    }
                }
                assert!(
                    rig.in_flight_link_ack.is_some(),
                    "step {idx}: peer must emit LinkAck for DirectP2p"
                );
            }
            "ActP2pFallbackToAnchor" => {
                let at_ms = rig.p2p_fallback_at_ms.take().expect("p2p_fallback_at_ms");
                rig.now_ms = at_ms;
                let mut out = AgentOutputBuf::<64>::new();
                rig.leaf.step(
                    NodeInput::Timer {
                        now_ms: rig.now_ms,
                        timer_id: TimerId::P2pFallbackCheck {
                            event_id: rig.event_id,
                        },
                    },
                    &mut out,
                );
                rig.drain_leaf_outputs(&out);
                assert!(
                    rig.in_flight_uplink.is_some(),
                    "step {idx}: P2pFallbackCheck must emit AppUplink"
                );
                assert!(
                    rig.ack_check_timer.is_some(),
                    "step {idx}: P2pFallbackCheck fallback must arm UplinkAckCheck"
                );
            }
            "ActUplinkDrop" => {
                assert!(rig.in_flight_uplink.take().is_some());
            }
            "ActUplinkAckCheckRetry" => {
                let (at_ms, attempt) = rig.ack_check_timer.take().expect("ack_check_timer");
                rig.now_ms = at_ms;
                let mut out = AgentOutputBuf::<64>::new();
                rig.leaf.step(
                    NodeInput::Timer {
                        now_ms: rig.now_ms,
                        timer_id: TimerId::UplinkAckCheck {
                            event_id: rig.event_id,
                            attempt,
                        },
                    },
                    &mut out,
                );
                rig.drain_leaf_outputs(&out);
                let (_, retry_attempt) = rig.retry_timer.expect(
                    "UplinkAckCheck must arm AppOriginRetry (not silently exit with acked=true!)",
                );
                assert_eq!(retry_attempt, expected_attempt);
            }
            "ActAppOriginRetry" => {
                let (at_ms, attempt) = rig.retry_timer.take().expect("retry_timer");
                rig.now_ms = at_ms;
                let mut out = AgentOutputBuf::<64>::new();
                rig.leaf.step(
                    NodeInput::Timer {
                        now_ms: rig.now_ms,
                        timer_id: TimerId::AppOriginRetry {
                            event_id: rig.event_id,
                            attempt,
                        },
                    },
                    &mut out,
                );
                rig.drain_leaf_outputs(&out);
                assert!(
                    rig.in_flight_uplink.is_some(),
                    "step {idx}: AppOriginRetry after P2P fallback must emit AppUplink (not DirectP2p!)"
                );
                assert!(
                    rig.in_flight_p2p.is_none(),
                    "step {idx}: AppOriginRetry must not bounce back to DirectP2p"
                );
                assert!(rig.ack_check_timer.is_some());
            }
            "ActAnchorRxUplinkAndAck" => {
                let (freq_hz, frame) = rig.in_flight_uplink.take().expect("in_flight_uplink");
                let mut anc_out = AgentOutputBuf::<64>::new();
                rig.anchor.step(
                    NodeInput::RadioRx {
                        now_ms: rig.now_ms + 100,
                        freq_hz,
                        phy: meshanthrope_core::toa::PhyModulation::SHORT_FAST,
                        rssi_dbm: -80,
                        snr_db_x4: 40,
                        bytes: &frame,
                    },
                    &mut anc_out,
                );
                for o in anc_out.iter() {
                    if let NodeOutput::RadioTx {
                        tx_id,
                        freq_hz,
                        bytes,
                        len,
                        ..
                    } = *o
                    {
                        rig.in_flight_link_ack = Some((freq_hz, bytes[..len].to_vec()));
                        let mut done_out = AgentOutputBuf::<64>::new();
                        rig.anchor.step(
                            NodeInput::TxDone {
                                now_ms: rig.now_ms + 140,
                                tx_id,
                            },
                            &mut done_out,
                        );
                    }
                }
                let (up_hdr, _) = decode_frame(HeaderProfile::Baseline, &frame).unwrap();
                assert!(
                    rig.in_flight_link_ack.is_some(),
                    "step {idx}: anchor must emit LinkAck for AppUplink (dst={}, flags={:#x}, anc_out_len={})",
                    up_hdr.dst_node,
                    up_hdr.flags_suite,
                    anc_out.iter().count()
                );
            }
            "ActLeafRxLinkAck" => {
                let (freq_hz, frame) = rig.in_flight_link_ack.take().expect("in_flight_link_ack");
                let mut out = AgentOutputBuf::<64>::new();
                rig.leaf.step(
                    NodeInput::RadioRx {
                        now_ms: rig.now_ms + 160,
                        freq_hz,
                        phy: meshanthrope_core::toa::PhyModulation::SHORT_FAST,
                        rssi_dbm: -80,
                        snr_db_x4: 40,
                        bytes: &frame,
                    },
                    &mut out,
                );
                rig.drain_leaf_outputs(&out);
                rig.p2p_fallback_at_ms = None;
                rig.ack_check_timer = None;
                rig.retry_timer = None;
                assert_eq!(
                    rig.last_uplink_status,
                    Some(UplinkDeliveryStatus::Acked),
                    "step {idx}: LinkAck must emit UplinkDeliveryStatus::Acked"
                );
            }
            "ActUplinkAckCheckFail" => {
                let (at_ms, attempt) = rig.ack_check_timer.take().expect("ack_check_timer");
                rig.now_ms = at_ms;
                let mut out = AgentOutputBuf::<64>::new();
                rig.leaf.step(
                    NodeInput::Timer {
                        now_ms: rig.now_ms,
                        timer_id: TimerId::UplinkAckCheck {
                            event_id: rig.event_id,
                            attempt,
                        },
                    },
                    &mut out,
                );
                rig.drain_leaf_outputs(&out);
                assert_eq!(
                    rig.last_uplink_status,
                    Some(UplinkDeliveryStatus::Failed),
                    "step {idx}: exhausted retries must emit UplinkDeliveryStatus::Failed"
                );
            }
            "ActReset" => {
                rig.event_id += 1;
                rig.in_flight_p2p = None;
                rig.in_flight_uplink = None;
                rig.in_flight_link_ack = None;
                rig.last_uplink_status = None;
                rig.p2p_fallback_at_ms = None;
                rig.ack_check_timer = None;
                rig.retry_timer = None;
            }
            other => panic!("unexpected uplink_fallback ITF action: {other}"),
        }

        // Cross-check state assertions against Quint state
        assert_eq!(rig.ack_check_timer.is_some(), expected_ack_armed);
        assert_eq!(rig.retry_timer.is_some(), expected_retry_armed);
        match expected_outcome {
            "OutIdle" | "OutPending" => assert!(rig.last_uplink_status.is_none()),
            "OutAcked" => assert_eq!(rig.last_uplink_status, Some(UplinkDeliveryStatus::Acked)),
            "OutFailed" => assert_eq!(rig.last_uplink_status, Some(UplinkDeliveryStatus::Failed)),
            other => panic!("unexpected outcome variant: {other}"),
        }
    }

    // 100% action coverage: every action in `UplinkAction` must be exercised
    assert_eq!(
        seen_actions.len(),
        12,
        "all 12 uplink_fallback actions must be covered, got {seen_actions:?}"
    );
}
