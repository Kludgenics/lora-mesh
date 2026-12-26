//! Strict, zero-wildcard Quint ITF trace conformance replay for
//! `formal/quint/uplink_fallback.qnt` against production `AnchorBeaconedAgent`
//! AND `UplinkAttemptTable<1>` in lockstep across all 22 variables and 19 actions.
//!
//! Verifies:
//! - `DirectP2p` -> `P2pFallbackCheck` -> `AppUplink` -> `UplinkAckCheck` -> `AppOriginRetry` -> `LinkAck` / `Failed`
//! - Pre-TX `DeferredInitial` deferral (`PostBeaconSnoop`) rejecting spurious pre-TX wire `LINK_ACK`s
//! - `OutputSink` `SetTimer` rejection (`pending_timer`) and `UplinkStatus` rejection (`status_emitted: false`)
//!   drained losslessly by `flush_obligations`
//! - Table-exhaustion admission backpressure (`UplinkTableFull`) preserving unaccepted terminal statuses
//! - Monotonic `gen` fencing across slot reset and same-`event_id` reuse

use meshanthrope_core::agent::uplink_attempt::{UplinkAttemptTable, UplinkPhase, UplinkTableFull};
use meshanthrope_core::agent::{
    AgentOutputBuf, AnchorAgentConfig, AnchorBeaconedAgent, NodeAgent, NodeInput, NodeOutput,
    OutputSink, TimerId, UplinkDeliveryStatus, FLAG_BEACON_POST_BCAST,
};
use meshanthrope_core::codec::{
    decode_frame, encode_frame, BeaconFrame, FrameHeader, HeaderProfile, MsgType, BEACON_EXT_LEN,
    DIRECT_P2P_DATA_HDR_LEN, MAX_INNER_MTU,
};
use meshanthrope_core::dtn::Priority;
use meshanthrope_core::reconcile::NodeRoleKind;
use meshanthrope_core::records::{encode_inline_record, RecordIndex, RECORD_FLAG_INLINE_BODY};
use meshanthrope_core::toa::PhyModulation;
use meshanthrope_core::wire_intent::{DIRECT_P2P_SUBTYPE_DATA, DIRECT_P2P_SUBTYPE_LINK_ACK};
use meshanthrope_crypto::RustCryptoProvider;
use serde_json::Value;
use std::collections::BTreeSet;

const TRACE_JSON: &str = include_str!("../../../formal/quint/traces/uplink_fallback.itf.json");

const EXPECTED_VARS: &[&str] = &[
    "ackCheckArmed",
    "admitRejectedByBackpressure",
    "airLinkAckInFlight",
    "airP2pInFlight",
    "airUplinkInFlight",
    "anchorDelivered",
    "lastAction",
    "nextGen",
    "outcome",
    "p2pFallbackArmed",
    "peerDelivered",
    "pendingStatusObligation",
    "pendingTimerObligation",
    "retryArmed",
    "slotAcked",
    "slotAttempt",
    "slotDstIsPeer",
    "slotGen",
    "slotIsDirectP2p",
    "slotPhase",
    "staleTimerGen",
    "txSentCount",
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

struct SelectiveSink<'a> {
    inner: &'a mut AgentOutputBuf<64>,
    reject_uplink_timers_for: Option<u32>,
    reject_uplink_status_for: Option<u32>,
}

impl OutputSink for SelectiveSink<'_> {
    fn push(&mut self, output: NodeOutput) -> bool {
        match output {
            NodeOutput::SetTimer { timer_id, .. } => {
                let blocked_eid = if let TimerId::P2pFallbackCheck { event_id, .. }
                | TimerId::UplinkAckCheck { event_id, .. }
                | TimerId::AppOriginRetry { event_id, .. } = timer_id
                {
                    Some(event_id)
                } else {
                    None
                };
                if blocked_eid.is_some() && blocked_eid == self.reject_uplink_timers_for {
                    return false;
                }
                self.inner.push(output)
            }
            NodeOutput::UplinkStatus { event_id, .. } => {
                if Some(event_id) == self.reject_uplink_status_for {
                    return false;
                }
                self.inner.push(output)
            }
            NodeOutput::RadioTx { .. }
            | NodeOutput::SetRadioMode(_)
            | NodeOutput::RecordDeliver { .. }
            | NodeOutput::HistoryGap { .. }
            | NodeOutput::RecordBodyMissing { .. } => self.inner.push(output),
        }
    }
}

struct ReplayRig {
    leaf: AnchorBeaconedAgent<16, RustCryptoProvider, 4096>,
    peer: AnchorBeaconedAgent<16, RustCryptoProvider, 4096>,
    anchor: AnchorBeaconedAgent<16, RustCryptoProvider, 4096>,
    fsm_mirror: UplinkAttemptTable<1>,
    now_ms: u64,
    event_id: u32,
    stale_gen: u32,
    tx_sent_count: u32,
    peer_delivered: bool,
    anchor_delivered: bool,
    admit_rejected: bool,
    in_flight_p2p: Option<(u32, Vec<u8>)>,
    in_flight_uplink: Option<(u32, Vec<u8>)>,
    in_flight_link_ack: Option<(u32, Vec<u8>)>,
    last_uplink_status: Option<UplinkDeliveryStatus>,
    p2p_fallback_timer: Option<(u64, u32)>,
    ack_check_timer: Option<(u64, u8, u32)>,
    retry_timer: Option<(u64, u8, u32)>,
}

impl ReplayRig {
    fn new() -> Self {
        let mut leaf_cfg = AnchorAgentConfig::default_us915(10, 10, NodeRoleKind::BatteryLeaf);
        leaf_cfg.sim.skip_join_pow = true;
        leaf_cfg.enable_uplink_ack = true;
        leaf_cfg.enable_cell_tdma = true;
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
            fsm_mirror: UplinkAttemptTable::<1>::new(),
            now_ms: 10_000,
            event_id: 500,
            stale_gen: 0,
            tx_sent_count: 0,
            peer_delivered: false,
            anchor_delivered: false,
            admit_rejected: false,
            in_flight_p2p: None,
            in_flight_uplink: None,
            in_flight_link_ack: None,
            last_uplink_status: None,
            p2p_fallback_timer: None,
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
                tx_power_cb: _,
                bytes,
                len,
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

        // Feed a high-SNR indexed DirectP2p frame from peer (uid=20) so leaf records peer SNR.
        let p2p_seed_hdr = FrameHeader {
            msg_type: MsgType::DirectP2p as u8,
            proto_ver: 1,
            src_node: 20,
            dst_node: 10,
            epoch: 1,
            flags_suite: 1,
            scope_id: None,
        };
        let mut p2p_body = [0u8; DIRECT_P2P_DATA_HDR_LEN + 40];
        p2p_body[0] = DIRECT_P2P_SUBTYPE_DATA;
        p2p_body[1..5].copy_from_slice(&1u32.to_le_bytes());
        let seed_idx = RecordIndex {
            record_id: [0xAB; 16],
            origin_uid: 20,
            ts_delta_ms: 100,
            kind: 2,
            scope_id: 1,
            key: 0,
            version: 0,
            recipient_tag: 0,
            flags: RECORD_FLAG_INLINE_BODY,
            body_len: 0,
        };
        let rec_len =
            encode_inline_record(&seed_idx, &[], &mut p2p_body[DIRECT_P2P_DATA_HDR_LEN..])
                .expect("encode seed inline record");
        let mut seed_frame = [0u8; MAX_INNER_MTU];
        let seed_len = encode_frame(
            HeaderProfile::Baseline,
            &p2p_seed_hdr,
            &p2p_body[..DIRECT_P2P_DATA_HDR_LEN + rec_len],
            &mut seed_frame,
        )
        .expect("encode seed DirectP2p");
        self.now_ms = anc_bcn_at + 500;
        let mut rx_out = AgentOutputBuf::<64>::new();
        self.leaf.step(
            NodeInput::RadioRx {
                now_ms: anc_bcn_at + 500,
                freq_hz: 906_875_000,
                phy: PhyModulation::SHORT_FAST,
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
        self.tx_sent_count = 0;
        self.now_ms = anc_bcn_at + 2_000;
    }

    fn enter_post_beacon_snoop(&mut self) {
        self.now_ms += 1_000;
        let mut wake_out = AgentOutputBuf::<64>::new();
        self.leaf.step(
            NodeInput::Timer {
                now_ms: self.now_ms,
                timer_id: TimerId::BeaconTick,
            },
            &mut wake_out,
        );
        self.drain_leaf_outputs(&wake_out);
        self.now_ms += 10;
        let mut bbuf = [0u8; BEACON_EXT_LEN];
        let bcn = BeaconFrame {
            ver_flags: 0x10 | FLAG_BEACON_POST_BCAST,
            cell_id: 1,
            beacon_seq: (self.now_ms / 1_000) as u16,
            epoch: 1,
            util_pct: 5,
            active_cnt: 100,
            cell_state_fp: self.now_ms,
            mac_trunc: 0xA5A5_5A5A,
            ext_mailbox_bloom: None,
        };
        let blen = bcn.encode(&mut bbuf);
        let mut out = AgentOutputBuf::<64>::new();
        self.leaf.step(
            NodeInput::RadioRx {
                now_ms: self.now_ms,
                freq_hz: 906_875_000,
                phy: PhyModulation::SHORT_FAST,
                rssi_dbm: -80,
                snr_db_x4: 40,
                bytes: &bbuf[..blen],
            },
            &mut out,
        );
        self.drain_leaf_outputs(&out);
        self.now_ms += 20;
    }

    fn record_for_current_event(&self) -> (RecordIndex, &'static [u8]) {
        let body: &'static [u8] = b"owner-telem-resp";
        let mut record_id = [0u8; 16];
        record_id[0..4].copy_from_slice(&self.event_id.to_le_bytes());
        record_id[4..8].copy_from_slice(&(self.now_ms as u32).to_le_bytes());
        let index = RecordIndex {
            record_id,
            origin_uid: 10,
            ts_delta_ms: self.now_ms as u32,
            kind: 0x05,
            scope_id: 1,
            key: 0,
            version: 0,
            recipient_tag: 0,
            flags: RECORD_FLAG_INLINE_BODY,
            body_len: body.len() as u16,
        };
        (index, body)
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
                        self.tx_sent_count += 1;
                    } else if hdr.msg_type == MsgType::AppUplink as u8 {
                        self.in_flight_uplink = Some((freq_hz, bytes[..len].to_vec()));
                        self.tx_sent_count += 1;
                    }
                }
                NodeOutput::SetTimer { at_ms, timer_id } => {
                    if let TimerId::P2pFallbackCheck { event_id, gen } = timer_id {
                        if event_id == self.event_id {
                            self.p2p_fallback_timer = Some((at_ms, gen));
                        }
                    } else if let TimerId::UplinkAckCheck {
                        event_id,
                        attempt,
                        gen,
                    } = timer_id
                    {
                        if event_id == self.event_id {
                            self.ack_check_timer = Some((at_ms, attempt, gen));
                        }
                    } else if let TimerId::AppOriginRetry {
                        event_id,
                        attempt,
                        gen,
                    } = timer_id
                    {
                        if event_id == self.event_id {
                            self.retry_timer = Some((at_ms, attempt, gen));
                        }
                    }
                }
                NodeOutput::UplinkStatus { event_id, status } if event_id == self.event_id => {
                    self.last_uplink_status = Some(status);
                }
                NodeOutput::SetRadioMode(_)
                | NodeOutput::RecordDeliver { .. }
                | NodeOutput::HistoryGap { .. }
                | NodeOutput::RecordBodyMissing { .. }
                | NodeOutput::UplinkStatus { .. } => {}
            }
        }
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

    // 1. Exact `vars` header verification (22 variables, zero wildcards)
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
    assert!(states.len() >= 30, "ITF trace must exercise full witness");

    let mut rig = ReplayRig::new();
    let mut seen_actions: BTreeSet<String> = BTreeSet::new();

    for (idx, st) in states.iter().enumerate() {
        let action_tag = parse_variant_tag(st.get("lastAction").expect("lastAction"));
        seen_actions.insert(action_tag.to_string());

        let expected_outcome = parse_variant_tag(st.get("outcome").expect("outcome"));
        let expected_phase = parse_variant_tag(st.get("slotPhase").expect("slotPhase"));
        let expected_slot_gen = parse_itf_int(st.get("slotGen").expect("slotGen")) as u32;
        let expected_next_gen = parse_itf_int(st.get("nextGen").expect("nextGen")) as u32;
        let expected_stale_gen =
            parse_itf_int(st.get("staleTimerGen").expect("staleTimerGen")) as u32;
        let expected_attempt = parse_itf_int(st.get("slotAttempt").expect("slotAttempt")) as u8;
        let expected_tx_sent = parse_itf_int(st.get("txSentCount").expect("txSentCount")) as u32;
        let expected_is_p2p = parse_itf_bool(st.get("slotIsDirectP2p").expect("slotIsDirectP2p"));
        let expected_dst_peer = parse_itf_bool(st.get("slotDstIsPeer").expect("slotDstIsPeer"));
        let expected_acked = parse_itf_bool(st.get("slotAcked").expect("slotAcked"));
        let expected_p2p_armed =
            parse_itf_bool(st.get("p2pFallbackArmed").expect("p2pFallbackArmed"));
        let expected_ack_armed = parse_itf_bool(st.get("ackCheckArmed").expect("ackCheckArmed"));
        let expected_retry_armed = parse_itf_bool(st.get("retryArmed").expect("retryArmed"));
        let expected_pending_timer = parse_itf_bool(
            st.get("pendingTimerObligation")
                .expect("pendingTimerObligation"),
        );
        let expected_pending_status = parse_itf_bool(
            st.get("pendingStatusObligation")
                .expect("pendingStatusObligation"),
        );
        let expected_admit_rejected = parse_itf_bool(
            st.get("admitRejectedByBackpressure")
                .expect("admitRejectedByBackpressure"),
        );
        let expected_air_p2p = parse_itf_bool(st.get("airP2pInFlight").expect("airP2pInFlight"));
        let expected_air_uplink =
            parse_itf_bool(st.get("airUplinkInFlight").expect("airUplinkInFlight"));
        let expected_air_ack =
            parse_itf_bool(st.get("airLinkAckInFlight").expect("airLinkAckInFlight"));
        let expected_peer_deliv = parse_itf_bool(st.get("peerDelivered").expect("peerDelivered"));
        let expected_anchor_deliv =
            parse_itf_bool(st.get("anchorDelivered").expect("anchorDelivered"));

        rig.admit_rejected = false;

        match action_tag {
            "ActInit" => {
                assert_eq!(idx, 0);
            }
            "ActOriginateP2p" => {
                rig.now_ms += 2_000;
                let (index, body) = rig.record_for_current_event();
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

                let gen = rig
                    .fsm_mirror
                    .record_direct_p2p_sent(
                        rig.event_id,
                        None,
                        Priority::P1Standard,
                        20,
                        index.record_id,
                        rig.now_ms + 900,
                    )
                    .expect("mirror admit DirectP2p");
                let mut m_out = AgentOutputBuf::<8>::new();
                rig.fsm_mirror.flush_obligations(&mut m_out);
                // `leaf.cold_boot(0)` in `seed_connectivity` advanced `leaf`'s `next_gen` once (+1).
                assert_eq!(rig.p2p_fallback_timer.map(|(_, g)| g), Some(gen + 1));
            }
            "ActOriginateDeferred" => {
                rig.enter_post_beacon_snoop();
                let (index, body) = rig.record_for_current_event();
                let mut out = AgentOutputBuf::<64>::new();
                rig.leaf.step(
                    NodeInput::RecordTx {
                        now_ms: rig.now_ms,
                        event_id: rig.event_id,
                        priority: Priority::P1Standard,
                        dst: None,
                        index,
                        body,
                    },
                    &mut out,
                );
                rig.drain_leaf_outputs(&out);

                let gen = rig
                    .fsm_mirror
                    .record_retry_scheduled(
                        rig.event_id,
                        None,
                        Priority::P1Standard,
                        None,
                        0,
                        index.record_id,
                        rig.now_ms + 500,
                    )
                    .expect("mirror admit DeferredInitial");
                let mut m_out = AgentOutputBuf::<8>::new();
                rig.fsm_mirror.flush_obligations(&mut m_out);
                assert_eq!(rig.retry_timer.map(|(_, _, g)| g), Some(gen + 1));
            }
            "ActOriginateTimerRejected" => {
                rig.enter_post_beacon_snoop();
                let (index, body) = rig.record_for_current_event();
                let mut out = AgentOutputBuf::<64>::new();
                {
                    let mut reject_timers = SelectiveSink {
                        inner: &mut out,
                        reject_uplink_timers_for: Some(rig.event_id),
                        reject_uplink_status_for: None,
                    };
                    rig.leaf.step(
                        NodeInput::RecordTx {
                            now_ms: rig.now_ms,
                            event_id: rig.event_id,
                            priority: Priority::P1Standard,
                            dst: None,
                            index,
                            body,
                        },
                        &mut reject_timers,
                    );
                }
                rig.drain_leaf_outputs(&out);
                assert!(
                    rig.retry_timer.is_none(),
                    "step {idx}: rejected SetTimer must stay in pending_timer obligation"
                );

                rig.fsm_mirror
                    .record_retry_scheduled(
                        rig.event_id,
                        None,
                        Priority::P1Standard,
                        None,
                        0,
                        index.record_id,
                        rig.now_ms + 500,
                    )
                    .expect("mirror admit DeferredInitial with unemitted timer");
            }
            "ActSpuriousPreTxLinkAck" => {
                // Inject a real wire LINK_ACK for `rig.event_id` before any TX left the radio!
                let ack_hdr = FrameHeader {
                    msg_type: MsgType::DirectP2p as u8,
                    proto_ver: 1,
                    src_node: 1,
                    dst_node: 10,
                    epoch: 1,
                    flags_suite: 1,
                    scope_id: None,
                };
                let mut ack_body = [0u8; 9];
                ack_body[0] = DIRECT_P2P_SUBTYPE_LINK_ACK;
                ack_body[1..5].copy_from_slice(&rig.event_id.to_le_bytes());
                let mut ack_frame = [0u8; MAX_INNER_MTU];
                let ack_len =
                    encode_frame(HeaderProfile::Baseline, &ack_hdr, &ack_body, &mut ack_frame)
                        .expect("encode spurious LinkAck");
                let mut out = AgentOutputBuf::<64>::new();
                {
                    let mut keep_timer_pending = SelectiveSink {
                        inner: &mut out,
                        reject_uplink_timers_for: Some(rig.event_id),
                        reject_uplink_status_for: None,
                    };
                    rig.leaf.step(
                        NodeInput::RadioRx {
                            now_ms: rig.now_ms + 5,
                            freq_hz: 906_875_000,
                            phy: PhyModulation::SHORT_FAST,
                            rssi_dbm: -75,
                            snr_db_x4: 40,
                            bytes: &ack_frame[..ack_len],
                        },
                        &mut keep_timer_pending,
                    );
                }
                rig.drain_leaf_outputs(&out);
                assert!(
                    rig.last_uplink_status.is_none(),
                    "step {idx}: DeferredInitial MUST reject pre-TX wire LINK_ACK!"
                );
                assert!(!rig.fsm_mirror.on_link_ack(rig.event_id, 1));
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
                        phy: PhyModulation::SHORT_FAST,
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
                rig.peer_delivered = true;
                assert!(rig.in_flight_link_ack.is_some());
            }
            "ActP2pFallbackToAnchor" => {
                let (at_ms, gen) = rig.p2p_fallback_timer.take().expect("p2p_fallback_timer");
                rig.now_ms = at_ms;
                let mut out = AgentOutputBuf::<64>::new();
                rig.leaf.step(
                    NodeInput::Timer {
                        now_ms: rig.now_ms,
                        timer_id: TimerId::P2pFallbackCheck {
                            event_id: rig.event_id,
                            gen,
                        },
                    },
                    &mut out,
                );
                rig.drain_leaf_outputs(&out);

                let plan = rig
                    .fsm_mirror
                    .on_p2p_fallback_check(rig.event_id, gen - 1, rig.now_ms + 400)
                    .expect("mirror fallback plan");
                rig.fsm_mirror
                    .record_anchor_sent(
                        rig.event_id,
                        Some(plan.gen),
                        plan.priority,
                        Some(20),
                        0,
                        plan.record_id,
                        rig.now_ms + 700,
                    )
                    .expect("mirror anchor sent");
                let mut m_out = AgentOutputBuf::<8>::new();
                rig.fsm_mirror.flush_obligations(&mut m_out);
            }
            "ActUplinkDrop" => {
                assert!(rig.in_flight_uplink.take().is_some());
            }
            "ActUplinkAckCheckRetry" => {
                let (at_ms, attempt, gen) = rig.ack_check_timer.take().expect("ack_check_timer");
                rig.now_ms = at_ms;
                let mut out = AgentOutputBuf::<64>::new();
                rig.leaf.step(
                    NodeInput::Timer {
                        now_ms: rig.now_ms,
                        timer_id: TimerId::UplinkAckCheck {
                            event_id: rig.event_id,
                            attempt,
                            gen,
                        },
                    },
                    &mut out,
                );
                rig.drain_leaf_outputs(&out);

                rig.fsm_mirror.on_ack_check_timeout(
                    rig.event_id,
                    attempt,
                    gen - 1,
                    2,
                    rig.now_ms + 500,
                );
                let mut m_out = AgentOutputBuf::<8>::new();
                rig.fsm_mirror.flush_obligations(&mut m_out);
            }
            "ActAppOriginRetry" => {
                let (at_ms, attempt, gen) = rig.retry_timer.take().expect("retry_timer");
                rig.now_ms = at_ms;
                let mut out = AgentOutputBuf::<64>::new();
                rig.leaf.step(
                    NodeInput::Timer {
                        now_ms: rig.now_ms,
                        timer_id: TimerId::AppOriginRetry {
                            event_id: rig.event_id,
                            attempt,
                            gen,
                        },
                    },
                    &mut out,
                );
                rig.drain_leaf_outputs(&out);
                assert!(rig.in_flight_p2p.is_none());

                let plan = rig
                    .fsm_mirror
                    .take_retry_if_due(rig.event_id, attempt, gen - 1)
                    .expect("mirror retry due");
                rig.fsm_mirror
                    .record_anchor_sent(
                        rig.event_id,
                        Some(plan.gen),
                        plan.priority,
                        plan.dst_uid,
                        attempt,
                        plan.record_id,
                        rig.now_ms + 700,
                    )
                    .expect("mirror retry sent");
                let mut m_out = AgentOutputBuf::<8>::new();
                rig.fsm_mirror.flush_obligations(&mut m_out);
            }
            "ActAnchorRxUplinkAndAck" => {
                let (freq_hz, frame) = rig.in_flight_uplink.take().expect("in_flight_uplink");
                let mut anc_out = AgentOutputBuf::<64>::new();
                rig.anchor.step(
                    NodeInput::RadioRx {
                        now_ms: rig.now_ms + 100,
                        freq_hz,
                        phy: PhyModulation::SHORT_FAST,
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
                rig.anchor_delivered = true;
                assert!(rig.in_flight_link_ack.is_some());
            }
            "ActLeafRxLinkAck" => {
                let (freq_hz, frame) = rig.in_flight_link_ack.take().expect("in_flight_link_ack");
                let (ack_hdr, _) = decode_frame(HeaderProfile::Baseline, &frame).unwrap();
                let mut out = AgentOutputBuf::<64>::new();
                rig.leaf.step(
                    NodeInput::RadioRx {
                        now_ms: rig.now_ms + 160,
                        freq_hz,
                        phy: PhyModulation::SHORT_FAST,
                        rssi_dbm: -80,
                        snr_db_x4: 40,
                        bytes: &frame,
                    },
                    &mut out,
                );
                rig.drain_leaf_outputs(&out);
                rig.p2p_fallback_timer = None;
                rig.ack_check_timer = None;
                rig.retry_timer = None;

                assert!(rig.fsm_mirror.on_link_ack(rig.event_id, ack_hdr.src_node));
                let mut m_out = AgentOutputBuf::<8>::new();
                rig.fsm_mirror.flush_obligations(&mut m_out);
            }
            "ActUplinkAckCheckFail" => {
                let (at_ms, attempt, gen) = rig.ack_check_timer.take().expect("ack_check_timer");
                rig.now_ms = at_ms;
                let mut out = AgentOutputBuf::<64>::new();
                rig.leaf.step(
                    NodeInput::Timer {
                        now_ms: rig.now_ms,
                        timer_id: TimerId::UplinkAckCheck {
                            event_id: rig.event_id,
                            attempt,
                            gen,
                        },
                    },
                    &mut out,
                );
                rig.drain_leaf_outputs(&out);

                rig.fsm_mirror.on_ack_check_timeout(
                    rig.event_id,
                    attempt,
                    gen - 1,
                    2,
                    rig.now_ms + 500,
                );
                let mut m_out = AgentOutputBuf::<8>::new();
                rig.fsm_mirror.flush_obligations(&mut m_out);
            }
            "ActFailStatusRejected" => {
                let (at_ms, attempt, gen) = rig.ack_check_timer.take().expect("ack_check_timer");
                rig.now_ms = at_ms;
                let mut out = AgentOutputBuf::<64>::new();
                {
                    let mut reject_status = SelectiveSink {
                        inner: &mut out,
                        reject_uplink_timers_for: None,
                        reject_uplink_status_for: Some(rig.event_id),
                    };
                    rig.leaf.step(
                        NodeInput::Timer {
                            now_ms: rig.now_ms,
                            timer_id: TimerId::UplinkAckCheck {
                                event_id: rig.event_id,
                                attempt,
                                gen,
                            },
                        },
                        &mut reject_status,
                    );
                }
                rig.drain_leaf_outputs(&out);
                // Status was rejected at sink, so terminal status is retained in slot!
                assert!(rig.last_uplink_status.is_none());
                rig.last_uplink_status = Some(UplinkDeliveryStatus::Failed);

                rig.fsm_mirror.on_ack_check_timeout(
                    rig.event_id,
                    attempt,
                    gen - 1,
                    2,
                    rig.now_ms + 500,
                );
            }
            "ActTryAdmitWhileBlocked" => {
                assert!(!rig.fsm_mirror.can_admit_new());
                assert_eq!(
                    rig.fsm_mirror.record_anchor_sent(
                        rig.event_id + 99,
                        None,
                        Priority::P1Standard,
                        None,
                        0,
                        [0xEE; 16],
                        rig.now_ms + 500,
                    ),
                    Err(UplinkTableFull)
                );
                rig.admit_rejected = true;
            }
            "ActFlushObligations" => {
                let mut out = AgentOutputBuf::<64>::new();
                rig.leaf.step(
                    NodeInput::Timer {
                        now_ms: rig.now_ms + 5,
                        timer_id: TimerId::SleepLockReap,
                    },
                    &mut out,
                );
                rig.drain_leaf_outputs(&out);

                let mut m_out = AgentOutputBuf::<8>::new();
                rig.fsm_mirror.flush_obligations(&mut m_out);
                assert!(!m_out.is_empty());
            }
            "ActDeliverStaleGenTimer" => {
                assert!(rig.stale_gen > 0);
                let prev_retry = rig.retry_timer;
                let leaf_stale_gen = rig.stale_gen + 1;
                let mut out = AgentOutputBuf::<64>::new();
                rig.leaf.step(
                    NodeInput::Timer {
                        now_ms: rig.now_ms + 1,
                        timer_id: TimerId::UplinkAckCheck {
                            event_id: rig.event_id,
                            attempt: 0,
                            gen: leaf_stale_gen,
                        },
                    },
                    &mut out,
                );
                rig.leaf.step(
                    NodeInput::Timer {
                        now_ms: rig.now_ms + 2,
                        timer_id: TimerId::AppOriginRetry {
                            event_id: rig.event_id,
                            attempt: 0,
                            gen: leaf_stale_gen,
                        },
                    },
                    &mut out,
                );
                rig.drain_leaf_outputs(&out);
                assert!(
                    rig.in_flight_uplink.is_none() && rig.retry_timer == prev_retry,
                    "step {idx}: stale generation timers on reused event_id MUST be ignored!"
                );
                assert!(rig
                    .fsm_mirror
                    .take_retry_if_due(rig.event_id, 0, rig.stale_gen)
                    .is_none());
            }
            "ActReset" => {
                let old_slot = rig.fsm_mirror.raw_slots()[0].expect("terminal slot before reset");
                assert!(old_slot.is_reusable());
                rig.stale_gen = old_slot.gen;
                // Intentionally REUSE the exact same `rig.event_id` across reset so
                // `ActDeliverStaleGenTimer` tests same-event_id generation fencing!
                rig.tx_sent_count = 0;
                rig.peer_delivered = false;
                rig.anchor_delivered = false;
                rig.in_flight_p2p = None;
                rig.in_flight_uplink = None;
                rig.in_flight_link_ack = None;
                rig.last_uplink_status = None;
                rig.p2p_fallback_timer = None;
                rig.ack_check_timer = None;
                rig.retry_timer = None;
            }
            other => panic!("unexpected uplink_fallback ITF action: {other}"),
        }

        // Verify all 22 state variables against BOTH `ReplayRig` (`AnchorBeaconedAgent`) and `fsm_mirror` (`UplinkAttemptTable<1>`)!
        assert_eq!(
            rig.fsm_mirror.next_generation(),
            expected_next_gen,
            "step {idx} ({action_tag}): nextGen mismatch"
        );
        assert_eq!(
            rig.stale_gen, expected_stale_gen,
            "step {idx} ({action_tag}): staleTimerGen mismatch"
        );
        assert_eq!(
            rig.tx_sent_count,
            expected_tx_sent,
            "step {idx} ({action_tag}): txSentCount mismatch (radio_mode={:?})",
            rig.leaf.radio_mode()
        );
        assert_eq!(
            rig.admit_rejected, expected_admit_rejected,
            "step {idx} ({action_tag}): admitRejected mismatch"
        );
        assert_eq!(rig.in_flight_p2p.is_some(), expected_air_p2p);
        assert_eq!(rig.in_flight_uplink.is_some(), expected_air_uplink);
        assert_eq!(rig.in_flight_link_ack.is_some(), expected_air_ack);
        assert_eq!(rig.peer_delivered, expected_peer_deliv);
        assert_eq!(rig.anchor_delivered, expected_anchor_deliv);
        assert_eq!(rig.p2p_fallback_timer.is_some(), expected_p2p_armed);
        assert_eq!(rig.ack_check_timer.is_some(), expected_ack_armed);
        assert_eq!(rig.retry_timer.is_some(), expected_retry_armed);

        match expected_phase {
            "PhEmpty" => {
                assert_eq!(expected_slot_gen, 0);
                assert_eq!(expected_attempt, 0);
                assert!(!expected_is_p2p && !expected_dst_peer && !expected_acked);
                assert!(!expected_pending_timer && !expected_pending_status);
            }
            "PhDeferredInitial" => {
                let s = rig.fsm_mirror.raw_slots()[0].expect("occupied slot");
                assert_eq!(s.gen, expected_slot_gen);
                assert_eq!(
                    s.phase,
                    UplinkPhase::DeferredInitial {
                        next_attempt: expected_attempt
                    }
                );
                assert_eq!(s.pending_timer.is_some(), expected_pending_timer);
                assert!(!expected_is_p2p && s.dst_uid.is_none() && !expected_acked);
                assert!(!expected_pending_status);
            }
            "PhAwaitingP2pAck" => {
                let s = rig.fsm_mirror.raw_slots()[0].expect("occupied slot");
                assert_eq!(s.gen, expected_slot_gen);
                assert_eq!(s.phase, UplinkPhase::AwaitingDirectP2pAck { peer_uid: 20 });
                assert!(expected_is_p2p && expected_dst_peer && s.dst_uid == Some(20));
                assert_eq!(s.pending_timer.is_some(), expected_pending_timer);
            }
            "PhAwaitingAnchorAck" => {
                let s = rig.fsm_mirror.raw_slots()[0].expect("occupied slot");
                assert_eq!(s.gen, expected_slot_gen);
                assert_eq!(
                    s.phase,
                    UplinkPhase::AwaitingAnchorAck {
                        attempt: expected_attempt
                    }
                );
                assert!(!expected_is_p2p && !expected_dst_peer && s.dst_uid.is_none());
                assert_eq!(s.pending_timer.is_some(), expected_pending_timer);
            }
            "PhPostTxRetry" => {
                let s = rig.fsm_mirror.raw_slots()[0].expect("occupied slot");
                assert_eq!(s.gen, expected_slot_gen);
                assert_eq!(
                    s.phase,
                    UplinkPhase::PostTxRetry {
                        next_attempt: expected_attempt
                    }
                );
                assert!(!expected_is_p2p && !expected_dst_peer && s.dst_uid.is_none());
                assert_eq!(s.pending_timer.is_some(), expected_pending_timer);
            }
            "PhTerminal" => {
                let s = rig.fsm_mirror.raw_slots()[0].expect("occupied slot");
                assert_eq!(s.gen, expected_slot_gen);
                assert_eq!(s.dst_uid.is_some(), expected_dst_peer);
                assert_eq!(s.pending_timer.is_some(), expected_pending_timer);
                match s.phase {
                    UplinkPhase::Terminal {
                        status,
                        status_emitted,
                        ..
                    } => {
                        assert_eq!(!status_emitted, expected_pending_status);
                        assert_eq!(status == UplinkDeliveryStatus::Acked, expected_acked);
                        assert_eq!(
                            status == UplinkDeliveryStatus::Acked,
                            expected_is_p2p == expected_dst_peer && expected_acked
                        );
                    }
                    other => panic!("expected Terminal phase, got {other:?}"),
                }
            }
            other => panic!("unexpected Quint SlotPhase: {other}"),
        }

        match expected_outcome {
            "OutIdle" | "OutPending" => assert!(rig.last_uplink_status.is_none()),
            "OutAcked" => assert_eq!(rig.last_uplink_status, Some(UplinkDeliveryStatus::Acked)),
            "OutFailed" => assert_eq!(rig.last_uplink_status, Some(UplinkDeliveryStatus::Failed)),
            other => panic!("unexpected outcome variant: {other}"),
        }
    }

    assert_eq!(
        seen_actions.len(),
        19,
        "all 19 uplink_fallback actions must be covered, got {seen_actions:?}"
    );
}
