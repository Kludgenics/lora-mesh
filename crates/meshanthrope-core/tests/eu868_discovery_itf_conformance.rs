//! Strict Zero-Wildcard Multi-Actor EU868 Discovery ITF Conformance Test.
//!
//! Replays `formal/quint/traces/eu868_discovery.itf.json` step-by-step directly through
//! FOUR real `meshanthrope_core::agent::AnchorBeaconedAgent` instances (`hilltop0`, `hilltop1`,
//! `micro`, `leaf`), asserting:
//! - exact 17-variable `vars` header parity,
//! - zero-wildcard `DiscoveryAction` decoding,
//! - exact `JoinReq` -> `JoinAck` frequency symmetry (`868.1 MHz` vs `869.525 MHz`),
//! - exact SNR/role staggered `JoinAck` timer delays (`20 ms` / `140 ms` / `580 ms`),
//! - overhearing suppression of redundant `HilltopAnchor` and `MicroAnchor` `JoinAck`s,
//! - hilltop priority for LoS leaves AND non-stranding `MicroAnchor` fallback for shadowed leaves.
//!
//! Formal: `formal/quint/eu868_discovery.qnt` (`inv_all`, `witness_eu868_discovery_handoff`)

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use meshanthrope_core::agent::{
    AgentOutputBuf, AnchorAgentConfig, AnchorBeaconedAgent, DiscoveryJoinFsm, JoinAckChannel,
    JoinAckScheduleDecision, JoinAckScheduleRequest, JoinAckTimerToken, NodeAgent, NodeInput,
    NodeOutput, RadioMode, TimerId, TxId, JOIN_ACK_TIMER_TAG,
};
use meshanthrope_core::codec::{decode_frame, HeaderProfile, MAX_INNER_MTU};
use meshanthrope_core::discovery::{
    required_pow_bits, verify_join_pow, JoinReq, RendezvousPhase, EU868_MIN_DISC_DWELL_MS,
};
use meshanthrope_core::mailbox::RepTier;
use meshanthrope_core::reconcile::NodeRoleKind;
use meshanthrope_core::regulatory::{
    check_tx_legal, default_eu868_buckets, subband_or_ch_for_freq, SimRegime,
};
use meshanthrope_core::toa::{phy_toa_us, PhyModulation};
use meshanthrope_crypto::RustCryptoProvider;
use serde_json::Value;

const EU868_WORKING_FREQ_HZ: u32 = 869_525_000;
const EU868_DISCOVERY_FREQ_HZ: u32 = 868_100_000;
const LEAF_DISC_DWELL_MS: u32 = 1_100;

const EXPECTED_EU868_DISC_VARS: [&str; 18] = [
    "airAckFreq",
    "airAckHilltopIdx",
    "airAckRole",
    "hilltop0DelayMs",
    "hilltop0PendingAckFreq",
    "hilltop1DelayMs",
    "hilltop1PendingAckFreq",
    "lastAction",
    "leafHilltopVisible",
    "leafJoinReqFreq",
    "leafListenFreq",
    "leafMicroVisible",
    "leafScanAttempts",
    "leafSentJoinReq",
    "leafSolicitsMicro",
    "leafState",
    "microDelayMs",
    "microPendingAckFreq",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QuintDiscoveryAction {
    Init,
    LeafScanDisc,
    LeafScanWork,
    HilltopRxJoinReq { hilltop_idx: usize, freq: u32 },
    MicroRxJoinReq { freq: u32 },
    HilltopEmitJoinAck { hilltop_idx: usize },
    MicroSuppressJoinAck,
    MicroEmitJoinAck,
    LeafRxHilltopJoinAck { hilltop_idx: usize },
    LeafRxMicroJoinAck,
    ResetLeaf { hilltop_visible: bool },
}

fn itf_int(v: &Value) -> i64 {
    if let Some(n) = v.as_i64() {
        return n;
    }
    if let Some(s) = v.get("#bigint").and_then(Value::as_str) {
        return s.parse::<i64>().expect("valid ITF #bigint");
    }
    panic!("unexpected ITF int encoding: {v}");
}

fn decode_discovery_action(v: &Value) -> QuintDiscoveryAction {
    let tag = v
        .get("tag")
        .and_then(Value::as_str)
        .expect("lastAction tag string");
    let val = v.get("value").expect("lastAction value");
    match tag {
        "ActInit" => QuintDiscoveryAction::Init,
        "ActLeafScanDisc" => QuintDiscoveryAction::LeafScanDisc,
        "ActLeafScanWork" => QuintDiscoveryAction::LeafScanWork,
        "ActHilltopRxJoinReq" => QuintDiscoveryAction::HilltopRxJoinReq {
            hilltop_idx: itf_int(&val["hilltopIdx"]) as usize,
            freq: itf_int(&val["freq"]) as u32,
        },
        "ActMicroRxJoinReq" => QuintDiscoveryAction::MicroRxJoinReq {
            freq: itf_int(&val["freq"]) as u32,
        },
        "ActHilltopEmitJoinAck" => QuintDiscoveryAction::HilltopEmitJoinAck {
            hilltop_idx: itf_int(&val["hilltopIdx"]) as usize,
        },
        "ActMicroSuppressJoinAck" => QuintDiscoveryAction::MicroSuppressJoinAck,
        "ActMicroEmitJoinAck" => QuintDiscoveryAction::MicroEmitJoinAck,
        "ActLeafRxHilltopJoinAck" => QuintDiscoveryAction::LeafRxHilltopJoinAck {
            hilltop_idx: itf_int(&val["hilltopIdx"]) as usize,
        },
        "ActLeafRxMicroJoinAck" => QuintDiscoveryAction::LeafRxMicroJoinAck,
        "ActResetLeaf" => QuintDiscoveryAction::ResetLeaf {
            hilltop_visible: val["hilltopVisible"]
                .as_bool()
                .expect("hilltopVisible bool"),
        },
        other => panic!("unhandled Quint DiscoveryAction tag: {other}"),
    }
}

fn make_eu868_agent(
    uid: u32,
    node_idx: u16,
    role: NodeRoleKind,
) -> Box<AnchorBeaconedAgent<64, RustCryptoProvider, 4096>> {
    let mut cfg = AnchorAgentConfig::default_eu868(uid, node_idx, role);
    cfg.sim.skip_join_pow = true;
    cfg.disc_dwell_ms = LEAF_DISC_DWELL_MS;
    cfg.sim.sim_duration_ms = 3_600_000;
    let mut agent = Box::new(AnchorBeaconedAgent::new(
        cfg.into_validated().unwrap(),
        RustCryptoProvider,
    ));
    let mut out = AgentOutputBuf::<16>::new();
    agent.bootstrap(0, &mut out);
    agent
}

fn join_req_ack_tier(req_bytes: &[u8]) -> RepTier {
    let (_, body) =
        decode_frame(HeaderProfile::Baseline, req_bytes).expect("valid baseline JoinReq frame");
    let (req, _) = JoinReq::decode_with_role(body).expect("valid JoinReq payload");
    if verify_join_pow(&req, required_pow_bits(0), &RustCryptoProvider) {
        RepTier::PowBacked
    } else {
        RepTier::Unverified
    }
}

fn assert_eu868_tx_legal(
    buckets: &mut [meshanthrope_core::regulatory::AirtimeTokenBucket; 8],
    freq_hz: u32,
    phy: meshanthrope_core::toa::PhyModulation,
    len: usize,
) {
    assert!(len > 0 && len <= MAX_INNER_MTU);
    let sb = subband_or_ch_for_freq(SimRegime::Eu868, u32::from(phy.bw_khz()), 1, freq_hz)
        .expect("legal EU868 subband");
    let erp_cb = if sb == 7 { 2_700 } else { 1_400 };
    check_tx_legal(
        SimRegime::Eu868,
        freq_hz,
        sb,
        1,
        phy.bw_khz(),
        phy_toa_us(phy, len),
        erp_cb,
        215,
        10,
        false,
        buckets,
        &mut [],
    )
    .expect("EU868 TX must be legal");
}

#[test]
fn eu868_discovery_itf_trace_conforms_to_real_anchor_agents() {
    let trace_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../formal/quint/traces/eu868_discovery.itf.json");
    let raw = fs::read_to_string(&trace_path).expect("read eu868_discovery.itf.json");
    let doc: Value = serde_json::from_str(&raw).expect("parse ITF JSON");

    // 1. Strict `vars` header verification (zero drift allowed).
    let vars_actual: BTreeSet<&str> = doc["vars"]
        .as_array()
        .expect("ITF vars array")
        .iter()
        .map(|v| v.as_str().expect("var name"))
        .collect();
    let vars_expected: BTreeSet<&str> = EXPECTED_EU868_DISC_VARS.into_iter().collect();
    assert_eq!(vars_actual, vars_expected, "ITF vars header mismatch");

    let states = doc["states"].as_array().expect("ITF states array");
    assert!(
        states.len() >= 10,
        "expected full multi-actor witness trace"
    );

    let mut leaf_uid: u32 = 0x1001;
    let mut leaf_node_idx: u16 = 10;
    let mut hilltops = [
        make_eu868_agent(0xA001, 0, NodeRoleKind::HilltopAnchor),
        make_eu868_agent(0xA002, 1, NodeRoleKind::HilltopAnchor),
    ];
    let mut micro = make_eu868_agent(0xB001, 0, NodeRoleKind::MicroAnchor);
    let mut leaf = make_eu868_agent(leaf_uid, leaf_node_idx, NodeRoleKind::BatteryLeaf);

    // Direct `DiscoveryJoinFsm` instances verified in lockstep against each agent's
    // `discovery_join()` state across every trace step.
    let mut ht_disc = [DiscoveryJoinFsm::new(); 2];
    assert!(ht_disc[0].arm_discovery_beacon_timer(2_000));
    assert!(ht_disc[1].arm_discovery_beacon_timer(2_000));
    let mut ma_disc = DiscoveryJoinFsm::new();
    assert!(ma_disc.arm_discovery_beacon_timer(1_500));
    let mut leaf_disc = DiscoveryJoinFsm::new();
    assert_eq!(hilltops[0].discovery_join(), &ht_disc[0]);
    assert_eq!(hilltops[1].discovery_join(), &ht_disc[1]);
    assert_eq!(micro.discovery_join(), &ma_disc);
    assert_eq!(leaf.discovery_join(), &leaf_disc);

    let mut leaf_buckets = default_eu868_buckets();
    let mut ht_buckets = [default_eu868_buckets(), default_eu868_buckets()];
    let mut micro_buckets = default_eu868_buckets();

    let mut now_ms: u64 = 10_000;
    let mut last_join_req: Option<(u32, meshanthrope_core::toa::PhyModulation, Vec<u8>)> = None;
    let mut last_join_ack: Option<(u32, meshanthrope_core::toa::PhyModulation, Vec<u8>)> = None;
    let mut ht_ack_timer: [Option<(u64, TimerId)>; 2] = [None, None];
    let mut micro_ack_timer: Option<(u64, TimerId)> = None;
    let mut leaf_pending_tx: Option<TxId> = None;
    let mut crossed_capped_backoff = false;
    let mut next_disc_scan_ms: u64 = 10_000;

    for (idx, st) in states.iter().enumerate() {
        let act = decode_discovery_action(&st["lastAction"]);
        let exp_leaf_state = st["leafState"]["tag"].as_str().expect("leafState tag");
        let exp_listen_freq = itf_int(&st["leafListenFreq"]) as u32;
        let exp_req_freq = itf_int(&st["leafJoinReqFreq"]) as u32;
        let exp_scan_attempts = itf_int(&st["leafScanAttempts"]) as u8;
        let exp_solicits_micro = st["leafSolicitsMicro"]
            .as_bool()
            .expect("leafSolicitsMicro bool");
        let exp_air_freq = itf_int(&st["airAckFreq"]) as u32;

        match act {
            QuintDiscoveryAction::Init => {
                assert_eq!(leaf.phase(), RendezvousPhase::UnkeyedDiscovery);
                assert_eq!(leaf.discovery_join(), &leaf_disc);
            }
            QuintDiscoveryAction::LeafScanDisc | QuintDiscoveryAction::LeafScanWork => {
                if let Some(tx_id) = leaf_pending_tx.take() {
                    let mut out = AgentOutputBuf::<16>::new();
                    leaf.step(
                        NodeInput::TxDone {
                            now_ms: now_ms.saturating_add(100),
                            tx_id,
                        },
                        &mut out,
                    );
                }
                now_ms = (now_ms + 2_000).max(next_disc_scan_ms);
                let is_odd_attempt = match act {
                    QuintDiscoveryAction::LeafScanDisc => false,
                    QuintDiscoveryAction::LeafScanWork => true,
                    QuintDiscoveryAction::Init
                    | QuintDiscoveryAction::HilltopRxJoinReq { .. }
                    | QuintDiscoveryAction::MicroRxJoinReq { .. }
                    | QuintDiscoveryAction::HilltopEmitJoinAck { .. }
                    | QuintDiscoveryAction::MicroSuppressJoinAck
                    | QuintDiscoveryAction::MicroEmitJoinAck
                    | QuintDiscoveryAction::LeafRxHilltopJoinAck { .. }
                    | QuintDiscoveryAction::LeafRxMicroJoinAck
                    | QuintDiscoveryAction::ResetLeaf { .. } => unreachable!(),
                };
                let seed_salt = (leaf_node_idx as u64).wrapping_mul(317) ^ now_ms.wrapping_mul(31);
                let plan = DiscoveryJoinFsm::plan_leaf_scan(
                    SimRegime::Eu868,
                    EU868_WORKING_FREQ_HZ,
                    EU868_DISCOVERY_FREQ_HZ,
                    PhyModulation::SHORT_FAST,
                    PhyModulation::EU_DEF_FAST,
                    LEAF_DISC_DWELL_MS,
                    exp_scan_attempts,
                    is_odd_attempt,
                    seed_salt,
                );
                assert_eq!(
                    plan.scan_freq_hz, exp_listen_freq,
                    "step {idx}: plan_leaf_scan listen freq mismatch"
                );
                assert_eq!(
                    plan.scan_freq_hz, exp_req_freq,
                    "step {idx}: plan_leaf_scan JoinReq freq mismatch"
                );
                assert_eq!(
                    plan.is_discovery_ch,
                    exp_req_freq == EU868_DISCOVERY_FREQ_HZ,
                    "step {idx}: plan_leaf_scan is_discovery_ch mismatch"
                );
                assert_eq!(
                    plan.solicit_micro, exp_solicits_micro,
                    "step {idx}: plan_leaf_scan solicit_micro mismatch"
                );
                assert_eq!(
                    plan.dwell_ms, EU868_MIN_DISC_DWELL_MS,
                    "step {idx}: plan_leaf_scan EU868 min dwell clamp mismatch"
                );

                let mut out = AgentOutputBuf::<16>::new();
                leaf.step(
                    NodeInput::Timer {
                        now_ms,
                        timer_id: TimerId::DiscoveryScan,
                    },
                    &mut out,
                );
                // Quint folds all mature odd/even attempts into phases five and six.
                let attempts = leaf.discovery_scan_attempts();
                let phase = if attempts > 6 {
                    5 + (attempts - 5) % 2
                } else {
                    attempts
                };
                assert_eq!(phase, exp_scan_attempts, "step {idx}: retry phase");
                crossed_capped_backoff |= attempts > 6;
                let mut rx_freq = None;
                let mut tx_frame = None;
                for ev in out.iter() {
                    if let NodeOutput::SetTimer {
                        at_ms,
                        timer_id: TimerId::DiscoveryScan,
                    } = *ev
                    {
                        assert_eq!(
                            at_ms,
                            now_ms.saturating_add(plan.retry_delay_ms),
                            "step {idx}: DiscoveryScan retry_delay_ms mismatch"
                        );
                        next_disc_scan_ms = at_ms;
                    }
                    if let NodeOutput::SetRadioMode(RadioMode::RxListen { freq_hz, .. }) = *ev {
                        rx_freq = Some(freq_hz);
                    }
                    if let NodeOutput::RadioTx {
                        tx_id,
                        freq_hz,
                        phy,
                        tx_power_cb: _,
                        bytes,
                        len,
                    } = *ev
                    {
                        assert_eu868_tx_legal(&mut leaf_buckets, freq_hz, phy, len);
                        leaf_pending_tx = Some(tx_id);
                        tx_frame = Some((freq_hz, phy, bytes[..len].to_vec()));
                    }
                }
                assert_eq!(
                    rx_freq,
                    Some(exp_listen_freq),
                    "step {idx}: leaf listen freq mismatch"
                );
                let (req_freq, req_phy, req_bytes) = tx_frame
                    .expect("step: leaf MUST actively transmit JoinReq on both disc & work scans");
                assert_eq!(
                    req_freq, exp_req_freq,
                    "step {idx}: leaf JoinReq TX freq mismatch"
                );
                // Complete leaf TX so leaf enters RxListen waiting for JoinAck.
                let mut done_out = AgentOutputBuf::<16>::new();
                if let Some(tx_id) = leaf_pending_tx.take() {
                    leaf.step(
                        NodeInput::TxDone {
                            now_ms: now_ms + 100,
                            tx_id,
                        },
                        &mut done_out,
                    );
                }
                now_ms += 100;
                // On hilltop-only scans (`!exp_solicits_micro`), prove MicroAnchor stays 100% silent!
                if !exp_solicits_micro {
                    let mut ma_probe_out = AgentOutputBuf::<16>::new();
                    micro.step(
                        NodeInput::RadioRx {
                            now_ms,
                            freq_hz: req_freq,
                            phy: req_phy,
                            rssi_dbm: -70,
                            snr_db_x4: 48,
                            bytes: &req_bytes,
                        },
                        &mut ma_probe_out,
                    );
                    assert!(
                        !ma_probe_out.iter().any(|ev| matches!(
                            ev,
                            NodeOutput::RadioTx { .. }
                                | NodeOutput::SetTimer {
                                    timer_id: TimerId::Custom {
                                        tag: JOIN_ACK_TIMER_TAG,
                                        ..
                                    },
                                    ..
                                }
                        )),
                        "step {idx}: MicroAnchor must yield initial hilltop-only JoinReq"
                    );
                    assert_eq!(micro.discovery_join(), &ma_disc);
                }
                last_join_req = Some((req_freq, req_phy, req_bytes));
            }
            QuintDiscoveryAction::HilltopRxJoinReq { hilltop_idx, freq } => {
                let (req_freq, req_phy, req_bytes) =
                    last_join_req.as_ref().expect("JoinReq present");
                assert_eq!(*req_freq, freq);
                let snr_x4 = if hilltop_idx == 0 { 48 } else { 32 };
                let exp_tier = join_req_ack_tier(req_bytes);
                let expected_channel = JoinAckChannel::from_rx_freq(
                    SimRegime::Eu868,
                    EU868_WORKING_FREQ_HZ,
                    EU868_DISCOVERY_FREQ_HZ,
                    *req_freq,
                )
                .expect("Quint join channel must be configured");
                assert_eq!(
                    expected_channel.is_discovery(),
                    *req_freq == EU868_DISCOVERY_FREQ_HZ
                );

                let mut fsm_out = AgentOutputBuf::<16>::new();
                let fsm_decision = ht_disc[hilltop_idx].schedule_join_ack_into_sink(
                    now_ms,
                    JoinAckScheduleRequest {
                        region: SimRegime::Eu868,
                        role: NodeRoleKind::HilltopAnchor,
                        snr_db_x4: snr_x4,
                        node_idx: hilltop_idx as u16,
                        is_explicit_target: false,
                        dst_uid: leaf_uid,
                        channel: expected_channel,
                        tier: exp_tier,
                    },
                    &mut fsm_out,
                );

                let mut out = AgentOutputBuf::<16>::new();
                hilltops[hilltop_idx].step(
                    NodeInput::RadioRx {
                        now_ms,
                        freq_hz: *req_freq,
                        phy: *req_phy,
                        rssi_dbm: -75,
                        snr_db_x4: snr_x4,
                        bytes: req_bytes,
                    },
                    &mut out,
                );
                let timer = out.iter().find_map(|ev| {
                    if let NodeOutput::SetTimer { at_ms, timer_id } = *ev {
                        if matches!(
                            timer_id,
                            TimerId::Custom {
                                tag: JOIN_ACK_TIMER_TAG,
                                ..
                            }
                        ) {
                            return Some((at_ms, timer_id));
                        }
                    }
                    None
                });
                let (at_ms, tid) = timer.expect("HilltopAnchor must schedule staggered JoinAck");
                let exp_delay = if hilltop_idx == 0 {
                    itf_int(&st["hilltop0DelayMs"]) as u64
                } else {
                    itf_int(&st["hilltop1DelayMs"]) as u64
                };
                assert_eq!(
                    at_ms - now_ms,
                    exp_delay,
                    "step {idx}: hilltop {hilltop_idx} JoinAck delay mismatch"
                );
                match fsm_decision {
                    JoinAckScheduleDecision::Scheduled {
                        channel,
                        fire_at_ms,
                        token,
                        ..
                    } => {
                        assert_eq!(channel, expected_channel);
                        assert_eq!(fire_at_ms, at_ms);
                        assert_eq!(token.timer_id(), tid);
                    }
                    JoinAckScheduleDecision::Immediate { .. }
                    | JoinAckScheduleDecision::QueueFullRejected
                    | JoinAckScheduleDecision::SinkRejected => {
                        panic!("step {idx}: expected Hilltop Scheduled JoinAck decision");
                    }
                }
                let agent_pending = hilltops[hilltop_idx]
                    .discovery_join()
                    .pending_ack_for(leaf_uid)
                    .expect("agent PendingJoinAck present");
                assert_eq!(agent_pending.tier, exp_tier);
                assert_eq!(agent_pending.channel, expected_channel);
                assert_eq!(agent_pending.fire_at_ms - now_ms, exp_delay);
                assert_eq!(
                    ht_disc[hilltop_idx].pending_ack_for(leaf_uid),
                    Some(agent_pending)
                );
                assert_eq!(
                    hilltops[hilltop_idx].discovery_join(),
                    &ht_disc[hilltop_idx]
                );
                ht_ack_timer[hilltop_idx] = Some((at_ms, tid));
            }
            QuintDiscoveryAction::MicroRxJoinReq { freq } => {
                let (req_freq, req_phy, req_bytes) =
                    last_join_req.as_ref().expect("JoinReq present");
                assert_eq!(*req_freq, freq);
                let exp_tier = join_req_ack_tier(req_bytes);
                let expected_channel = JoinAckChannel::from_rx_freq(
                    SimRegime::Eu868,
                    EU868_WORKING_FREQ_HZ,
                    EU868_DISCOVERY_FREQ_HZ,
                    *req_freq,
                )
                .expect("Quint join channel must be configured");
                let mut fsm_out = AgentOutputBuf::<16>::new();
                let fsm_decision = ma_disc.schedule_join_ack_into_sink(
                    now_ms,
                    JoinAckScheduleRequest {
                        region: SimRegime::Eu868,
                        role: NodeRoleKind::MicroAnchor,
                        snr_db_x4: 48,
                        node_idx: 0,
                        is_explicit_target: false,
                        dst_uid: leaf_uid,
                        channel: expected_channel,
                        tier: exp_tier,
                    },
                    &mut fsm_out,
                );

                let mut out = AgentOutputBuf::<16>::new();
                micro.step(
                    NodeInput::RadioRx {
                        now_ms,
                        freq_hz: *req_freq,
                        phy: *req_phy,
                        rssi_dbm: -70,
                        snr_db_x4: 48,
                        bytes: req_bytes,
                    },
                    &mut out,
                );
                let timer = out.iter().find_map(|ev| {
                    if let NodeOutput::SetTimer { at_ms, timer_id } = *ev {
                        if matches!(
                            timer_id,
                            TimerId::Custom {
                                tag: JOIN_ACK_TIMER_TAG,
                                ..
                            }
                        ) {
                            return Some((at_ms, timer_id));
                        }
                    }
                    None
                });
                let (at_ms, tid) = timer.expect("MicroAnchor must defer JoinAck");
                let exp_delay = itf_int(&st["microDelayMs"]) as u64;
                assert_eq!(
                    at_ms - now_ms,
                    exp_delay,
                    "step {idx}: MicroAnchor JoinAck delay mismatch"
                );
                match fsm_decision {
                    JoinAckScheduleDecision::Scheduled {
                        channel,
                        fire_at_ms,
                        token,
                        ..
                    } => {
                        assert_eq!(channel, expected_channel);
                        assert_eq!(fire_at_ms, at_ms);
                        assert_eq!(token.timer_id(), tid);
                    }
                    JoinAckScheduleDecision::Immediate { .. }
                    | JoinAckScheduleDecision::QueueFullRejected
                    | JoinAckScheduleDecision::SinkRejected => {
                        panic!("step {idx}: expected MicroAnchor Scheduled JoinAck decision");
                    }
                }
                let agent_pending = micro
                    .discovery_join()
                    .pending_ack_for(leaf_uid)
                    .expect("MicroAnchor PendingJoinAck present");
                assert_eq!(agent_pending.tier, exp_tier);
                assert_eq!(agent_pending.channel, expected_channel);
                assert_eq!(agent_pending.fire_at_ms - now_ms, exp_delay);
                assert_eq!(ma_disc.pending_ack_for(leaf_uid), Some(agent_pending));
                assert_eq!(micro.discovery_join(), &ma_disc);
                micro_ack_timer = Some((at_ms, tid));
            }
            QuintDiscoveryAction::HilltopEmitJoinAck { hilltop_idx } => {
                let (at_ms, tid) = ht_ack_timer[hilltop_idx]
                    .take()
                    .expect("hilltop JoinAck timer armed");
                let TimerId::Custom {
                    tag: JOIN_ACK_TIMER_TAG,
                    arg,
                } = tid
                else {
                    panic!("step {idx}: unexpected timer id for hilltop JoinAck: {tid:?}");
                };
                let token = JoinAckTimerToken::from_u64(arg);
                let taken = ht_disc[hilltop_idx]
                    .take_due_join_ack(token, at_ms)
                    .expect("ht_disc must yield due JoinAck");
                assert_eq!(taken.dst_uid, leaf_uid);
                assert_eq!(
                    taken.channel.is_discovery(),
                    exp_air_freq == EU868_DISCOVERY_FREQ_HZ
                );

                now_ms = at_ms;
                let mut out = AgentOutputBuf::<16>::new();
                hilltops[hilltop_idx].step(
                    NodeInput::Timer {
                        now_ms,
                        timer_id: tid,
                    },
                    &mut out,
                );
                assert_eq!(
                    hilltops[hilltop_idx].discovery_join(),
                    &ht_disc[hilltop_idx]
                );
                assert!(hilltops[hilltop_idx]
                    .discovery_join()
                    .pending_ack_for(leaf_uid)
                    .is_none());

                let tx = out.iter().find_map(|ev| {
                    if let NodeOutput::RadioTx {
                        tx_id,
                        freq_hz,
                        phy,
                        tx_power_cb: _,
                        bytes,
                        len,
                    } = *ev
                    {
                        Some((tx_id, freq_hz, phy, bytes[..len].to_vec()))
                    } else {
                        None
                    }
                });
                let (tx_id, ack_freq, ack_phy, ack_bytes) =
                    tx.expect("HilltopAnchor must emit JoinAck on timer");
                assert_eq!(
                    ack_freq, exp_air_freq,
                    "step {idx}: Hilltop JoinAck freq symmetry violated"
                );
                assert_eu868_tx_legal(
                    &mut ht_buckets[hilltop_idx],
                    ack_freq,
                    ack_phy,
                    ack_bytes.len(),
                );
                let mut done_out = AgentOutputBuf::<16>::new();
                hilltops[hilltop_idx].step(
                    NodeInput::TxDone {
                        now_ms: now_ms + 80,
                        tx_id,
                    },
                    &mut done_out,
                );
                now_ms += 80;
                last_join_ack = Some((ack_freq, ack_phy, ack_bytes));
            }
            QuintDiscoveryAction::MicroSuppressJoinAck => {
                let (ack_freq, ack_phy, ack_bytes) =
                    last_join_ack.as_ref().expect("Hilltop JoinAck on air");
                let rx_channel = JoinAckChannel::from_rx_freq(
                    SimRegime::Eu868,
                    EU868_WORKING_FREQ_HZ,
                    EU868_DISCOVERY_FREQ_HZ,
                    *ack_freq,
                )
                .expect("Quint join channel must be configured");
                // Feed Hilltop0's JoinAck to BOTH Hilltop1 and MicroAnchor, verify direct
                // `suppress_on_hilltop_overhear` parity, then fire their deferred JoinAck
                // timers and prove ZERO redundant JoinAcks are transmitted!
                for h_idx in 0..2 {
                    if let Some((at_ms, tid)) = ht_ack_timer[h_idx].take() {
                        let cleared =
                            ht_disc[h_idx].suppress_on_hilltop_overhear(leaf_uid, rx_channel);
                        assert_eq!(
                            cleared, 1,
                            "step {idx}: ht_disc[{h_idx}] must clear pending JoinAck"
                        );
                        assert_eq!(ht_disc[h_idx].active_pending_ack_count(), 0);

                        let mut rx_out = AgentOutputBuf::<16>::new();
                        hilltops[h_idx].step(
                            NodeInput::RadioRx {
                                now_ms,
                                freq_hz: *ack_freq,
                                phy: *ack_phy,
                                rssi_dbm: -80,
                                snr_db_x4: 32,
                                bytes: ack_bytes,
                            },
                            &mut rx_out,
                        );
                        assert_eq!(
                            hilltops[h_idx].discovery_join().active_pending_ack_count(),
                            0
                        );
                        assert_eq!(hilltops[h_idx].discovery_join(), &ht_disc[h_idx]);

                        let mut fire_out = AgentOutputBuf::<16>::new();
                        hilltops[h_idx].step(
                            NodeInput::Timer {
                                now_ms: at_ms.max(now_ms),
                                timer_id: tid,
                            },
                            &mut fire_out,
                        );
                        assert!(
                            !fire_out
                                .iter()
                                .any(|ev| matches!(ev, NodeOutput::RadioTx { .. })),
                            "step {idx}: secondary HilltopAnchor must cancel JoinAck on overhear"
                        );
                    }
                }
                if let Some((at_ms, tid)) = micro_ack_timer.take() {
                    let cleared = ma_disc.suppress_on_hilltop_overhear(leaf_uid, rx_channel);
                    assert_eq!(cleared, 1, "step {idx}: ma_disc must clear pending JoinAck");
                    assert_eq!(ma_disc.active_pending_ack_count(), 0);

                    let mut rx_out = AgentOutputBuf::<16>::new();
                    micro.step(
                        NodeInput::RadioRx {
                            now_ms,
                            freq_hz: *ack_freq,
                            phy: *ack_phy,
                            rssi_dbm: -80,
                            snr_db_x4: 32,
                            bytes: ack_bytes,
                        },
                        &mut rx_out,
                    );
                    assert_eq!(micro.discovery_join().active_pending_ack_count(), 0);
                    assert_eq!(micro.discovery_join(), &ma_disc);

                    let mut fire_out = AgentOutputBuf::<16>::new();
                    micro.step(
                        NodeInput::Timer {
                            now_ms: at_ms.max(now_ms),
                            timer_id: tid,
                        },
                        &mut fire_out,
                    );
                    assert!(
                        !fire_out
                            .iter()
                            .any(|ev| matches!(ev, NodeOutput::RadioTx { .. })),
                        "step {idx}: MicroAnchor must cancel JoinAck after overhearing Hilltop JoinAck"
                    );
                }
            }
            QuintDiscoveryAction::MicroEmitJoinAck => {
                let (at_ms, tid) = micro_ack_timer
                    .take()
                    .expect("MicroAnchor JoinAck timer armed");
                let TimerId::Custom {
                    tag: JOIN_ACK_TIMER_TAG,
                    arg,
                } = tid
                else {
                    panic!("step {idx}: unexpected timer id for MicroAnchor JoinAck: {tid:?}");
                };
                let token = JoinAckTimerToken::from_u64(arg);
                let taken = ma_disc
                    .take_due_join_ack(token, at_ms)
                    .expect("ma_disc must yield due JoinAck");
                assert_eq!(taken.dst_uid, leaf_uid);
                assert_eq!(
                    taken.channel.is_discovery(),
                    exp_air_freq == EU868_DISCOVERY_FREQ_HZ
                );

                now_ms = at_ms;
                let mut out = AgentOutputBuf::<16>::new();
                micro.step(
                    NodeInput::Timer {
                        now_ms,
                        timer_id: tid,
                    },
                    &mut out,
                );
                assert_eq!(micro.discovery_join(), &ma_disc);
                assert!(micro.discovery_join().pending_ack_for(leaf_uid).is_none());

                let tx = out.iter().find_map(|ev| {
                    if let NodeOutput::RadioTx {
                        tx_id,
                        freq_hz,
                        phy,
                        tx_power_cb: _,
                        bytes,
                        len,
                    } = *ev
                    {
                        Some((tx_id, freq_hz, phy, bytes[..len].to_vec()))
                    } else {
                        None
                    }
                });
                let (tx_id, ack_freq, ack_phy, ack_bytes) =
                    tx.expect("MicroAnchor must emit deferred JoinAck for shadowed leaf");
                assert_eq!(
                    ack_freq, exp_air_freq,
                    "step {idx}: MicroAnchor JoinAck freq symmetry violated"
                );
                assert_eu868_tx_legal(&mut micro_buckets, ack_freq, ack_phy, ack_bytes.len());
                let mut done_out = AgentOutputBuf::<16>::new();
                micro.step(
                    NodeInput::TxDone {
                        now_ms: now_ms + 80,
                        tx_id,
                    },
                    &mut done_out,
                );
                now_ms += 80;
                last_join_ack = Some((ack_freq, ack_phy, ack_bytes));
            }
            QuintDiscoveryAction::LeafRxHilltopJoinAck { .. } => {
                let (ack_freq, ack_phy, ack_bytes) =
                    last_join_ack.take().expect("Hilltop JoinAck ready");
                let mut out = AgentOutputBuf::<16>::new();
                leaf.step(
                    NodeInput::RadioRx {
                        now_ms,
                        freq_hz: ack_freq,
                        phy: ack_phy,
                        rssi_dbm: -75,
                        snr_db_x4: 40,
                        bytes: &ack_bytes,
                    },
                    &mut out,
                );
                assert_eq!(exp_leaf_state, "HilltopLocked");
                assert_eq!(leaf.phase(), RendezvousPhase::LocalWorkingSlot);
                assert!(
                    out.iter().any(|ev| matches!(
                        ev,
                        NodeOutput::SetTimer {
                            timer_id: TimerId::BeaconTick,
                            ..
                        }
                    )),
                    "step {idx}: HilltopLocked leaf must arm BeaconTick"
                );
            }
            QuintDiscoveryAction::LeafRxMicroJoinAck => {
                let (ack_freq, ack_phy, ack_bytes) =
                    last_join_ack.take().expect("MicroAnchor JoinAck ready");
                let mut out = AgentOutputBuf::<16>::new();
                leaf.step(
                    NodeInput::RadioRx {
                        now_ms,
                        freq_hz: ack_freq,
                        phy: ack_phy,
                        rssi_dbm: -70,
                        snr_db_x4: 44,
                        bytes: &ack_bytes,
                    },
                    &mut out,
                );
                assert_eq!(exp_leaf_state, "MicroLocked");
                assert_eq!(leaf.phase(), RendezvousPhase::LocalWorkingSlot);
                assert!(
                    out.iter().any(|ev| matches!(
                        ev,
                        NodeOutput::SetTimer {
                            timer_id: TimerId::MicroAnchorPull { .. },
                            ..
                        }
                    )),
                    "step {idx}: MicroLocked shadowed leaf must arm MicroAnchorPull"
                );
            }
            QuintDiscoveryAction::ResetLeaf { .. } => {
                now_ms += 5_000;
                let gen_before = leaf.discovery_join().next_ack_generation();
                assert_eq!(leaf_disc.next_ack_generation(), gen_before);
                let mut cb_out = AgentOutputBuf::<16>::new();
                leaf.cold_boot(now_ms, &mut cb_out);
                leaf_disc.reset();
                assert_eq!(leaf.discovery_join().active_pending_ack_count(), 0);
                assert_eq!(leaf_disc.active_pending_ack_count(), 0);
                assert!(leaf.discovery_join().next_ack_generation() > gen_before);
                assert_eq!(leaf.discovery_join(), &leaf_disc);

                // Spawn a fresh leaf UID for the next trace episode so anchor admission tables
                // evaluate an uncached `Unverified` leaf, and verify `ht_disc` / `ma_disc` remain
                // in lockstep with `hilltops` / `micro`.
                leaf_uid += 1;
                leaf_node_idx += 1;
                leaf = make_eu868_agent(leaf_uid, leaf_node_idx, NodeRoleKind::BatteryLeaf);
                leaf_disc = DiscoveryJoinFsm::new();
                leaf_pending_tx = None;
                last_join_req = None;
                last_join_ack = None;
                ht_ack_timer = [None, None];
                micro_ack_timer = None;
                next_disc_scan_ms = now_ms + 20_000;
                assert_eq!(leaf.phase(), RendezvousPhase::UnkeyedDiscovery);
                assert_eq!(leaf.discovery_join(), &leaf_disc);
                assert_eq!(hilltops[0].discovery_join(), &ht_disc[0]);
                assert_eq!(hilltops[1].discovery_join(), &ht_disc[1]);
                assert_eq!(micro.discovery_join(), &ma_disc);
            }
        }
    }
    assert!(
        crossed_capped_backoff,
        "trace must exercise the mature retry cycle"
    );
}
