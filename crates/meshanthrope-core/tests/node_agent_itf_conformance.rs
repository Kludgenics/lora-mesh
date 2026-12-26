//! Strict Zero-Wildcard `NodeAgent` ITF Conformance Test.
//!
//! Replays `formal/quint/traces/node_agent.itf.json` step-by-step directly through
//! `meshanthrope_core::agent::AnchorBeaconedAgent::step` (and `cold_boot`), asserting
//! zero-wildcard `vars` header and `AgentInput` decoding, exact state parity, and
//! `<= 237 B` + `check_tx_legal` compliance on every emitted `NodeOutput::RadioTx`.
//!
//! Formal: `formal/quint/node_agent.qnt` (`AgentInput`, `inv_all`)

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use meshanthrope_core::agent::{
    AgentOutputBuf, AnchorAgentConfig, AnchorBeaconedAgent, CellId, NodeAgent, NodeInput,
    NodeOutput, RadioMode, TimerId, TxId, FLAG_BEACON_POST_BCAST,
};
use meshanthrope_core::codec::{
    BeaconFrame, DataBundleChunker, HeaderProfile, TransportAdapter, BEACON_EXT_LEN, MAX_INNER_MTU,
};
use meshanthrope_core::discovery::RendezvousPhase;
use meshanthrope_core::dtn::Priority;
use meshanthrope_core::power::PowerState;
use meshanthrope_core::reconcile::NodeRoleKind;
use meshanthrope_core::records::{RecordIndex, RECORD_FLAG_INLINE_BODY};
use meshanthrope_core::regulatory::{
    check_tx_legal, default_eu868_buckets, default_us915_dwell_buckets, subband_or_ch_for_freq,
    SimRegime,
};
use meshanthrope_core::toa::phy_toa_us;
use meshanthrope_crypto::RustCryptoProvider;
use serde_json::Value;

const EXPECTED_NODE_AGENT_VARS: [&str; 18] = [
    "alligatorCooldownUntilMs",
    "bestAnchorId",
    "deliveredEvents",
    "driftAccumMs",
    "lastInput",
    "lastOutputs",
    "lastTxLegal",
    "lastTxLen",
    "leafCursor",
    "nowMs",
    "pendingRetryCount",
    "phase",
    "powerState",
    "radioMode",
    "rebootEpoch",
    "rtcValid",
    "uplinkOkPermille",
    "warmValid",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QuintAgentInput {
    Init,
    DiscoveryScan {
        at_ms: u64,
    },
    TxDone {
        at_ms: u64,
    },
    RxBeacon {
        at_ms: u64,
        anchor_id: u32,
        beacon_seq: u16,
        active_cnt: u16,
        has_post_bcast: bool,
        snr_x4: i16,
    },
    RxDataBundle {
        at_ms: u64,
        anchor_id: u32,
        base_seq: u32,
        end_seq: u32,
        event_id: u32,
    },
    LeafCursorSync {
        at_ms: u64,
        anchor_id: u32,
        attempt: u8,
    },
    CursorSyncTimeout {
        at_ms: u64,
        anchor_id: u32,
        attempt: u8,
    },
    RecordTx {
        at_ms: u64,
        event_id: u32,
        prio: Priority,
        util_pct: u8,
    },
    UplinkAckCheck {
        at_ms: u64,
        event_id: u32,
        attempt: u8,
    },
    AppOriginRetry {
        at_ms: u64,
        event_id: u32,
        attempt: u8,
    },
    SleepLockReap {
        at_ms: u64,
    },
    DriftBeaconTick {
        at_ms: u64,
        elapsed_s: u32,
    },
    ColdBoot {
        at_ms: u64,
    },
}

fn itf_trace_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../formal/quint/traces/node_agent.itf.json")
}

fn unwrap_int(v: &Value) -> i64 {
    if let Some(n) = v.as_i64() {
        return n;
    }
    if let Some(obj) = v.as_object() {
        if let Some(s) = obj.get("#bigint").and_then(Value::as_str) {
            return s
                .parse::<i64>()
                .unwrap_or_else(|e| panic!("invalid ITF #bigint `{s}`: {e}"));
        }
    }
    panic!("expected ITF integer, got {v}");
}

fn unwrap_u8(v: &Value) -> u8 {
    u8::try_from(unwrap_int(v)).unwrap_or_else(|_| panic!("expected u8, got {v}"))
}

fn unwrap_u16(v: &Value) -> u16 {
    u16::try_from(unwrap_int(v)).unwrap_or_else(|_| panic!("expected u16, got {v}"))
}

fn unwrap_u32(v: &Value) -> u32 {
    u32::try_from(unwrap_int(v)).unwrap_or_else(|_| panic!("expected u32, got {v}"))
}

fn unwrap_u64(v: &Value) -> u64 {
    u64::try_from(unwrap_int(v)).unwrap_or_else(|_| panic!("expected u64, got {v}"))
}

fn unwrap_i16(v: &Value) -> i16 {
    i16::try_from(unwrap_int(v)).unwrap_or_else(|_| panic!("expected i16, got {v}"))
}

fn unwrap_bool(v: &Value) -> bool {
    v.as_bool()
        .unwrap_or_else(|| panic!("expected ITF bool, got {v}"))
}

fn unwrap_str(v: &Value) -> &str {
    v.as_str()
        .unwrap_or_else(|| panic!("expected ITF string, got {v}"))
}

fn unwrap_tag(v: &Value) -> &str {
    if let Some(s) = v.as_str() {
        return s;
    }
    v.as_object()
        .and_then(|o| o.get("tag"))
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("expected ITF sum tag, got {v}"))
}

fn unwrap_set(v: &Value) -> &[Value] {
    v.as_object()
        .and_then(|o| o.get("#set"))
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_else(|| panic!("expected ITF #set, got {v}"))
}

fn decode_priority(v: &Value) -> Priority {
    match unwrap_tag(v) {
        "P0_SOS" => Priority::P0Sos,
        "P1_DeltaOrCoT" => Priority::P1Standard,
        "P2_TelemetryOrBackfill" => Priority::P2Backfill,
        unknown => panic!("unknown Quint Priority tag `{unknown}`"),
    }
}

fn decode_phase(v: &Value) -> RendezvousPhase {
    match unwrap_tag(v) {
        "UnkeyedDiscovery" => RendezvousPhase::UnkeyedDiscovery,
        "LocalWorkingSlot" => RendezvousPhase::LocalWorkingSlot,
        "SyncLostFallback" => RendezvousPhase::SyncLostFallback,
        unknown => panic!("unknown Quint RendezvousPhase tag `{unknown}`"),
    }
}

fn decode_power_state(v: &Value) -> PowerState {
    match unwrap_tag(v) {
        "PowerDown" => PowerState::PowerDown,
        "DeepSleep" => PowerState::DeepSleep,
        "WarmSleep" => PowerState::WarmSleep,
        "Active" => PowerState::Active,
        unknown => panic!("unknown Quint PowerState tag `{unknown}`"),
    }
}

fn assert_radio_mode_matches(actual: RadioMode, quint_val: &Value, step_idx: usize) {
    match (actual, unwrap_tag(quint_val)) {
        (RadioMode::Sleep, "RmSleep") => {}
        (RadioMode::Cad, "RmCad") => {}
        (RadioMode::RxListen { .. }, "RmRxListen") => {}
        (act, tag) => panic!("step {step_idx}: RadioMode mismatch core={act:?} quint={tag}"),
    }
}

fn assert_unit_tup(val: &Value, input_tag: &str, step_idx: usize) {
    let tup = val
        .as_object()
        .and_then(|o| o.get("#tup"))
        .and_then(Value::as_array)
        .unwrap_or_else(|| {
            panic!("step {step_idx} {input_tag}: expected unit {{#tup: []}}, got {val}")
        });
    assert!(
        tup.is_empty(),
        "step {step_idx} {input_tag}: expected empty unit tuple, got {val}"
    );
}

fn decode_agent_input(inp: &Value, step_idx: usize) -> QuintAgentInput {
    let obj = inp
        .as_object()
        .unwrap_or_else(|| panic!("step {step_idx}: malformed lastInput {inp}"));
    let tag = obj
        .get("tag")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("step {step_idx}: lastInput missing `tag`: {inp}"));
    let val = obj
        .get("value")
        .unwrap_or_else(|| panic!("step {step_idx}: lastInput missing `value`: {inp}"));

    match tag {
        "InInit" => {
            assert_unit_tup(val, tag, step_idx);
            QuintAgentInput::Init
        }
        "InDiscoveryScan" => {
            let rec = val.as_object().unwrap();
            QuintAgentInput::DiscoveryScan {
                at_ms: unwrap_u64(&rec["atMs"]),
            }
        }
        "InTxDone" => {
            let rec = val.as_object().unwrap();
            QuintAgentInput::TxDone {
                at_ms: unwrap_u64(&rec["atMs"]),
            }
        }
        "InRxBeacon" => {
            let rec = val.as_object().unwrap();
            QuintAgentInput::RxBeacon {
                at_ms: unwrap_u64(&rec["atMs"]),
                anchor_id: unwrap_u32(&rec["anchorId"]),
                beacon_seq: unwrap_u16(&rec["beaconSeq"]),
                active_cnt: unwrap_u16(&rec["activeCnt"]),
                has_post_bcast: unwrap_bool(&rec["hasPostBcast"]),
                snr_x4: unwrap_i16(&rec["snrX4"]),
            }
        }
        "InRxDataBundle" => {
            let rec = val.as_object().unwrap();
            QuintAgentInput::RxDataBundle {
                at_ms: unwrap_u64(&rec["atMs"]),
                anchor_id: unwrap_u32(&rec["anchorId"]),
                base_seq: unwrap_u32(&rec["baseSeq"]),
                end_seq: unwrap_u32(&rec["endSeq"]),
                event_id: unwrap_u32(&rec["eventId"]),
            }
        }
        "InLeafCursorSync" => {
            let rec = val.as_object().unwrap();
            QuintAgentInput::LeafCursorSync {
                at_ms: unwrap_u64(&rec["atMs"]),
                anchor_id: unwrap_u32(&rec["anchorId"]),
                attempt: unwrap_u8(&rec["attempt"]),
            }
        }
        "InCursorSyncTimeout" => {
            let rec = val.as_object().unwrap();
            QuintAgentInput::CursorSyncTimeout {
                at_ms: unwrap_u64(&rec["atMs"]),
                anchor_id: unwrap_u32(&rec["anchorId"]),
                attempt: unwrap_u8(&rec["attempt"]),
            }
        }
        "InRecordTx" => {
            let rec = val.as_object().unwrap();
            QuintAgentInput::RecordTx {
                at_ms: unwrap_u64(&rec["atMs"]),
                event_id: unwrap_u32(&rec["eventId"]),
                prio: decode_priority(&rec["prio"]),
                util_pct: unwrap_u8(&rec["utilPct"]),
            }
        }
        "InUplinkAckCheck" => {
            let rec = val.as_object().unwrap();
            QuintAgentInput::UplinkAckCheck {
                at_ms: unwrap_u64(&rec["atMs"]),
                event_id: unwrap_u32(&rec["eventId"]),
                attempt: unwrap_u8(&rec["attempt"]),
            }
        }
        "InAppOriginRetry" => {
            let rec = val.as_object().unwrap();
            QuintAgentInput::AppOriginRetry {
                at_ms: unwrap_u64(&rec["atMs"]),
                event_id: unwrap_u32(&rec["eventId"]),
                attempt: unwrap_u8(&rec["attempt"]),
            }
        }
        "InSleepLockReap" => {
            let rec = val.as_object().unwrap();
            QuintAgentInput::SleepLockReap {
                at_ms: unwrap_u64(&rec["atMs"]),
            }
        }
        "InDriftBeaconTick" => {
            let rec = val.as_object().unwrap();
            QuintAgentInput::DriftBeaconTick {
                at_ms: unwrap_u64(&rec["atMs"]),
                elapsed_s: unwrap_u32(&rec["elapsedS"]),
            }
        }
        "InColdBoot" => {
            let rec = val.as_object().unwrap();
            QuintAgentInput::ColdBoot {
                at_ms: unwrap_u64(&rec["atMs"]),
            }
        }
        unknown_tag => panic!("step {step_idx}: unhandled Quint AgentInput tag `{unknown_tag}`"),
    }
}

fn encode_databundle_wire(
    anchor_id: u32,
    base_seq: u32,
    end_seq: u32,
    event_id: u32,
    now_ms: u64,
    bundle_id: u16,
) -> ([u8; MAX_INNER_MTU], usize) {
    let anchor_uid = 0xA000u32.saturating_add(anchor_id);
    let mut record_id = [0u8; 16];
    record_id[0..4].copy_from_slice(&event_id.to_le_bytes());
    let index = RecordIndex {
        record_id,
        origin_uid: anchor_uid,
        ts_delta_ms: now_ms as u32,
        kind: 2,
        scope_id: 1,
        key: 0,
        version: 0,
        recipient_tag: 0,
        flags: RECORD_FLAG_INLINE_BODY,
        body_len: 0,
    };
    let mut bpayload = [0u8; 44];
    bpayload[0..4].copy_from_slice(&end_seq.to_le_bytes());
    bpayload[4..6].copy_from_slice(&1u16.to_le_bytes());
    bpayload[6] = 0xFE; // BUNDLE_PAD_RECORD_V1
    bpayload[7..11].copy_from_slice(&event_id.to_le_bytes());
    bpayload[11] = 1; // entry_kind = 1 (canonical RecordIndex + inline body_len = 0)
    let idx_len = index
        .encode(&mut bpayload[12..])
        .expect("encode RecordIndex");

    let mut chunker = DataBundleChunker::with_item_count(
        HeaderProfile::Baseline,
        TransportAdapter::NativeLora,
        anchor_id,
        base_seq,
        1,
        bundle_id,
        &bpayload[..12 + idx_len],
    )
    .expect("chunker init");
    let mut frame = [0u8; MAX_INNER_MTU];
    let len = chunker
        .next_frame(anchor_uid, u32::MAX, 1, 0x01, None, &mut frame)
        .expect("chunk encode")
        .expect("frame bytes");
    (frame, len)
}

#[test]
fn node_agent_itf_trace_replays_step_for_step_with_zero_wildcards() {
    let raw = fs::read_to_string(itf_trace_path())
        .expect("failed to read formal/quint/traces/node_agent.itf.json");
    let root: Value = serde_json::from_str(&raw).expect("failed to parse node_agent ITF JSON");
    let root_obj = root.as_object().expect("ITF root must be JSON object");

    let vars_actual: BTreeSet<&str> = root_obj["vars"]
        .as_array()
        .expect("ITF vars must be array")
        .iter()
        .map(unwrap_str)
        .collect();
    let vars_expected: BTreeSet<&str> = EXPECTED_NODE_AGENT_VARS.iter().copied().collect();
    assert_eq!(
        vars_actual, vars_expected,
        "node_agent ITF vars header drifted — update node_agent_itf_conformance.rs"
    );

    let states = root_obj["states"]
        .as_array()
        .expect("ITF states must be array");
    assert!(
        states.len() >= 2,
        "node_agent ITF trace must have >= 2 states"
    );

    let mut cfg = AnchorAgentConfig::default_us915(0x1001, 1, NodeRoleKind::BatteryLeaf);
    cfg.board = meshanthrope_core::boards::BoardTarget::LilyGoTBeam;
    cfg.idle_sleep_policy =
        meshanthrope_core::mission_sleep::IdleSleepPolicy::RetainWarmSramWhileJoined;
    cfg.sim.sim_duration_ms = 0; // continuous MCU operation (no 300 s sim cutoff)
                                 // Match the explicit constants modeled in `formal/quint/node_agent.qnt`.
    cfg.p2_suppress_util_pct = 40;
    cfg.uplink_retry_limit = 2;
    cfg.alligator_cooldown_ms = 30_000;
    cfg.disc_dwell_ms = 600;
    cfg.beacon_interval_s = 55;
    let mut agent = AnchorBeaconedAgent::<16, RustCryptoProvider>::new(
        cfg.into_validated().unwrap(),
        RustCryptoProvider,
    );
    let mut out = AgentOutputBuf::<16>::new();
    let mut eu_buckets = default_eu868_buckets();
    let mut us_dwell = default_us915_dwell_buckets();
    let mut seen_inputs: BTreeSet<&str> = BTreeSet::new();
    let mut tracked_tx_len: usize = 0;
    let mut synth_bundle_id: u16 = 1;
    let mut outstanding_tx_id = None;
    let mut cursor_request_ids = std::collections::HashMap::<CellId, TxId>::new();
    let mut uplink_gens = std::collections::HashMap::<u32, u32>::new();

    for (idx, st_val) in states.iter().enumerate() {
        let st_obj = st_val
            .as_object()
            .unwrap_or_else(|| panic!("state {idx} must be JSON object"));
        let st_keys: BTreeSet<&str> = st_obj
            .keys()
            .map(String::as_str)
            .filter(|k| *k != "#meta")
            .collect();
        assert_eq!(
            st_keys, vars_expected,
            "state {idx} variable set drifted from EXPECTED_NODE_AGENT_VARS"
        );

        let input_tag = st_obj["lastInput"]["tag"]
            .as_str()
            .unwrap_or_else(|| panic!("state {idx} missing lastInput.tag"));
        seen_inputs.insert(input_tag);
        let decoded = decode_agent_input(&st_obj["lastInput"], idx);

        out.clear();
        match decoded {
            QuintAgentInput::Init => {
                assert_eq!(idx, 0, "InInit only allowed at state 0");
                agent = AnchorBeaconedAgent::<16, RustCryptoProvider>::new(
                    cfg.into_validated().unwrap(),
                    RustCryptoProvider,
                );
                tracked_tx_len = 0;
            }
            QuintAgentInput::DiscoveryScan { at_ms } => {
                agent.step(
                    NodeInput::Timer {
                        now_ms: at_ms,
                        timer_id: TimerId::DiscoveryScan,
                    },
                    &mut out,
                );
            }
            QuintAgentInput::TxDone { at_ms } => {
                let tx_id = outstanding_tx_id
                    .take()
                    .expect("model completes an emitted TX");
                agent.step(
                    NodeInput::TxDone {
                        now_ms: at_ms,
                        tx_id,
                    },
                    &mut out,
                );
            }
            QuintAgentInput::RxBeacon {
                at_ms,
                anchor_id,
                beacon_seq,
                active_cnt,
                has_post_bcast,
                snr_x4,
            } => {
                let mut bbuf = [0u8; BEACON_EXT_LEN];
                let bcn = BeaconFrame {
                    ver_flags: if has_post_bcast {
                        0x10 | FLAG_BEACON_POST_BCAST
                    } else {
                        0x10
                    },
                    cell_id: anchor_id,
                    beacon_seq,
                    epoch: 1,
                    util_pct: 5,
                    active_cnt,
                    cell_state_fp: (active_cnt as u64).saturating_mul(0x1111) + (anchor_id as u64),
                    mac_trunc: 0xA5A5_5A5A,
                    ext_mailbox_bloom: None,
                };
                let blen = bcn.encode(&mut bbuf);
                agent.step(
                    NodeInput::RadioRx {
                        now_ms: at_ms,
                        freq_hz: cfg.working_freq_hz,
                        phy: cfg.base_phy,
                        rssi_dbm: -75,
                        snr_db_x4: snr_x4,
                        bytes: &bbuf[..blen],
                    },
                    &mut out,
                );
                tracked_tx_len = 0;
            }
            QuintAgentInput::RxDataBundle {
                at_ms,
                anchor_id,
                base_seq,
                end_seq,
                event_id,
            } => {
                let (frame, flen) = encode_databundle_wire(
                    anchor_id,
                    base_seq,
                    end_seq,
                    event_id,
                    at_ms,
                    synth_bundle_id,
                );
                synth_bundle_id = synth_bundle_id.wrapping_add(1);
                agent.step(
                    NodeInput::RadioRx {
                        now_ms: at_ms,
                        freq_hz: cfg.working_freq_hz,
                        phy: cfg.base_phy,
                        rssi_dbm: -75,
                        snr_db_x4: 40,
                        bytes: &frame[..flen],
                    },
                    &mut out,
                );
                tracked_tx_len = 0;
            }
            QuintAgentInput::LeafCursorSync {
                at_ms,
                anchor_id,
                attempt,
            } => {
                agent.step(
                    NodeInput::Timer {
                        now_ms: at_ms,
                        timer_id: TimerId::LeafCursorSync {
                            peer_cell: CellId::from_wire(anchor_id),
                            attempt,
                        },
                    },
                    &mut out,
                );
                if !out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })) {
                    tracked_tx_len = 0;
                }
            }
            QuintAgentInput::CursorSyncTimeout {
                at_ms,
                anchor_id,
                attempt,
            } => {
                let peer_cell = CellId::from_wire(anchor_id);
                let request_tx = cursor_request_ids
                    .remove(&peer_cell)
                    .expect("model times out an emitted cursor request");
                agent.step(
                    NodeInput::Timer {
                        now_ms: at_ms,
                        timer_id: TimerId::CursorSyncTimeout {
                            peer_cell,
                            request_tx,
                            attempt,
                        },
                    },
                    &mut out,
                );
                tracked_tx_len = 0;
            }
            QuintAgentInput::RecordTx {
                at_ms,
                event_id,
                prio,
                util_pct,
            } => {
                agent.set_observed_util_pct(util_pct);
                let mut record_id = [0u8; 16];
                record_id[0..4].copy_from_slice(&event_id.to_le_bytes());
                let index = RecordIndex {
                    record_id,
                    origin_uid: 0x1001,
                    ts_delta_ms: at_ms as u32,
                    kind: 2,
                    scope_id: 1,
                    key: 0,
                    version: 0,
                    recipient_tag: 0,
                    flags: RECORD_FLAG_INLINE_BODY,
                    body_len: 0,
                };
                agent.step(
                    NodeInput::RecordTx {
                        now_ms: at_ms,
                        event_id,
                        priority: prio,
                        dst: None,
                        index,
                        body: b"",
                    },
                    &mut out,
                );
                if !out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })) {
                    tracked_tx_len = 0;
                }
            }
            QuintAgentInput::UplinkAckCheck {
                at_ms,
                event_id,
                attempt,
            } => {
                let gen = *uplink_gens
                    .get(&event_id)
                    .expect("model checks an armed uplink generation");
                agent.step(
                    NodeInput::Timer {
                        now_ms: at_ms,
                        timer_id: TimerId::UplinkAckCheck {
                            event_id,
                            attempt,
                            gen,
                        },
                    },
                    &mut out,
                );
                tracked_tx_len = 0;
            }
            QuintAgentInput::AppOriginRetry {
                at_ms,
                event_id,
                attempt,
            } => {
                let gen = *uplink_gens
                    .get(&event_id)
                    .expect("model retries an armed uplink generation");
                agent.step(
                    NodeInput::Timer {
                        now_ms: at_ms,
                        timer_id: TimerId::AppOriginRetry {
                            event_id,
                            attempt,
                            gen,
                        },
                    },
                    &mut out,
                );
                if !out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })) {
                    tracked_tx_len = 0;
                }
            }
            QuintAgentInput::SleepLockReap { at_ms } => {
                agent.step(
                    NodeInput::Timer {
                        now_ms: at_ms,
                        timer_id: TimerId::SleepLockReap,
                    },
                    &mut out,
                );
                tracked_tx_len = 0;
            }
            QuintAgentInput::DriftBeaconTick { at_ms, elapsed_s } => {
                let _ = elapsed_s;
                agent.step(
                    NodeInput::Timer {
                        now_ms: at_ms,
                        timer_id: TimerId::BeaconTick,
                    },
                    &mut out,
                );
                if !out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })) {
                    tracked_tx_len = 0;
                }
            }
            QuintAgentInput::ColdBoot { at_ms } => {
                outstanding_tx_id = None;
                cursor_request_ids.clear();
                uplink_gens.clear();
                agent.cold_boot(at_ms, &mut out);
            }
        }

        // Collect emitted output tags + verify RadioTx bounds & check_tx_legal
        let mut actual_out_tags: BTreeSet<&'static str> = BTreeSet::new();
        let now_ms = unwrap_u64(&st_obj["nowMs"]);
        for o in out.iter() {
            match o {
                NodeOutput::RadioTx {
                    tx_id,
                    freq_hz,
                    phy,
                    tx_power_cb: _,
                    bytes: _,
                    len,
                } => {
                    outstanding_tx_id = Some(*tx_id);
                    assert!(
                        *len >= 1 && *len <= MAX_INNER_MTU,
                        "step {idx}: RadioTx len {len} out of 1..=237 bounds"
                    );
                    let ch =
                        subband_or_ch_for_freq(SimRegime::Us915, phy.bw_khz() as u32, 25, *freq_hz)
                            .unwrap_or_else(|| panic!("step {idx}: illegal US915 freq {freq_hz}"));
                    let toa_us = phy_toa_us(*phy, *len);
                    assert!(
                        check_tx_legal(
                            SimRegime::Us915,
                            *freq_hz,
                            ch,
                            25,
                            phy.bw_khz(),
                            toa_us,
                            cfg.tx_power_cb,
                            cfg.antenna_gain_cb,
                            5,
                            false,
                            &mut eu_buckets,
                            &mut us_dwell,
                        )
                        .is_ok(),
                        "step {idx}: RadioTx failed check_tx_legal"
                    );
                    tracked_tx_len = *len;
                    actual_out_tags.insert("OutRadioTx");
                }
                NodeOutput::SetRadioMode(RadioMode::RxListen { until_ms, .. }) => {
                    assert!(
                        *until_ms >= now_ms,
                        "step {idx}: RxListen until_ms {until_ms} < nowMs {now_ms}"
                    );
                    actual_out_tags.insert("OutSetRadioModeRx");
                }
                NodeOutput::SetRadioMode(RadioMode::Sleep) => {
                    actual_out_tags.insert("OutSetRadioModeSleep");
                }
                NodeOutput::SetRadioMode(RadioMode::Cad) => {}
                NodeOutput::SetTimer { timer_id, .. } => {
                    if let TimerId::CursorSyncTimeout {
                        peer_cell,
                        request_tx,
                        ..
                    } = timer_id
                    {
                        cursor_request_ids.insert(*peer_cell, *request_tx);
                    } else if let TimerId::UplinkAckCheck { event_id, gen, .. }
                    | TimerId::AppOriginRetry { event_id, gen, .. } = timer_id
                    {
                        uplink_gens.insert(*event_id, *gen);
                    }
                    actual_out_tags.insert("OutSetTimer");
                }
                NodeOutput::RecordDeliver { event_id, .. } => {
                    assert!(agent.is_event_delivered(*event_id));
                    actual_out_tags.insert("OutRecordDeliver");
                }
                NodeOutput::UplinkStatus { .. } => {
                    actual_out_tags.insert("OutUplinkStatus");
                }
                NodeOutput::HistoryGap { .. } | NodeOutput::RecordBodyMissing { .. } => {}
            }
        }

        let expected_out_tags: BTreeSet<&str> = unwrap_set(&st_obj["lastOutputs"])
            .iter()
            .map(unwrap_tag)
            .collect();
        assert_eq!(
            actual_out_tags, expected_out_tags,
            "step {idx} ({input_tag}): lastOutputs mismatch"
        );
        assert_eq!(
            tracked_tx_len,
            usize::try_from(unwrap_int(&st_obj["lastTxLen"])).unwrap(),
            "step {idx} ({input_tag}): lastTxLen mismatch"
        );
        assert!(unwrap_bool(&st_obj["lastTxLegal"]));

        // Verify full state parity
        assert_eq!(
            agent.phase(),
            decode_phase(&st_obj["phase"]),
            "step {idx} ({input_tag}): phase mismatch"
        );
        assert_eq!(
            agent.power_state(),
            decode_power_state(&st_obj["powerState"]),
            "step {idx} ({input_tag}): powerState mismatch"
        );
        assert_radio_mode_matches(agent.radio_mode(), &st_obj["radioMode"], idx);
        assert_eq!(
            agent.reboot_epoch(),
            unwrap_u32(&st_obj["rebootEpoch"]),
            "step {idx} ({input_tag}): rebootEpoch mismatch"
        );
        assert_eq!(
            agent.warm_working_valid(),
            unwrap_bool(&st_obj["warmValid"]),
            "step {idx} ({input_tag}): warmValid mismatch"
        );
        assert_eq!(
            agent.rtc_valid(),
            unwrap_bool(&st_obj["rtcValid"]),
            "step {idx} ({input_tag}): rtcValid mismatch"
        );
        assert_eq!(
            agent.drift_accum_ms(),
            unwrap_u32(&st_obj["driftAccumMs"]),
            "step {idx} ({input_tag}): driftAccumMs mismatch"
        );
        assert_eq!(
            agent.max_leaf_cursor(),
            unwrap_u32(&st_obj["leafCursor"]),
            "step {idx} ({input_tag}): leafCursor mismatch"
        );

        let expected_deliv: BTreeSet<u32> = unwrap_set(&st_obj["deliveredEvents"])
            .iter()
            .map(unwrap_u32)
            .collect();
        assert_eq!(
            agent.delivered_event_count(),
            expected_deliv.len(),
            "step {idx} ({input_tag}): deliveredEvents count mismatch"
        );
        for eid in expected_deliv {
            assert!(
                agent.is_event_delivered(eid),
                "step {idx} ({input_tag}): missing delivered event {eid}"
            );
        }

        assert_eq!(
            agent.pending_retry_count(),
            unwrap_u8(&st_obj["pendingRetryCount"]),
            "step {idx} ({input_tag}): pendingRetryCount mismatch"
        );
        assert_eq!(
            agent.max_alligator_cooldown_until_ms(),
            unwrap_u64(&st_obj["alligatorCooldownUntilMs"]),
            "step {idx} ({input_tag}): alligatorCooldownUntilMs mismatch"
        );
        let expected_best = unwrap_u32(&st_obj["bestAnchorId"]);
        assert_eq!(
            agent.best_anchor_id().unwrap_or(0),
            expected_best,
            "step {idx} ({input_tag}): bestAnchorId mismatch"
        );
        if expected_best > 0 {
            assert_eq!(
                agent.uplink_ewma_permille(expected_best),
                unwrap_u16(&st_obj["uplinkOkPermille"]),
                "step {idx} ({input_tag}): uplinkOkPermille mismatch"
            );
        }
    }

    assert_eq!(
        seen_inputs.len(),
        13,
        "expected all 13 AgentInput variants in node_agent.itf.json, got {seen_inputs:?}"
    );
}
