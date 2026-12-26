//! Strict zero-wildcard Quint ITF trace conformance test for `leased_phy_turnaround.qnt`
//! replayed directly against the shipped production [`BodyTransferFsm`] methods (`arm_rx_lease`,
//! `enqueue_fetch`, `mark_fetch_in_flight`, `is_leased_response`, `on_rx_body_chunk`,
//! `renew_rx_lease`, `take_completed_body`, `on_fetch_timeout`, `reset`).

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use meshanthrope_core::agent::body_transfer::{
    BodyChunkOutcome, BodyFetchStage, BodyTransferFsm, LeaseRenewOutcome, BODY_FETCH_TIMEOUT_MS,
};
use meshanthrope_core::agent::NodeUid;
use meshanthrope_core::dtn::Priority;
use meshanthrope_core::records::{BodyChunk, RecordIndex, MAX_RECORD_BODY_BYTES};
use meshanthrope_core::toa::PhyModulation;
use serde_json::Value;

const FREQ_WORK_HZ: u32 = 869_525_000;
const FREQ_SPLIT_HZ: u32 = 869_850_000;
const LOCAL_UID: u32 = 1;
const PEER_UID: u32 = 2;
const TEST_BODY_LEN: usize = 300; // 2 canonical 192 B chunks: 192 B + 108 B

fn phy_to_code(phy: PhyModulation) -> i64 {
    if phy == PhyModulation::SHORT_FAST {
        1
    } else {
        0
    }
}

fn freq_to_code(freq_hz: u32) -> i64 {
    if freq_hz == FREQ_SPLIT_HZ {
        1
    } else {
        0
    }
}

fn parse_itf_int(val: &Value) -> i64 {
    if let Some(n) = val.as_i64() {
        return n;
    }
    if let Some(obj) = val.as_object() {
        if let Some(s) = obj.get("#bigint").and_then(|v| v.as_str()) {
            return s.parse::<i64>().expect("valid #bigint");
        }
    }
    panic!("expected ITF integer, got {val}");
}

fn parse_itf_bool(val: &Value) -> bool {
    val.as_bool()
        .unwrap_or_else(|| panic!("expected ITF bool, got {val}"))
}

fn parse_itf_tag(val: &Value) -> &str {
    val.get("tag")
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("expected ITF tagged union, got {val}"))
}

fn make_test_index() -> RecordIndex {
    RecordIndex {
        record_id: [0x5A; 16],
        origin_uid: PEER_UID,
        ts_delta_ms: 100,
        kind: 1,
        scope_id: 1,
        key: 0,
        version: 1,
        recipient_tag: LOCAL_UID,
        flags: 0,
        body_len: TEST_BODY_LEN as u16,
    }
}

fn make_chunk_bytes(chunk_idx: u8) -> (BodyChunk, &'static [u8]) {
    static CHUNK0: [u8; 192] = [0xA1; 192];
    static CHUNK1: [u8; 108] = [0xB2; 108];
    let chunk = BodyChunk {
        record_id: [0x5A; 16],
        chunk_idx,
        total_chunks: 2,
        total_body_len: TEST_BODY_LEN as u16,
    };
    if chunk_idx == 0 {
        (chunk, &CHUNK0)
    } else {
        (chunk, &CHUNK1)
    }
}

#[test]
fn leased_phy_turnaround_itf_trace_conforms_to_body_transfer_fsm() {
    let trace_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../formal/quint/traces/leased_phy_turnaround.itf.json");
    let raw = fs::read_to_string(&trace_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", trace_path.display()));
    let trace: Value = serde_json::from_str(&raw).expect("valid ITF JSON");

    let vars: Vec<&str> = trace
        .get("vars")
        .and_then(|v| v.as_array())
        .expect("ITF vars header")
        .iter()
        .map(|v| v.as_str().expect("var name"))
        .collect();
    let expected_vars = [
        "airChunkFreq",
        "airChunkIdx",
        "airChunkInFlight",
        "airChunkPhy",
        "lastAction",
        "reqBodyComplete",
        "reqBodyMissingEmitted",
        "reqChunksReceived",
        "reqFreq",
        "reqLeaseActive",
        "reqPhy",
        "reqRetries",
        "respBurstActive",
        "respFreq",
        "respNextChunk",
        "respPhy",
    ];
    for v in expected_vars {
        assert!(vars.contains(&v), "missing expected ITF var {v}");
    }
    assert_eq!(vars.len(), expected_vars.len(), "unexpected extra ITF vars");

    let states = trace
        .get("states")
        .and_then(|v| v.as_array())
        .expect("ITF states array");
    assert!(states.len() >= 10, "expected non-trivial witness trace");

    let mut fsm = BodyTransferFsm::new();
    let mut now_ms: u64 = 1_000;
    let mut resp_phy = PhyModulation::EU_DEF_FAST;
    let mut resp_freq = FREQ_WORK_HZ;
    let mut resp_burst_active = false;
    let mut resp_next_chunk: i64 = 0;
    let mut air_chunk: Option<(i64, PhyModulation, u32)> = None;
    let mut req_chunks_received: u8 = 0;
    let mut req_body_complete = false;
    let mut req_body_missing_emitted = false;
    let mut req_retries: u8 = 0;
    let mut seen_actions = BTreeSet::new();

    for (idx, st) in states.iter().enumerate() {
        let action_tag = parse_itf_tag(st.get("lastAction").expect("lastAction"));
        seen_actions.insert(action_tag.to_string());

        let exp_req_phy = parse_itf_int(st.get("reqPhy").expect("reqPhy"));
        let exp_req_freq = parse_itf_int(st.get("reqFreq").expect("reqFreq"));
        let exp_req_lease = parse_itf_bool(st.get("reqLeaseActive").expect("reqLeaseActive"));
        let exp_req_chunks = parse_itf_int(st.get("reqChunksReceived").expect("reqChunksReceived"));
        let exp_req_complete = parse_itf_bool(st.get("reqBodyComplete").expect("reqBodyComplete"));
        let exp_req_missing = parse_itf_bool(
            st.get("reqBodyMissingEmitted")
                .expect("reqBodyMissingEmitted"),
        );
        let exp_req_retries = parse_itf_int(st.get("reqRetries").expect("reqRetries"));
        let exp_resp_active = parse_itf_bool(st.get("respBurstActive").expect("respBurstActive"));
        let exp_resp_phy = parse_itf_int(st.get("respPhy").expect("respPhy"));
        let exp_resp_freq = parse_itf_int(st.get("respFreq").expect("respFreq"));
        let exp_resp_next_chunk = parse_itf_int(st.get("respNextChunk").expect("respNextChunk"));
        let exp_air_in_flight =
            parse_itf_bool(st.get("airChunkInFlight").expect("airChunkInFlight"));
        let exp_air_idx = parse_itf_int(st.get("airChunkIdx").expect("airChunkIdx"));
        let exp_air_phy = parse_itf_int(st.get("airChunkPhy").expect("airChunkPhy"));
        let exp_air_freq = parse_itf_int(st.get("airChunkFreq").expect("airChunkFreq"));

        match action_tag {
            "ActInit" => {
                assert_eq!(idx, 0);
            }
            "ActStartLeasedTransfer" => {
                now_ms += 100;
                assert!(fsm.enqueue_fetch(
                    PEER_UID,
                    1,
                    make_test_index(),
                    LOCAL_UID,
                    Priority::P1Standard,
                    |_| true,
                ));
                fsm.mark_fetch_in_flight(0, now_ms);
                let lease = fsm
                    .arm_rx_lease(
                        FREQ_SPLIT_HZ,
                        PhyModulation::SHORT_FAST,
                        NodeUid(PEER_UID),
                        now_ms,
                        1_000,
                        true,
                    )
                    .expect("arm_rx_lease must arm RxPhyLease");
                assert_eq!(lease.freq_hz, FREQ_SPLIT_HZ);
                assert_eq!(lease.phy, PhyModulation::SHORT_FAST);
                req_chunks_received = 0;
                req_body_complete = false;
                req_body_missing_emitted = false;
                req_retries = 0;
                resp_phy = PhyModulation::SHORT_FAST;
                resp_freq = FREQ_SPLIT_HZ;
                resp_burst_active = true;
                resp_next_chunk = 0;
                air_chunk = None;
            }
            "ActRespEmitChunk" => {
                assert!(resp_burst_active);
                air_chunk = Some((resp_next_chunk, resp_phy, resp_freq));
                resp_next_chunk += 1;
                if resp_next_chunk == 2 {
                    resp_burst_active = false;
                    resp_phy = PhyModulation::EU_DEF_FAST;
                    resp_freq = FREQ_WORK_HZ;
                }
            }
            "ActReqRxChunk" => {
                now_ms += 200;
                let (chunk_idx, c_phy, c_freq) = air_chunk.take().expect("air_chunk in flight");
                assert!(
                    fsm.is_leased_response(PEER_UID, c_phy, c_freq, now_ms),
                    "step {idx}: active RxPhyLease must match responder chunk"
                );
                let prev_until = fsm.rx_lease().expect("active RxPhyLease").until_ms;
                let (chunk, bytes) = make_chunk_bytes(chunk_idx as u8);
                match fsm.on_rx_body_chunk(now_ms, chunk, bytes) {
                    BodyChunkOutcome::RequestNextChunk { slot_idx, .. } => {
                        let mut renew_called = false;
                        let r = fsm.renew_rx_lease(now_ms, c_phy, 1_000, true, |f, p, next| {
                            renew_called = true;
                            assert_eq!(f, FREQ_SPLIT_HZ);
                            assert_eq!(p, PhyModulation::SHORT_FAST);
                            assert!(next >= prev_until);
                            true
                        });
                        assert!(renew_called && matches!(r, LeaseRenewOutcome::Renewed(_)));
                        let mask = match fsm.fetch_slot(slot_idx).unwrap().stage {
                            BodyFetchStage::InFlight { received_mask, .. } => received_mask,
                            BodyFetchStage::Queued { .. } => panic!("expected InFlight"),
                        };
                        req_chunks_received = mask.count_ones() as u8;
                    }
                    BodyChunkOutcome::Completed { slot_idx, .. } => {
                        let mut out = [0u8; MAX_RECORD_BODY_BYTES];
                        let (_, _, len) = fsm
                            .take_completed_body(slot_idx, &mut out)
                            .expect("completed body");
                        assert_eq!(len, TEST_BODY_LEN);
                        assert_eq!(&out[..192], &[0xA1; 192]);
                        assert_eq!(&out[192..TEST_BODY_LEN], &[0xB2; 108]);
                        req_chunks_received = 2;
                        req_body_complete = true;
                    }
                    other => panic!("step {idx}: unexpected BodyChunkOutcome {other:?}"),
                }
            }
            "ActChunkDrop" => {
                assert!(air_chunk.take().is_some());
            }
            "ActReqTimeoutRetry" => {
                now_ms += BODY_FETCH_TIMEOUT_MS + 100;
                assert!(
                    fsm.on_fetch_timeout(now_ms, 0, 1).is_none(),
                    "step {idx}: retryable timeout must not exhaust"
                );
                req_retries = fsm.fetch_slot(0).expect("slot still queued").retries;
                fsm.mark_fetch_in_flight(0, now_ms);
                let lease = fsm
                    .arm_rx_lease(
                        FREQ_SPLIT_HZ,
                        PhyModulation::SHORT_FAST,
                        NodeUid(PEER_UID),
                        now_ms,
                        1_000,
                        true,
                    )
                    .expect("retry must re-arm RxPhyLease");
                assert_eq!(lease.freq_hz, FREQ_SPLIT_HZ);
                resp_phy = PhyModulation::SHORT_FAST;
                resp_freq = FREQ_SPLIT_HZ;
                resp_burst_active = true;
                resp_next_chunk = i64::from(req_chunks_received);
            }
            "ActReqTimeoutExhausted" => {
                now_ms += BODY_FETCH_TIMEOUT_MS + 100;
                let missing = fsm.on_fetch_timeout(now_ms, 0, 1);
                assert!(
                    missing.is_some(),
                    "step {idx}: terminal timeout must emit RecordBodyMissing"
                );
                req_body_missing_emitted = true;
                resp_burst_active = false;
                resp_phy = PhyModulation::EU_DEF_FAST;
                resp_freq = FREQ_WORK_HZ;
            }
            "ActReset" => {
                fsm.reset();
                req_chunks_received = 0;
                req_body_complete = false;
                req_body_missing_emitted = false;
                req_retries = 0;
                resp_phy = PhyModulation::EU_DEF_FAST;
                resp_freq = FREQ_WORK_HZ;
                resp_burst_active = false;
                resp_next_chunk = 0;
                air_chunk = None;
            }
            other => panic!("unexpected leased_phy_turnaround ITF action: {other}"),
        }

        let (cur_phy, cur_freq) = if let Some(lease) = fsm.rx_lease() {
            (lease.phy, lease.freq_hz)
        } else {
            (PhyModulation::EU_DEF_FAST, FREQ_WORK_HZ)
        };
        assert_eq!(phy_to_code(cur_phy), exp_req_phy, "step {idx}: reqPhy");
        assert_eq!(freq_to_code(cur_freq), exp_req_freq, "step {idx}: reqFreq");
        assert_eq!(
            fsm.rx_lease().is_some(),
            exp_req_lease,
            "step {idx}: reqLease"
        );
        assert_eq!(
            i64::from(req_chunks_received),
            exp_req_chunks,
            "step {idx}: reqChunks"
        );
        assert_eq!(
            req_body_complete, exp_req_complete,
            "step {idx}: reqComplete"
        );
        assert_eq!(
            req_body_missing_emitted, exp_req_missing,
            "step {idx}: reqMissing"
        );
        assert_eq!(
            i64::from(req_retries),
            exp_req_retries,
            "step {idx}: reqRetries"
        );
        assert_eq!(resp_burst_active, exp_resp_active, "step {idx}: respBurst");
        assert_eq!(phy_to_code(resp_phy), exp_resp_phy, "step {idx}: respPhy");
        assert_eq!(
            freq_to_code(resp_freq),
            exp_resp_freq,
            "step {idx}: respFreq"
        );
        assert_eq!(
            resp_next_chunk, exp_resp_next_chunk,
            "step {idx}: respNextChunk"
        );
        assert_eq!(
            air_chunk.is_some(),
            exp_air_in_flight,
            "step {idx}: airChunkInFlight"
        );
        if let Some((c_idx, c_phy, c_freq)) = air_chunk {
            assert_eq!(c_idx, exp_air_idx, "step {idx}: airChunkIdx");
            assert_eq!(phy_to_code(c_phy), exp_air_phy, "step {idx}: airChunkPhy");
            assert_eq!(
                freq_to_code(c_freq),
                exp_air_freq,
                "step {idx}: airChunkFreq"
            );
        }
    }

    assert_eq!(
        seen_actions.len(),
        8,
        "witness trace must cover all 8 actions: {seen_actions:?}"
    );
}

#[test]
fn body_transfer_fsm_handles_rejected_renewal_expiry_and_late_completion() {
    let mut fsm = BodyTransferFsm::new();
    let armed = fsm
        .arm_rx_lease(
            FREQ_SPLIT_HZ,
            PhyModulation::SHORT_FAST,
            NodeUid(PEER_UID),
            1_000,
            1_000,
            true,
        )
        .expect("arm initial lease");

    // Rejected OutputSink renewal leaves prior lease untouched (`AGENTS.md` §5.5).
    let rej = fsm.renew_rx_lease(1_500, PhyModulation::SHORT_FAST, 1_000, true, |_, _, _| {
        false
    });
    assert_eq!(rej, LeaseRenewOutcome::OutputRejected);
    assert_eq!(fsm.rx_lease(), Some(armed));

    // Successful renewal advances `until_ms` bounded by `hard_ceiling_ms`.
    let ok = fsm.renew_rx_lease(1_500, PhyModulation::SHORT_FAST, 1_000, true, |_, _, _| {
        true
    });
    assert!(matches!(ok, LeaseRenewOutcome::Renewed(l) if l.until_ms == 2_500));

    // Past the 4 s hard ceiling (`5_000 ms`), renewal expires & clears lease.
    let exp = fsm.renew_rx_lease(5_000, PhyModulation::SHORT_FAST, 1_000, true, |_, _, _| {
        true
    });
    assert_eq!(exp, LeaseRenewOutcome::CeilingExpired);
    assert!(fsm.rx_lease().is_none());

    // Late completion after expiry/release is cleanly ignored by `is_leased_response`.
    assert!(!fsm.is_leased_response(PEER_UID, PhyModulation::SHORT_FAST, FREQ_SPLIT_HZ, 5_100));
}
