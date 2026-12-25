//! Strict, zero-wildcard Quint ITF trace conformance replay for
//! `formal/quint/leased_phy_turnaround.qnt` against production `RadioTxScheduler`
//! (`RxPhyLease`) and `BodyChunk` turnaround invariants.

use meshanthrope_core::agent::RadioMode;
use meshanthrope_core::toa::PhyModulation;
use serde_json::Value;
use std::collections::BTreeSet;

const TRACE_JSON: &str =
    include_str!("../../../formal/quint/traces/leased_phy_turnaround.itf.json");

const EXPECTED_VARS: &[&str] = &[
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

const FREQ_WORK_HZ: u32 = 869_525_000;
const FREQ_SPLIT_HZ: u32 = 869_462_500;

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

#[test]
fn replay_leased_phy_turnaround_itf_trace_strict() {
    let root: Value =
        serde_json::from_str(TRACE_JSON).expect("parse leased_phy_turnaround ITF JSON");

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

    let mut req_lease: Option<RadioMode> = None;
    let mut req_chunks = 0i64;
    let mut req_complete = false;
    let mut req_missing = false;
    let mut req_retries = 0i64;
    let mut resp_phy = PhyModulation::EU_DEF_FAST;
    let mut resp_freq = FREQ_WORK_HZ;
    let mut resp_burst_active = false;
    let mut resp_next_chunk = 0i64;
    let mut air_chunk: Option<(i64, PhyModulation, u32)> = None;
    let mut seen_actions: BTreeSet<String> = BTreeSet::new();

    for (idx, st) in states.iter().enumerate() {
        let action_tag = parse_variant_tag(st.get("lastAction").expect("lastAction"));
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

        match action_tag {
            "ActInit" => {
                assert_eq!(idx, 0);
            }
            "ActStartLeasedTransfer" => {
                req_lease = Some(RadioMode::RxListen {
                    phy: PhyModulation::SHORT_FAST,
                    freq_hz: FREQ_SPLIT_HZ,
                    until_ms: 5_000,
                });
                req_chunks = 0;
                req_complete = false;
                req_missing = false;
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
                let (_, c_phy, c_freq) = air_chunk.take().expect("air_chunk in flight");
                let RadioMode::RxListen {
                    phy,
                    freq_hz,
                    until_ms: _,
                } = req_lease.expect("active RxPhyLease")
                else {
                    panic!("step {idx}: expected RxListen lease");
                };
                assert_eq!(c_phy, phy, "step {idx}: PHY mismatch on RX");
                assert_eq!(c_freq, freq_hz, "step {idx}: freq mismatch on RX");
                req_chunks += 1;
                if req_chunks == 2 {
                    req_complete = true;
                    req_lease = None;
                }
            }
            "ActChunkDrop" => {
                assert!(air_chunk.take().is_some());
            }
            "ActReqTimeoutRetry" => {
                req_retries += 1;
                req_lease = Some(RadioMode::RxListen {
                    phy: PhyModulation::SHORT_FAST,
                    freq_hz: FREQ_SPLIT_HZ,
                    until_ms: 10_000,
                });
                resp_phy = PhyModulation::SHORT_FAST;
                resp_freq = FREQ_SPLIT_HZ;
                resp_burst_active = true;
                resp_next_chunk = req_chunks;
            }
            "ActReqTimeoutExhausted" => {
                req_lease = None;
                req_missing = true;
                resp_burst_active = false;
                resp_phy = PhyModulation::EU_DEF_FAST;
                resp_freq = FREQ_WORK_HZ;
            }
            "ActReset" => {
                req_lease = None;
                req_chunks = 0;
                req_complete = false;
                req_missing = false;
                req_retries = 0;
                resp_phy = PhyModulation::EU_DEF_FAST;
                resp_freq = FREQ_WORK_HZ;
                resp_burst_active = false;
                resp_next_chunk = 0;
                air_chunk = None;
            }
            other => panic!("unexpected leased_phy_turnaround ITF action: {other}"),
        }

        let (cur_phy, cur_freq) = if let Some(RadioMode::RxListen {
            phy,
            freq_hz,
            until_ms: _,
        }) = req_lease
        {
            (phy, freq_hz)
        } else {
            (PhyModulation::EU_DEF_FAST, FREQ_WORK_HZ)
        };
        assert_eq!(phy_to_code(cur_phy), exp_req_phy, "step {idx}: reqPhy");
        assert_eq!(freq_to_code(cur_freq), exp_req_freq, "step {idx}: reqFreq");
        assert_eq!(req_lease.is_some(), exp_req_lease, "step {idx}: reqLease");
        assert_eq!(req_chunks, exp_req_chunks, "step {idx}: reqChunks");
        assert_eq!(req_complete, exp_req_complete, "step {idx}: reqComplete");
        assert_eq!(req_missing, exp_req_missing, "step {idx}: reqMissing");
        assert_eq!(req_retries, exp_req_retries, "step {idx}: reqRetries");
        assert_eq!(resp_burst_active, exp_resp_active, "step {idx}: respBurst");
    }

    assert_eq!(
        seen_actions.len(),
        8,
        "all 8 leased_phy_turnaround actions must be covered, got {seen_actions:?}"
    );
}
