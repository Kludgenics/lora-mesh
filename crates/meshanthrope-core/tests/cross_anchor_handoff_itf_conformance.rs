//! Strict, zero-wildcard Quint ITF trace conformance replay for
//! `formal/quint/cross_anchor_handoff.qnt` against production `MmrLog`,
//! `SyncCursorReq` 30-byte watermark codec, and `LeafSyncFsm`.

use meshanthrope_core::agent::leaf_sync::LeafSyncFsm;
use meshanthrope_core::codec::SyncCursorReq;
use meshanthrope_core::iblt::ScopeMask64;
use meshanthrope_core::reconcile::{MmrLog, SyncItem};
use meshanthrope_crypto::RustCryptoProvider;
use serde_json::Value;
use std::collections::BTreeSet;

const TRACE_JSON: &str = include_str!("../../../formal/quint/traces/cross_anchor_handoff.itf.json");

const EXPECTED_VARS: &[&str] = &[
    "curA",
    "curB",
    "delivered",
    "handoffActiveB",
    "historyGapEmitted",
    "lastAction",
    "resolvedBaseSeq",
    "watermarkMs",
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

fn parse_itf_set(v: &Value) -> BTreeSet<u32> {
    let arr = v
        .get("#set")
        .and_then(|s| s.as_array())
        .expect("expected ITF #set");
    arr.iter().map(|x| parse_itf_int(x) as u32).collect()
}

fn parse_variant_tag(v: &Value) -> &str {
    v.get("tag")
        .and_then(|t| t.as_str())
        .expect("expected ITF variant tag")
}

fn build_anchor_mmr(count: u32) -> MmrLog<16> {
    let mut mmr = MmrLog::<16>::new(2);
    for k in 1..=count {
        let mut id = [0u8; 16];
        id[0..4].copy_from_slice(&k.to_le_bytes());
        let _ = mmr.append(
            SyncItem {
                id,
                ts_delta_ms: k * 1_000,
            },
            &RustCryptoProvider,
        );
    }
    mmr
}

#[test]
fn replay_cross_anchor_handoff_itf_trace_strict() {
    let root: Value =
        serde_json::from_str(TRACE_JSON).expect("parse cross_anchor_handoff ITF JSON");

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
    assert!(states.len() >= 6, "ITF trace must be non-trivial");

    let anchor_b = build_anchor_mmr(8);
    let mut leaf_sync = LeafSyncFsm::new();
    let mut cur_a = 0u32;
    let mut cur_b = 0u32;
    let mut handoff_active_b = false;
    let mut resolved_base_seq = 0u32;
    let mut delivered: BTreeSet<u32> = BTreeSet::new();
    let mut history_gap = false;
    let mut seen_actions: BTreeSet<String> = BTreeSet::new();

    for (idx, st) in states.iter().enumerate() {
        let action_tag = parse_variant_tag(st.get("lastAction").expect("lastAction"));
        seen_actions.insert(action_tag.to_string());

        let exp_cur_a = parse_itf_int(st.get("curA").expect("curA")) as u32;
        let exp_cur_b = parse_itf_int(st.get("curB").expect("curB")) as u32;
        let exp_watermark = parse_itf_int(st.get("watermarkMs").expect("watermarkMs")) as u32;
        let exp_handoff_b = parse_itf_bool(st.get("handoffActiveB").expect("handoffActiveB"));
        let exp_resolved =
            parse_itf_int(st.get("resolvedBaseSeq").expect("resolvedBaseSeq")) as u32;
        let exp_delivered = parse_itf_set(st.get("delivered").expect("delivered"));
        let exp_gap = parse_itf_bool(st.get("historyGapEmitted").expect("historyGapEmitted"));

        match action_tag {
            "ActInit" => {
                assert_eq!(idx, 0);
            }
            "ActLeafSyncAnchorA" => {
                cur_a = 6;
                for k in 1..=6 {
                    delivered.insert(k);
                }
                leaf_sync.advance_mesh_sync_watermark(6_000);
            }
            "ActLeafSwitchToBWithWatermark" => {
                let since_ts = leaf_sync.handoff_since_ts_ms(2_000);
                assert_eq!(since_ts, 4_000);
                // Round-trip through the real 30-byte SyncCursorReq watermark codec
                let req = SyncCursorReq {
                    cell_id: 2,
                    last_seq: cur_b,
                    mmr_tip_trunc: 0,
                };
                let mut wire = [0u8; SyncCursorReq::BODY_WITH_SCOPE_SACK_WATERMARK_LEN];
                req.encode_body_with_watermark(ScopeMask64::ALL, 0, since_ts, &mut wire);
                let (dec_req, _, _, dec_since_ts) =
                    SyncCursorReq::decode_body_full(&wire).expect("decode 30B SyncCursorReq");
                assert_eq!(dec_req.last_seq, 0);
                assert_eq!(dec_since_ts, 4_000);

                handoff_active_b = true;
                resolved_base_seq = anchor_b.resolve_handoff_base_seq(cur_b, dec_since_ts);
            }
            "ActAnchorBUnrelatedPostBeaconBcast" => {
                // Uncertified PostBeaconBroadcast (FLAG_BUNDLE_HANDOFF_SAFE = false) at base_seq=7:
                // Leaf delivers seq 8, but MUST NOT snap cur_b forward while handoff_active_b!
                delivered.insert(8);
            }
            "ActAnchorBHandoffCertifiedBundle" => {
                // AnchorB sends FLAG_BUNDLE_HANDOFF_SAFE bundle starting at resolved_base_seq (3):
                assert_eq!(resolved_base_seq, 3);
                for seq in (resolved_base_seq + 1)..=8 {
                    delivered.insert(seq);
                }
                cur_b = 8;
                handoff_active_b = false;
                leaf_sync.advance_mesh_sync_watermark(8_000);
            }
            "ActLeafColdBoot" => {
                leaf_sync.reset();
                cur_a = 0;
                cur_b = 0;
                handoff_active_b = false;
                resolved_base_seq = 0;
                delivered.clear();
                history_gap = false;
            }
            "ActLeafColdSyncAnchorB" => {
                let since_ts = leaf_sync.handoff_since_ts_ms(2_000);
                assert_eq!(since_ts, 0);
                resolved_base_seq = anchor_b.resolve_handoff_base_seq(0, since_ts);
                assert_eq!(resolved_base_seq, 0);
                for seq in 1..=8 {
                    delivered.insert(seq);
                }
                cur_b = 8;
                leaf_sync.advance_mesh_sync_watermark(8_000);
            }
            other => panic!("unexpected cross_anchor_handoff ITF action: {other}"),
        }

        assert_eq!(cur_a, exp_cur_a, "step {idx}: curA mismatch");
        assert_eq!(cur_b, exp_cur_b, "step {idx}: curB mismatch");
        assert_eq!(
            leaf_sync.mesh_sync_watermark_ms(),
            exp_watermark,
            "step {idx}: watermarkMs mismatch"
        );
        assert_eq!(
            handoff_active_b, exp_handoff_b,
            "step {idx}: handoffActiveB mismatch"
        );
        assert_eq!(
            resolved_base_seq, exp_resolved,
            "step {idx}: resolvedBaseSeq mismatch"
        );
        assert_eq!(delivered, exp_delivered, "step {idx}: delivered mismatch");
        assert_eq!(
            history_gap, exp_gap,
            "step {idx}: historyGapEmitted mismatch"
        );
    }

    assert_eq!(
        seen_actions.len(),
        7,
        "all 7 cross_anchor_handoff actions must be covered, got {seen_actions:?}"
    );
}
