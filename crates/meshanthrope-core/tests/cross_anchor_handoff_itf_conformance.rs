//! Strict, zero-wildcard Quint ITF trace conformance replay for
//! `formal/quint/cross_anchor_handoff.qnt` against production `MmrLog`,
//! `SyncCursorReq` 30-byte watermark codec, `LeafSyncFsm`, and `CursorHandoffOwner`.

use meshanthrope_core::agent::cursor_handoff::{
    CoalesceRequest, CursorHandoffOwner, PendingBatchRange,
};
use meshanthrope_core::agent::discovery_join::ActiveUplinkProtection;
use meshanthrope_core::agent::leaf_sync::LeafSyncFsm;
use meshanthrope_core::codec::{FramePayloadWriter, SyncCursorReq, SyncCursorReqBuilder};
use meshanthrope_core::iblt::ScopeMask64;
use meshanthrope_core::reconcile::{MmrLog, SyncItem};
use meshanthrope_core::ulp::RtcBeaconCache;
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
    let mut ulp_cache = RtcBeaconCache::EMPTY;
    let mut leaf_handoff = CursorHandoffOwner::new();
    let mut anchor_b_handoff = CursorHandoffOwner::new();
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
                let no_prot = ActiveUplinkProtection {
                    best_anchor_cell_id: None,
                    best_micro_cell_id: None,
                    micro_upstream_cell_id: None,
                };
                let outcome = leaf_handoff.ingest_bundle_batch(
                    1, 101, false, 0, 6, true, false, false, true, true, no_prot,
                );
                assert!(outcome.role_consistent);
                assert!(outcome.history_gap.is_none());
                assert_eq!(outcome.new_cursor, 6);
                for k in 1..=6 {
                    delivered.insert(k);
                }
                leaf_sync.advance_mesh_sync_watermark(6_000);
            }
            "ActLeafSwitchToBWithWatermark" => {
                let since_ts = leaf_sync.handoff_since_ts_ms(2_000);
                assert_eq!(since_ts, 4_000);
                let cur_b = leaf_handoff.leaf_cursor(2);
                // Round-trip through the real 30-byte SyncCursorReq watermark codec
                let mut writer = FramePayloadWriter::<
                    { SyncCursorReq::BODY_WITH_SCOPE_SACK_WATERMARK_LEN },
                >::new();
                SyncCursorReqBuilder::new(2, cur_b, 0)
                    .with_watermark(ScopeMask64::ALL, 0, since_ts)
                    .encode_body_into(&mut writer)
                    .expect("encode 30B SyncCursorReq");
                let (dec_req, _, dec_sack, dec_since_ts) =
                    SyncCursorReq::decode_body_full(writer.as_slice())
                        .expect("decode 30B SyncCursorReq");
                assert_eq!(dec_req.last_seq, 0);
                assert_eq!(dec_since_ts, 4_000);

                let no_prot = ActiveUplinkProtection {
                    best_anchor_cell_id: None,
                    best_micro_cell_id: None,
                    micro_upstream_cell_id: None,
                };
                let idx_b = leaf_handoff
                    .upsert_anchor(2, 102, false, no_prot, true, true, false)
                    .expect("slot for anchor B");
                leaf_handoff.arm_handoff_watermark(idx_b);

                resolved_base_seq =
                    anchor_b.resolve_handoff_base_seq(dec_req.last_seq, dec_since_ts);
                assert!(anchor_b_handoff.record_coalesce_pull(
                    CoalesceRequest {
                        seq: resolved_base_seq,
                        scope_mask: ScopeMask64::ALL,
                        sack_bitmap: dec_sack,
                    },
                    dec_since_ts,
                ));
            }
            "ActAnchorBUnrelatedPostBeaconBcast" => {
                // Uncertified PostBeaconBroadcast (FLAG_BUNDLE_HANDOFF_SAFE = false) at base_seq=7:
                // AnchorB MUST NOT mark base_seq=7 as handoff-safe while resolved_base_seq=3 is coalesced,
                // and Leaf delivers seq 8 (buffered in pending_batches) without snapping cur_b!
                assert!(!anchor_b_handoff.is_handoff_safe_for_base(7));
                let no_prot = ActiveUplinkProtection {
                    best_anchor_cell_id: None,
                    best_micro_cell_id: None,
                    micro_upstream_cell_id: None,
                };
                let outcome = leaf_handoff.ingest_bundle_batch(
                    2, 102, false, 7, 8, true, false, false, true, true, no_prot,
                );
                assert!(outcome.role_consistent);
                assert!(outcome.history_gap.is_none());
                assert_eq!(outcome.new_cursor, 0);
                let idx_b = leaf_handoff.find_idx_by_cell(2).expect("anchor B present");
                assert_eq!(
                    leaf_handoff.slot(idx_b).unwrap().pending_batches[0],
                    Some(PendingBatchRange {
                        start_seq: 7,
                        end_seq: 8
                    })
                );
                delivered.insert(8);
            }
            "ActAnchorBHandoffCertifiedBundle" => {
                // AnchorB flushes CoalesceWindow with best_cursor == 3 and handoff-safe certification:
                let win = anchor_b_handoff.take_coalesce_window();
                assert_eq!(win.select_max_info_gain_base(0, 8, 8), Some(3));
                assert!(win.is_handoff_safe_for_base(resolved_base_seq));
                assert_eq!(resolved_base_seq, 3);

                let no_prot = ActiveUplinkProtection {
                    best_anchor_cell_id: None,
                    best_micro_cell_id: None,
                    micro_upstream_cell_id: None,
                };
                let outcome = leaf_handoff.ingest_bundle_batch(
                    2,
                    102,
                    false,
                    resolved_base_seq,
                    8,
                    true,
                    true,
                    false,
                    true,
                    true,
                    no_prot,
                );
                assert!(outcome.role_consistent);
                assert!(outcome.history_gap.is_none());
                assert_eq!(outcome.new_cursor, 8);
                for seq in (resolved_base_seq + 1)..=8 {
                    delivered.insert(seq);
                }
                leaf_sync.advance_mesh_sync_watermark(8_000);
            }
            "ActLeafColdBoot" => {
                leaf_sync.reset(&mut ulp_cache);
                leaf_handoff.reset();
                anchor_b_handoff.reset();
                resolved_base_seq = 0;
                delivered.clear();
                history_gap = false;
            }
            "ActLeafColdSyncAnchorB" => {
                let since_ts = leaf_sync.handoff_since_ts_ms(2_000);
                assert_eq!(since_ts, 0);
                resolved_base_seq = anchor_b.resolve_handoff_base_seq(0, since_ts);
                assert_eq!(resolved_base_seq, 0);
                let no_prot = ActiveUplinkProtection {
                    best_anchor_cell_id: None,
                    best_micro_cell_id: None,
                    micro_upstream_cell_id: None,
                };
                let outcome = leaf_handoff.ingest_bundle_batch(
                    2, 102, false, 0, 8, true, false, false, true, true, no_prot,
                );
                assert!(outcome.role_consistent);
                assert!(outcome.history_gap.is_none());
                assert_eq!(outcome.new_cursor, 8);
                for seq in 1..=8 {
                    delivered.insert(seq);
                }
                leaf_sync.advance_mesh_sync_watermark(8_000);
            }
            other => panic!("unexpected cross_anchor_handoff ITF action: {other}"),
        }

        let cur_a = leaf_handoff.leaf_cursor(1);
        let cur_b = leaf_handoff.leaf_cursor(2);
        let handoff_active_b = leaf_handoff
            .find_idx_by_cell(2)
            .and_then(|i| leaf_handoff.slot(i))
            .is_some_and(|s| s.handoff_watermark_active);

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
