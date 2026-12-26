//! Strict, zero-wildcard Quint ITF trace conformance replay for
//! `formal/quint/micro_anchor_tier.qnt` against production `meshanthrope-core`
//! primitives:
//! - `MicroAnchorProxyPolicy` (`validate_unicast_pull` 1-hop leaf admission,
//!   `MultiHopMicroAnchorChainingForbidden` rejection, `!emits_periodic_beacon()`),
//! - `check_tx_legal` + `default_eu868_buckets()` + `phy_toa_us` / `phy_toa_ms_ceil`
//!   across orthogonal `EuSubBand::H1_7` (`869.525 MHz`, `ShortFast` 152 ms, 10% DC)
//!   and `EuSubBand::H1_4` (`867.500 MHz`, `FSK_50K` 40 ms / 39,200 us, 1% DC),
//! - `SingleFlightTimer` local-slot reap back to `TIER_WIDE` before `EpHilltopWindow`,
//! - `ScopedRecordStore` end-to-end convergence and commit-after-acceptance retention.

use meshanthrope_core::agent::sync_schedule::SingleFlightTimer;
use meshanthrope_core::agent::RadioMode;
use meshanthrope_core::codec::{MsgType, SyncCursorReq};
use meshanthrope_core::reconcile::{MicroAnchorProxyPolicy, NodeRoleKind, ProxyPolicyError};
use meshanthrope_core::records::{
    RecordIndex, ScopedRecordStore, StorePolicy, RECORD_FLAG_INLINE_BODY,
};
use meshanthrope_core::regulatory::{
    check_tx_legal, default_eu868_buckets, default_us915_dwell_buckets, SimRegime,
};
use meshanthrope_core::toa::{phy_toa_ms_ceil, phy_toa_us, PhyModulation};
use meshanthrope_crypto::RustCryptoProvider;
use serde_json::Value;
use std::collections::BTreeSet;

const TRACE_JSON: &str = include_str!("../../../formal/quint/traces/micro_anchor_tier.itf.json");

const EXPECTED_VARS: &[&str] = &[
    "acceptedLeafUplinks",
    "chainingRejectCount",
    "deafAtHilltopWindow",
    "epochPhase",
    "hilltopSet",
    "lastAction",
    "leaf1AttemptedSlot",
    "leaf1AwakeTier",
    "leaf1Misses",
    "leaf1Mode",
    "leaf1Set",
    "leaf2AttemptedSlot",
    "leaf2AwakeTier",
    "leaf2Set",
    "localBurstsThisEpoch",
    "localSlotReapArmed",
    "maxProxyHopsObserved",
    "microLocalTxEpochMs",
    "microOnline",
    "microRxAnyCheckIn",
    "microSet",
    "microTier",
    "pendingWideUplinks",
    "phyMismatchDetected",
    "wideUplinksThisEpoch",
];

const FREQ_WIDE_H17_HZ: u32 = 869_525_000;
const SUBBAND_H17: usize = 7;
const FREQ_LOCAL_H14_HZ: u32 = 867_500_000;
const SUBBAND_H14: usize = 4;
const MAX_LOCAL_MISSES: i64 = 2;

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

fn make_record(rec_num: u32) -> (RecordIndex, [u8; 8]) {
    let body = [rec_num as u8; 8];
    let origin_uid = if rec_num == 1 { 1 } else { 100 + rec_num };
    let record_id = RecordIndex::compute_record_id(origin_uid, 0x02, 1, 0, 0, &RustCryptoProvider);
    let idx = RecordIndex {
        record_id,
        origin_uid,
        kind: 0x02,
        scope_id: 1,
        key: 0,
        version: 0,
        ts_delta_ms: rec_num * 1_000,
        body_len: body.len() as u16,
        flags: RECORD_FLAG_INLINE_BODY,
        recipient_tag: 0,
    };
    (idx, body)
}

fn insert_set_into_store<const S: usize, const B: usize>(
    store: &mut ScopedRecordStore<S, B>,
    recs: &BTreeSet<u32>,
) {
    for &r in recs {
        let (idx, body) = make_record(r);
        let _ = store.insert(
            idx,
            &body,
            StorePolicy::AppendOnly,
            meshanthrope_core::records::RecordRetentionTier::Standard,
        );
    }
}

fn store_record_nums<const S: usize, const B: usize>(
    store: &ScopedRecordStore<S, B>,
) -> BTreeSet<u32> {
    let mut out = BTreeSet::new();
    for r in 1..=3 {
        let (idx, _) = make_record(r);
        if store.contains(&idx.record_id) {
            out.insert(r);
        }
    }
    out
}

fn radio_mode_to_tier(mode: RadioMode) -> i64 {
    match mode {
        RadioMode::Sleep | RadioMode::Cad => -1,
        RadioMode::RxListen { freq_hz, phy, .. } => {
            if freq_hz == FREQ_WIDE_H17_HZ && phy == PhyModulation::SHORT_FAST {
                0
            } else if freq_hz == FREQ_LOCAL_H14_HZ && phy == PhyModulation::FSK_50K {
                1
            } else {
                panic!("unexpected RxListen (freq={freq_hz}, phy={phy:?})");
            }
        }
    }
}

#[test]
fn replay_micro_anchor_tier_itf_trace_strict() {
    let root: Value = serde_json::from_str(TRACE_JSON).expect("parse micro_anchor_tier ITF JSON");

    let vars_arr = root
        .get("vars")
        .and_then(|v| v.as_array())
        .expect("ITF vars array");
    let actual_vars: Vec<&str> = vars_arr
        .iter()
        .map(|v| v.as_str().expect("var name string"))
        .collect();
    assert_eq!(actual_vars, EXPECTED_VARS, "ITF vars header mismatch");

    // Verify production FSK_50K and ShortFast ToA constants match Quint model constants!
    assert_eq!(phy_toa_us(PhyModulation::FSK_50K, 237), 39_200);
    assert_eq!(phy_toa_ms_ceil(PhyModulation::FSK_50K, 237), 40);

    let states = root
        .get("states")
        .and_then(|v| v.as_array())
        .expect("ITF states array");
    assert!(states.len() >= 30, "ITF trace must be non-trivial");

    let proxy_policy = MicroAnchorProxyPolicy::new_micro_anchor(20, 1);
    assert!(
        !proxy_policy.emits_periodic_beacon(),
        "MicroAnchor must never emit periodic beacons"
    );
    assert!(
        !proxy_policy.allows_flood_relay(),
        "MicroAnchor must never flood-relay"
    );

    let mut hilltop_store = ScopedRecordStore::<16, 512>::new();
    let mut micro_store = ScopedRecordStore::<16, 512>::new();
    let mut leaf1_store = ScopedRecordStore::<16, 512>::new();
    let mut leaf2_store = ScopedRecordStore::<16, 512>::new();
    insert_set_into_store(&mut hilltop_store, &[1u32].into_iter().collect());

    let mut hilltop_eu_buckets = default_eu868_buckets();
    let mut micro_eu_buckets = default_eu868_buckets();
    let mut leaf1_eu_buckets = default_eu868_buckets();
    let mut leaf2_eu_buckets = default_eu868_buckets();
    let mut dummy_us = default_us915_dwell_buckets();

    let mut now_ms = 1_000u64;
    let mut epoch_phase = "EpHilltopWindow";
    let mut micro_online = true;
    let mut micro_radio = RadioMode::RxListen {
        freq_hz: FREQ_WIDE_H17_HZ,
        phy: PhyModulation::SHORT_FAST,
        until_ms: u64::MAX,
    };
    let mut local_reap_timer = SingleFlightTimer::new();

    let mut accepted_leaf_uplinks: BTreeSet<u32> = BTreeSet::new();
    let mut pending_wide_uplinks: BTreeSet<u32> = BTreeSet::new();

    let mut leaf1_mode = "ModeLocal";
    let mut leaf1_radio = RadioMode::Sleep;
    let mut leaf1_misses = 0i64;
    let mut leaf1_attempted = false;
    let mut leaf2_radio = RadioMode::Sleep;
    let mut leaf2_attempted = false;

    let mut micro_rx_any_checkin = false;
    let mut local_bursts_epoch = 0i64;
    let mut wide_uplinks_epoch = 0i64;
    let mut micro_local_tx_epoch_ms = 0i64;
    let mut phy_mismatch_detected = false;
    let mut deaf_at_hilltop_window = false;
    let mut max_proxy_hops = 0i64;
    let mut chaining_reject_count = 0i64;

    let mut seen_actions: BTreeSet<String> = BTreeSet::new();

    for (idx, st) in states.iter().enumerate() {
        let action_tag = parse_variant_tag(st.get("lastAction").expect("lastAction"));
        seen_actions.insert(action_tag.to_string());
        now_ms += 500;

        match action_tag {
            "ActInit" => {
                assert_eq!(idx, 0);
            }
            "ActHilltopWideDeliver" => {
                let wide_toa_us = phy_toa_us(PhyModulation::SHORT_FAST, 180);
                assert_eq!(
                    check_tx_legal(
                        SimRegime::Eu868,
                        FREQ_WIDE_H17_HZ,
                        SUBBAND_H17,
                        1,
                        250,
                        wide_toa_us,
                        2_700,
                        0,
                        10,
                        false,
                        &mut hilltop_eu_buckets,
                        &mut dummy_us,
                    ),
                    Ok(())
                );
                if micro_online && radio_mode_to_tier(micro_radio) != 0 {
                    deaf_at_hilltop_window = true;
                }
                let h_recs = store_record_nums(&hilltop_store);
                if micro_online && radio_mode_to_tier(micro_radio) == 0 {
                    insert_set_into_store(&mut micro_store, &h_recs);
                }
                if leaf1_mode == "ModeWideFallback" {
                    insert_set_into_store(&mut leaf1_store, &h_recs);
                }
                for r in &h_recs {
                    pending_wide_uplinks.remove(r);
                }
                epoch_phase = "EpLocalCheckIn";
                leaf1_radio = RadioMode::Sleep;
                leaf1_attempted = false;
                leaf2_radio = RadioMode::Sleep;
                leaf2_attempted = false;
                micro_rx_any_checkin = false;
                local_bursts_epoch = 0;
                wide_uplinks_epoch = 0;
                micro_local_tx_epoch_ms = 0;
            }
            "ActHilltopWideDrop" => {
                let wide_toa_us = phy_toa_us(PhyModulation::SHORT_FAST, 180);
                assert_eq!(
                    check_tx_legal(
                        SimRegime::Eu868,
                        FREQ_WIDE_H17_HZ,
                        SUBBAND_H17,
                        1,
                        250,
                        wide_toa_us,
                        2_700,
                        0,
                        10,
                        false,
                        &mut hilltop_eu_buckets,
                        &mut dummy_us,
                    ),
                    Ok(())
                );
                if micro_online && radio_mode_to_tier(micro_radio) != 0 {
                    deaf_at_hilltop_window = true;
                }
                epoch_phase = "EpLocalCheckIn";
                leaf1_radio = RadioMode::Sleep;
                leaf1_attempted = false;
                leaf2_radio = RadioMode::Sleep;
                leaf2_attempted = false;
                micro_rx_any_checkin = false;
                local_bursts_epoch = 0;
                wide_uplinks_epoch = 0;
                micro_local_tx_epoch_ms = 0;
            }
            "ActOpenLocalWindow" => {
                if micro_online {
                    let reap_at = now_ms + 350;
                    assert!(
                        local_reap_timer.try_arm_if_idle(now_ms, reap_at),
                        "SingleFlightTimer must arm local slot reap"
                    );
                    micro_radio = RadioMode::RxListen {
                        freq_hz: FREQ_LOCAL_H14_HZ,
                        phy: PhyModulation::FSK_50K,
                        until_ms: reap_at,
                    };
                } else {
                    local_reap_timer.disarm();
                    micro_radio = RadioMode::Sleep;
                }
                leaf1_radio = if leaf1_mode == "ModeLocal" {
                    RadioMode::RxListen {
                        freq_hz: FREQ_LOCAL_H14_HZ,
                        phy: PhyModulation::FSK_50K,
                        until_ms: now_ms + 350,
                    }
                } else {
                    RadioMode::Sleep
                };
                leaf2_radio = RadioMode::RxListen {
                    freq_hz: FREQ_LOCAL_H14_HZ,
                    phy: PhyModulation::FSK_50K,
                    until_ms: now_ms + 350,
                };
            }
            "ActLeaf1CheckInOrUplink" => {
                let cursor_req = SyncCursorReq {
                    cell_id: 20,
                    last_seq: 0,
                    mmr_tip_trunc: 0,
                };
                assert_eq!(
                    proxy_policy.validate_unicast_pull(
                        NodeRoleKind::BatteryLeaf,
                        0,
                        MsgType::SyncCursorReq,
                        false,
                        Some(&cursor_req),
                    ),
                    Ok(())
                );
                // Local uplink uses EU868 h1.4 (1% DC, +14 dBm, FSK_50K) -> 0 h1.7 consumption!
                let h17_before = leaf1_eu_buckets[SUBBAND_H17].used_airtime_us;
                let local_req_toa_us = phy_toa_us(PhyModulation::FSK_50K, 80);
                assert_eq!(
                    check_tx_legal(
                        SimRegime::Eu868,
                        FREQ_LOCAL_H14_HZ,
                        SUBBAND_H14,
                        1,
                        100,
                        local_req_toa_us,
                        1_400,
                        0,
                        10,
                        false,
                        &mut leaf1_eu_buckets,
                        &mut dummy_us,
                    ),
                    Ok(())
                );
                assert_eq!(leaf1_eu_buckets[SUBBAND_H17].used_airtime_us, h17_before);

                let mismatch = radio_mode_to_tier(micro_radio) != 1;
                if mismatch {
                    phy_mismatch_detected = true;
                }
                leaf1_attempted = true;
                insert_set_into_store(&mut leaf1_store, &[2u32].into_iter().collect());
                let is_new = !store_record_nums(&hilltop_store).contains(&2)
                    && !store_record_nums(&micro_store).contains(&2);
                if !mismatch {
                    micro_rx_any_checkin = true;
                    insert_set_into_store(&mut micro_store, &[2u32].into_iter().collect());
                    accepted_leaf_uplinks.insert(2);
                    if is_new {
                        pending_wide_uplinks.insert(2);
                    }
                }
                if max_proxy_hops < 1 {
                    max_proxy_hops = 1;
                }
            }
            "ActLeaf1CheckInLost" => {
                leaf1_attempted = true;
                leaf1_radio = RadioMode::RxListen {
                    freq_hz: FREQ_LOCAL_H14_HZ,
                    phy: PhyModulation::FSK_50K,
                    until_ms: now_ms + 350,
                };
            }
            "ActLeaf2CheckInOrUplink" => {
                let cursor_req = SyncCursorReq {
                    cell_id: 20,
                    last_seq: 0,
                    mmr_tip_trunc: 0,
                };
                assert_eq!(
                    proxy_policy.validate_unicast_pull(
                        NodeRoleKind::BatteryLeaf,
                        0,
                        MsgType::SyncCursorReq,
                        false,
                        Some(&cursor_req),
                    ),
                    Ok(())
                );
                let local_req_toa_us = phy_toa_us(PhyModulation::FSK_50K, 80);
                assert_eq!(
                    check_tx_legal(
                        SimRegime::Eu868,
                        FREQ_LOCAL_H14_HZ,
                        SUBBAND_H14,
                        1,
                        100,
                        local_req_toa_us,
                        1_400,
                        0,
                        10,
                        false,
                        &mut leaf2_eu_buckets,
                        &mut dummy_us,
                    ),
                    Ok(())
                );
                let mismatch = radio_mode_to_tier(micro_radio) != 1;
                if mismatch {
                    phy_mismatch_detected = true;
                }
                leaf2_attempted = true;
                insert_set_into_store(&mut leaf2_store, &[3u32].into_iter().collect());
                let is_new = !store_record_nums(&hilltop_store).contains(&3)
                    && !store_record_nums(&micro_store).contains(&3);
                if !mismatch {
                    micro_rx_any_checkin = true;
                    insert_set_into_store(&mut micro_store, &[3u32].into_iter().collect());
                    accepted_leaf_uplinks.insert(3);
                    if is_new {
                        pending_wide_uplinks.insert(3);
                    }
                }
                if max_proxy_hops < 1 {
                    max_proxy_hops = 1;
                }
            }
            "ActRogueMicroChainRejected" => {
                let cursor_req = SyncCursorReq {
                    cell_id: 20,
                    last_seq: 0,
                    mmr_tip_trunc: 0,
                };
                assert_eq!(
                    proxy_policy.validate_unicast_pull(
                        NodeRoleKind::MicroAnchor,
                        1,
                        MsgType::SyncCursorReq,
                        false,
                        Some(&cursor_req),
                    ),
                    Err(ProxyPolicyError::MultiHopMicroAnchorChainingForbidden)
                );
                chaining_reject_count = 1;
            }
            "ActCloseCheckInWindow" => {
                epoch_phase = "EpLocalReplyAndReap";
            }
            "ActLocalQuietReap" => {
                // Quiet slot: 0 TX on air, reap SingleFlightTimer and return to TIER_WIDE!
                if micro_online {
                    let reap_at = local_reap_timer.armed_at_ms().expect("armed local reap");
                    assert!(local_reap_timer.try_fire(reap_at));
                    micro_radio = RadioMode::RxListen {
                        freq_hz: FREQ_WIDE_H17_HZ,
                        phy: PhyModulation::SHORT_FAST,
                        until_ms: u64::MAX,
                    };
                } else {
                    local_reap_timer.disarm();
                    micro_radio = RadioMode::Sleep;
                }
                if leaf1_mode == "ModeLocal" && leaf1_attempted {
                    leaf1_misses = (leaf1_misses + 1).min(MAX_LOCAL_MISSES);
                    if leaf1_misses >= MAX_LOCAL_MISSES {
                        leaf1_mode = "ModeWideFallback";
                    }
                }
                leaf1_radio = RadioMode::Sleep;
                leaf2_radio = RadioMode::Sleep;
                local_bursts_epoch = 0;
                micro_local_tx_epoch_ms = 0;
                epoch_phase = "EpWideUplink";
            }
            "ActMicroCoalescedReplyAll" => {
                // Single 40 ms FSK_50K coalesced reply on EU868 h1.4 -> 0 h1.7 consumption!
                let h17_before = micro_eu_buckets[SUBBAND_H17].used_airtime_us;
                let fsk_toa_us = phy_toa_us(PhyModulation::FSK_50K, 237);
                assert_eq!(
                    check_tx_legal(
                        SimRegime::Eu868,
                        FREQ_LOCAL_H14_HZ,
                        SUBBAND_H14,
                        1,
                        100,
                        fsk_toa_us,
                        1_400,
                        0,
                        10,
                        false,
                        &mut micro_eu_buckets,
                        &mut dummy_us,
                    ),
                    Ok(())
                );
                assert_eq!(
                    micro_eu_buckets[SUBBAND_H17].used_airtime_us, h17_before,
                    "TIER_LOCAL burst must consume 0 airtime from Hilltop h1.7 bucket"
                );
                let mismatch1 = leaf1_mode == "ModeLocal" && radio_mode_to_tier(leaf1_radio) != 1;
                let mismatch2 = radio_mode_to_tier(leaf2_radio) != 1;
                if mismatch1 || mismatch2 {
                    phy_mismatch_detected = true;
                }
                let m_recs = store_record_nums(&micro_store);
                if leaf1_mode == "ModeLocal" && !mismatch1 {
                    insert_set_into_store(&mut leaf1_store, &m_recs);
                    leaf1_misses = 0;
                }
                if !mismatch2 {
                    insert_set_into_store(&mut leaf2_store, &m_recs);
                }
                local_reap_timer.disarm();
                micro_radio = RadioMode::RxListen {
                    freq_hz: FREQ_WIDE_H17_HZ,
                    phy: PhyModulation::SHORT_FAST,
                    until_ms: u64::MAX,
                };
                leaf1_radio = RadioMode::Sleep;
                leaf2_radio = RadioMode::Sleep;
                local_bursts_epoch = 1;
                micro_local_tx_epoch_ms = phy_toa_ms_ceil(PhyModulation::FSK_50K, 237) as i64;
                epoch_phase = "EpWideUplink";
            }
            "ActMicroCoalescedReplyPartial1" => {
                let fsk_toa_us = phy_toa_us(PhyModulation::FSK_50K, 237);
                assert_eq!(
                    check_tx_legal(
                        SimRegime::Eu868,
                        FREQ_LOCAL_H14_HZ,
                        SUBBAND_H14,
                        1,
                        100,
                        fsk_toa_us,
                        1_400,
                        0,
                        10,
                        false,
                        &mut micro_eu_buckets,
                        &mut dummy_us,
                    ),
                    Ok(())
                );
                let mismatch1 = leaf1_mode == "ModeLocal" && radio_mode_to_tier(leaf1_radio) != 1;
                if mismatch1 {
                    phy_mismatch_detected = true;
                }
                let m_recs = store_record_nums(&micro_store);
                if leaf1_mode == "ModeLocal" && !mismatch1 {
                    insert_set_into_store(&mut leaf1_store, &m_recs);
                    leaf1_misses = 0;
                }
                local_reap_timer.disarm();
                micro_radio = RadioMode::RxListen {
                    freq_hz: FREQ_WIDE_H17_HZ,
                    phy: PhyModulation::SHORT_FAST,
                    until_ms: u64::MAX,
                };
                leaf1_radio = RadioMode::Sleep;
                leaf2_radio = RadioMode::Sleep;
                local_bursts_epoch = 1;
                micro_local_tx_epoch_ms = phy_toa_ms_ceil(PhyModulation::FSK_50K, 237) as i64;
                epoch_phase = "EpWideUplink";
            }
            "ActMicroCoalescedReplyDropped" => {
                let fsk_toa_us = phy_toa_us(PhyModulation::FSK_50K, 237);
                assert_eq!(
                    check_tx_legal(
                        SimRegime::Eu868,
                        FREQ_LOCAL_H14_HZ,
                        SUBBAND_H14,
                        1,
                        100,
                        fsk_toa_us,
                        1_400,
                        0,
                        10,
                        false,
                        &mut micro_eu_buckets,
                        &mut dummy_us,
                    ),
                    Ok(())
                );
                if leaf1_mode == "ModeLocal" && leaf1_attempted {
                    leaf1_misses = (leaf1_misses + 1).min(MAX_LOCAL_MISSES);
                    if leaf1_misses >= MAX_LOCAL_MISSES {
                        leaf1_mode = "ModeWideFallback";
                    }
                }
                local_reap_timer.disarm();
                micro_radio = RadioMode::RxListen {
                    freq_hz: FREQ_WIDE_H17_HZ,
                    phy: PhyModulation::SHORT_FAST,
                    until_ms: u64::MAX,
                };
                leaf1_radio = RadioMode::Sleep;
                leaf2_radio = RadioMode::Sleep;
                local_bursts_epoch = 1;
                micro_local_tx_epoch_ms = phy_toa_ms_ceil(PhyModulation::FSK_50K, 237) as i64;
                epoch_phase = "EpWideUplink";
            }
            "ActWideAggregatedUplinkDeliver" => {
                let wide_toa_us = phy_toa_us(PhyModulation::SHORT_FAST, 180);
                assert_eq!(
                    check_tx_legal(
                        SimRegime::Eu868,
                        FREQ_WIDE_H17_HZ,
                        SUBBAND_H17,
                        1,
                        250,
                        wide_toa_us,
                        2_700,
                        0,
                        10,
                        false,
                        &mut micro_eu_buckets,
                        &mut dummy_us,
                    ),
                    Ok(())
                );
                insert_set_into_store(&mut hilltop_store, &pending_wide_uplinks);
                pending_wide_uplinks.clear();
                wide_uplinks_epoch = 1;
                epoch_phase = "EpHilltopWindow";
            }
            "ActWideAggregatedUplinkDrop" => {
                let wide_toa_us = phy_toa_us(PhyModulation::SHORT_FAST, 180);
                assert_eq!(
                    check_tx_legal(
                        SimRegime::Eu868,
                        FREQ_WIDE_H17_HZ,
                        SUBBAND_H17,
                        1,
                        250,
                        wide_toa_us,
                        2_700,
                        0,
                        10,
                        false,
                        &mut micro_eu_buckets,
                        &mut dummy_us,
                    ),
                    Ok(())
                );
                // AGENTS.md §5.5: pending_wide_uplinks preserved across RF drop!
                wide_uplinks_epoch = 1;
                epoch_phase = "EpHilltopWindow";
            }
            "ActSkipWideUplink" => {
                wide_uplinks_epoch = 0;
                epoch_phase = "EpHilltopWindow";
            }
            "ActMicroGoOffline" => {
                micro_online = false;
                local_reap_timer.disarm();
                micro_radio = RadioMode::Sleep;
            }
            "ActMicroRecoverOnline" => {
                micro_online = true;
                local_reap_timer.disarm();
                micro_radio = RadioMode::RxListen {
                    freq_hz: FREQ_WIDE_H17_HZ,
                    phy: PhyModulation::SHORT_FAST,
                    until_ms: u64::MAX,
                };
            }
            other => panic!("unexpected micro_anchor_tier ITF action: {other}"),
        }

        // Strict step-by-step verification of ALL 25 Quint state variables!
        assert_eq!(
            epoch_phase,
            parse_variant_tag(st.get("epochPhase").expect("epochPhase")),
            "step {idx}: epochPhase"
        );
        assert_eq!(
            micro_online,
            parse_itf_bool(st.get("microOnline").expect("microOnline")),
            "step {idx}: microOnline"
        );
        assert_eq!(
            radio_mode_to_tier(micro_radio),
            parse_itf_int(st.get("microTier").expect("microTier")),
            "step {idx}: microTier"
        );
        assert_eq!(
            local_reap_timer.armed_at_ms().is_some(),
            parse_itf_bool(st.get("localSlotReapArmed").expect("localSlotReapArmed")),
            "step {idx}: localSlotReapArmed"
        );
        assert_eq!(
            store_record_nums(&hilltop_store),
            parse_itf_set(st.get("hilltopSet").expect("hilltopSet")),
            "step {idx}: hilltopSet"
        );
        assert_eq!(
            store_record_nums(&micro_store),
            parse_itf_set(st.get("microSet").expect("microSet")),
            "step {idx}: microSet"
        );
        assert_eq!(
            accepted_leaf_uplinks,
            parse_itf_set(st.get("acceptedLeafUplinks").expect("acceptedLeafUplinks")),
            "step {idx}: acceptedLeafUplinks"
        );
        assert_eq!(
            pending_wide_uplinks,
            parse_itf_set(st.get("pendingWideUplinks").expect("pendingWideUplinks")),
            "step {idx}: pendingWideUplinks"
        );
        assert_eq!(
            store_record_nums(&leaf1_store),
            parse_itf_set(st.get("leaf1Set").expect("leaf1Set")),
            "step {idx}: leaf1Set"
        );
        assert_eq!(
            store_record_nums(&leaf2_store),
            parse_itf_set(st.get("leaf2Set").expect("leaf2Set")),
            "step {idx}: leaf2Set"
        );
        assert_eq!(
            leaf1_mode,
            parse_variant_tag(st.get("leaf1Mode").expect("leaf1Mode")),
            "step {idx}: leaf1Mode"
        );
        assert_eq!(
            radio_mode_to_tier(leaf1_radio),
            parse_itf_int(st.get("leaf1AwakeTier").expect("leaf1AwakeTier")),
            "step {idx}: leaf1AwakeTier"
        );
        assert_eq!(
            leaf1_misses,
            parse_itf_int(st.get("leaf1Misses").expect("leaf1Misses")),
            "step {idx}: leaf1Misses"
        );
        assert_eq!(
            leaf1_attempted,
            parse_itf_bool(st.get("leaf1AttemptedSlot").expect("leaf1AttemptedSlot")),
            "step {idx}: leaf1AttemptedSlot"
        );
        assert_eq!(
            radio_mode_to_tier(leaf2_radio),
            parse_itf_int(st.get("leaf2AwakeTier").expect("leaf2AwakeTier")),
            "step {idx}: leaf2AwakeTier"
        );
        assert_eq!(
            leaf2_attempted,
            parse_itf_bool(st.get("leaf2AttemptedSlot").expect("leaf2AttemptedSlot")),
            "step {idx}: leaf2AttemptedSlot"
        );
        assert_eq!(
            micro_rx_any_checkin,
            parse_itf_bool(st.get("microRxAnyCheckIn").expect("microRxAnyCheckIn")),
            "step {idx}: microRxAnyCheckIn"
        );
        assert_eq!(
            local_bursts_epoch,
            parse_itf_int(
                st.get("localBurstsThisEpoch")
                    .expect("localBurstsThisEpoch")
            ),
            "step {idx}: localBurstsThisEpoch"
        );
        assert_eq!(
            wide_uplinks_epoch,
            parse_itf_int(
                st.get("wideUplinksThisEpoch")
                    .expect("wideUplinksThisEpoch")
            ),
            "step {idx}: wideUplinksThisEpoch"
        );
        assert_eq!(
            micro_local_tx_epoch_ms,
            parse_itf_int(st.get("microLocalTxEpochMs").expect("microLocalTxEpochMs")),
            "step {idx}: microLocalTxEpochMs"
        );
        assert_eq!(
            phy_mismatch_detected,
            parse_itf_bool(st.get("phyMismatchDetected").expect("phyMismatchDetected")),
            "step {idx}: phyMismatchDetected"
        );
        assert_eq!(
            deaf_at_hilltop_window,
            parse_itf_bool(st.get("deafAtHilltopWindow").expect("deafAtHilltopWindow")),
            "step {idx}: deafAtHilltopWindow"
        );
        assert_eq!(
            max_proxy_hops,
            parse_itf_int(
                st.get("maxProxyHopsObserved")
                    .expect("maxProxyHopsObserved")
            ),
            "step {idx}: maxProxyHopsObserved"
        );
        assert_eq!(
            chaining_reject_count,
            parse_itf_int(st.get("chainingRejectCount").expect("chainingRejectCount")),
            "step {idx}: chainingRejectCount"
        );
    }

    assert_eq!(
        seen_actions.len(),
        18,
        "all 18 micro_anchor_tier actions must be covered, got {seen_actions:?}"
    );
}
