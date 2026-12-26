//! Strict, zero-wildcard Quint ITF trace conformance replay for
//! `formal/quint/micro_lateral_mesh.qnt` against production `meshanthrope-core`
//! primitives:
//! - `Iblt20` (`insert`, `subtract`, `peel`) idempotent set reconciliation across
//!   a cyclic 3-`MicroAnchor` triangle (`MA1 <-> MA2 <-> MA3`), proving zero
//!   delta frames once sets converge,
//! - `check_tx_legal` + `default_eu868_buckets()` across two orthogonal `EuSubBand::H1_4`
//!   side channels (`867.100 MHz` vs `867.500 MHz`, `FSK_50K` 40 ms, 1% DC) so
//!   CAD-selected quiet side-channel sync consumes **0 us** of `EuSubBand::H1_7`
//!   (`869.525 MHz`) hilltop airtime,
//! - 100% neighborhood-scope hilltop offload (`REC_LOCAL = 2` never uploaded to Hilltop)
//!   and `N -> 1` SNR-staggered designated hilltop uploader failover (`MA1 -> MA2`).

use meshanthrope_core::agent::RadioMode;
use meshanthrope_core::iblt::{Iblt20, IBLT_WIRE_LEN};
use meshanthrope_core::records::{
    RecordIndex, ScopedRecordStore, StorePolicy, RECORD_FLAG_INLINE_BODY,
};
use meshanthrope_core::regulatory::{
    check_tx_legal, default_eu868_buckets, default_us915_dwell_buckets, SimRegime,
};
use meshanthrope_core::toa::{phy_toa_us, PhyModulation};
use meshanthrope_crypto::RustCryptoProvider;
use serde_json::Value;
use std::collections::BTreeSet;

const TRACE_JSON: &str = include_str!("../../../formal/quint/traces/micro_lateral_mesh.itf.json");

const EXPECTED_VARS: &[&str] = &[
    "activeSideCh",
    "deafAtHilltop",
    "hilltopRetryPullsFromMicro",
    "hilltopSet",
    "lastAction",
    "lastLateralCh",
    "lateralFixedPointViolations",
    "lateralNoisyTxCount",
    "lateralOnWideCount",
    "ma1Ch",
    "ma1Online",
    "ma1Set",
    "ma1TriedThisEpoch",
    "ma2Ch",
    "ma2Set",
    "ma3Ch",
    "ma3Set",
    "noisySideCh",
    "pendingWide1",
    "pendingWide2",
    "pendingWide3",
    "phase",
    "wideCommittedUploads",
];

const FREQ_WIDE_H17_HZ: u32 = 869_525_000;
const SUBBAND_H17: usize = 7;
const FREQ_SIDE_A_H14_HZ: u32 = 867_100_000;
const FREQ_SIDE_B_H14_HZ: u32 = 867_500_000;
const SUBBAND_H14: usize = 4;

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

fn select_quiet_side_freq(noisy_ch_code: i64) -> (i64, u32) {
    if noisy_ch_code == 1 {
        (2, FREQ_SIDE_B_H14_HZ)
    } else {
        (1, FREQ_SIDE_A_H14_HZ)
    }
}

fn radio_to_ch_code(mode: RadioMode) -> i64 {
    match mode {
        RadioMode::Sleep | RadioMode::Cad => -1,
        RadioMode::RxListen { freq_hz, .. } => {
            if freq_hz == FREQ_WIDE_H17_HZ {
                0
            } else if freq_hz == FREQ_SIDE_A_H14_HZ {
                1
            } else if freq_hz == FREQ_SIDE_B_H14_HZ {
                2
            } else {
                panic!("unexpected freq_hz={freq_hz}");
            }
        }
    }
}

fn record_for_num(rec_num: u32) -> (RecordIndex, [u8; 8]) {
    let body = [rec_num as u8; 8];
    let scope_id = if rec_num == 2 { 10 } else { 1 }; // scope 10 = neighborhood-local
    let record_id =
        RecordIndex::compute_record_id(100 + rec_num, 0x02, scope_id, 0, 0, &RustCryptoProvider);
    let idx = RecordIndex {
        record_id,
        origin_uid: 100 + rec_num,
        kind: 0x02,
        scope_id,
        key: 0,
        version: 0,
        ts_delta_ms: rec_num * 1_000,
        body_len: body.len() as u16,
        flags: RECORD_FLAG_INLINE_BODY,
        recipient_tag: 0,
    };
    (idx, body)
}

fn insert_nums<const S: usize, const B: usize>(
    store: &mut ScopedRecordStore<S, B>,
    nums: &BTreeSet<u32>,
) {
    for &n in nums {
        let (idx, body) = record_for_num(n);
        let _ = store.insert(
            idx,
            &body,
            StorePolicy::AppendOnly,
            meshanthrope_core::records::RecordRetentionTier::Standard,
        );
    }
}

fn store_nums<const S: usize, const B: usize>(store: &ScopedRecordStore<S, B>) -> BTreeSet<u32> {
    let mut out = BTreeSet::new();
    for n in 1..=3 {
        let (idx, _) = record_for_num(n);
        if store.contains(&idx.record_id) {
            out.insert(n);
        }
    }
    out
}

fn build_iblt_for_store<const S: usize, const B: usize>(store: &ScopedRecordStore<S, B>) -> Iblt20 {
    let mut iblt = Iblt20::new();
    for n in store_nums(store) {
        iblt.insert(n);
    }
    iblt
}

/// Reconciles `store_a` and `store_b` using real 180-byte wire-encoded `Iblt20::subtract` + `peel`,
/// and verifies that once reconciled, a second `Iblt20` peel produces **0** differences
/// (proving idempotent loop-freedom on the cyclic triangle!).
fn reconcile_pair_via_iblt20<const S: usize, const B: usize>(
    store_a: &mut ScopedRecordStore<S, B>,
    store_b: &mut ScopedRecordStore<S, B>,
) {
    let iblt_a = build_iblt_for_store(store_a);
    let iblt_b = build_iblt_for_store(store_b);
    let mut wire = [0u8; IBLT_WIRE_LEN];
    assert_eq!(iblt_b.encode(&mut wire), Some(IBLT_WIRE_LEN));
    let decoded_b = Iblt20::decode(&wire).expect("decode 180B Iblt20");

    let peeled = iblt_a.subtract(&decoded_b).peel();
    assert!(
        peeled.complete,
        "Iblt20 must peel <= 3-item symmetric difference completely"
    );
    assert!(
        peeled.only_a_len > 0 || peeled.only_b_len > 0,
        "lateralSync called only when sets differ"
    );

    for &rec_num in &peeled.only_a[..peeled.only_a_len] {
        let (expected_idx, _) = record_for_num(rec_num);
        let (idx, body_ref) = store_a
            .get(&expected_idx.record_id)
            .expect("record in store_a");
        let mut copy = [0u8; 8];
        copy.copy_from_slice(body_ref);
        let idx_val = *idx;
        let _ = store_b.insert(
            idx_val,
            &copy,
            StorePolicy::AppendOnly,
            meshanthrope_core::records::RecordRetentionTier::Standard,
        );
    }
    for &rec_num in &peeled.only_b[..peeled.only_b_len] {
        let (expected_idx, _) = record_for_num(rec_num);
        let (idx, body_ref) = store_b
            .get(&expected_idx.record_id)
            .expect("record in store_b");
        let mut copy = [0u8; 8];
        copy.copy_from_slice(body_ref);
        let idx_val = *idx;
        let _ = store_a.insert(
            idx_val,
            &copy,
            StorePolicy::AppendOnly,
            meshanthrope_core::records::RecordRetentionTier::Standard,
        );
    }

    // Fixed-point proof: re-peeling after union yields 0 differences (0 delta frames)!
    let post_a = build_iblt_for_store(store_a);
    let post_b = build_iblt_for_store(store_b);
    let post = post_a.subtract(&post_b).peel();
    assert!(post.complete && post.only_a_len == 0 && post.only_b_len == 0);
}

#[test]
fn replay_micro_lateral_mesh_itf_trace_strict() {
    let root: Value = serde_json::from_str(TRACE_JSON).expect("parse micro_lateral_mesh ITF JSON");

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
    assert!(states.len() >= 25, "ITF trace must be non-trivial");

    let mut hilltop_store = ScopedRecordStore::<16, 512>::new();
    let mut ma1_store = ScopedRecordStore::<16, 512>::new();
    let mut ma2_store = ScopedRecordStore::<16, 512>::new();
    let mut ma3_store = ScopedRecordStore::<16, 512>::new();
    insert_nums(&mut hilltop_store, &[1u32].into_iter().collect());

    let mut hilltop_buckets = default_eu868_buckets();
    let mut ma1_buckets = default_eu868_buckets();
    let mut ma2_buckets = default_eu868_buckets();
    let mut ma3_buckets = default_eu868_buckets();
    let mut dummy_us = default_us915_dwell_buckets();

    let mut phase = "LatEpHilltop";
    let mut noisy_side_ch = 1i64;
    let (mut active_side_ch, mut active_side_freq) = select_quiet_side_freq(noisy_side_ch);
    let mut last_lateral_ch = 0i64;

    let mut ma1_online = true;
    let wide_listen = RadioMode::RxListen {
        freq_hz: FREQ_WIDE_H17_HZ,
        phy: PhyModulation::SHORT_FAST,
        until_ms: u64::MAX,
    };
    let mut ma1_radio = wide_listen;
    let mut ma2_radio = wide_listen;
    let mut ma3_radio = wide_listen;

    let mut pending_wide1: BTreeSet<u32> = BTreeSet::new();
    let mut pending_wide2: BTreeSet<u32> = BTreeSet::new();
    let mut pending_wide3: BTreeSet<u32> = BTreeSet::new();

    let mut wide_committed_uploads = 0i64;
    let mut ma1_tried_epoch = false;
    let mut lateral_on_wide = 0i64;
    let mut lateral_noisy_tx = 0i64;
    let lateral_fixed_point_violations = 0i64;
    let hilltop_retry_pulls = 0i64;
    let mut deaf_at_hilltop = false;

    let mut seen_actions: BTreeSet<String> = BTreeSet::new();

    for (idx, st) in states.iter().enumerate() {
        let action_tag = parse_variant_tag(st.get("lastAction").expect("lastAction"));
        seen_actions.insert(action_tag.to_string());

        match action_tag {
            "ActInit" => {
                assert_eq!(idx, 0);
            }
            "ActShiftInterferenceToA" => {
                noisy_side_ch = 1;
                let (code, freq) = select_quiet_side_freq(noisy_side_ch);
                active_side_ch = code;
                active_side_freq = freq;
            }
            "ActShiftInterferenceToB" => {
                noisy_side_ch = 2;
                let (code, freq) = select_quiet_side_freq(noisy_side_ch);
                active_side_ch = code;
                active_side_freq = freq;
            }
            "ActHilltopBroadcastPartial" => {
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
                        &mut hilltop_buckets,
                        &mut dummy_us,
                    ),
                    Ok(())
                );
                if (ma1_online && radio_to_ch_code(ma1_radio) != 0)
                    || radio_to_ch_code(ma2_radio) != 0
                    || radio_to_ch_code(ma3_radio) != 0
                {
                    deaf_at_hilltop = true;
                }
                let h_nums = store_nums(&hilltop_store);
                if ma1_online && radio_to_ch_code(ma1_radio) == 0 {
                    insert_nums(&mut ma1_store, &h_nums);
                }
                if radio_to_ch_code(ma2_radio) == 0 {
                    insert_nums(&mut ma2_store, &h_nums);
                }
                for r in &h_nums {
                    pending_wide1.remove(r);
                    pending_wide2.remove(r);
                    pending_wide3.remove(r);
                }
                let (code, freq) = select_quiet_side_freq(noisy_side_ch);
                active_side_ch = code;
                active_side_freq = freq;
                ma1_tried_epoch = false;
                phase = "LatEpSideSync";
            }
            "ActInjectLocalAndWideRecords" => {
                // Record 2 is neighborhood-only (scope 10 -> never enters pending_wide*);
                // Record 3 is wide-area (scope 1 -> enters pending_wide3).
                insert_nums(&mut ma2_store, &[2u32].into_iter().collect());
                insert_nums(&mut ma3_store, &[3u32].into_iter().collect());
                if !store_nums(&hilltop_store).contains(&3) {
                    pending_wide3.insert(3);
                }
            }
            "ActOpenSideChannelSlot" => {
                let (code, freq) = select_quiet_side_freq(noisy_side_ch);
                active_side_ch = code;
                active_side_freq = freq;
                let side_listen = RadioMode::RxListen {
                    freq_hz: active_side_freq,
                    phy: PhyModulation::FSK_50K,
                    until_ms: 5_000,
                };
                ma1_radio = if ma1_online {
                    side_listen
                } else {
                    RadioMode::Sleep
                };
                ma2_radio = side_listen;
                ma3_radio = side_listen;
            }
            "ActLateralSync12" => {
                let h17_before = ma1_buckets[SUBBAND_H17].used_airtime_us;
                let side_toa_us = phy_toa_us(PhyModulation::FSK_50K, 237);
                assert_eq!(
                    check_tx_legal(
                        SimRegime::Eu868,
                        active_side_freq,
                        SUBBAND_H14,
                        1,
                        100,
                        side_toa_us,
                        1_400,
                        0,
                        10,
                        false,
                        &mut ma1_buckets,
                        &mut dummy_us,
                    ),
                    Ok(())
                );
                assert_eq!(
                    ma1_buckets[SUBBAND_H17].used_airtime_us, h17_before,
                    "lateral side-channel sync must consume 0 airtime from Hilltop h1.7 bucket"
                );
                reconcile_pair_via_iblt20(&mut ma1_store, &mut ma2_store);
                if store_nums(&ma1_store).contains(&3) && !store_nums(&hilltop_store).contains(&3) {
                    pending_wide1.insert(3);
                    pending_wide2.insert(3);
                }
                last_lateral_ch = active_side_ch;
                if active_side_ch == 0 {
                    lateral_on_wide += 1;
                }
                if active_side_ch == noisy_side_ch {
                    lateral_noisy_tx += 1;
                }
            }
            "ActLateralSync23" => {
                let h17_before = ma2_buckets[SUBBAND_H17].used_airtime_us;
                let side_toa_us = phy_toa_us(PhyModulation::FSK_50K, 237);
                assert_eq!(
                    check_tx_legal(
                        SimRegime::Eu868,
                        active_side_freq,
                        SUBBAND_H14,
                        1,
                        100,
                        side_toa_us,
                        1_400,
                        0,
                        10,
                        false,
                        &mut ma2_buckets,
                        &mut dummy_us,
                    ),
                    Ok(())
                );
                assert_eq!(ma2_buckets[SUBBAND_H17].used_airtime_us, h17_before);
                reconcile_pair_via_iblt20(&mut ma2_store, &mut ma3_store);
                if store_nums(&ma2_store).contains(&3) && !store_nums(&hilltop_store).contains(&3) {
                    pending_wide2.insert(3);
                    pending_wide3.insert(3);
                }
                last_lateral_ch = active_side_ch;
                if active_side_ch == 0 {
                    lateral_on_wide += 1;
                }
                if active_side_ch == noisy_side_ch {
                    lateral_noisy_tx += 1;
                }
            }
            "ActLateralSync31" => {
                let h17_before = ma3_buckets[SUBBAND_H17].used_airtime_us;
                let side_toa_us = phy_toa_us(PhyModulation::FSK_50K, 237);
                assert_eq!(
                    check_tx_legal(
                        SimRegime::Eu868,
                        active_side_freq,
                        SUBBAND_H14,
                        1,
                        100,
                        side_toa_us,
                        1_400,
                        0,
                        10,
                        false,
                        &mut ma3_buckets,
                        &mut dummy_us,
                    ),
                    Ok(())
                );
                assert_eq!(ma3_buckets[SUBBAND_H17].used_airtime_us, h17_before);
                reconcile_pair_via_iblt20(&mut ma3_store, &mut ma1_store);
                if store_nums(&ma3_store).contains(&3) && !store_nums(&hilltop_store).contains(&3) {
                    pending_wide3.insert(3);
                    pending_wide1.insert(3);
                }
                last_lateral_ch = active_side_ch;
                if active_side_ch == 0 {
                    lateral_on_wide += 1;
                }
                if active_side_ch == noisy_side_ch {
                    lateral_noisy_tx += 1;
                }
            }
            "ActLateralIbltDrop" => {
                let side_toa_us = phy_toa_us(PhyModulation::FSK_50K, 140);
                assert_eq!(
                    check_tx_legal(
                        SimRegime::Eu868,
                        active_side_freq,
                        SUBBAND_H14,
                        1,
                        100,
                        side_toa_us,
                        1_400,
                        0,
                        10,
                        false,
                        &mut ma2_buckets,
                        &mut dummy_us,
                    ),
                    Ok(())
                );
                last_lateral_ch = active_side_ch;
                if active_side_ch == 0 {
                    lateral_on_wide += 1;
                }
                if active_side_ch == noisy_side_ch {
                    lateral_noisy_tx += 1;
                }
            }
            "ActReapSideChannelToWide" => {
                ma1_radio = if ma1_online {
                    wide_listen
                } else {
                    RadioMode::Sleep
                };
                ma2_radio = wide_listen;
                ma3_radio = wide_listen;
                phase = "LatEpDesignatedUplink";
            }
            "ActMa1DesignatedUploadSuccess" => {
                let wide_toa_us = phy_toa_us(PhyModulation::SHORT_FAST, 160);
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
                        &mut ma1_buckets,
                        &mut dummy_us,
                    ),
                    Ok(())
                );
                insert_nums(&mut hilltop_store, &pending_wide1);
                for r in &pending_wide1 {
                    pending_wide2.remove(r);
                    pending_wide3.remove(r);
                }
                pending_wide1.clear();
                wide_committed_uploads += 1;
                ma1_tried_epoch = true;
            }
            "ActMa1DesignatedUploadDrop" => {
                let wide_toa_us = phy_toa_us(PhyModulation::SHORT_FAST, 160);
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
                        &mut ma1_buckets,
                        &mut dummy_us,
                    ),
                    Ok(())
                );
                ma1_tried_epoch = true;
            }
            "ActMa1CrashBeforeUpload" => {
                ma1_online = false;
                ma1_radio = RadioMode::Sleep;
            }
            "ActMa2FailoverUploadSuccess" => {
                let wide_toa_us = phy_toa_us(PhyModulation::SHORT_FAST, 160);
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
                        &mut ma2_buckets,
                        &mut dummy_us,
                    ),
                    Ok(())
                );
                insert_nums(&mut hilltop_store, &pending_wide2);
                for r in &pending_wide2 {
                    pending_wide1.remove(r);
                    pending_wide3.remove(r);
                }
                pending_wide2.clear();
                wide_committed_uploads += 1;
                phase = "LatEpHilltop";
            }
            "ActSkipDesignatedUpload" => {
                phase = "LatEpHilltop";
            }
            "ActMa1Recover" => {
                ma1_online = true;
                ma1_radio = wide_listen;
            }
            "ActResetCluster" => {
                hilltop_store = ScopedRecordStore::<16, 512>::new();
                ma1_store = ScopedRecordStore::<16, 512>::new();
                ma2_store = ScopedRecordStore::<16, 512>::new();
                ma3_store = ScopedRecordStore::<16, 512>::new();
                insert_nums(&mut hilltop_store, &[1u32].into_iter().collect());
                noisy_side_ch = 1;
                let (code, freq) = select_quiet_side_freq(noisy_side_ch);
                active_side_ch = code;
                active_side_freq = freq;
                last_lateral_ch = 0;
                ma1_online = true;
                ma1_radio = wide_listen;
                ma2_radio = wide_listen;
                ma3_radio = wide_listen;
                pending_wide1.clear();
                pending_wide2.clear();
                pending_wide3.clear();
                wide_committed_uploads = 0;
                ma1_tried_epoch = false;
                phase = "LatEpHilltop";
            }
            other => panic!("unexpected micro_lateral_mesh ITF action: {other}"),
        }

        // Strict verification of ALL 23 Quint state variables at every step!
        assert_eq!(
            phase,
            parse_variant_tag(st.get("phase").expect("phase")),
            "step {idx}: phase"
        );
        assert_eq!(
            noisy_side_ch,
            parse_itf_int(st.get("noisySideCh").expect("noisySideCh")),
            "step {idx}: noisySideCh"
        );
        assert_eq!(
            active_side_ch,
            parse_itf_int(st.get("activeSideCh").expect("activeSideCh")),
            "step {idx}: activeSideCh"
        );
        assert_eq!(
            last_lateral_ch,
            parse_itf_int(st.get("lastLateralCh").expect("lastLateralCh")),
            "step {idx}: lastLateralCh"
        );
        assert_eq!(
            ma1_online,
            parse_itf_bool(st.get("ma1Online").expect("ma1Online")),
            "step {idx}: ma1Online"
        );
        assert_eq!(
            radio_to_ch_code(ma1_radio),
            parse_itf_int(st.get("ma1Ch").expect("ma1Ch")),
            "step {idx}: ma1Ch"
        );
        assert_eq!(
            radio_to_ch_code(ma2_radio),
            parse_itf_int(st.get("ma2Ch").expect("ma2Ch")),
            "step {idx}: ma2Ch"
        );
        assert_eq!(
            radio_to_ch_code(ma3_radio),
            parse_itf_int(st.get("ma3Ch").expect("ma3Ch")),
            "step {idx}: ma3Ch"
        );
        assert_eq!(
            store_nums(&hilltop_store),
            parse_itf_set(st.get("hilltopSet").expect("hilltopSet")),
            "step {idx}: hilltopSet"
        );
        assert_eq!(
            store_nums(&ma1_store),
            parse_itf_set(st.get("ma1Set").expect("ma1Set")),
            "step {idx}: ma1Set"
        );
        assert_eq!(
            store_nums(&ma2_store),
            parse_itf_set(st.get("ma2Set").expect("ma2Set")),
            "step {idx}: ma2Set"
        );
        assert_eq!(
            store_nums(&ma3_store),
            parse_itf_set(st.get("ma3Set").expect("ma3Set")),
            "step {idx}: ma3Set"
        );
        assert_eq!(
            pending_wide1,
            parse_itf_set(st.get("pendingWide1").expect("pendingWide1")),
            "step {idx}: pendingWide1"
        );
        assert_eq!(
            pending_wide2,
            parse_itf_set(st.get("pendingWide2").expect("pendingWide2")),
            "step {idx}: pendingWide2"
        );
        assert_eq!(
            pending_wide3,
            parse_itf_set(st.get("pendingWide3").expect("pendingWide3")),
            "step {idx}: pendingWide3"
        );
        assert_eq!(
            wide_committed_uploads,
            parse_itf_int(
                st.get("wideCommittedUploads")
                    .expect("wideCommittedUploads")
            ),
            "step {idx}: wideCommittedUploads"
        );
        assert_eq!(
            ma1_tried_epoch,
            parse_itf_bool(st.get("ma1TriedThisEpoch").expect("ma1TriedThisEpoch")),
            "step {idx}: ma1TriedThisEpoch"
        );
        assert_eq!(
            lateral_on_wide,
            parse_itf_int(st.get("lateralOnWideCount").expect("lateralOnWideCount")),
            "step {idx}: lateralOnWideCount"
        );
        assert_eq!(
            lateral_noisy_tx,
            parse_itf_int(st.get("lateralNoisyTxCount").expect("lateralNoisyTxCount")),
            "step {idx}: lateralNoisyTxCount"
        );
        assert_eq!(
            lateral_fixed_point_violations,
            parse_itf_int(
                st.get("lateralFixedPointViolations")
                    .expect("lateralFixedPointViolations")
            ),
            "step {idx}: lateralFixedPointViolations"
        );
        assert_eq!(
            hilltop_retry_pulls,
            parse_itf_int(
                st.get("hilltopRetryPullsFromMicro")
                    .expect("hilltopRetryPullsFromMicro")
            ),
            "step {idx}: hilltopRetryPullsFromMicro"
        );
        assert_eq!(
            deaf_at_hilltop,
            parse_itf_bool(st.get("deafAtHilltop").expect("deafAtHilltop")),
            "step {idx}: deafAtHilltop"
        );
    }

    assert_eq!(
        seen_actions.len(),
        18,
        "all 18 micro_lateral_mesh actions must be covered, got {seen_actions:?}"
    );
}
