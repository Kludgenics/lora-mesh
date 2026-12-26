//! Strict, zero-wildcard Quint ITF trace conformance replay for
//! `formal/quint/inter_anchor_sync.qnt` against production `jump_stay_sync_freq_hz`
//! and `eu868_cell_home_freq_hz`.

use meshanthrope_core::agent::sync_schedule::{
    eu868_cell_home_freq_hz, jump_stay_sync_freq_hz, EU868_MA_SPLIT_FREQ_A_HZ,
    EU868_MA_SPLIT_FREQ_B_HZ,
};
use meshanthrope_core::regulatory::SimRegime;
use meshanthrope_core::toa::PhyModulation;
use serde_json::Value;
use std::collections::BTreeSet;

const TRACE_JSON: &str = include_str!("../../../formal/quint/traces/inter_anchor_sync.itf.json");

const EXPECTED_VARS: &[&str] = &[
    "chA",
    "chB",
    "lastAction",
    "rendezvousCount",
    "setA",
    "setB",
    "slot",
    "synced",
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

fn freq_to_ch(freq_hz: u32) -> i64 {
    if freq_hz == EU868_MA_SPLIT_FREQ_A_HZ {
        0
    } else if freq_hz == EU868_MA_SPLIT_FREQ_B_HZ {
        1
    } else {
        panic!("unexpected EU868 split freq: {freq_hz}");
    }
}

fn slot_freq(home_freq_hz: u32, slot: u64) -> u32 {
    let rem = slot % 3;
    if rem == 0 {
        home_freq_hz
    } else if rem == 1 {
        jump_stay_sync_freq_hz(
            home_freq_hz,
            PhyModulation::EU_DEF_FAST,
            0,
            SimRegime::Eu868,
            true,
        )
    } else {
        jump_stay_sync_freq_hz(
            home_freq_hz,
            PhyModulation::EU_DEF_FAST,
            1,
            SimRegime::Eu868,
            true,
        )
    }
}

#[test]
fn replay_inter_anchor_sync_itf_trace_strict() {
    let root: Value = serde_json::from_str(TRACE_JSON).expect("parse inter_anchor_sync ITF JSON");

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

    // Cell 0 -> CH_A (869.4625 MHz), Cell 1 -> CH_B (869.5875 MHz)
    let home_a = eu868_cell_home_freq_hz(
        SimRegime::Eu868,
        PhyModulation::EU_DEF_FAST,
        869_525_000,
        0,
        true,
    );
    let home_b = eu868_cell_home_freq_hz(
        SimRegime::Eu868,
        PhyModulation::EU_DEF_FAST,
        869_525_000,
        1,
        true,
    );
    assert_eq!(home_a, EU868_MA_SPLIT_FREQ_A_HZ);
    assert_eq!(home_b, EU868_MA_SPLIT_FREQ_B_HZ);

    let mut slot = 0u64;
    let mut rendezvous_count = 0i64;
    let mut set_a: BTreeSet<u32> = [1].into_iter().collect();
    let mut set_b: BTreeSet<u32> = [2].into_iter().collect();
    let mut synced = false;
    let mut seen_actions: BTreeSet<String> = BTreeSet::new();

    for (idx, st) in states.iter().enumerate() {
        let action_tag = parse_variant_tag(st.get("lastAction").expect("lastAction"));
        seen_actions.insert(action_tag.to_string());

        let exp_slot = parse_itf_int(st.get("slot").expect("slot")) as u64;
        let exp_ch_a = parse_itf_int(st.get("chA").expect("chA"));
        let exp_ch_b = parse_itf_int(st.get("chB").expect("chB"));
        let exp_rdv = parse_itf_int(st.get("rendezvousCount").expect("rendezvousCount"));
        let exp_set_a = parse_itf_set(st.get("setA").expect("setA"));
        let exp_set_b = parse_itf_set(st.get("setB").expect("setB"));
        let exp_synced = parse_itf_bool(st.get("synced").expect("synced"));

        match action_tag {
            "ActInit" => {
                assert_eq!(idx, 0);
            }
            "ActAdvanceSlotNoRendezvous" => {
                slot += 1;
                let fa = slot_freq(home_a, slot);
                let fb = slot_freq(home_b, slot);
                assert_ne!(fa, fb, "step {idx}: expected non-rendezvous slot");
            }
            "ActAdvanceSlotRendezvous" => {
                slot += 1;
                let fa = slot_freq(home_a, slot);
                let fb = slot_freq(home_b, slot);
                assert_eq!(fa, fb, "step {idx}: expected rendezvous slot");
                rendezvous_count += 1;
            }
            "ActExchangeOnRendezvous" => {
                let merged: BTreeSet<u32> = set_a.union(&set_b).copied().collect();
                set_a = merged.clone();
                set_b = merged;
                synced = true;
            }
            "ActReset" => {
                slot = 0;
                rendezvous_count = 0;
                set_a = [1].into_iter().collect();
                set_b = [2].into_iter().collect();
                synced = false;
            }
            other => panic!("unexpected inter_anchor_sync ITF action: {other}"),
        }

        let fa = slot_freq(home_a, slot);
        let fb = slot_freq(home_b, slot);
        assert_eq!(slot, exp_slot, "step {idx}: slot");
        assert_eq!(freq_to_ch(fa), exp_ch_a, "step {idx}: chA");
        assert_eq!(freq_to_ch(fb), exp_ch_b, "step {idx}: chB");
        assert_eq!(rendezvous_count, exp_rdv, "step {idx}: rendezvousCount");
        assert_eq!(set_a, exp_set_a, "step {idx}: setA");
        assert_eq!(set_b, exp_set_b, "step {idx}: setB");
        assert_eq!(synced, exp_synced, "step {idx}: synced");
    }

    assert_eq!(
        seen_actions.len(),
        5,
        "all 5 inter_anchor_sync actions must be covered, got {seen_actions:?}"
    );
}
