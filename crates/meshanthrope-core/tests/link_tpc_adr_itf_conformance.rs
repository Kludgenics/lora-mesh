//! Strict, zero-wildcard Quint ITF trace conformance replay for
//! `formal/quint/link_tpc_adr.qnt` against production `LinkTpcOwner`
//! across all 20 state variables, all 50 witness states, and all 15 `TpcAction` variants.

use meshanthrope_core::agent::link_tpc::{
    ewma_snr, LinkTpcConfig, LinkTpcOwner, TxPowerClass, TPC_ADR_TIER_BASE, TPC_ADR_TIER_FAST,
};
use serde_json::Value;
use std::collections::BTreeSet;

const TRACE_JSON: &str = include_str!("../../../formal/quint/traces/link_tpc_adr.itf.json");

const EXPECTED_VARS: &[&str] = &[
    "activePeer",
    "activeTxGen",
    "adrTier",
    "awaitingUnicastAck",
    "consecutiveMisses",
    "currentPowerCb",
    "ewmaInitialized",
    "goodFrames",
    "inDeepSleep",
    "isConcentratorPeer",
    "lastAction",
    "lastTxBypassed",
    "lastTxCeilingCb",
    "lastTxPowerCb",
    "leaseOverrideActive",
    "perPermille",
    "prePowerCb",
    "preStateSnap",
    "regMaxPowerCb",
    "snrEwmaDb",
];

const PEER_A: u32 = 1;
const SNR_SAMPLES_DB: [i16; 3] = [-2, 7, 12];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[allow(clippy::enum_variant_names)]
enum TpcAction {
    ActInit,
    ActEmitUnicastTx,
    ActEmitSafetyBypassTx,
    ActRejectTxAttempt,
    ActObserveUplinkSnrAck,
    ActObserveAckNoUplinkSnr,
    ActIgnoreStaleOrWrongPeerAck,
    ActObserveMissedAck,
    ActUpdateRegCeiling,
    ActApplyPhyLeasePower,
    ActTimeoutRestore,
    ActSwitchPeer,
    ActEnterDeepSleep,
    ActWakeFromDeepSleep,
    ActColdBootReset,
}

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

fn parse_action(v: &Value) -> TpcAction {
    let tag = v
        .get("tag")
        .and_then(|t| t.as_str())
        .expect("expected ITF variant tag");
    match tag {
        "ActInit" => TpcAction::ActInit,
        "ActEmitUnicastTx" => TpcAction::ActEmitUnicastTx,
        "ActEmitSafetyBypassTx" => TpcAction::ActEmitSafetyBypassTx,
        "ActRejectTxAttempt" => TpcAction::ActRejectTxAttempt,
        "ActObserveUplinkSnrAck" => TpcAction::ActObserveUplinkSnrAck,
        "ActObserveAckNoUplinkSnr" => TpcAction::ActObserveAckNoUplinkSnr,
        "ActIgnoreStaleOrWrongPeerAck" => TpcAction::ActIgnoreStaleOrWrongPeerAck,
        "ActObserveMissedAck" => TpcAction::ActObserveMissedAck,
        "ActUpdateRegCeiling" => TpcAction::ActUpdateRegCeiling,
        "ActApplyPhyLeasePower" => TpcAction::ActApplyPhyLeasePower,
        "ActTimeoutRestore" => TpcAction::ActTimeoutRestore,
        "ActSwitchPeer" => TpcAction::ActSwitchPeer,
        "ActEnterDeepSleep" => TpcAction::ActEnterDeepSleep,
        "ActWakeFromDeepSleep" => TpcAction::ActWakeFromDeepSleep,
        "ActColdBootReset" => TpcAction::ActColdBootReset,
        other => panic!("unexpected TpcAction tag in ITF trace: {other}"),
    }
}

fn assert_snap_matches(idx: usize, owner: &LinkTpcOwner, snap: &Value) {
    assert_eq!(
        owner.active_peer() as i64,
        parse_itf_int(&snap["peer"]),
        "step {idx}: snap.peer mismatch"
    );
    assert_eq!(
        owner.is_concentrator_peer(),
        parse_itf_bool(&snap["conc"]),
        "step {idx}: snap.conc mismatch"
    );
    assert_eq!(
        owner.reg_max_power_cb() as i64,
        parse_itf_int(&snap["regMax"]),
        "step {idx}: snap.regMax mismatch"
    );
    assert_eq!(
        owner.current_power_cb() as i64,
        parse_itf_int(&snap["pwr"]),
        "step {idx}: snap.pwr mismatch"
    );
    assert_eq!(
        owner.lease_override_active(),
        parse_itf_bool(&snap["lease"]),
        "step {idx}: snap.lease mismatch"
    );
    assert_eq!(
        owner.adr_tier() as i64,
        parse_itf_int(&snap["tier"]),
        "step {idx}: snap.tier mismatch"
    );
    assert_eq!(
        owner.good_frames() as i64,
        parse_itf_int(&snap["good"]),
        "step {idx}: snap.good mismatch"
    );
    assert_eq!(
        owner.consecutive_misses() as i64,
        parse_itf_int(&snap["misses"]),
        "step {idx}: snap.misses mismatch"
    );
    assert_eq!(
        owner.ewma_initialized(),
        parse_itf_bool(&snap["ewmaInit"]),
        "step {idx}: snap.ewmaInit mismatch"
    );
    assert_eq!(
        owner.snr_ewma_qdb() as i64,
        parse_itf_int(&snap["snr"]),
        "step {idx}: snap.snr mismatch"
    );
    assert_eq!(
        owner.per_permille() as i64,
        parse_itf_int(&snap["per"]),
        "step {idx}: snap.per mismatch"
    );
    assert_eq!(
        owner.awaiting_unicast_ack(),
        parse_itf_bool(&snap["awaiting"]),
        "step {idx}: snap.awaiting mismatch"
    );
    assert_eq!(
        owner.active_tx_gen() as i64,
        parse_itf_int(&snap["gen"]),
        "step {idx}: snap.gen mismatch"
    );
    assert_eq!(
        owner.last_tx_power_cb() as i64,
        parse_itf_int(&snap["lastTxPwr"]),
        "step {idx}: snap.lastTxPwr mismatch"
    );
    assert_eq!(
        owner.last_tx_bypassed(),
        parse_itf_bool(&snap["lastTxByp"]),
        "step {idx}: snap.lastTxByp mismatch"
    );
    assert_eq!(
        owner.last_tx_ceiling_cb() as i64,
        parse_itf_int(&snap["lastTxCeil"]),
        "step {idx}: snap.lastTxCeil mismatch"
    );
}

fn assert_state_matches(idx: usize, owner: &LinkTpcOwner, state: &Value) {
    assert_eq!(
        owner.active_peer() as i64,
        parse_itf_int(&state["activePeer"]),
        "step {idx}: activePeer mismatch"
    );
    assert_eq!(
        owner.active_tx_gen() as i64,
        parse_itf_int(&state["activeTxGen"]),
        "step {idx}: activeTxGen mismatch"
    );
    assert_eq!(
        owner.adr_tier() as i64,
        parse_itf_int(&state["adrTier"]),
        "step {idx}: adrTier mismatch"
    );
    assert_eq!(
        owner.awaiting_unicast_ack(),
        parse_itf_bool(&state["awaitingUnicastAck"]),
        "step {idx}: awaitingUnicastAck mismatch"
    );
    assert_eq!(
        owner.consecutive_misses() as i64,
        parse_itf_int(&state["consecutiveMisses"]),
        "step {idx}: consecutiveMisses mismatch"
    );
    assert_eq!(
        owner.current_power_cb() as i64,
        parse_itf_int(&state["currentPowerCb"]),
        "step {idx}: currentPowerCb mismatch"
    );
    assert_eq!(
        owner.ewma_initialized(),
        parse_itf_bool(&state["ewmaInitialized"]),
        "step {idx}: ewmaInitialized mismatch"
    );
    assert_eq!(
        owner.good_frames() as i64,
        parse_itf_int(&state["goodFrames"]),
        "step {idx}: goodFrames mismatch"
    );
    assert_eq!(
        owner.in_deep_sleep(),
        parse_itf_bool(&state["inDeepSleep"]),
        "step {idx}: inDeepSleep mismatch"
    );
    assert_eq!(
        owner.is_concentrator_peer(),
        parse_itf_bool(&state["isConcentratorPeer"]),
        "step {idx}: isConcentratorPeer mismatch"
    );
    assert_eq!(
        owner.last_tx_bypassed(),
        parse_itf_bool(&state["lastTxBypassed"]),
        "step {idx}: lastTxBypassed mismatch"
    );
    assert_eq!(
        owner.last_tx_ceiling_cb() as i64,
        parse_itf_int(&state["lastTxCeilingCb"]),
        "step {idx}: lastTxCeilingCb mismatch"
    );
    assert_eq!(
        owner.last_tx_power_cb() as i64,
        parse_itf_int(&state["lastTxPowerCb"]),
        "step {idx}: lastTxPowerCb mismatch"
    );
    assert_eq!(
        owner.lease_override_active(),
        parse_itf_bool(&state["leaseOverrideActive"]),
        "step {idx}: leaseOverrideActive mismatch"
    );
    assert_eq!(
        owner.per_permille() as i64,
        parse_itf_int(&state["perPermille"]),
        "step {idx}: perPermille mismatch"
    );
    assert_eq!(
        owner.reg_max_power_cb() as i64,
        parse_itf_int(&state["regMaxPowerCb"]),
        "step {idx}: regMaxPowerCb mismatch"
    );
    assert_eq!(
        owner.snr_ewma_qdb() as i64,
        parse_itf_int(&state["snrEwmaDb"]),
        "step {idx}: snrEwmaDb mismatch"
    );
    assert_snap_matches(idx, owner, &state["preStateSnap"]);
}

#[test]
fn link_tpc_adr_itf_trace_replays_exact_1_to_1_against_production_owner() {
    let trace: Value = serde_json::from_str(TRACE_JSON).expect("valid ITF JSON");
    let vars: Vec<&str> = trace["vars"]
        .as_array()
        .expect("ITF vars array")
        .iter()
        .map(|v| v.as_str().expect("var name string"))
        .collect();
    assert_eq!(
        vars.as_slice(),
        EXPECTED_VARS,
        "ITF vars header must match link_tpc_adr.qnt exactly"
    );

    let cfg = LinkTpcConfig::quint_spec();
    let states = trace["states"].as_array().expect("ITF states array");
    assert!(
        states.len() >= 40,
        "witness trace must be non-trivial, got {} states",
        states.len()
    );

    let mut owner = LinkTpcOwner::new(cfg, PEER_A);
    let mut seen_actions = BTreeSet::new();
    let mut saw_step_down = false;
    let mut saw_adr_promote = false;
    let mut saw_brownout_step_up = false;
    let mut saw_safety_bypass = false;
    let mut saw_miss_restore = false;

    for (idx, state) in states.iter().enumerate() {
        let action = parse_action(&state["lastAction"]);
        seen_actions.insert(action);
        let pre_owner = owner;

        match action {
            TpcAction::ActInit => {
                assert_eq!(idx, 0, "ActInit must only appear at state 0");
                owner = LinkTpcOwner::new(cfg, PEER_A);
            }
            TpcAction::ActEmitUnicastTx => {
                let preview = owner.effective_tx_power_cb(TxPowerClass::Unicast);
                assert!(owner.commit_unicast_tx(), "step {idx}: commit_unicast_tx");
                assert_eq!(owner.last_tx_power_cb(), preview);
            }
            TpcAction::ActEmitSafetyBypassTx => {
                let preview = owner.effective_tx_power_cb(TxPowerClass::SafetyBypass);
                assert!(
                    owner.commit_safety_bypass_tx(),
                    "step {idx}: commit_safety_bypass_tx"
                );
                assert_eq!(preview, owner.full_legal_power_cb());
                assert_eq!(owner.last_tx_power_cb(), owner.full_legal_power_cb());
                saw_safety_bypass = true;
            }
            TpcAction::ActRejectTxAttempt => {
                owner.reject_tx_attempt();
                assert_eq!(owner, pre_owner, "step {idx}: rejected TX must not mutate");
            }
            TpcAction::ActObserveUplinkSnrAck => {
                let target_snr = parse_itf_int(&state["snrEwmaDb"]) as i16;
                let obs_snr = SNR_SAMPLES_DB
                    .into_iter()
                    .find(|&s| {
                        ewma_snr(owner.ewma_initialized(), owner.snr_ewma_qdb(), s) == target_snr
                    })
                    .unwrap_or_else(|| {
                        panic!(
                            "step {idx}: no SNR sample in {SNR_SAMPLES_DB:?} yields {target_snr}"
                        )
                    });
                assert!(
                    owner.observe_uplink_snr_ack(obs_snr),
                    "step {idx}: observe_uplink_snr_ack"
                );
                assert_eq!(
                    pre_owner.current_power_cb() as i64,
                    parse_itf_int(&state["prePowerCb"]),
                    "step {idx}: prePowerCb mismatch"
                );
                if owner.current_power_cb() < pre_owner.current_power_cb() {
                    saw_step_down = true;
                }
                if owner.current_power_cb() > pre_owner.current_power_cb() {
                    saw_brownout_step_up = true;
                }
                if pre_owner.adr_tier() == TPC_ADR_TIER_BASE
                    && owner.adr_tier() == TPC_ADR_TIER_FAST
                {
                    saw_adr_promote = true;
                }
            }
            TpcAction::ActObserveAckNoUplinkSnr => {
                assert!(
                    owner.observe_ack_no_uplink_snr(),
                    "step {idx}: observe_ack_no_uplink_snr"
                );
                assert_eq!(owner.current_power_cb(), pre_owner.current_power_cb());
            }
            TpcAction::ActIgnoreStaleOrWrongPeerAck => {
                owner.ignore_stale_or_wrong_peer_ack();
                assert_eq!(owner, pre_owner, "step {idx}: stale ACK must not mutate");
            }
            TpcAction::ActObserveMissedAck => {
                assert!(owner.observe_missed_ack(), "step {idx}: observe_missed_ack");
                if owner.consecutive_misses() == cfg.fail_restore_misses
                    && owner.current_power_cb() == owner.full_legal_power_cb()
                {
                    saw_miss_restore = true;
                }
            }
            TpcAction::ActUpdateRegCeiling => {
                let target_reg = parse_itf_int(&state["regMaxPowerCb"]) as i16;
                assert!(
                    owner.update_reg_ceiling(target_reg),
                    "step {idx}: update_reg_ceiling({target_reg})"
                );
            }
            TpcAction::ActApplyPhyLeasePower => {
                let proposed_cb = parse_itf_int(&state["currentPowerCb"]) as i16;
                assert!(
                    owner.apply_phy_lease_power_cb(proposed_cb),
                    "step {idx}: apply_phy_lease_power_cb({proposed_cb})"
                );
            }
            TpcAction::ActTimeoutRestore => {
                assert!(owner.timeout_restore(), "step {idx}: timeout_restore");
            }
            TpcAction::ActSwitchPeer => {
                let next_peer = parse_itf_int(&state["activePeer"]) as u32;
                let next_conc = parse_itf_bool(&state["isConcentratorPeer"]);
                assert!(
                    owner.switch_peer(next_peer, next_conc),
                    "step {idx}: switch_peer({next_peer}, {next_conc})"
                );
            }
            TpcAction::ActEnterDeepSleep => {
                owner.enter_deep_sleep();
            }
            TpcAction::ActWakeFromDeepSleep => {
                assert!(
                    owner.wake_from_deep_sleep(),
                    "step {idx}: wake_from_deep_sleep"
                );
            }
            TpcAction::ActColdBootReset => {
                owner.cold_boot_reset(PEER_A);
            }
        }

        assert_state_matches(idx, &owner, state);
        assert!(owner.current_power_cb() >= owner.effective_min_power_cb());
        assert!(owner.current_power_cb() <= owner.full_legal_power_cb());
        assert!(owner.last_tx_power_cb() >= owner.effective_min_power_cb());
        assert!(owner.last_tx_power_cb() <= owner.last_tx_ceiling_cb());
        assert!(owner.adr_tier() == TPC_ADR_TIER_BASE || owner.adr_tier() == TPC_ADR_TIER_FAST);
    }

    assert_eq!(
        seen_actions.len(),
        15,
        "ITF witness must exercise all 15 TpcAction variants"
    );
    assert!(saw_step_down, "witness must exercise TPC step-down");
    assert!(
        saw_adr_promote,
        "witness must exercise ADR-before-TPC promotion"
    );
    assert!(
        saw_brownout_step_up,
        "witness must exercise proactive brownout step-up"
    );
    assert!(saw_safety_bypass, "witness must exercise safety bypass");
    assert!(
        saw_miss_restore,
        "witness must exercise missed-ACK full-power restore"
    );
}
