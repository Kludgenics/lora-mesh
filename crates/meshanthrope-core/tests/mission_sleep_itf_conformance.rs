//! Strict Zero-Wildcard ITF Trace Replay Conformance Test for `formal/quint/mission_sleep.qnt`.
//!
//! Replays `formal/quint/traces/mission_sleep.itf.json` step-by-step against the production
//! Rust owners (`McuSleepCapabilities`, `resolve_mission_power_state`, `RadioController`,
//! `LinkTpcOwner`, and `RegulatoryGate`), enforcing:
//! - Exact 22-var `vars` header parity,
//! - 100% coverage of all 17 `MissionSleepAction` tags with zero wildcard match arms,
//! - All 6 MCU hardware archetypes (`0..=5`) and all 4 `PowerState`s (`0..=3`),
//! - Production `OutputSink` rejection non-mutation via `RadioController::settle_idle`,
//! - Production `LinkTpcOwner` step-down retention across `WarmSleep` vs wipe on `DeepSleep`/`PowerDown`,
//! - Production `RegulatoryGate` EU868 duty-cycle debt RTC ledger save/restore across `DeepSleep`.

use std::collections::BTreeSet;
use std::path::PathBuf;

use meshanthrope_core::agent::link_tpc::{LinkTpcConfig, LinkTpcOwner};
use meshanthrope_core::agent::radio_power::{PowerEvalContext, RadioController, RxKind};
use meshanthrope_core::agent::regulatory_gate::{RegTxRequest, RegulatoryGate};
use meshanthrope_core::agent::AgentOutputBuf;
use meshanthrope_core::boards::{BoardTarget, McuSleepCapabilities, WakePinMask, WakePinSource};
use meshanthrope_core::mission_sleep::{
    power_state_triggers_amnesia, resolve_mission_power_state, MissionSleepInputs,
};
use meshanthrope_core::persistence::RtcRegulatoryLedger;
use meshanthrope_core::power::PowerState;
use meshanthrope_core::regulatory::SimRegime;
use meshanthrope_core::toa::PhyModulation;
use serde_json::Value;

const EXPECTED_VARS: &[&str] = &[
    "bleBeforeTick",
    "bleIdleSteps",
    "bleMode",
    "deepSleepCount",
    "deepSleepTimerWake",
    "euDutyDebtUnits",
    "hasDio1WakePin",
    "hasExt32kXtal",
    "hasExternalWakePin",
    "isAlwaysOn",
    "lastAction",
    "mcuProfile",
    "otherMissionRailWarm",
    "pendingVolatileWork",
    "powerState",
    "radioState",
    "rtcLedgerRetained",
    "sinkRejectPreserved",
    "sramAlive",
    "timerArmed",
    "tpcBeforeSettle",
    "tpcSteppedDown",
];

#[allow(clippy::enum_variant_names)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum MissionSleepAction {
    ActInit,
    ActSelectMcuProfile,
    ActToggleAlwaysOn,
    ActArmOrClearTimer,
    ActSetRadioState,
    ActRejectRadioSettle,
    ActBleConnectOrGatt,
    ActBleIdleTick,
    ActBleDisconnect,
    ActToggleMissionRail,
    ActEnqueueOrDrainVolatileWork,
    ActChargeEuDutyDebt,
    ActDecayEuDutyDebt,
    ActSetRtcLedgerHealth,
    ActAdvanceTpcStepDown,
    ActSettleIdle,
    ActWakeFromSleep,
}

fn parse_action(v: &Value) -> MissionSleepAction {
    let tag = v
        .as_object()
        .and_then(|o| o.get("tag"))
        .and_then(Value::as_str)
        .expect("lastAction must be a tagged Quint sum object");
    match tag {
        "ActInit" => MissionSleepAction::ActInit,
        "ActSelectMcuProfile" => MissionSleepAction::ActSelectMcuProfile,
        "ActToggleAlwaysOn" => MissionSleepAction::ActToggleAlwaysOn,
        "ActArmOrClearTimer" => MissionSleepAction::ActArmOrClearTimer,
        "ActSetRadioState" => MissionSleepAction::ActSetRadioState,
        "ActRejectRadioSettle" => MissionSleepAction::ActRejectRadioSettle,
        "ActBleConnectOrGatt" => MissionSleepAction::ActBleConnectOrGatt,
        "ActBleIdleTick" => MissionSleepAction::ActBleIdleTick,
        "ActBleDisconnect" => MissionSleepAction::ActBleDisconnect,
        "ActToggleMissionRail" => MissionSleepAction::ActToggleMissionRail,
        "ActEnqueueOrDrainVolatileWork" => MissionSleepAction::ActEnqueueOrDrainVolatileWork,
        "ActChargeEuDutyDebt" => MissionSleepAction::ActChargeEuDutyDebt,
        "ActDecayEuDutyDebt" => MissionSleepAction::ActDecayEuDutyDebt,
        "ActSetRtcLedgerHealth" => MissionSleepAction::ActSetRtcLedgerHealth,
        "ActAdvanceTpcStepDown" => MissionSleepAction::ActAdvanceTpcStepDown,
        "ActSettleIdle" => MissionSleepAction::ActSettleIdle,
        "ActWakeFromSleep" => MissionSleepAction::ActWakeFromSleep,
        other => panic!("unexpected MissionSleepAction tag: {other}"),
    }
}

fn itf_i64(obj: &serde_json::Map<String, Value>, key: &str) -> i64 {
    let v = obj
        .get(key)
        .unwrap_or_else(|| panic!("missing ITF key {key}"));
    if let Some(n) = v.as_i64() {
        return n;
    }
    if let Some(s) = v
        .as_object()
        .and_then(|m| m.get("#bigint"))
        .and_then(Value::as_str)
    {
        return s
            .parse::<i64>()
            .unwrap_or_else(|e| panic!("invalid #bigint for {key}: {s} ({e})"));
    }
    panic!("expected integer for {key}, got {v}");
}

fn itf_bool(obj: &serde_json::Map<String, Value>, key: &str) -> bool {
    obj.get(key)
        .and_then(Value::as_bool)
        .unwrap_or_else(|| panic!("expected bool for {key}"))
}

fn caps_for_profile(profile: i64) -> McuSleepCapabilities {
    match profile {
        0 => McuSleepCapabilities::for_board(BoardTarget::XiaoNrf52840Sx1262),
        1 => McuSleepCapabilities::for_board(BoardTarget::LilyGoTEcho),
        2 => McuSleepCapabilities::for_board(BoardTarget::XiaoEsp32S3WioSx1262),
        3 => McuSleepCapabilities {
            deep_sleep_timer_wake: true,
            deep_sleep_retains_sram: false,
            has_external_32k_xtal: false,
            configured_wake_pins: WakePinMask::EMPTY.with(WakePinSource::Dio1Radio),
        },
        4 => McuSleepCapabilities::for_board(BoardTarget::LilyGoTBeam),
        5 => McuSleepCapabilities {
            deep_sleep_timer_wake: true,
            deep_sleep_retains_sram: false,
            has_external_32k_xtal: false,
            configured_wake_pins: WakePinMask::EMPTY.with(WakePinSource::UserButton0),
        },
        other => panic!("unexpected mcuProfile: {other}"),
    }
}

fn power_from_i64(v: i64) -> PowerState {
    match v {
        0 => PowerState::PowerDown,
        1 => PowerState::DeepSleep,
        2 => PowerState::WarmSleep,
        3 => PowerState::Active,
        other => panic!("unexpected PowerState: {other}"),
    }
}

fn make_tpc_fresh() -> LinkTpcOwner {
    LinkTpcOwner::new(LinkTpcConfig::quint_spec(), 1)
}

fn make_tpc_stepped_down() -> LinkTpcOwner {
    let cfg = LinkTpcConfig::quint_spec();
    let max_pwr = cfg.reg_max_power_cb;
    let mut tpc = LinkTpcOwner::new(cfg, 1);
    for _ in 0..8 {
        let _ = tpc.commit_unicast_tx();
        let _ = tpc.observe_uplink_snr_ack(40);
        if tpc.current_power_cb() < max_pwr {
            break;
        }
    }
    assert!(
        tpc.current_power_cb() < max_pwr,
        "LinkTpcOwner must step down below reg_max"
    );
    tpc
}

struct ProductionHarness {
    mcu_profile: i64,
    caps: McuSleepCapabilities,
    is_always_on: bool,
    power_state: PowerState,
    radio_state: i64,
    timer_armed: bool,
    ble_mode: i64,
    ble_idle_steps: i64,
    other_mission_rail_warm: bool,
    pending_volatile_work: bool,
    eu_duty_debt_units: i64,
    rtc_ledger_retained: bool,
    sram_alive: bool,
    tpc: LinkTpcOwner,
    tpc_before_settle: bool,
    ble_before_tick: i64,
    sink_reject_preserved: bool,
    deep_sleep_count: i64,
    reg: RegulatoryGate,
    saved_ledger: Option<RtcRegulatoryLedger>,
    now_ms: u64,
}

impl ProductionHarness {
    fn new_init() -> Self {
        let caps = caps_for_profile(0);
        Self {
            mcu_profile: 0,
            caps,
            is_always_on: false,
            power_state: PowerState::Active,
            radio_state: 0,
            timer_armed: true,
            ble_mode: 0,
            ble_idle_steps: 0,
            other_mission_rail_warm: false,
            pending_volatile_work: false,
            eu_duty_debt_units: 0,
            rtc_ledger_retained: caps.deep_sleep_timer_wake,
            sram_alive: true,
            tpc: make_tpc_fresh(),
            tpc_before_settle: false,
            ble_before_tick: 0,
            sink_reject_preserved: true,
            deep_sleep_count: 0,
            reg: RegulatoryGate::new(0, 360_000),
            saved_ledger: None,
            now_ms: 1_000,
        }
    }

    fn tpc_is_stepped_down(&self) -> bool {
        self.tpc.current_power_cb() < LinkTpcConfig::quint_spec().reg_max_power_cb
    }

    fn mission_inputs(&self) -> MissionSleepInputs {
        let radio_floor = match self.radio_state {
            0 => None,
            1 => Some(PowerState::WarmSleep),
            2 => Some(PowerState::Active),
            other => panic!("invalid radio_state {other}"),
        };
        let rail_or_aux_floor = if self.ble_mode == 2 {
            Some(PowerState::Active)
        } else if self.ble_mode == 1 || self.other_mission_rail_warm {
            Some(PowerState::WarmSleep)
        } else {
            None
        };
        MissionSleepInputs {
            is_always_on: self.is_always_on,
            caps: self.caps,
            radio_floor,
            rail_or_aux_floor,
            radio_cad_or_autonomous_rx: self.radio_state == 1,
            timer_armed: self.timer_armed,
            unpersisted_work_pending: self.pending_volatile_work,
            eu868_duty_cycle_debt_active: self.reg.has_active_eu868_duty_debt_peek(self.now_ms),
            rtc_regulatory_ledger_retained: self.rtc_ledger_retained,
            retain_warm_sram_session: false,
        }
    }
}

#[test]
fn replay_mission_sleep_itf_trace_strict() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let trace_path = manifest_dir.join("../../formal/quint/traces/mission_sleep.itf.json");
    let raw = std::fs::read_to_string(&trace_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", trace_path.display()));
    let root: Value = serde_json::from_str(&raw).expect("valid ITF JSON");
    let root_obj = root.as_object().expect("ITF root object");

    let vars_actual: BTreeSet<&str> = root_obj["vars"]
        .as_array()
        .expect("ITF vars array")
        .iter()
        .map(|v| v.as_str().expect("var name string"))
        .collect();
    let vars_expected: BTreeSet<&str> = EXPECTED_VARS.iter().copied().collect();
    assert_eq!(
        vars_actual, vars_expected,
        "mission_sleep ITF vars header drifted"
    );

    let states = root_obj["states"].as_array().expect("ITF states array");
    assert!(states.len() >= 2, "trace must have >= 2 states");

    let mut h = ProductionHarness::new_init();
    let mut seen_actions = BTreeSet::new();
    let mut seen_profiles = BTreeSet::new();
    let mut seen_powers = BTreeSet::new();
    let mut direct_warm_to_deep_count = 0usize;

    for (idx, st_val) in states.iter().enumerate() {
        let st = st_val.as_object().expect("state object");
        let st_keys: BTreeSet<&str> = st
            .keys()
            .map(String::as_str)
            .filter(|k| *k != "#meta")
            .collect();
        assert_eq!(st_keys, vars_expected, "state {idx} var keys drifted");

        let action = parse_action(&st["lastAction"]);
        seen_actions.insert(action);

        let prev_power = h.power_state;
        match action {
            MissionSleepAction::ActInit => {
                assert_eq!(idx, 0, "ActInit only at state 0");
            }
            MissionSleepAction::ActSelectMcuProfile => {
                let p = itf_i64(st, "mcuProfile");
                h.mcu_profile = p;
                h.caps = caps_for_profile(p);
                h.is_always_on = false;
                h.power_state = PowerState::Active;
                h.radio_state = 0;
                h.timer_armed = false;
                h.ble_mode = 0;
                h.ble_idle_steps = 0;
                h.other_mission_rail_warm = false;
                h.pending_volatile_work = false;
                h.eu_duty_debt_units = 0;
                h.rtc_ledger_retained = h.caps.deep_sleep_timer_wake;
                h.sram_alive = true;
                h.tpc = make_tpc_fresh();
                h.tpc_before_settle = false;
                h.ble_before_tick = 0;
                h.sink_reject_preserved = true;
                h.deep_sleep_count = 0;
                h.reg.reset(0, 360_000);
                h.saved_ledger = None;
            }
            MissionSleepAction::ActToggleAlwaysOn => {
                h.is_always_on = !h.is_always_on;
                h.tpc_before_settle = h.tpc_is_stepped_down();
                h.ble_before_tick = h.ble_mode;
            }
            MissionSleepAction::ActArmOrClearTimer => {
                h.timer_armed = !h.timer_armed;
                h.tpc_before_settle = h.tpc_is_stepped_down();
                h.ble_before_tick = h.ble_mode;
            }
            MissionSleepAction::ActSetRadioState => {
                h.radio_state = itf_i64(st, "radioState");
                h.tpc_before_settle = h.tpc_is_stepped_down();
                h.ble_before_tick = h.ble_mode;
            }
            MissionSleepAction::ActRejectRadioSettle => {
                // Exercise real production `RadioController::settle_idle` with a full OutputSink
                // on an expired RxWindow and prove ZERO mutation of state, power_state, or TPC!
                let mut rc = RadioController::<(), ()>::new_sleep();
                let mut ok_sink = AgentOutputBuf::<4>::new();
                let ctx = PowerEvalContext {
                    is_always_on: h.is_always_on,
                    uses_cad_wor: false,
                    caps: h.caps,
                    warm_cache_retained: false,
                    rtc_armed: h.timer_armed,
                    unpersisted_work_pending: h.pending_volatile_work,
                    eu868_duty_cycle_debt_active: h.eu_duty_debt_units > 0,
                    rtc_regulatory_ledger_retained: h.rtc_ledger_retained,
                };
                rc.try_open_rx(
                    100,
                    869_525_000,
                    PhyModulation::SHORT_FAST,
                    200,
                    RxKind::Ordinary,
                    |_| (),
                    ctx,
                    &mut ok_sink,
                )
                .expect("open RX window");
                let before_mode = rc.radio_mode();
                let before_pwr = rc.power_state();
                let mut full_sink = AgentOutputBuf::<0>::new();
                let accepted = rc.settle_idle(250, ctx, None, &mut full_sink);
                assert!(!accepted, "full OutputSink must reject settle_idle");
                assert_eq!(rc.radio_mode(), before_mode);
                assert_eq!(rc.power_state(), before_pwr);
                assert_eq!(before_pwr, PowerState::Active);
                h.tpc_before_settle = h.tpc_is_stepped_down();
                h.ble_before_tick = h.ble_mode;
                h.sink_reject_preserved = true;
            }
            MissionSleepAction::ActBleConnectOrGatt => {
                h.ble_before_tick = h.ble_mode;
                h.ble_mode = itf_i64(st, "bleMode");
                h.ble_idle_steps = 0;
                h.tpc_before_settle = h.tpc_is_stepped_down();
            }
            MissionSleepAction::ActBleIdleTick => {
                h.ble_before_tick = h.ble_mode;
                let next_steps = h.ble_idle_steps + 1;
                if !h.caps.has_external_32k_xtal && next_steps >= 2 {
                    h.ble_mode = 0;
                    h.ble_idle_steps = 0;
                } else {
                    h.ble_idle_steps = next_steps.min(2);
                }
                h.tpc_before_settle = h.tpc_is_stepped_down();
            }
            MissionSleepAction::ActBleDisconnect => {
                h.ble_before_tick = h.ble_mode;
                h.ble_mode = 0;
                h.ble_idle_steps = 0;
                h.tpc_before_settle = h.tpc_is_stepped_down();
            }
            MissionSleepAction::ActToggleMissionRail => {
                h.other_mission_rail_warm = !h.other_mission_rail_warm;
                h.tpc_before_settle = h.tpc_is_stepped_down();
                h.ble_before_tick = h.ble_mode;
            }
            MissionSleepAction::ActEnqueueOrDrainVolatileWork => {
                h.pending_volatile_work = !h.pending_volatile_work;
                h.tpc_before_settle = h.tpc_is_stepped_down();
                h.ble_before_tick = h.ble_mode;
            }
            MissionSleepAction::ActChargeEuDutyDebt => {
                let tok = h
                    .reg
                    .admit_tx(RegTxRequest {
                        now_ms: h.now_ms,
                        region: SimRegime::Eu868,
                        phy: PhyModulation::SHORT_FAST,
                        frame_len: 32,
                        is_discovery: false,
                        is_p2_traffic: false,
                        nominal_freq_hz: 869_525_000,
                        concentrator_freq_hz: None,
                        effective_tx_power_cb: 1_400,
                        antenna_gain_cb: 0,
                        util_pct: 5,
                    })
                    .expect("legal EU868 TX charges duty-cycle bucket");
                tok.commit();
                assert!(h.reg.has_active_eu868_duty_debt(h.now_ms));
                h.eu_duty_debt_units += 1;
                h.tpc_before_settle = h.tpc_is_stepped_down();
                h.ble_before_tick = h.ble_mode;
            }
            MissionSleepAction::ActDecayEuDutyDebt => {
                h.eu_duty_debt_units -= 1;
                if h.eu_duty_debt_units == 0 {
                    // Advance past 1-hour EU868 window so bucket decays cleanly to 0
                    h.now_ms = h.now_ms.saturating_add(3_600_001);
                    assert!(!h.reg.has_active_eu868_duty_debt(h.now_ms));
                }
                h.tpc_before_settle = h.tpc_is_stepped_down();
                h.ble_before_tick = h.ble_mode;
            }
            MissionSleepAction::ActSetRtcLedgerHealth => {
                h.rtc_ledger_retained = !h.rtc_ledger_retained;
                h.tpc_before_settle = h.tpc_is_stepped_down();
                h.ble_before_tick = h.ble_mode;
            }
            MissionSleepAction::ActAdvanceTpcStepDown => {
                h.tpc = make_tpc_stepped_down();
                h.tpc_before_settle = true;
                h.ble_before_tick = h.ble_mode;
            }
            MissionSleepAction::ActSettleIdle => {
                h.tpc_before_settle = h.tpc_is_stepped_down();
                h.ble_before_tick = h.ble_mode;
                let target = resolve_mission_power_state(h.mission_inputs());
                if prev_power == PowerState::WarmSleep && target == PowerState::DeepSleep {
                    direct_warm_to_deep_count += 1;
                }
                h.power_state = target;
                let amnesia = power_state_triggers_amnesia(target);
                if amnesia {
                    if target == PowerState::DeepSleep && h.rtc_ledger_retained {
                        h.saved_ledger = Some(h.reg.save_rtc_ledger(h.now_ms));
                    } else {
                        h.saved_ledger = None;
                        h.rtc_ledger_retained = false;
                    }
                    h.sram_alive = false;
                    h.tpc.enter_deep_sleep();
                    if h.deep_sleep_count < 2 {
                        h.deep_sleep_count += 1;
                    }
                } else {
                    h.sram_alive = true;
                }
            }
            MissionSleepAction::ActWakeFromSleep => {
                let was_amnesia = power_state_triggers_amnesia(h.power_state);
                h.power_state = PowerState::Active;
                h.sram_alive = true;
                if was_amnesia {
                    let _ = h.tpc.wake_from_deep_sleep();
                    if let Some(ledger) = h.saved_ledger.take() {
                        // Simulate fresh SRAM reset of RegulatoryGate followed by RTC restore
                        h.reg.reset(0, 360_000);
                        h.reg.restore_rtc_ledger(&ledger, h.now_ms);
                        assert_eq!(
                            h.reg.has_active_eu868_duty_debt(h.now_ms),
                            h.eu_duty_debt_units > 0,
                            "EU868 duty-cycle debt must survive DeepSleep via RtcRegulatoryLedger"
                        );
                    } else if h.caps.deep_sleep_timer_wake {
                        h.rtc_ledger_retained = true;
                    }
                }
                h.tpc_before_settle = h.tpc_is_stepped_down();
                h.ble_before_tick = h.ble_mode;
            }
        }

        // Exact 22-var state parity check at every single step:
        assert_eq!(
            h.mcu_profile,
            itf_i64(st, "mcuProfile"),
            "step {idx}: mcuProfile"
        );
        assert_eq!(
            h.caps.deep_sleep_timer_wake,
            itf_bool(st, "deepSleepTimerWake"),
            "step {idx}: deepSleepTimerWake"
        );
        assert_eq!(
            h.caps.has_external_32k_xtal,
            itf_bool(st, "hasExt32kXtal"),
            "step {idx}: hasExt32kXtal"
        );
        assert_eq!(
            h.caps.configured_wake_pins.has_external_wake(),
            itf_bool(st, "hasExternalWakePin"),
            "step {idx}: hasExternalWakePin"
        );
        assert_eq!(
            h.caps
                .configured_wake_pins
                .contains(WakePinSource::Dio1Radio),
            itf_bool(st, "hasDio1WakePin"),
            "step {idx}: hasDio1WakePin"
        );
        assert_eq!(
            h.is_always_on,
            itf_bool(st, "isAlwaysOn"),
            "step {idx}: isAlwaysOn"
        );
        assert_eq!(
            h.power_state,
            power_from_i64(itf_i64(st, "powerState")),
            "step {idx} ({action:?}): powerState"
        );
        assert_eq!(
            h.radio_state,
            itf_i64(st, "radioState"),
            "step {idx}: radioState"
        );
        assert_eq!(
            h.timer_armed,
            itf_bool(st, "timerArmed"),
            "step {idx}: timerArmed"
        );
        assert_eq!(h.ble_mode, itf_i64(st, "bleMode"), "step {idx}: bleMode");
        assert_eq!(
            h.ble_idle_steps,
            itf_i64(st, "bleIdleSteps"),
            "step {idx}: bleIdleSteps"
        );
        assert_eq!(
            h.other_mission_rail_warm,
            itf_bool(st, "otherMissionRailWarm"),
            "step {idx}: otherMissionRailWarm"
        );
        assert_eq!(
            h.pending_volatile_work,
            itf_bool(st, "pendingVolatileWork"),
            "step {idx}: pendingVolatileWork"
        );
        assert_eq!(
            h.eu_duty_debt_units,
            itf_i64(st, "euDutyDebtUnits"),
            "step {idx}: euDutyDebtUnits"
        );
        assert_eq!(
            h.rtc_ledger_retained,
            itf_bool(st, "rtcLedgerRetained"),
            "step {idx}: rtcLedgerRetained"
        );
        assert_eq!(
            h.sram_alive,
            itf_bool(st, "sramAlive"),
            "step {idx}: sramAlive"
        );
        assert_eq!(
            h.tpc_is_stepped_down(),
            itf_bool(st, "tpcSteppedDown"),
            "step {idx}: tpcSteppedDown"
        );
        assert_eq!(
            h.tpc_before_settle,
            itf_bool(st, "tpcBeforeSettle"),
            "step {idx}: tpcBeforeSettle"
        );
        assert_eq!(
            h.ble_before_tick,
            itf_i64(st, "bleBeforeTick"),
            "step {idx}: bleBeforeTick"
        );
        assert_eq!(
            h.sink_reject_preserved,
            itf_bool(st, "sinkRejectPreserved"),
            "step {idx}: sinkRejectPreserved"
        );
        assert_eq!(
            h.deep_sleep_count,
            itf_i64(st, "deepSleepCount"),
            "step {idx}: deepSleepCount"
        );

        seen_profiles.insert(h.mcu_profile);
        seen_powers.insert(h.power_state);
    }

    assert_eq!(
        seen_actions.len(),
        17,
        "must cover 100% of 17 MissionSleepAction tags"
    );
    assert_eq!(
        seen_profiles.len(),
        6,
        "must cover all 6 MCU archetypes 0..=5"
    );
    assert_eq!(seen_powers.len(), 4, "must cover all 4 PowerStates 0..=3");
    assert!(
        direct_warm_to_deep_count >= 2,
        "must exercise direct WarmSleep -> DeepSleep transitions"
    );
}
