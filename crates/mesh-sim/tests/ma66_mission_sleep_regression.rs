//! MA-66 simulator & hardware-sleep regression tests:
//! 1. `nRF52840` leaves (`XiaoNrf52840Sx1262`, `Rak4631WisBlock`, `LilyGoTEcho`) record `0`
//!    `DeepSleep` entries while running a beacon schedule (`WarmSleep` only) and retain
//!    `LinkTpcOwner` TX power step-down across multi-beacon idle gaps even with
//!    `active_chat_hold_ms = 0`.
//! 2. BLE-connected handhelds never enter `DeepSleep` while connected (`BlePowerMode::LowPower`),
//!    keep `CpuClockProfile::LowMhz`, and accurately model Rodie-calibrated RC-only ESP32 BLE idle
//!    draw (`3.7 mA` XIAO S3 / `3.9 mA` Heltec V3 + `DisconnectAfterIdle { 180_000 }`) vs.
//!    32 kHz XTAL boards (`nRF52840` `+30 uA` / `T-Beam` `850 uA`, `StayConnected`).
//! 3. EU868 duty-cycle accounting stays strictly legal (`LegalV == 0`) across ESP32 `DeepSleep`
//!    wakes both at the `AnchorBeaconedAgent` / `RegulatoryGate` RTC-ledger boundary and in
//!    end-to-end `SimEther` EU868 runs.

use mesh_sim::agents::anchor_adapter::AnchorBeaconedSimAgent;
use mesh_sim::agents::SimProtocolAgent;
use mesh_sim::parquet_report::SimTraceCollector;
use mesh_sim::protocols::{ProtocolKind, SimConfig};
use mesh_sim::radio::{NodeRadioState, PhyPreset, RegionConfig};
use mesh_sim::sim_device::{ble_low_power_idle_tenths_ua, SimDevice};
use mesh_sim::sim_ether::SimEther;
use mesh_sim::terrain::TerrainGrid;
use mesh_sim::workload::{
    synthetic_record_index, AppEvent, AppPriority, NodeRole, Scenario, SimBoardTarget, SimNode,
};
use meshanthrope_core::boards::{BoardTarget, McuSleepCapabilities};
use meshanthrope_core::power::{PowerState, SleepLockKind};
use meshanthrope_device::cadence::{
    BleIdlePolicy, BleIdlePolicyBoardExt, DEFAULT_RC_BLE_IDLE_TIMEOUT_MS,
};
use meshanthrope_device::clocks::CpuClockProfile;
use meshanthrope_device::sleep_controller::BlePowerMode;

#[test]
fn nrf52840_leaves_never_deep_sleep_and_retain_link_tpc_across_beacon_wakes() {
    // Part A: NodeRadioState with McuSleepCapabilities enabled records 0 DeepSleep entries
    // for all 3 nRF52840 boards while LilyGoTBeam (ESP32-S3) can legally enter DeepSleep.
    for board in [
        BoardTarget::XiaoNrf52840Sx1262,
        BoardTarget::Rak4631WisBlock,
        BoardTarget::LilyGoTEcho,
    ] {
        let mut r = NodeRadioState::with_profile(board, false, 30);
        r.enable_mcu_sleep_caps(McuSleepCapabilities::for_board(board));
        assert_eq!(
            r.power_state,
            PowerState::WarmSleep,
            "{board:?} must initialize in WarmSleep with rtc_armed=true"
        );
        assert_eq!(r.deep_sleep_entries, 0);

        r.acquire_lock(SleepLockKind::RadioTxActive, 1_000, 100, false);
        assert_eq!(r.power_state, PowerState::Active);
        r.release_lock(SleepLockKind::RadioTxActive, 1_100, false);
        assert_eq!(r.power_state, PowerState::WarmSleep);
        assert!(!r.enter_deep_sleep(10_000, false));
        r.advance_sleep_timers(60_000, false);

        assert_eq!(
            r.deep_sleep_entries, 0,
            "{board:?} must record 0 DeepSleep entries while running a beacon schedule"
        );
        assert_eq!(r.total_deep_sleep_ms, 0);
        assert!(r.total_warm_sleep_ms > 50_000);
    }

    let mut esp = NodeRadioState::with_profile(BoardTarget::LilyGoTBeam, false, 30);
    esp.enable_mcu_sleep_caps(McuSleepCapabilities::for_board(BoardTarget::LilyGoTBeam));
    esp.acquire_lock(SleepLockKind::RadioTxActive, 1_000, 100, false);
    esp.release_lock(SleepLockKind::RadioTxActive, 1_100, false);
    assert_eq!(esp.power_state, PowerState::DeepSleep);
    esp.advance_sleep_timers(60_000, false);
    assert!(esp.deep_sleep_entries >= 1);
    assert!(esp.total_deep_sleep_ms > 50_000);

    // Part B: End-to-end SimEther run with active_chat_hold_ms = 0 and 15 s spacing across
    // multiple 30 s beacon epochs on all 3 nRF52840 boards: LinkTpcOwner must step down and
    // retain its reduced TX power across beacon wakes without DeepSleep amnesia.
    let terrain = TerrainGrid::procedural_hill_country(4_000.0, 4_000.0, 20, 20);
    let mut events = Vec::new();
    for k in 0..10u32 {
        let tx_time_ms = 12_000 + (k as u64) * 15_000;
        let payload = format!("ma66-nrf-tpc-retain-{k}").into_bytes();
        let len = payload.len();
        events.push(AppEvent {
            event_id: 9_100 + k,
            tx_time_ms,
            origin_idx: 1,
            dest_idx: None,
            priority: AppPriority::P1,
            payload_bytes: len,
            portnum: "TEXT_MESSAGE_APP".into(),
            is_pli: false,
            payload,
            record_index: synthetic_record_index(
                200,
                "TEXT_MESSAGE_APP",
                1,
                9_100 + k,
                tx_time_ms,
                AppPriority::P1,
                len,
            ),
        });
    }

    for (sim_board, core_board) in [
        (
            SimBoardTarget::XiaoNrf52840Sx1262,
            BoardTarget::XiaoNrf52840Sx1262,
        ),
        (
            SimBoardTarget::Rak4631WisBlock,
            BoardTarget::Rak4631WisBlock,
        ),
        (SimBoardTarget::LilyGoTEcho, BoardTarget::LilyGoTEcho),
    ] {
        let scenario = Scenario {
            duration_ms: 190_000,
            nodes: vec![
                SimNode {
                    id: 0,
                    node_uid: 100,
                    label: "anchor-0".into(),
                    role: NodeRole::RepeaterHilltop,
                    board: SimBoardTarget::Rak4631WisBlock,
                    is_micro_anchor: false,
                    x_m: 1_000.0,
                    y_m: 1_000.0,
                    elev_m: 140.0,
                    mast_m: 10.0,
                    tx_power_dbm: 22,
                    antenna_gain_dbi: 3.0,
                    noise_floor_offset_db: 0.0,
                    join_time_ms: 0,
                    waypoints: Vec::new(),
                    subscribed_scopes: vec![1],
                },
                SimNode {
                    id: 1,
                    node_uid: 200,
                    label: "nrf-leaf".into(),
                    role: NodeRole::HandheldOutdoor,
                    board: sim_board,
                    is_micro_anchor: false,
                    x_m: 1_200.0,
                    y_m: 1_000.0,
                    elev_m: 100.0,
                    mast_m: 1.5,
                    tx_power_dbm: 22,
                    antenna_gain_dbi: 0.0,
                    noise_floor_offset_db: 0.0,
                    join_time_ms: 0,
                    waypoints: Vec::new(),
                    subscribed_scopes: vec![1],
                },
            ],
            events: events.clone(),
            roadways: Vec::new(),
        };

        let mut cfg = SimConfig::for_region(RegionConfig::Us915, PhyPreset::ShortFast);
        cfg.enable_uplink_ack = true;
        cfg.enable_adaptive_phy = false;
        cfg.enable_tpc = true;
        cfg.profiles.leaf_handheld_battery.enable_tpc = true;
        cfg.profiles.leaf_handheld_battery.active_chat_hold_ms = 0;
        cfg.profiles.leaf_handheld_battery.tpc_hysteresis_frames = 2;
        cfg.profiles.leaf_handheld_battery.tpc_step_db = 4;

        let mut trace = SimTraceCollector::new();
        let agents: Vec<Box<dyn SimProtocolAgent>> = scenario
            .nodes
            .iter()
            .map(|nd| {
                let rep_slot = if nd.role == NodeRole::RepeaterHilltop {
                    Some((0, 1))
                } else {
                    None
                };
                Box::new(AnchorBeaconedSimAgent::for_node(
                    nd, &scenario, &cfg, rep_slot,
                )) as Box<dyn SimProtocolAgent>
            })
            .collect();
        let res = SimEther::run_agents_with_trace(
            ProtocolKind::AnchorBeaconed,
            &terrain,
            &scenario,
            &cfg,
            agents,
            &mut trace,
        );
        assert_eq!(res.summary.legal_tx_violations, 0);

        let leaf_pwrs: Vec<i8> = trace
            .tx_frames
            .iter()
            .filter(|f| f.admitted && f.src_idx == 1)
            .map(|f| f.tx_power_dbm)
            .collect();
        let min_pwr = leaf_pwrs.iter().copied().min().unwrap_or(22);
        assert!(
            min_pwr < 22,
            "{core_board:?} with active_chat_hold_ms=0 must retain LinkTpcOwner across beacon wakes and step down below 22 dBm, got {leaf_pwrs:?}"
        );
    }
}

#[test]
fn ble_connected_handhelds_forbid_deep_sleep_and_model_rc_esp32_ble_draw() {
    // 1. Hardware-calibrated BLE LowPower idle board draw checks (#58 §5.1).
    assert_eq!(
        ble_low_power_idle_tenths_ua(BoardTarget::XiaoNrf52840Sx1262),
        BoardTarget::XiaoNrf52840Sx1262
            .profile()
            .warm_sleep_tenths_ua
            + 300
    );
    assert_eq!(
        ble_low_power_idle_tenths_ua(BoardTarget::LilyGoTBeam),
        8_500
    );
    assert_eq!(
        ble_low_power_idle_tenths_ua(BoardTarget::XiaoEsp32S3WioSx1262),
        37_000
    );
    assert_eq!(ble_low_power_idle_tenths_ua(BoardTarget::HeltecV3), 39_000);

    // 2. XTAL boards (nRF52840 + T-Beam) use StayConnected and forbid DeepSleep while connected.
    for (board, min_mah, max_mah) in [
        (BoardTarget::XiaoNrf52840Sx1262, 0.80, 0.95),
        (BoardTarget::LilyGoTBeam, 19.5, 21.5),
    ] {
        let mut dev = SimDevice::new(board, false);
        let plan = dev.on_ble_connect(0);
        assert_eq!(plan.ble, BlePowerMode::LowPower);
        assert_eq!(plan.mcu_state, PowerState::WarmSleep);
        assert_eq!(plan.cpu_clock, CpuClockProfile::LowMhz);

        let later = dev.evaluate_plan(300_000, None);
        assert_eq!(
            later.ble,
            BlePowerMode::LowPower,
            "{board:?} must StayConnected past 180 s"
        );
        assert_eq!(later.mcu_state, PowerState::WarmSleep);
        assert_eq!(later.cpu_clock, CpuClockProfile::LowMhz);

        let mah_day = dev.ble_low_power_idle_mah_per_day(300_000);
        assert!(
            mah_day >= min_mah && mah_day <= max_mah,
            "{board:?} BLE idle draw {mah_day:.2} mAh/d outside [{min_mah}, {max_mah}]"
        );
    }

    // 3. RC-only ESP32s (XIAO S3 & Heltec V3) forbid DeepSleep while BLE is connected,
    //    keep LowMhz (OD-139), draw 3.7-3.9 mA (~88.8-93.6 mAh/d, NEVER 600 uA!), and
    //    auto-disconnect after DEFAULT_RC_BLE_IDLE_TIMEOUT_MS (180 s) so DeepSleep resumes.
    let timeout_ms = DEFAULT_RC_BLE_IDLE_TIMEOUT_MS as u64;
    for (board, min_mah, max_mah) in [
        (BoardTarget::XiaoEsp32S3WioSx1262, 85.0, 92.0),
        (BoardTarget::HeltecV3, 90.0, 97.0),
    ] {
        assert_eq!(
            BleIdlePolicy::default_for_board(board, false),
            BleIdlePolicy::DisconnectAfterIdle {
                idle_timeout_ms: DEFAULT_RC_BLE_IDLE_TIMEOUT_MS,
            }
        );

        let mut dev = SimDevice::new(board, false);
        // Arm a timer via NodeOutput::SetTimer so DeepSleep is legal once BLE disconnects.
        dev.on_node_output(
            0,
            &meshanthrope_core::agent::NodeOutput::SetTimer {
                timer_id: meshanthrope_core::agent::TimerId::BeaconTick,
                at_ms: 400_000,
            },
        );

        let conn = dev.on_ble_connect(1_000);
        assert_eq!(conn.ble, BlePowerMode::LowPower);
        assert_eq!(conn.mcu_state, PowerState::WarmSleep);
        assert_eq!(conn.cpu_clock, CpuClockProfile::LowMhz);

        // 1 ms before idle timeout: still connected, still WarmSleep, still LowMhz.
        let before = dev.evaluate_plan(1_000 + timeout_ms - 1, None);
        assert_eq!(before.ble, BlePowerMode::LowPower);
        assert_eq!(before.mcu_state, PowerState::WarmSleep);
        assert_eq!(before.cpu_clock, CpuClockProfile::LowMhz);

        // Full 180 s idle draw projected to 24 h must reflect 3.7-3.9 mA (~88.8-93.6 mAh/d).
        let connected_only_mah = dev.ble_low_power_idle_mah_per_day(timeout_ms);
        assert!(
            connected_only_mah >= min_mah && connected_only_mah <= max_mah,
            "{board:?} RC-BLE draw {connected_only_mah:.2} mAh/d must reflect ~3.7-3.9 mA, not 600 uA"
        );

        // At idle timeout: BleCompanionController drops to Off, allowing ESP32 DeepSleep!
        let after = dev.evaluate_plan(1_000 + timeout_ms, None);
        assert_eq!(after.ble, BlePowerMode::Off);
        assert_eq!(after.mcu_state, PowerState::DeepSleep);
    }
}

#[test]
fn eu868_esp32_deep_sleep_preserves_duty_cycle_legality() {
    let terrain = TerrainGrid::procedural_hill_country(4_000.0, 4_000.0, 20, 20);
    let mut events = Vec::new();
    // Generate periodic uplinks from both ESP32-S3 leaves (LilyGoTBeam & XiaoEsp32S3WioSx1262)
    // and an nRF52840 leaf across 300 s in EU868 (strict 0.1% / 1% / 10% hourly caps).
    for k in 0..9u32 {
        let origin_idx = 1 + ((k as usize) % 3);
        let tx_time_ms = 12_000 + (k as u64) * 20_000;
        let payload = format!("ma66-eu868-duty-check-{k}").into_bytes();
        let len = payload.len();
        events.push(AppEvent {
            event_id: 9_500 + k,
            tx_time_ms,
            origin_idx,
            dest_idx: None,
            priority: AppPriority::P1,
            payload_bytes: len,
            portnum: "TEXT_MESSAGE_APP".into(),
            is_pli: false,
            payload,
            record_index: synthetic_record_index(
                100 + origin_idx as u32,
                "TEXT_MESSAGE_APP",
                1,
                9_500 + k,
                tx_time_ms,
                AppPriority::P1,
                len,
            ),
        });
    }

    let scenario = Scenario {
        duration_ms: 360_000,
        nodes: vec![
            SimNode {
                id: 0,
                node_uid: 100,
                label: "eu-anchor".into(),
                role: NodeRole::RepeaterHilltop,
                board: SimBoardTarget::Rak4631WisBlock,
                is_micro_anchor: false,
                x_m: 1_000.0,
                y_m: 1_000.0,
                elev_m: 150.0,
                mast_m: 10.0,
                tx_power_dbm: 14,
                antenna_gain_dbi: 2.0,
                noise_floor_offset_db: 0.0,
                join_time_ms: 0,
                waypoints: Vec::new(),
                subscribed_scopes: vec![1],
            },
            SimNode {
                id: 1,
                node_uid: 101,
                label: "tbeam-esp32".into(),
                role: NodeRole::HandheldOutdoor,
                board: SimBoardTarget::LilyGoTBeam,
                is_micro_anchor: false,
                x_m: 1_150.0,
                y_m: 1_000.0,
                elev_m: 100.0,
                mast_m: 1.5,
                tx_power_dbm: 14,
                antenna_gain_dbi: 0.0,
                noise_floor_offset_db: 0.0,
                join_time_ms: 0,
                waypoints: Vec::new(),
                subscribed_scopes: vec![1],
            },
            SimNode {
                id: 2,
                node_uid: 102,
                label: "xiao-esp32s3".into(),
                role: NodeRole::HandheldOutdoor,
                board: SimBoardTarget::XiaoEsp32S3WioSx1262,
                is_micro_anchor: false,
                x_m: 1_250.0,
                y_m: 1_000.0,
                elev_m: 100.0,
                mast_m: 1.5,
                tx_power_dbm: 14,
                antenna_gain_dbi: 0.0,
                noise_floor_offset_db: 0.0,
                join_time_ms: 0,
                waypoints: Vec::new(),
                subscribed_scopes: vec![1],
            },
            SimNode {
                id: 3,
                node_uid: 103,
                label: "xiao-nrf52840".into(),
                role: NodeRole::HandheldOutdoor,
                board: SimBoardTarget::XiaoNrf52840Sx1262,
                is_micro_anchor: false,
                x_m: 1_350.0,
                y_m: 1_000.0,
                elev_m: 100.0,
                mast_m: 1.5,
                tx_power_dbm: 14,
                antenna_gain_dbi: 0.0,
                noise_floor_offset_db: 0.0,
                join_time_ms: 0,
                waypoints: Vec::new(),
                subscribed_scopes: vec![1],
            },
        ],
        events,
        roadways: Vec::new(),
    };

    let cfg = SimConfig::for_region(RegionConfig::Eu868, PhyPreset::ShortFast);
    let mut trace = SimTraceCollector::new();
    let agents: Vec<Box<dyn SimProtocolAgent>> = scenario
        .nodes
        .iter()
        .map(|nd| {
            let rep_slot = if nd.role == NodeRole::RepeaterHilltop {
                Some((0, 1))
            } else {
                None
            };
            Box::new(AnchorBeaconedSimAgent::for_node(
                nd, &scenario, &cfg, rep_slot,
            )) as Box<dyn SimProtocolAgent>
        })
        .collect();

    let res = SimEther::run_agents_with_trace(
        ProtocolKind::AnchorBeaconed,
        &terrain,
        &scenario,
        &cfg,
        agents,
        &mut trace,
    );

    assert_eq!(
        res.summary.legal_tx_violations, 0,
        "EU868 ESP32 DeepSleep wakes must maintain 0 regulatory violations"
    );
    assert!(
        res.summary.delivery_ratio_pct > 50.0,
        "expected healthy EU868 delivery ratio, got {:.2}%",
        res.summary.delivery_ratio_pct
    );
}
