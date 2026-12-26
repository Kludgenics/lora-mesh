//! MA-65 regression & feature-matrix tests for per-frame adaptive TX power (TPC) and closed-loop ADR:
//! 1. Datasheet-calibrated SX1262 PA TX current curve & board +22 dBm parity.
//! 2. Per-frame `tx_power_delta_db` propagation into desired-signal SNR, co-SF capture, and inter-SF SIR
//!    across `evaluate_reception`, `evaluate_reception_flat`, and `evaluate_reception_flat_mw`.
//! 3. Fail-closed `SimEther` rejection when an agent requests `tx_power_cb` above node capability or `< 0`.
//! 4. Multi-mode feature-matrix non-regression (`AGENTS.md` §5.3) across `enable_tpc` ×
//!    `enable_adaptive_phy` × (`Us915`, `Eu868`), verifying `legal_tx_violations == 0`,
//!    bounded `targeted_phy_mismatch_drops`, `PDR%`/`ShInd%` non-regression, and actual per-frame
//!    TX power reduction + TX energy savings when `enable_tpc = true`.

use mesh_sim::agents::SimProtocolAgent;
use mesh_sim::parquet_report::SimTraceCollector;
use mesh_sim::protocols::{ProtocolKind, RoleTuningProfileSet, SimConfig};
use mesh_sim::radio::{
    board_tx_ma_at_power, evaluate_reception, evaluate_reception_flat, evaluate_reception_flat_mw,
    nominal_frame_tx_power_cb, sx1262_pa_tx_ma, AirTransmission, PhyPreset, RegionConfig,
};
use mesh_sim::sim_ether::SimEther;
use mesh_sim::terrain::TerrainGrid;
use mesh_sim::workload::{
    build_scenario, synthetic_record_index, AppEvent, AppPriority, NodeRole, Scenario,
    ScenarioOptions, SimBoardTarget, SimNode,
};
use meshanthrope_core::agent::{
    AgentStats, NodeAgent, NodeInput, NodeOutput, OutputSink, RadioMode, TxId, TxTelemetry,
};
use meshanthrope_core::boards::BoardTarget;
use meshanthrope_core::codec::MAX_INNER_MTU;
use meshanthrope_core::toa::PhyModulation;

#[test]
fn sx1262_pa_curve_is_monotonic_and_matches_datasheet_and_board_22dbm() {
    let expected = [
        (2.0, 18.0),
        (10.0, 30.0),
        (14.0, 45.0),
        (17.0, 80.0),
        (20.0, 105.0),
        (22.0, 118.0),
    ];
    for (dbm, ma) in expected {
        assert!(
            (sx1262_pa_tx_ma(dbm) - ma).abs() < 1e-9,
            "sx1262_pa_tx_ma({dbm}) = {}, expected {ma}",
            sx1262_pa_tx_ma(dbm)
        );
    }
    let mut prev = sx1262_pa_tx_ma(0.0);
    for dbm in 1..=25 {
        let cur = sx1262_pa_tx_ma(dbm as f64);
        assert!(
            cur >= prev,
            "SX1262 PA curve must be monotonic: at {dbm} dBm got {cur} < {prev}"
        );
        prev = cur;
    }

    for board in [
        BoardTarget::XiaoNrf52840Sx1262,
        BoardTarget::XiaoEsp32S3WioSx1262,
        BoardTarget::HeltecV3,
        BoardTarget::Rak4631WisBlock,
        BoardTarget::LilyGoTBeam,
        BoardTarget::LilyGoTEcho,
    ] {
        let expected_22 = (board.profile().active_tx_22dbm_tenths_ma as f64) / 10.0;
        assert!(
            (board_tx_ma_at_power(board, 22.0) - expected_22).abs() < 1e-9,
            "{board:?} at +22 dBm must match profile exactly"
        );
        assert!(
            board_tx_ma_at_power(board, 14.0) < board_tx_ma_at_power(board, 20.0)
                && board_tx_ma_at_power(board, 10.0) < board_tx_ma_at_power(board, 14.0)
                && board_tx_ma_at_power(board, 2.0) < board_tx_ma_at_power(board, 10.0),
            "{board:?} TX current must strictly decrease with TX power backoff"
        );
    }
}

#[test]
fn per_frame_power_delta_scales_desired_signal_and_co_channel_interference() {
    // 3 nodes: 0 = desired TX, 1 = RX, 2 = interferer.
    // Nominal RSSI at rx=1: desired = -88 dBm (SNR +12 dB), interferer = -86 dBm (stronger by 2 dB).
    let rssi_nested = vec![
        vec![-160.0, -88.0, -95.0],
        vec![-88.0, -160.0, -86.0],
        vec![-95.0, -86.0, -160.0],
    ];
    let snr_nested = vec![
        vec![-40.0, 12.0, 5.0],
        vec![12.0, -40.0, 14.0],
        vec![5.0, 14.0, -40.0],
    ];
    let n = 3usize;
    let rssi_flat: Vec<f32> = rssi_nested.iter().flatten().copied().collect();
    let snr_flat: Vec<f32> = snr_nested.iter().flatten().copied().collect();
    let rssi_mw_flat: Vec<f64> = rssi_flat
        .iter()
        .map(|&r| 10.0_f64.powf((r as f64) / 10.0))
        .collect();

    let target = AirTransmission {
        tx_id: 1,
        src_idx: 0,
        dst_idx: Some(1),
        start_ms: 1_000,
        end_ms: 1_060,
        freq_hz: 906_875_000,
        phy: PhyPreset::ShortFast,
        payload_bytes: 64,
        tx_power_delta_db: 0.0,
    };

    // 1. Desired signal stepped down by -10 dB: SNR drops from +12 to +2 dB.
    let target_backed_off = AirTransmission {
        tx_power_delta_db: -10.0,
        ..target.clone()
    };
    let snr_full = evaluate_reception_flat_mw(
        &target,
        1,
        0,
        n,
        &rssi_flat,
        &rssi_mw_flat,
        &snr_flat,
        &[],
        PhyPreset::ShortFast,
        PhyPreset::ShortFast,
    )
    .expect("full power decodes");
    let snr_low = evaluate_reception_flat_mw(
        &target_backed_off,
        1,
        0,
        n,
        &rssi_flat,
        &rssi_mw_flat,
        &snr_flat,
        &[],
        PhyPreset::ShortFast,
        PhyPreset::ShortFast,
    )
    .expect("backed off still above demod floor");
    assert!(
        ((snr_full - snr_low) - 10.0).abs() < 1e-4,
        "expected 10 dB SNR reduction, got {snr_full} -> {snr_low}"
    );

    // Desired signal stepped down by -22 dB: SNR = 12 - 22 = -10 dB < -7.5 dB demod floor.
    let target_too_low = AirTransmission {
        tx_power_delta_db: -22.0,
        ..target.clone()
    };
    assert_eq!(
        evaluate_reception_flat_mw(
            &target_too_low,
            1,
            0,
            n,
            &rssi_flat,
            &rssi_mw_flat,
            &snr_flat,
            &[],
            PhyPreset::ShortFast,
            PhyPreset::ShortFast,
        ),
        Err("below_sensitivity")
    );

    // 2. Co-SF interferer at nominal power (-86 dBm vs -88 dBm desired) causes co_sf_collision.
    let interferer_full = AirTransmission {
        tx_id: 2,
        src_idx: 2,
        dst_idx: None,
        start_ms: 1_000,
        end_ms: 1_060,
        freq_hz: 906_875_000,
        phy: PhyPreset::ShortFast,
        payload_bytes: 64,
        tx_power_delta_db: 0.0,
    };
    for res in [
        evaluate_reception(
            &target,
            1,
            0,
            &rssi_nested,
            &snr_nested,
            std::slice::from_ref(&interferer_full),
            PhyPreset::ShortFast,
            PhyPreset::ShortFast,
        ),
        evaluate_reception_flat(
            &target,
            1,
            0,
            n,
            &rssi_flat,
            &snr_flat,
            std::slice::from_ref(&interferer_full),
            PhyPreset::ShortFast,
            PhyPreset::ShortFast,
        ),
        evaluate_reception_flat_mw(
            &target,
            1,
            0,
            n,
            &rssi_flat,
            &rssi_mw_flat,
            &snr_flat,
            std::slice::from_ref(&interferer_full),
            PhyPreset::ShortFast,
            PhyPreset::ShortFast,
        ),
    ] {
        assert_eq!(res, Err("co_sf_collision"));
    }

    // When the interferer steps down by -10 dB (now -96 dBm vs -88 dBm desired = +8 dB SIR > 6 dB),
    // desired signal captures cleanly across all 3 reception evaluators!
    let interferer_tpc = AirTransmission {
        tx_power_delta_db: -10.0,
        ..interferer_full
    };
    for res in [
        evaluate_reception(
            &target,
            1,
            0,
            &rssi_nested,
            &snr_nested,
            std::slice::from_ref(&interferer_tpc),
            PhyPreset::ShortFast,
            PhyPreset::ShortFast,
        ),
        evaluate_reception_flat(
            &target,
            1,
            0,
            n,
            &rssi_flat,
            &snr_flat,
            std::slice::from_ref(&interferer_tpc),
            PhyPreset::ShortFast,
            PhyPreset::ShortFast,
        ),
        evaluate_reception_flat_mw(
            &target,
            1,
            0,
            n,
            &rssi_flat,
            &rssi_mw_flat,
            &snr_flat,
            std::slice::from_ref(&interferer_tpc),
            PhyPreset::ShortFast,
            PhyPreset::ShortFast,
        ),
    ] {
        assert!(
            res.is_ok(),
            "TPC-backed-off interferer (-10 dB) must allow capture, got {res:?}"
        );
    }
}

struct RoguePowerAgent {
    freq_hz: u32,
    phy: PhyModulation,
    tx_power_cb: i16,
}

impl NodeAgent for RoguePowerAgent {
    fn step(&mut self, input: NodeInput<'_>, out: &mut dyn OutputSink) {
        if let NodeInput::RecordTx { event_id, .. } = input {
            let mut bytes = [0u8; MAX_INNER_MTU];
            bytes[..24].fill(0xAB);
            let _ = out.push(NodeOutput::RadioTx {
                tx_id: TxId::from_sequence(u64::from(event_id)),
                freq_hz: self.freq_hz,
                phy: self.phy,
                tx_power_cb: self.tx_power_cb,
                bytes,
                len: 24,
            });
        }
    }
    fn last_tx_telemetry(&self) -> Option<TxTelemetry> {
        None
    }
    fn telemetry_stats(&self) -> AgentStats {
        AgentStats::default()
    }
}

impl SimProtocolAgent for RoguePowerAgent {
    fn bootstrap(&mut self, _now_ms: u64, out: &mut dyn OutputSink) {
        let _ = out.push(NodeOutput::SetRadioMode(RadioMode::Sleep));
    }
}

#[test]
fn sim_ether_fails_closed_when_frame_tx_power_exceeds_node_capability_or_is_negative() {
    let terrain = TerrainGrid::procedural_hill_country(2_000.0, 2_000.0, 16, 16);
    let make_scenario = |node_power_dbm: i32| Scenario {
        duration_ms: 10_000,
        nodes: vec![
            SimNode {
                id: 0,
                node_uid: 100,
                label: "tx".into(),
                role: NodeRole::HandheldOutdoor,
                board: SimBoardTarget::XiaoNrf52840Sx1262,
                is_micro_anchor: false,
                x_m: 1_000.0,
                y_m: 1_000.0,
                elev_m: 100.0,
                mast_m: 2.0,
                tx_power_dbm: node_power_dbm,
                antenna_gain_dbi: 2.0,
                noise_floor_offset_db: 0.0,
                join_time_ms: 0,
                waypoints: Vec::new(),
                subscribed_scopes: vec![1],
            },
            SimNode {
                id: 1,
                node_uid: 101,
                label: "rx".into(),
                role: NodeRole::HandheldOutdoor,
                board: SimBoardTarget::XiaoNrf52840Sx1262,
                is_micro_anchor: false,
                x_m: 1_200.0,
                y_m: 1_000.0,
                elev_m: 100.0,
                mast_m: 2.0,
                tx_power_dbm: node_power_dbm,
                antenna_gain_dbi: 2.0,
                noise_floor_offset_db: 0.0,
                join_time_ms: 0,
                waypoints: Vec::new(),
                subscribed_scopes: vec![1],
            },
        ],
        events: vec![AppEvent {
            event_id: 1,
            origin_idx: 0,
            dest_idx: Some(1),
            tx_time_ms: 1_000,
            priority: AppPriority::P1,
            portnum: "TEXT_MESSAGE_APP".into(),
            payload_bytes: 24,
            is_pli: false,
            payload: vec![0xAB; 24],
            record_index: synthetic_record_index(
                100,
                "TEXT_MESSAGE_APP",
                1,
                1,
                1_000,
                AppPriority::P1,
                24,
            ),
        }],
        roadways: Vec::new(),
    };

    let cfg = SimConfig::for_region(RegionConfig::Us915, PhyPreset::ShortFast);
    for bad_power_cb in [2_200i16, -100i16] {
        // Node hardware capability is +20 dBm (2000 cb); requesting +22 dBm or -1 dBm must fail closed.
        let scenario = make_scenario(20);
        let agents: Vec<Box<dyn SimProtocolAgent>> = vec![
            Box::new(RoguePowerAgent {
                freq_hz: cfg.region.default_freq_hz(),
                phy: cfg.phy.to_modulation(),
                tx_power_cb: bad_power_cb,
            }),
            Box::new(RoguePowerAgent {
                freq_hz: cfg.region.default_freq_hz(),
                phy: cfg.phy.to_modulation(),
                tx_power_cb: 1_400,
            }),
        ];
        let res = SimEther::run_agents(
            ProtocolKind::AnchorBeaconed,
            &terrain,
            &scenario,
            &cfg,
            agents,
        );
        assert_eq!(
            res.summary.total_tx_count, 0,
            "bad_power_cb={bad_power_cb} must not go on air"
        );
        assert_eq!(
            res.summary.legal_tx_violations, 1,
            "bad_power_cb={bad_power_cb} must increment legal_tx_violations"
        );
    }
}

#[test]
fn tpc_feature_matrix_non_regression_and_power_reduction_eu868_and_us915() {
    let terrain = TerrainGrid::procedural_hill_country(6_000.0, 6_000.0, 32, 32);
    let opts = ScenarioOptions {
        num_nodes: 48,
        num_repeaters: 4,
        duration_s: 180,
        seed: 42,
        inject_new_client: false,
        inject_spammer: false,
        custom_repeaters: None,
    };
    let mut scenario = build_scenario(&terrain, &opts, None);
    // Place one close-in active-chat leaf 200 m from repeater 0 with a 6-frame P1 burst (3 s spacing)
    // so closed-loop TPC genuinely steps down on air across all 4 matrix quadrants.
    let rep0 = scenario
        .nodes
        .iter()
        .find(|nd| nd.role == NodeRole::RepeaterHilltop)
        .expect("at least one hilltop repeater")
        .clone();
    let burst_leaf_idx = scenario
        .nodes
        .iter()
        .position(|nd| nd.role == NodeRole::HandheldOutdoor && !nd.is_micro_anchor)
        .expect("at least one handheld leaf");
    scenario.nodes[burst_leaf_idx].x_m = rep0.x_m + 200.0;
    scenario.nodes[burst_leaf_idx].y_m = rep0.y_m;
    scenario.nodes[burst_leaf_idx].elev_m = rep0.elev_m;
    scenario.nodes[burst_leaf_idx].join_time_ms = 0;
    scenario.nodes[burst_leaf_idx].waypoints.clear();
    let burst_leaf_uid = scenario.nodes[burst_leaf_idx].node_uid;
    let next_eid = scenario
        .events
        .iter()
        .map(|e| e.event_id)
        .max()
        .unwrap_or(0)
        + 1;
    for i in 0..6u32 {
        let tx_time_ms = 20_000 + u64::from(i) * 3_000;
        let eid = next_eid + i;
        scenario.events.push(AppEvent {
            event_id: eid,
            origin_idx: burst_leaf_idx,
            dest_idx: None,
            tx_time_ms,
            priority: AppPriority::P1,
            portnum: "TEXT_MESSAGE_APP".into(),
            payload_bytes: 32,
            is_pli: false,
            payload: vec![0x55; 32],
            record_index: synthetic_record_index(
                burst_leaf_uid,
                "TEXT_MESSAGE_APP",
                1,
                eid,
                tx_time_ms,
                AppPriority::P1,
                32,
            ),
        });
    }
    scenario.events.sort_by_key(|e| (e.tx_time_ms, e.event_id));

    for (region, phy) in [
        (RegionConfig::Us915, PhyPreset::ShortFast),
        (RegionConfig::Eu868, PhyPreset::EuDefFast),
    ] {
        for enable_adaptive_phy in [false, true] {
            let mut base_cfg = SimConfig::for_region(region, phy);
            base_cfg.enable_adaptive_phy = enable_adaptive_phy;
            base_cfg.enable_tpc = false;
            base_cfg.profiles.leaf_handheld_battery.enable_tpc = false;
            base_cfg.profiles.leaf_handheld_battery.active_chat_hold_ms = 6_000;

            let mut tpc_cfg = base_cfg.clone();
            tpc_cfg.enable_tpc = true;
            tpc_cfg.profiles.leaf_handheld_battery.enable_tpc = true;
            tpc_cfg.profiles.leaf_handheld_battery.tpc_hysteresis_frames = 2;
            tpc_cfg.profiles.leaf_handheld_battery.tpc_step_db = 4;

            let build_anchor_agents = |cfg: &SimConfig| -> Vec<Box<dyn SimProtocolAgent>> {
                let rep_ids: Vec<usize> = scenario
                    .nodes
                    .iter()
                    .filter(|nd| nd.role == NodeRole::RepeaterHilltop)
                    .map(|nd| nd.id)
                    .collect();
                scenario
                    .nodes
                    .iter()
                    .map(|nd| {
                        let rep_slot = rep_ids
                            .iter()
                            .position(|&rid| rid == nd.id)
                            .map(|idx| (idx, rep_ids.len()));
                        Box::new(
                            mesh_sim::agents::anchor_adapter::AnchorBeaconedSimAgent::for_node(
                                nd, &scenario, cfg, rep_slot,
                            ),
                        ) as Box<dyn SimProtocolAgent>
                    })
                    .collect()
            };

            let mut base_trace = SimTraceCollector::new();
            let base_run = SimEther::run_agents_with_trace(
                ProtocolKind::AnchorBeaconed,
                &terrain,
                &scenario,
                &base_cfg,
                build_anchor_agents(&base_cfg),
                &mut base_trace,
            );
            let base_anchor = &base_run.summary;

            let mut trace = SimTraceCollector::new();
            let tpc_run = SimEther::run_agents_with_trace(
                ProtocolKind::AnchorBeaconed,
                &terrain,
                &scenario,
                &tpc_cfg,
                build_anchor_agents(&tpc_cfg),
                &mut trace,
            );
            let tpc_anchor = &tpc_run.summary;

            let base_admitted: Vec<_> =
                base_trace.tx_frames.iter().filter(|r| r.admitted).collect();
            let tpc_admitted: Vec<_> = trace.tx_frames.iter().filter(|r| r.admitted).collect();
            let base_avg_pwr = base_admitted
                .iter()
                .map(|r| r.tx_power_dbm as f64)
                .sum::<f64>()
                / base_admitted.len().max(1) as f64;
            let tpc_avg_pwr = tpc_admitted
                .iter()
                .map(|r| r.tx_power_dbm as f64)
                .sum::<f64>()
                / tpc_admitted.len().max(1) as f64;
            let base_backed_off_cnt = base_admitted
                .iter()
                .filter(|r| r.tx_power_dbm < scenario.nodes[r.src_idx as usize].tx_power_dbm as i8)
                .count();
            let tpc_backed_off_cnt = tpc_admitted
                .iter()
                .filter(|r| r.tx_power_dbm < scenario.nodes[r.src_idx as usize].tx_power_dbm as i8)
                .count();

            assert_eq!(
                base_anchor.legal_tx_violations, 0,
                "{region:?} adaptive={enable_adaptive_phy} base legal_tx_violations != 0"
            );
            assert_eq!(
                tpc_anchor.legal_tx_violations, 0,
                "{region:?} adaptive={enable_adaptive_phy} tpc legal_tx_violations != 0"
            );
            assert_eq!(tpc_anchor.rf_compliance_violations, 0);
            assert!(
                tpc_anchor.targeted_phy_mismatch_drops
                    <= base_anchor.targeted_phy_mismatch_drops + 15,
                "{region:?} adaptive={enable_adaptive_phy}: targeted_phy_mismatch_drops regressed ({} -> {})",
                base_anchor.targeted_phy_mismatch_drops,
                tpc_anchor.targeted_phy_mismatch_drops
            );
            assert!(
                tpc_anchor.delivery_ratio_pct + 5.0 >= base_anchor.delivery_ratio_pct,
                "{region:?} adaptive={enable_adaptive_phy}: PDR regressed sharply ({:.2}% -> {:.2}%)",
                base_anchor.delivery_ratio_pct,
                tpc_anchor.delivery_ratio_pct
            );
            assert!(
                tpc_anchor.shadowed_indoor_reconstruction_pct + 8.0
                    >= base_anchor.shadowed_indoor_reconstruction_pct,
                "{region:?} adaptive={enable_adaptive_phy}: ShInd regressed sharply ({:.2}% -> {:.2}%)",
                base_anchor.shadowed_indoor_reconstruction_pct,
                tpc_anchor.shadowed_indoor_reconstruction_pct
            );
            assert!(
                tpc_backed_off_cnt > base_backed_off_cnt,
                "{region:?} adaptive={enable_adaptive_phy}: expected TPC backed-off frames ({tpc_backed_off_cnt}) > baseline ({base_backed_off_cnt})"
            );
            assert!(
                tpc_avg_pwr < base_avg_pwr,
                "{region:?} adaptive={enable_adaptive_phy}: expected TPC average TX power ({tpc_avg_pwr:.3} dBm) < baseline ({base_avg_pwr:.3} dBm)"
            );

            assert!(!tpc_admitted.is_empty());
            for row in &tpc_admitted {
                let max_pwr = scenario.nodes[row.src_idx as usize].tx_power_dbm as i8;
                assert!(
                    row.tx_power_dbm <= max_pwr && row.tx_power_dbm >= 0,
                    "admitted tx_power_dbm {} out of bounds [0, {}]",
                    row.tx_power_dbm,
                    max_pwr
                );
            }
        }
    }
}

#[test]
fn tpc_closed_loop_burst_reduces_tx_power_and_battery_over_sim_ether() {
    // Verify all 4 quadrants: (US915 ShortFast, EU868 EuDefFast) x (adaptive_phy=false, true).
    // 2 close nodes (1 hilltop anchor + 1 active-chat leaf, 200 m apart, high SNR > +10 dB)
    // exchanging 10 P1 uplinks + 1 P0 emergency frame after TPC step-down.
    let terrain = TerrainGrid::procedural_hill_country(2_000.0, 2_000.0, 16, 16);

    for (region, phy, leaf_pwr_dbm) in [
        (RegionConfig::Us915, PhyPreset::ShortFast, 20i32),
        (RegionConfig::Eu868, PhyPreset::EuDefFast, 14i32),
    ] {
        for enable_adaptive_phy in [false, true] {
            let start_ms: u64 = if region == RegionConfig::Eu868 {
                20_000
            } else {
                6_000
            };
            let p0_ms = start_ms + 11_000;
            let mut events = Vec::new();
            for i in 0..10u32 {
                let tx_time_ms = start_ms + u64::from(i) * 3_000;
                let eid = i + 1;
                events.push(AppEvent {
                    event_id: eid,
                    origin_idx: 1,
                    dest_idx: None,
                    tx_time_ms,
                    priority: AppPriority::P1,
                    portnum: "TEXT_MESSAGE_APP".into(),
                    payload_bytes: 32,
                    is_pli: false,
                    payload: vec![0x42; 32],
                    record_index: synthetic_record_index(
                        200,
                        "TEXT_MESSAGE_APP",
                        1,
                        eid,
                        tx_time_ms,
                        AppPriority::P1,
                        32,
                    ),
                });
            }
            // P0 emergency SOS frame emitted immediately after the 4th ACK (after TPC has stepped down):
            // MUST bypass TPC step-down and transmit at full legal power (`leaf_pwr_dbm`).
            events.push(AppEvent {
                event_id: 99,
                origin_idx: 1,
                dest_idx: None,
                tx_time_ms: p0_ms,
                priority: AppPriority::P0,
                portnum: "TEXT_MESSAGE_APP".into(),
                payload_bytes: 24,
                is_pli: false,
                payload: vec![0xEE; 24],
                record_index: synthetic_record_index(
                    200,
                    "TEXT_MESSAGE_APP",
                    1,
                    99,
                    p0_ms,
                    AppPriority::P0,
                    24,
                ),
            });
            events.sort_by_key(|e| (e.tx_time_ms, e.event_id));

            let scenario = Scenario {
                duration_ms: start_ms + 40_000,
                nodes: vec![
                    SimNode {
                        id: 0,
                        node_uid: 100,
                        label: "anchor-0".into(),
                        role: NodeRole::RepeaterHilltop,
                        board: SimBoardTarget::XiaoEsp32S3WioSx1262,
                        is_micro_anchor: false,
                        x_m: 1_000.0,
                        y_m: 1_000.0,
                        elev_m: 120.0,
                        mast_m: 10.0,
                        tx_power_dbm: if region == RegionConfig::Eu868 {
                            14
                        } else {
                            22
                        },
                        antenna_gain_dbi: 0.0,
                        noise_floor_offset_db: 0.0,
                        join_time_ms: 0,
                        waypoints: Vec::new(),
                        subscribed_scopes: vec![1],
                    },
                    SimNode {
                        id: 1,
                        node_uid: 200,
                        label: "leaf-1".into(),
                        role: NodeRole::HandheldOutdoor,
                        board: SimBoardTarget::XiaoNrf52840Sx1262,
                        is_micro_anchor: false,
                        x_m: 1_200.0,
                        y_m: 1_000.0,
                        elev_m: 100.0,
                        mast_m: 1.5,
                        tx_power_dbm: leaf_pwr_dbm,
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

            let mut base_cfg = SimConfig::for_region(region, phy);
            base_cfg.enable_uplink_ack = true;
            base_cfg.enable_adaptive_phy = enable_adaptive_phy;
            base_cfg.enable_tpc = false;
            base_cfg.profiles.leaf_handheld_battery.enable_tpc = false;
            base_cfg.profiles.leaf_handheld_battery.active_chat_hold_ms = 6_000;

            let mut tpc_cfg = base_cfg.clone();
            tpc_cfg.enable_tpc = true;
            tpc_cfg.profiles.leaf_handheld_battery.enable_tpc = true;
            tpc_cfg.profiles.leaf_handheld_battery.tpc_hysteresis_frames = 2;
            tpc_cfg.profiles.leaf_handheld_battery.tpc_step_db = 4;

            let run_one = |cfg: &SimConfig| {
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
                        Box::new(
                            mesh_sim::agents::anchor_adapter::AnchorBeaconedSimAgent::for_node(
                                nd, &scenario, cfg, rep_slot,
                            ),
                        ) as Box<dyn SimProtocolAgent>
                    })
                    .collect();
                let res = SimEther::run_agents_with_trace(
                    ProtocolKind::AnchorBeaconed,
                    &terrain,
                    &scenario,
                    cfg,
                    agents,
                    &mut trace,
                );
                (res, trace)
            };

            let (base_res, base_trace) = run_one(&base_cfg);
            let (tpc_res, tpc_trace) = run_one(&tpc_cfg);

            let base_leaf_pwrs: Vec<i8> = base_trace
                .tx_frames
                .iter()
                .filter(|r| r.admitted && r.src_idx == 1)
                .map(|r| r.tx_power_dbm)
                .collect();
            let tpc_leaf_frames: Vec<_> = tpc_trace
                .tx_frames
                .iter()
                .filter(|r| r.admitted && r.src_idx == 1)
                .collect();
            let tpc_leaf_pwrs: Vec<i8> = tpc_leaf_frames.iter().map(|r| r.tx_power_dbm).collect();
            let min_tpc_pwr = tpc_leaf_pwrs
                .iter()
                .copied()
                .min()
                .unwrap_or(leaf_pwr_dbm as i8);

            assert_eq!(
                base_res.summary.legal_tx_violations, 0,
                "{region:?} adaptive={enable_adaptive_phy}"
            );
            assert_eq!(
                tpc_res.summary.legal_tx_violations, 0,
                "{region:?} adaptive={enable_adaptive_phy}"
            );
            assert!(
                !base_leaf_pwrs.is_empty() && base_leaf_pwrs.iter().all(|&p| p == leaf_pwr_dbm as i8),
                "{region:?} adaptive={enable_adaptive_phy}: expected base (TPC off) frames to stay at {leaf_pwr_dbm} dBm, got {base_leaf_pwrs:?}"
            );
            assert!(
                min_tpc_pwr < leaf_pwr_dbm as i8,
                "{region:?} adaptive={enable_adaptive_phy}: expected closed-loop TPC to step down below {leaf_pwr_dbm} dBm, got {tpc_leaf_pwrs:?}"
            );
            let p0_frame = tpc_leaf_frames
                .iter()
                .find(|r| r.start_ms >= p0_ms && r.start_ms < p0_ms + 1_000)
                .expect("P0 emergency frame must transmit in [p0_ms, p0_ms + 1000) ms");
            assert_eq!(
                p0_frame.tx_power_dbm, leaf_pwr_dbm as i8,
                "{region:?} adaptive={enable_adaptive_phy}: P0 emergency frame must bypass TPC step-down"
            );
            assert!(
                tpc_res.summary.leaf_mah_per_day < base_res.summary.leaf_mah_per_day,
                "{region:?} adaptive={enable_adaptive_phy}: expected TPC to reduce leaf_mah_per_day ({:.3} -> {:.3})",
                base_res.summary.leaf_mah_per_day,
                tpc_res.summary.leaf_mah_per_day
            );
        }
    }
}

#[test]
fn non_anchor_protocols_match_nominal_frame_tx_power_formula_with_zero_us915_delta() {
    let terrain = TerrainGrid::procedural_hill_country(2_000.0, 2_000.0, 16, 16);
    for (region, phy, leaf_pwr_dbm, gain_dbi) in [
        (RegionConfig::Us915, PhyPreset::ShortFast, 20i32, 3.0f64),
        (RegionConfig::Eu868, PhyPreset::ShortFast, 20i32, 5.0f64),
    ] {
        let scenario = Scenario {
            duration_ms: 15_000,
            nodes: vec![
                SimNode {
                    id: 0,
                    node_uid: 100,
                    label: "rep-0".into(),
                    role: NodeRole::RepeaterHilltop,
                    board: SimBoardTarget::XiaoEsp32S3WioSx1262,
                    is_micro_anchor: false,
                    x_m: 1_000.0,
                    y_m: 1_000.0,
                    elev_m: 120.0,
                    mast_m: 10.0,
                    tx_power_dbm: 22,
                    antenna_gain_dbi: gain_dbi,
                    noise_floor_offset_db: 0.0,
                    join_time_ms: 0,
                    waypoints: Vec::new(),
                    subscribed_scopes: vec![1],
                },
                SimNode {
                    id: 1,
                    node_uid: 200,
                    label: "leaf-1".into(),
                    role: NodeRole::HandheldOutdoor,
                    board: SimBoardTarget::XiaoNrf52840Sx1262,
                    is_micro_anchor: false,
                    x_m: 1_200.0,
                    y_m: 1_000.0,
                    elev_m: 100.0,
                    mast_m: 1.5,
                    tx_power_dbm: leaf_pwr_dbm,
                    antenna_gain_dbi: gain_dbi,
                    noise_floor_offset_db: 0.0,
                    join_time_ms: 0,
                    waypoints: Vec::new(),
                    subscribed_scopes: vec![1],
                },
            ],
            events: vec![AppEvent {
                event_id: 1,
                origin_idx: 1,
                dest_idx: None,
                tx_time_ms: 1_000,
                priority: AppPriority::P1,
                portnum: "TEXT_MESSAGE_APP".into(),
                payload_bytes: 24,
                is_pli: false,
                payload: vec![0x33; 24],
                record_index: synthetic_record_index(
                    200,
                    "TEXT_MESSAGE_APP",
                    1,
                    1,
                    1_000,
                    AppPriority::P1,
                    24,
                ),
            }],
            roadways: Vec::new(),
        };
        let mut cfg = SimConfig::for_region(region, phy);
        cfg.enable_tpc = false;
        cfg.profiles.leaf_handheld_battery.enable_tpc = false;

        for proto in [
            ProtocolKind::ManagedFlooding,
            ProtocolKind::MeshCore,
            ProtocolKind::ExperimentalMeshtastic,
        ] {
            let mut trace = SimTraceCollector::new();
            let agents: Vec<Box<dyn SimProtocolAgent>> = scenario
                .nodes
                .iter()
                .map(|nd| match proto {
                    ProtocolKind::ManagedFlooding => Box::new(
                        mesh_sim::agents::flooding_agent::ManagedFloodingAgent::for_node(
                            nd,
                            scenario.duration_ms,
                            &cfg,
                        ),
                    )
                        as Box<dyn SimProtocolAgent>,
                    ProtocolKind::MeshCore => {
                        Box::new(mesh_sim::agents::meshcore_agent::MeshCoreAgent::for_node(
                            nd,
                            scenario.duration_ms,
                            &cfg,
                        )) as Box<dyn SimProtocolAgent>
                    }
                    ProtocolKind::ExperimentalMeshtastic => {
                        let role = if nd.role == NodeRole::RepeaterHilltop {
                            meshtastic_forwarding::Role::Router
                        } else {
                            meshtastic_forwarding::Role::Client
                        };
                        Box::new(
                            mesh_sim::agents::meshtastic_agent::ExperimentalMeshtasticAgent::new(
                                nd.node_uid,
                                nd.join_time_ms,
                                scenario.duration_ms,
                                cfg.region,
                                cfg.phy.to_modulation(),
                                role,
                            )
                            .with_rf_power(nd.tx_power_dbm, nd.antenna_gain_dbi),
                        ) as Box<dyn SimProtocolAgent>
                    }
                    ProtocolKind::AnchorBeaconed => unreachable!(),
                })
                .collect();
            let res = SimEther::run_agents_with_trace(
                proto, &terrain, &scenario, &cfg, agents, &mut trace,
            );
            assert_eq!(
                res.summary.legal_tx_violations, 0,
                "{proto:?} {region:?}: legal_tx_violations != 0"
            );
            let admitted: Vec<_> = trace.tx_frames.iter().filter(|r| r.admitted).collect();
            assert!(
                !admitted.is_empty(),
                "{proto:?} {region:?}: expected at least one admitted TX"
            );
            for row in admitted {
                let nd = &scenario.nodes[row.src_idx as usize];
                let expected_dbm = (nominal_frame_tx_power_cb(
                    region,
                    row.freq_hz,
                    nd.tx_power_dbm,
                    nd.antenna_gain_dbi,
                ) / 100) as i8;
                assert_eq!(
                    row.tx_power_dbm, expected_dbm,
                    "{proto:?} {region:?} src={} freq={}: tx_power_dbm mismatch",
                    row.src_idx, row.freq_hz
                );
                if region == RegionConfig::Us915 {
                    assert_eq!(
                        row.tx_power_dbm, nd.tx_power_dbm as i8,
                        "{proto:?} US915 must have tx_power_delta_db == 0"
                    );
                }
            }
        }
    }
}

#[test]
fn best_profiles_json_deserializes_with_default_tpc_off() {
    let raw = std::fs::read_to_string("../../tools/optuna/best_profiles.json")
        .expect("best_profiles.json must exist");
    let v: serde_json::Value = serde_json::from_str(&raw).expect("valid JSON");
    for key in ["us915", "eu868"] {
        let prof: RoleTuningProfileSet =
            serde_json::from_value(v[key].clone()).expect("deserialize RoleTuningProfileSet");
        assert!(!prof.leaf_handheld_battery.enable_tpc);
        assert_eq!(prof.leaf_handheld_battery.tpc_target_snr_margin_qdb, 24);
        assert_eq!(prof.leaf_handheld_battery.tpc_min_power_dbm, 2);
        assert_eq!(prof.leaf_handheld_battery.tpc_step_db, 2);
        assert_eq!(prof.leaf_handheld_battery.tpc_hysteresis_frames, 4);
        assert_eq!(prof.leaf_handheld_battery.tpc_fail_restore_misses, 2);
    }
}
