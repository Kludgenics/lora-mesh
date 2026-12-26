//! Black-box Protocol Fairness & Regulatory Compliance Regression Tests for `mesh-sim`.
//!
//! Covers `SPEC.md` §2 & §6 requirements:
//! - EU868 (`ShortFast` & `EuDefFast`) 0 legal/RF compliance violations across all 3 protocols
//!   and `AnchorBeaconed` `beacon_airtime_pct < 0.5`.
//! - US915 (`ShortFast`) BASE (`enable_uplink_ack: false`) and `--uplink-ack` (`true`)
//!   0 legal/RF compliance violations across all 3 protocols and `beacon_airtime_pct < 0.5`.
//! - US915 200-node 300s honest compliance check in both `enable_uplink_ack` modes.

use mesh_sim::protocols::{run_head_to_head, ProtocolKind, RoleTuningProfileSet, SimConfig};
use mesh_sim::radio::{
    evaluate_reception, evaluate_reception_flat, AirTransmission, PhyPreset, RegionConfig,
};
use mesh_sim::terrain::TerrainGrid;
use mesh_sim::workload::{build_scenario, ScenarioOptions};

fn assert_all_protocols_compliant_and_half_pct_beacon(
    runs: &[mesh_sim::protocols::ProtocolRunResult],
    context: &str,
) {
    assert_eq!(runs.len(), 3, "{context}: expected 3 protocol runs");
    assert_eq!(runs[0].summary.protocol, ProtocolKind::ManagedFlooding);
    assert_eq!(runs[1].summary.protocol, ProtocolKind::MeshCore);
    assert_eq!(runs[2].summary.protocol, ProtocolKind::AnchorBeaconed);

    for run in runs {
        let s = &run.summary;
        assert!(
            s.total_tx_count > 0,
            "{context} [{:?}]: expected non-zero total_tx_count",
            s.protocol
        );
        assert_eq!(
            s.legal_tx_violations, 0,
            "{context} [{:?}]: legal_tx_violations={} != 0",
            s.protocol, s.legal_tx_violations
        );
        assert_eq!(
            s.rf_compliance_violations, 0,
            "{context} [{:?}]: rf_compliance_violations={} != 0",
            s.protocol, s.rf_compliance_violations
        );
    }

    let anchor = &runs[2].summary;
    assert!(
        anchor.beacon_airtime_pct < 0.5,
        "{context}: AnchorBeaconed beacon_airtime_pct={} >= 0.5%",
        anchor.beacon_airtime_pct
    );
}

#[test]
fn eu868_short_fast_and_eu_def_fast_zero_legal_and_half_pct_beacon() {
    let terrain = TerrainGrid::procedural_hill_country(8_000.0, 8_000.0, 48, 48);
    let opts = ScenarioOptions {
        num_nodes: 80,
        num_repeaters: 6,
        duration_s: 180,
        seed: 42,
        inject_new_client: true,
        inject_spammer: true,
        custom_repeaters: None,
    };
    let scenario = build_scenario(&terrain, &opts, None);
    let profiles = RoleTuningProfileSet::for_region(RegionConfig::Eu868);

    for phy in [PhyPreset::ShortFast, PhyPreset::EuDefFast] {
        let cfg = SimConfig {
            region: RegionConfig::Eu868,
            phy,
            enable_fsk_local: false,
            enable_cad_wake: false,
            enable_adaptive_phy: false,
            enable_uplink_ack: false,
            enable_cell_tdma: false,
            tdma_overlap_beacons: 2,
            enable_concentrator_anchors: false,
            concentrator_anchor_pct: 0,
            reconcile_mode: mesh_sim::protocols::SimReconcileMode::UnfilteredIblt20,
            chunk_parity_mode: mesh_sim::protocols::SimChunkParityMode::None,
            enable_sack_rlnc: true,
            coalesce_schedule: meshanthrope_core::agent::CoalesceSchedule::Immediate,
            enable_ma_coalesce: false,
            enable_eu_sf7_upshift: false,
            channel_plan: mesh_sim::protocols::SimChannelPlan::Eu868H17Single,
            enable_lbt_cad: false,
            lbt_max_retries: 4,
            lbt_backoff_max_ms: 400,
            enable_scoped_sync: false,
            enable_graph_color_beacons: false,
            enable_tpc: false,
            beacon_interval_s: profiles.anchor_always_on.beacon_interval_s,
            profiles: profiles.clone(),
        };
        let res = run_head_to_head(&terrain, &scenario, &cfg);
        assert_all_protocols_compliant_and_half_pct_beacon(
            &res.runs,
            &format!("Eu868/{phy:?} (80n, 6r, 180s, seed=42)"),
        );
    }
}

#[test]
fn us915_uplink_ack_and_base_zero_legal_and_half_pct_beacon() {
    let terrain = TerrainGrid::procedural_hill_country(8_000.0, 8_000.0, 48, 48);
    let opts = ScenarioOptions {
        num_nodes: 60,
        num_repeaters: 6,
        duration_s: 120,
        seed: 42,
        inject_new_client: true,
        inject_spammer: true,
        custom_repeaters: None,
    };
    let scenario = build_scenario(&terrain, &opts, None);
    let profiles = RoleTuningProfileSet::for_region(RegionConfig::Us915);

    for enable_uplink_ack in [false, true] {
        let cfg = SimConfig {
            region: RegionConfig::Us915,
            phy: PhyPreset::ShortFast,
            enable_fsk_local: false,
            enable_cad_wake: false,
            enable_adaptive_phy: false,
            enable_uplink_ack,
            enable_cell_tdma: false,
            tdma_overlap_beacons: 2,
            enable_concentrator_anchors: false,
            concentrator_anchor_pct: 0,
            reconcile_mode: mesh_sim::protocols::SimReconcileMode::UnfilteredIblt20,
            chunk_parity_mode: mesh_sim::protocols::SimChunkParityMode::None,
            enable_sack_rlnc: true,
            coalesce_schedule: meshanthrope_core::agent::CoalesceSchedule::Immediate,
            enable_ma_coalesce: false,
            enable_eu_sf7_upshift: false,
            channel_plan: mesh_sim::protocols::SimChannelPlan::Us915Fhss,
            enable_lbt_cad: false,
            lbt_max_retries: 4,
            lbt_backoff_max_ms: 400,
            enable_scoped_sync: false,
            enable_graph_color_beacons: false,
            enable_tpc: false,
            beacon_interval_s: profiles.anchor_always_on.beacon_interval_s,
            profiles: profiles.clone(),
        };
        let res = run_head_to_head(&terrain, &scenario, &cfg);
        assert_all_protocols_compliant_and_half_pct_beacon(
            &res.runs,
            &format!("Us915/ShortFast uplink_ack={enable_uplink_ack} (60n, 6r, 120s, seed=42)"),
        );
    }
}

#[test]
fn us915_200node_300s_honest_compliance_both_modes() {
    let terrain = TerrainGrid::procedural_hill_country(8_000.0, 8_000.0, 48, 48);
    let opts = ScenarioOptions {
        num_nodes: 200,
        num_repeaters: 8,
        duration_s: 300,
        seed: 42,
        inject_new_client: true,
        inject_spammer: false,
        custom_repeaters: None,
    };
    let scenario = build_scenario(&terrain, &opts, None);
    let profiles = RoleTuningProfileSet::for_region(RegionConfig::Us915);

    for enable_uplink_ack in [false, true] {
        let cfg = SimConfig {
            region: RegionConfig::Us915,
            phy: PhyPreset::ShortFast,
            enable_fsk_local: false,
            enable_cad_wake: false,
            enable_adaptive_phy: false,
            enable_uplink_ack,
            enable_cell_tdma: false,
            tdma_overlap_beacons: 2,
            enable_concentrator_anchors: false,
            concentrator_anchor_pct: 0,
            reconcile_mode: mesh_sim::protocols::SimReconcileMode::UnfilteredIblt20,
            chunk_parity_mode: mesh_sim::protocols::SimChunkParityMode::None,
            enable_sack_rlnc: true,
            coalesce_schedule: meshanthrope_core::agent::CoalesceSchedule::Immediate,
            enable_ma_coalesce: false,
            enable_eu_sf7_upshift: false,
            channel_plan: mesh_sim::protocols::SimChannelPlan::Us915Fhss,
            enable_lbt_cad: false,
            lbt_max_retries: 4,
            lbt_backoff_max_ms: 400,
            enable_scoped_sync: false,
            enable_graph_color_beacons: false,
            enable_tpc: false,
            beacon_interval_s: profiles.anchor_always_on.beacon_interval_s,
            profiles: profiles.clone(),
        };
        let res = run_head_to_head(&terrain, &scenario, &cfg);
        assert_all_protocols_compliant_and_half_pct_beacon(
            &res.runs,
            &format!("Us915/ShortFast uplink_ack={enable_uplink_ack} (200n, 8r, 300s, seed=42)"),
        );
    }
}

#[test]
fn compute_link_metrics_matches_compute_link_profile_bit_for_bit() {
    let terrain = TerrainGrid::procedural_hill_country(8_000.0, 8_000.0, 48, 48);
    let pairs = [
        (
            500.0, 500.0, 2.0, 22.0, 2.0, -114.0, 7500.0, 7200.0, 18.0, 27.0, 6.0, -114.0, 906.875,
            42u64,
        ),
        (
            4000.0, 4000.0, 1.5, 14.0, 2.15, -117.0, 4001.0, 4001.0, 1.5, 14.0, 2.15, -117.0,
            869.525, 99u64,
        ),
        (
            1200.0, 6800.0, 12.0, 22.0, 5.0, -114.0, 6100.0, 1400.0, 2.0, 22.0, 2.0, -114.0, 915.0,
            1337u64,
        ),
        (
            0.0, 0.0, 3.0, 20.0, 3.0, -111.0, 8000.0, 8000.0, 3.0, 20.0, 3.0, -111.0, 902.3, 0u64,
        ),
    ];
    for &(ax, ay, am, atx, ag, anf, bx, by, bm, btx, bg, bnf, freq, salt) in &pairs {
        let m = terrain.compute_link_metrics(
            ax, ay, am, atx, ag, anf, bx, by, bm, btx, bg, bnf, freq, salt,
        );
        let p = terrain.compute_link_profile(
            ax, ay, am, atx, ag, anf, bx, by, bm, btx, bg, bnf, freq, salt,
        );
        assert_eq!(m.rssi_a_to_b_dbm.to_bits(), p.rssi_a_to_b_dbm.to_bits());
        assert_eq!(m.snr_a_to_b_db.to_bits(), p.snr_a_to_b_db.to_bits());
        assert_eq!(m.rssi_b_to_a_dbm.to_bits(), p.rssi_b_to_a_dbm.to_bits());
        assert_eq!(m.snr_b_to_a_db.to_bits(), p.snr_b_to_a_db.to_bits());
    }
}

#[test]
fn evaluate_reception_flat_matches_evaluate_reception_bit_for_bit() {
    let n = 4usize;
    let rssi_nested = vec![
        vec![-160.0f32, -88.5, -94.0, -118.0],
        vec![-88.5, -160.0, -90.0, -105.0],
        vec![-94.0, -90.0, -160.0, -96.5],
        vec![-118.0, -105.0, -96.5, -160.0],
    ];
    let demod = PhyPreset::ShortFast.demod_snr_db() as f32;
    let snr_nested = vec![
        vec![-40.0f32, demod + 8.0, demod + 0.4, demod - 3.0],
        vec![demod + 8.0, -40.0, demod + 4.0, demod + 1.0],
        vec![demod + 0.4, demod + 4.0, -40.0, demod + 3.0],
        vec![demod - 3.0, demod + 1.0, demod + 3.0, -40.0],
    ];
    let rssi_flat: Vec<f32> = rssi_nested.iter().flatten().copied().collect();
    let snr_flat: Vec<f32> = snr_nested.iter().flatten().copied().collect();

    let interferers = [
        AirTransmission {
            tx_id: 20,
            src_idx: 2,
            dst_idx: None,
            start_ms: 1_000,
            end_ms: 1_050,
            freq_hz: 906_875_000,
            phy: PhyPreset::ShortFast,
            payload_bytes: 32,
            tx_power_delta_db: 0.0,
        },
        AirTransmission {
            tx_id: 21,
            src_idx: 3,
            dst_idx: Some(1),
            start_ms: 1_020,
            end_ms: 1_080,
            freq_hz: 906_875_000,
            phy: PhyPreset::LongFast,
            payload_bytes: 48,
            tx_power_delta_db: 0.0,
        },
    ];

    for tx_id in 1..=25u64 {
        for (src_idx, rx_idx) in [(0, 1), (0, 2), (0, 3), (1, 2)] {
            for (rx_busy, rx_phy, active_slice) in [
                (0u64, PhyPreset::ShortFast, &interferers[..0]),
                (1_010u64, PhyPreset::ShortFast, &interferers[..]),
                (0u64, PhyPreset::EuDefFast, &interferers[..1]),
                (0u64, PhyPreset::ShortFast, &interferers[..]),
            ] {
                let target = AirTransmission {
                    tx_id,
                    src_idx,
                    dst_idx: Some(rx_idx),
                    start_ms: 1_000,
                    end_ms: 1_060,
                    freq_hz: 906_875_000,
                    phy: PhyPreset::ShortFast,
                    payload_bytes: 120,
                    tx_power_delta_db: 0.0,
                };
                let r_nested = evaluate_reception(
                    &target,
                    rx_idx,
                    rx_busy,
                    &rssi_nested,
                    &snr_nested,
                    active_slice,
                    rx_phy,
                    PhyPreset::ShortFast,
                );
                let r_flat = evaluate_reception_flat(
                    &target,
                    rx_idx,
                    rx_busy,
                    n,
                    &rssi_flat,
                    &snr_flat,
                    active_slice,
                    rx_phy,
                    PhyPreset::ShortFast,
                );
                assert_eq!(
                    r_nested.map(f32::to_bits),
                    r_flat.map(f32::to_bits),
                    "mismatch for tx_id={tx_id} src={src_idx} rx={rx_idx}"
                );
            }
        }
    }
}

#[test]
fn eu868_long_fast_and_us915_short_turbo_enforce_half_pct_beacon_and_compliance() {
    let terrain = TerrainGrid::procedural_hill_country(8_000.0, 8_000.0, 48, 48);
    let opts = ScenarioOptions {
        num_nodes: 60,
        num_repeaters: 6,
        duration_s: 120,
        seed: 42,
        inject_new_client: true,
        inject_spammer: false,
        custom_repeaters: None,
    };
    let scenario = build_scenario(&terrain, &opts, None);

    for (region, phy) in [
        (RegionConfig::Eu868, PhyPreset::LongFast),
        (RegionConfig::Us915, PhyPreset::ShortTurbo),
    ] {
        let profiles = RoleTuningProfileSet::for_region(region);
        let cfg = SimConfig {
            region,
            phy,
            enable_fsk_local: false,
            enable_cad_wake: false,
            enable_adaptive_phy: false,
            enable_uplink_ack: true,
            enable_cell_tdma: false,
            tdma_overlap_beacons: 2,
            enable_concentrator_anchors: false,
            concentrator_anchor_pct: 0,
            reconcile_mode: mesh_sim::protocols::SimReconcileMode::UnfilteredIblt20,
            chunk_parity_mode: mesh_sim::protocols::SimChunkParityMode::None,
            enable_sack_rlnc: true,
            coalesce_schedule: meshanthrope_core::agent::CoalesceSchedule::Immediate,
            enable_ma_coalesce: false,
            enable_eu_sf7_upshift: false,
            channel_plan: mesh_sim::protocols::SimChannelPlan::default_for_region(region),
            enable_lbt_cad: false,
            lbt_max_retries: 4,
            lbt_backoff_max_ms: 400,
            enable_scoped_sync: false,
            enable_graph_color_beacons: false,
            enable_tpc: false,
            beacon_interval_s: profiles.anchor_always_on.beacon_interval_s,
            profiles: profiles.clone(),
        };
        let res = run_head_to_head(&terrain, &scenario, &cfg);
        assert_all_protocols_compliant_and_half_pct_beacon(
            &res.runs,
            &format!("{region:?}/{phy:?} (60n, 6r, 120s, seed=42)"),
        );
    }
}
