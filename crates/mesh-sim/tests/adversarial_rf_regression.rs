//! Gate 2 Non-Cheating RF & Tuned Simulator Regression Tests for `mesh-sim`.
//!
//! Three-Part Feature Rule Cross-References:
//! - Part 1 (Human Spec): `docs/08-rf-physics-and-regulations.md` §1.1–§1.3,
//!   `docs/10-prior-art-simulation-and-optuna.md` §1.1–§1.4
//! - Part 2 (Formal Spec): `formal/alloy/lora_regulatory_policy.als`,
//!   `formal/quint/lora_reconcile.qnt` (`inv_regulatory_airtime_safe`, `inv_beacon_airtime_under_half_pct`)
//! - Part 3 (Sim Impl): `crates/mesh-sim/src/{radio,protocols}.rs`

use std::path::PathBuf;

use mesh_sim::protocols::{run_head_to_head, ProtocolKind, RoleTuningProfileSet, SimConfig};
use mesh_sim::radio::{
    evaluate_reception, packet_error_probability, AirTransmission, PhyPreset, RegionConfig,
};
use mesh_sim::terrain::TerrainGrid;
use mesh_sim::workload::{build_scenario, ScenarioOptions};
use serde::Deserialize;

#[derive(Deserialize)]
struct RegionalBestProfiles {
    us915: RoleTuningProfileSet,
    eu868: RoleTuningProfileSet,
}

fn load_best_profiles() -> RegionalBestProfiles {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let path = manifest_dir.join("../../tools/optuna/best_profiles.json");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {}", path.display(), e));
    serde_json::from_str(&raw).expect("best_profiles.json must deserialize cleanly")
}

#[test]
fn length_dependent_per_penalizes_237b_over_24b_at_marginal_snr() {
    // Spec: docs/08 §1.1
    let p_short = packet_error_probability(PhyPreset::ShortFast, 0.5, 24);
    let p_long = packet_error_probability(PhyPreset::ShortFast, 0.5, 237);
    assert!(p_short > 0.0);
    assert!(
        p_long > p_short * 2.0,
        "expected 237 B PER ({p_long:.4}) >> 24 B PER ({p_short:.4}) at +0.5 dB margin"
    );

    let rssi = vec![vec![-100.0f32; 2]; 2];
    let demod = PhyPreset::ShortFast.demod_snr_db() as f32;
    let snr = vec![vec![demod + 0.5; 2]; 2];
    let mut loss_24 = 0usize;
    let mut loss_237 = 0usize;
    for tx_id in 1..=1_000u64 {
        let tx24 = AirTransmission {
            tx_id,
            src_idx: 0,
            dst_idx: Some(1),
            start_ms: 0,
            end_ms: 40,
            freq_hz: 906_875_000,
            phy: PhyPreset::ShortFast,
            payload_bytes: 24,
        };
        let tx237 = AirTransmission {
            payload_bytes: 237,
            ..tx24.clone()
        };
        if evaluate_reception(&tx24, 1, 0, &rssi, &snr, &[]).is_err() {
            loss_24 += 1;
        }
        if evaluate_reception(&tx237, 1, 0, &rssi, &snr, &[]).is_err() {
            loss_237 += 1;
        }
    }
    assert!(
        loss_237 > loss_24 * 2,
        "expected empirical 237 B drops ({loss_237}) > 2x 24 B drops ({loss_24})"
    );
}

#[test]
fn capture_fhss_orthogonality_and_half_duplex_deafness() {
    // Spec: docs/08 §1.1–§1.2
    let rssi = vec![
        vec![-160.0, -90.0, -90.0],
        vec![-90.0, -160.0, -90.0],
        vec![-90.0, -90.0, -160.0],
    ];
    let snr = vec![
        vec![-40.0, 5.0, 5.0],
        vec![5.0, -40.0, 5.0],
        vec![5.0, 5.0, -40.0],
    ];

    let tx_a = AirTransmission {
        tx_id: 1,
        src_idx: 0,
        dst_idx: Some(1),
        start_ms: 1_000,
        end_ms: 1_150,
        freq_hz: 902_300_000,
        phy: PhyPreset::ShortFast,
        payload_bytes: 100,
    };
    let tx_b_same = AirTransmission {
        tx_id: 2,
        src_idx: 2,
        dst_idx: Some(1),
        start_ms: 1_020,
        end_ms: 1_170,
        freq_hz: 902_300_000,
        phy: PhyPreset::ShortFast,
        payload_bytes: 100,
    };
    let tx_c_fhss = AirTransmission {
        freq_hz: 902_800_000,
        ..tx_b_same.clone()
    };

    // Co-SF same-freq overlap -> collision
    assert_eq!(
        evaluate_reception(&tx_a, 1, 0, &rssi, &snr, &[tx_a.clone(), tx_b_same]),
        Err("co_sf_collision")
    );
    // Orthogonal US915 FHSS channel -> succeeds
    assert!(evaluate_reception(&tx_a, 1, 0, &rssi, &snr, &[tx_a.clone(), tx_c_fhss]).is_ok());
    // Half-duplex deafness while rx is transmitting
    assert_eq!(
        evaluate_reception(&tx_a, 1, 1_050, &rssi, &snr, std::slice::from_ref(&tx_a)),
        Err("half_duplex_deaf")
    );

    // Variable SNR-margin payload capture: at +20 dB margin, post-preamble SIR req drops to 3.0 dB
    let high_rssi = vec![
        vec![-160.0, -70.0, -74.0],
        vec![-70.0, -160.0, -90.0],
        vec![-74.0, -90.0, -160.0],
    ];
    let high_snr = vec![
        vec![-40.0, 20.0, 20.0],
        vec![20.0, -40.0, 5.0],
        vec![20.0, 5.0, -40.0],
    ];
    let pre_end = tx_a.start_ms + tx_a.phy.preamble_ms().ceil() as u64 + 1;
    let tx_late_interferer = AirTransmission {
        tx_id: 3,
        src_idx: 2,
        dst_idx: Some(1),
        start_ms: pre_end,
        end_ms: 1_160,
        freq_hz: 902_300_000,
        phy: PhyPreset::ShortFast,
        payload_bytes: 100,
    };
    assert!(evaluate_reception(
        &tx_a,
        1,
        0,
        &high_rssi,
        &high_snr,
        &[tx_a.clone(), tx_late_interferer]
    )
    .is_ok());
}

#[test]
fn tuned_best_profiles_enforce_half_pct_beacon_and_zero_legal_violations() {
    // Spec: docs/08 §1.3, docs/10 §1.4; Quint: inv_regulatory_airtime_safe, inv_beacon_airtime_under_half_pct
    let best = load_best_profiles();
    let terrain = TerrainGrid::procedural_hill_country(8_000.0, 8_000.0, 48, 48);

    let cases = [
        (
            RegionConfig::Us915,
            PhyPreset::ShortFast,
            best.us915.clone(),
            42u64,
        ),
        (RegionConfig::Us915, PhyPreset::ShortFast, best.us915, 99u64),
        (
            RegionConfig::Eu868,
            PhyPreset::EuDefFast,
            best.eu868.clone(),
            42u64,
        ),
        (RegionConfig::Eu868, PhyPreset::EuDefFast, best.eu868, 99u64),
    ];

    for (region, phy, profiles, seed) in cases {
        let opts = ScenarioOptions {
            num_nodes: 80,
            num_repeaters: 6,
            duration_s: 180,
            seed,
            inject_new_client: true,
            inject_spammer: true,
            custom_repeaters: None,
        };
        let scenario = build_scenario(&terrain, &opts, None);
        let cfg = SimConfig {
            region,
            phy,
            enable_fsk_local: false,
            enable_adaptive_phy: false,
            beacon_interval_s: profiles.anchor_always_on.beacon_interval_s,
            profiles,
        };
        let res = run_head_to_head(&terrain, &scenario, &cfg);
        assert_eq!(res.runs.len(), 3);
        let meshcore = &res.runs[1].summary;
        let anchor = &res.runs[2].summary;
        assert_eq!(meshcore.protocol, ProtocolKind::MeshCore);
        assert_eq!(anchor.protocol, ProtocolKind::AnchorBeaconed);
        assert_eq!(
            anchor.legal_tx_violations, 0,
            "legal TX violation on {:?} {:?} seed={}",
            region, phy, seed
        );
        assert_eq!(anchor.rf_compliance_violations, 0);
        assert!(
            anchor.beacon_airtime_pct < 0.5,
            "beacon airtime {}% >= 0.5% on {:?} {:?} seed={}",
            anchor.beacon_airtime_pct,
            region,
            phy,
            seed
        );
        assert!(
            meshcore.collisions > 0,
            "MeshCore must experience realistic RF collisions"
        );
        assert!(
            anchor.collisions > 0,
            "AnchorBeaconed must experience non-cheating RF collisions"
        );
    }
}
