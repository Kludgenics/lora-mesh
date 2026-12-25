//! Slice 2 schema, SSOT, legacy-JSON migration, conflict-rejection, and consumer propagation tests.

use mesh_sim::agents::AnchorBeaconedSimAgent;
use mesh_sim::protocols::{
    resolve_channel_plan, resolve_chunk_parity_mode, resolve_reconcile_mode, BatchCandidateSpec,
    RoleTuningProfileSet, SimChannelPlan, SimChunkParityMode, SimConfig, SimReconcileMode,
};
use mesh_sim::radio::{PhyPreset, RegionConfig};
use mesh_sim::terrain::TerrainGrid;
use mesh_sim::workload::{build_scenario, ScenarioOptions};
use meshanthrope_core::agent::{
    AnchorAgentConfig, ChunkParityMode, InterAnchorReconcileMode, RegionalChannelPlan,
};
use meshanthrope_core::reconcile::NodeRoleKind;
use serde::Deserialize;

#[derive(Deserialize)]
struct BestProfilesFile {
    us915: RoleTuningProfileSet,
    eu868: RoleTuningProfileSet,
}

#[test]
fn role_tuning_profile_set_for_region_matches_core_default_ssot() {
    for (region, core_cfg) in [
        (
            RegionConfig::Us915,
            AnchorAgentConfig::default_us915(0, 0, NodeRoleKind::HilltopAnchor),
        ),
        (
            RegionConfig::Eu868,
            AnchorAgentConfig::default_eu868(0, 0, NodeRoleKind::HilltopAnchor),
        ),
    ] {
        assert!(
            core_cfg.validate().is_ok(),
            "core default for {region:?} must validate"
        );
        let prof = RoleTuningProfileSet::for_region(region);
        assert_eq!(
            prof.anchor_always_on.beacon_interval_s,
            core_cfg.beacon_interval_s
        );
        assert_eq!(
            prof.anchor_always_on.inter_anchor_sync_interval_s,
            core_cfg.inter_anchor_sync_interval_s
        );
        assert_eq!(
            prof.anchor_always_on.bundle_max_items_per_frame,
            core_cfg.bundle_max_items_per_frame
        );
        assert_eq!(
            prof.anchor_always_on.bundle_burst_cap,
            core_cfg.bundle_burst_cap
        );
        assert_eq!(prof.anchor_always_on.disc_dwell_ms, core_cfg.disc_dwell_ms);
        assert_eq!(
            prof.anchor_always_on.p2_suppress_util_pct,
            core_cfg.p2_suppress_util_pct
        );
        assert_eq!(
            prof.anchor_always_on.neg_mode1_split_k,
            core_cfg.neg_mode1_split_k
        );
        assert_eq!(
            prof.anchor_always_on.immediate_flush_delay_ms,
            core_cfg.immediate_flush_delay_ms
        );
        assert_eq!(
            prof.micro_anchor_proxy.upstream_sync_interval_s,
            core_cfg.upstream_sync_interval_s
        );
        assert_eq!(
            prof.micro_anchor_proxy.max_bundle_burst,
            core_cfg.ma_bundle_burst_cap
        );
        assert_eq!(
            prof.micro_anchor_proxy.micro_anchor_coalesce_delay_ms,
            core_cfg.micro_anchor_coalesce_delay_ms
        );
        assert_eq!(
            prof.micro_anchor_proxy.micro_pull_min_interval_ms,
            core_cfg.micro_pull_min_interval_ms
        );
        assert_eq!(
            prof.micro_anchor_proxy.ma_reply_cooldown_ms,
            core_cfg.ma_reply_cooldown_ms
        );
        assert_eq!(
            prof.leaf_handheld_battery.cursor_backoff_base_ms,
            core_cfg.cursor_backoff_base_ms
        );
        assert_eq!(
            prof.leaf_handheld_battery.uplink_retry_limit,
            core_cfg.uplink_retry_limit
        );
        assert_eq!(
            prof.leaf_handheld_battery.p2_defer_backoff_ms,
            core_cfg.p2_defer_backoff_ms
        );
        assert_eq!(
            prof.leaf_handheld_battery.active_chat_hold_ms,
            core_cfg.active_chat_hold_ms
        );
        assert_eq!(
            prof.leaf_handheld_battery.leaf_slot_rx_window_ms,
            core_cfg.leaf_slot_rx_window_ms
        );
        assert_eq!(
            prof.leaf_handheld_battery.adaptive_phy_snr_margin_qdb,
            core_cfg.adaptive_phy_snr_margin_qdb
        );
    }
}

#[test]
fn best_profiles_json_fixtures_deserialize_and_validate_cleanly() {
    let raw = std::fs::read_to_string("../../tools/optuna/best_profiles.json")
        .expect("tools/optuna/best_profiles.json must be readable");
    let best: BestProfilesFile =
        serde_json::from_str(&raw).expect("best_profiles.json must deserialize cleanly");

    // US915 T52 fixture
    assert_eq!(best.us915.anchor_always_on.beacon_interval_s, 90);
    assert_eq!(best.us915.micro_anchor_proxy.ma_reply_cooldown_ms, 4_000);
    // EU868 T40 fixture
    assert_eq!(best.eu868.anchor_always_on.beacon_interval_s, 95);
    assert_eq!(best.eu868.micro_anchor_proxy.ma_reply_cooldown_ms, 14_000);

    // Legacy batch candidate JSON using promoted fixtures (missing new enum fields)
    let legacy_us = serde_json::json!({
        "id": 52,
        "enable_scoped_sync": true,
        "enable_rateless_iblt": true,
        "enable_iblt_sync": true,
        "enable_rlnc_broadcast": false,
        "enable_sack_rlnc": true,
        "coalesce_mode": "post-beacon",
        "enable_ma_coalesce": true,
        "profiles": best.us915,
    });
    let spec_us: BatchCandidateSpec = serde_json::from_value(legacy_us).unwrap();
    let cfg_us = spec_us
        .into_sim_config(RegionConfig::Us915, PhyPreset::ShortFast)
        .expect("US915 T52 legacy candidate must validate");
    assert_eq!(cfg_us.reconcile_mode, SimReconcileMode::RatelessIblt);
    assert_eq!(cfg_us.chunk_parity_mode, SimChunkParityMode::None);
    assert_eq!(cfg_us.channel_plan, SimChannelPlan::Us915Fhss);
    assert!(cfg_us.enable_scoped_sync);
    assert!(cfg_us.enable_sack_rlnc);

    // Canonical batch candidate JSON using EU868 T40 fixture
    let canonical_eu = serde_json::json!({
        "id": 40,
        "reconcile_mode": "rateless_iblt",
        "chunk_parity_mode": "none",
        "channel_plan": "eu868_h17_single",
        "enable_scoped_sync": true,
        "enable_sack_rlnc": true,
        "coalesce_mode": "next-beacon",
        "enable_eu_sf7_upshift": false,
        "profiles": best.eu868,
    });
    let spec_eu: BatchCandidateSpec = serde_json::from_value(canonical_eu).unwrap();
    let cfg_eu = spec_eu
        .into_sim_config(RegionConfig::Eu868, PhyPreset::ShortFast)
        .expect("EU868 T40 canonical candidate must validate");
    assert_eq!(cfg_eu.reconcile_mode, SimReconcileMode::RatelessIblt);
    assert_eq!(cfg_eu.chunk_parity_mode, SimChunkParityMode::None);
    assert_eq!(cfg_eu.channel_plan, SimChannelPlan::Eu868H17Single);
}

#[test]
fn rejects_conflicting_old_new_fields_and_illegal_phy_channel_combos() {
    let us_prof = RoleTuningProfileSet::for_region(RegionConfig::Us915);
    let eu_prof = RoleTuningProfileSet::for_region(RegionConfig::Eu868);

    // 1. Conflicting canonical reconcile_mode + legacy enable_rateless_iblt
    let err = resolve_reconcile_mode(
        Some(SimReconcileMode::Negentropy),
        None,
        true,
        None,
        Some(true),
        true,
    )
    .unwrap_err();
    assert!(
        err.contains("reconcile_mode") && err.contains("enable_rateless_iblt"),
        "expected field-specific error, got: {err}"
    );

    // 2. Conflicting legacy enable_eu_ma_split_ch=true + enable_eu_h17_dual_cell=true
    let err = resolve_channel_plan(RegionConfig::Eu868, None, Some(true), Some(true)).unwrap_err();
    assert!(
        err.contains("enable_eu_ma_split_ch") && err.contains("enable_eu_h17_dual_cell"),
        "expected field-specific error, got: {err}"
    );

    // 3. Conflicting canonical chunk_parity_mode + legacy enable_rlnc_broadcast
    let err = resolve_chunk_parity_mode(Some(SimChunkParityMode::XorFec), None, Some(true), false)
        .unwrap_err();
    assert!(
        err.contains("chunk_parity_mode") && err.contains("enable_rlnc_broadcast"),
        "expected field-specific error, got: {err}"
    );

    // 4. EU868 250 kHz (ShortFast) + 125 kHz split/dual channel plans MUST fail closed
    for illegal_plan in ["eu868_h17_ma_split125k", "eu868_h17_dual_cell125k"] {
        let cand = serde_json::json!({
            "id": 1,
            "channel_plan": illegal_plan,
            "reconcile_mode": "rateless_iblt",
            "chunk_parity_mode": "none",
            "enable_scoped_sync": true,
            "profiles": eu_prof,
        });
        let spec: BatchCandidateSpec = serde_json::from_value(cand).unwrap();
        let err = spec
            .into_sim_config(RegionConfig::Eu868, PhyPreset::ShortFast)
            .unwrap_err();
        assert!(
            err.contains("SplitChannelRequiresNarrowPhy"),
            "250 kHz + {illegal_plan} must fail closed, got: {err}"
        );
    }

    // 5. Same 125 kHz split/dual channel plans MUST succeed on EU868 125 kHz (EuDefFast)
    for legal_plan in ["eu868_h17_ma_split125k", "eu868_h17_dual_cell125k"] {
        let cand = serde_json::json!({
            "id": 2,
            "channel_plan": legal_plan,
            "reconcile_mode": "rateless_iblt",
            "chunk_parity_mode": "none",
            "enable_scoped_sync": true,
            "profiles": eu_prof,
        });
        let spec: BatchCandidateSpec = serde_json::from_value(cand).unwrap();
        assert!(spec
            .into_sim_config(RegionConfig::Eu868, PhyPreset::EuDefFast)
            .is_ok());
    }

    // 6. US915 + enable_eu_sf7_upshift=true MUST fail closed
    let bad_us = serde_json::json!({
        "id": 3,
        "enable_eu_sf7_upshift": true,
        "reconcile_mode": "rateless_iblt",
        "chunk_parity_mode": "none",
        "channel_plan": "us915_fhss",
        "enable_scoped_sync": true,
        "profiles": us_prof,
    });
    let spec: BatchCandidateSpec = serde_json::from_value(bad_us).unwrap();
    let err = spec
        .into_sim_config(RegionConfig::Us915, PhyPreset::ShortFast)
        .unwrap_err();
    assert!(err.contains("EuSf7UpshiftRequiresEu868"), "got: {err}");

    // 7. ScopedIblt20 with enable_scoped_sync=false via SimConfig::validate MUST fail closed
    let mut cfg = SimConfig::for_region(RegionConfig::Us915, PhyPreset::ShortFast);
    cfg.enable_scoped_sync = false;
    cfg.reconcile_mode = SimReconcileMode::ScopedIblt20;
    let err = cfg.validate().unwrap_err();
    assert!(
        err.contains("ScopedReconcileRequiresScopedSync"),
        "got: {err}"
    );
}

#[test]
fn anchor_adapter_propagates_canonical_enums_and_sim_hooks() {
    let terrain = TerrainGrid::procedural_hill_country(4_000.0, 4_000.0, 24, 24);
    let opts = ScenarioOptions {
        num_nodes: 20,
        num_repeaters: 2,
        duration_s: 120,
        seed: 7,
        inject_new_client: false,
        inject_spammer: false,
        custom_repeaters: None,
    };
    let scenario = build_scenario(&terrain, &opts, None);

    let mut cfg = SimConfig::for_region(RegionConfig::Eu868, PhyPreset::EuDefFast);
    cfg.reconcile_mode = SimReconcileMode::RatelessIblt;
    cfg.chunk_parity_mode = SimChunkParityMode::RlncBroadcast;
    cfg.channel_plan = SimChannelPlan::Eu868H17DualCell125k;
    cfg.enable_scoped_sync = true;
    cfg.enable_sack_rlnc = true;
    cfg.enable_eu_sf7_upshift = true;
    assert!(cfg.validate().is_ok());

    let nd = &scenario.nodes[0];
    let agent = AnchorBeaconedSimAgent::for_node(nd, &scenario, &cfg, Some((0, 2)));
    let inner_cfg = agent.inner().config();
    assert_eq!(
        inner_cfg.reconcile_mode,
        InterAnchorReconcileMode::RatelessIblt
    );
    assert_eq!(inner_cfg.chunk_parity_mode, ChunkParityMode::RlncBroadcast);
    assert_eq!(
        inner_cfg.channel_plan,
        RegionalChannelPlan::Eu868H17DualCell125k
    );
    assert!(inner_cfg.enable_scoped_sync);
    assert!(inner_cfg.enable_sack_rlnc);
    assert!(inner_cfg.enable_eu_sf7_upshift);
    assert_eq!(inner_cfg.sim.sim_duration_ms, 120_000);
    assert!(inner_cfg.sim.skip_join_pow);
}
