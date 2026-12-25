//! Slice 2 schema, SSOT, legacy-JSON migration, conflict-rejection, knob inventory,
//! and two-value CLI + batch consumer propagation tests.

use mesh_sim::agents::AnchorBeaconedSimAgent;
use mesh_sim::protocols::{
    build_sim_config_from_cli, resolve_channel_plan, resolve_chunk_parity_mode,
    resolve_reconcile_mode, BatchCandidateSpec, CliSimConfigInputs, RoleTuningProfileSet,
    SimChannelPlan, SimChunkParityMode, SimCoalesceSchedule, SimConfig, SimReconcileMode,
};
use mesh_sim::radio::{PhyPreset, RegionConfig};
use mesh_sim::terrain::TerrainGrid;
use mesh_sim::workload::{build_scenario, ScenarioOptions};
use meshanthrope_core::agent::{
    AnchorAgentConfig, ChunkParityMode, CoalesceSchedule, InterAnchorReconcileMode,
    RegionalChannelPlan,
};
use meshanthrope_core::reconcile::NodeRoleKind;
use serde::Deserialize;

#[derive(Deserialize)]
struct BestProfilesFile {
    us915: RoleTuningProfileSet,
    eu868: RoleTuningProfileSet,
}

#[derive(Deserialize)]
struct KnobInventoryFile {
    schema_version: u32,
    knobs: Vec<KnobInventoryEntry>,
}

#[derive(Deserialize)]
struct KnobInventoryEntry {
    name: String,
    json_path: String,
    units: String,
    activating_mode: String,
    rust_consumer: String,
    optuna_param: String,
    cli_flag: String,
}

fn default_cli_inputs(region: RegionConfig, phy: PhyPreset) -> CliSimConfigInputs {
    CliSimConfigInputs {
        region,
        phy,
        fsk_local: false,
        no_fsk_local: false,
        cad_wake: false,
        adaptive_phy: false,
        no_adaptive_phy: false,
        uplink_ack: false,
        no_uplink_ack: false,
        cell_tdma: false,
        no_cell_tdma: false,
        tdma_overlap: 2,
        concentrator_anchors: false,
        concentrator_pct: 0,
        reconcile_mode: None,
        chunk_parity_mode: None,
        channel_plan: None,
        iblt_sync: false,
        rlnc_broadcast: false,
        no_sack_rlnc: false,
        coalesce_mode: SimCoalesceSchedule::Immediate,
        ma_coalesce: false,
        eu_sf7_upshift: false,
        eu_ma_split_ch: false,
        eu_h17_dual_cell: false,
        lbt_cad: false,
        lbt_max_retries: 4,
        lbt_backoff_max_ms: 400,
        scoped_sync: false,
        no_scoped_sync: false,
        rateless_iblt: false,
        no_rateless_iblt: false,
        graph_color_beacons: false,
        profiles: RoleTuningProfileSet::for_region(region),
    }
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
            core_cfg.into_validated().is_ok(),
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
            prof.micro_anchor_proxy.ferry_sync_interval_ms,
            core_cfg.ferry_sync_interval_ms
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
        assert_eq!(
            prof.leaf_handheld_battery.alligator_cooldown_ms,
            core_cfg.alligator_cooldown_ms
        );
    }
}

#[test]
fn best_profiles_json_fixtures_deserialize_and_distinguish_factory_defaults_from_promoted_overrides(
) {
    let raw = std::fs::read_to_string("../../tools/optuna/best_profiles.json")
        .expect("tools/optuna/best_profiles.json must be readable");
    let best: BestProfilesFile =
        serde_json::from_str(&raw).expect("best_profiles.json must deserialize cleanly");

    // Factory defaults vs promoted experiment overrides are explicitly tracked:
    // - EU868 built-in factory default matches promoted EU868 T40 profile.
    // - US915 promoted T52 profile intentionally overrides US915 built-in factory defaults.
    let factory_us = RoleTuningProfileSet::for_region(RegionConfig::Us915);
    let factory_eu = RoleTuningProfileSet::for_region(RegionConfig::Eu868);
    assert_eq!(factory_us.anchor_always_on.beacon_interval_s, 70);
    assert_eq!(best.us915.anchor_always_on.beacon_interval_s, 90);
    assert_eq!(best.us915.micro_anchor_proxy.ma_reply_cooldown_ms, 4_000);
    assert_eq!(factory_eu.anchor_always_on.beacon_interval_s, 95);
    assert_eq!(best.eu868.anchor_always_on.beacon_interval_s, 95);
    assert_eq!(best.eu868.micro_anchor_proxy.ma_reply_cooldown_ms, 14_000);

    // Legacy batch candidate JSON using promoted US915 T52 fixture (missing new enum fields)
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
    assert_eq!(cfg_us.coalesce_schedule, CoalesceSchedule::PostBeaconSlot);
    assert!(cfg_us.enable_scoped_sync);
    assert!(cfg_us.enable_sack_rlnc);

    // SimConfig JSON roundtrip preserves coalesce_schedule (no #[serde(skip)])
    let serialized = serde_json::to_string(&cfg_us).expect("SimConfig must serialize");
    let roundtripped: SimConfig =
        serde_json::from_str(&serialized).expect("SimConfig must deserialize");
    assert_eq!(
        roundtripped.coalesce_schedule,
        CoalesceSchedule::PostBeaconSlot
    );
    assert_eq!(roundtripped.reconcile_mode, SimReconcileMode::RatelessIblt);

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
    assert_eq!(cfg_eu.coalesce_schedule, CoalesceSchedule::NextBeaconEpoch);
}

#[test]
fn rejects_explicit_false_scoped_sync_conflicts_identically_in_cli_and_batch() {
    let us_prof = RoleTuningProfileSet::for_region(RegionConfig::Us915);

    // 1. Batch: explicit "enable_scoped_sync": false + "reconcile_mode": "rateless_iblt" MUST fail
    let bad_batch_canonical = serde_json::json!({
        "id": 10,
        "enable_scoped_sync": false,
        "reconcile_mode": "rateless_iblt",
        "profiles": us_prof,
    });
    let err_batch = serde_json::from_value::<BatchCandidateSpec>(bad_batch_canonical)
        .unwrap()
        .into_sim_config(RegionConfig::Us915, PhyPreset::ShortFast)
        .unwrap_err();
    assert!(
        err_batch.contains("ScopedReconcileRequiresScopedSync"),
        "explicit enable_scoped_sync=false + reconcile_mode=rateless_iblt must fail, got: {err_batch}"
    );

    // 2. Batch: explicit "enable_scoped_sync": false + legacy "enable_rateless_iblt": true MUST fail
    let bad_batch_legacy = serde_json::json!({
        "id": 11,
        "enable_scoped_sync": false,
        "enable_rateless_iblt": true,
        "profiles": us_prof,
    });
    let err_legacy = serde_json::from_value::<BatchCandidateSpec>(bad_batch_legacy)
        .unwrap()
        .into_sim_config(RegionConfig::Us915, PhyPreset::ShortFast)
        .unwrap_err();
    assert!(
        err_legacy.contains("enable_rateless_iblt") && err_legacy.contains("enable_scoped_sync"),
        "expected field-specific error, got: {err_legacy}"
    );

    // 3. CLI: --no-scoped-sync + --reconcile-mode rateless-iblt MUST fail identically
    let mut cli_bad = default_cli_inputs(RegionConfig::Us915, PhyPreset::ShortFast);
    cli_bad.no_scoped_sync = true;
    cli_bad.reconcile_mode = Some(SimReconcileMode::RatelessIblt);
    let err_cli = build_sim_config_from_cli(cli_bad).unwrap_err();
    assert!(
        err_cli.contains("ScopedReconcileRequiresScopedSync"),
        "CLI --no-scoped-sync + --reconcile-mode rateless-iblt must fail, got: {err_cli}"
    );

    // 4. CLI: --scoped-sync + --no-scoped-sync conflict MUST fail (no silent coercion)
    let mut cli_pair = default_cli_inputs(RegionConfig::Us915, PhyPreset::ShortFast);
    cli_pair.scoped_sync = true;
    cli_pair.no_scoped_sync = true;
    let err_pair = build_sim_config_from_cli(cli_pair).unwrap_err();
    assert!(
        err_pair.contains("--scoped-sync") && err_pair.contains("--no-scoped-sync"),
        "got: {err_pair}"
    );

    // 5. CLI & Batch: out-of-range numeric fields MUST fail with field-specific errors (no silent clamping)
    let mut cli_range = default_cli_inputs(RegionConfig::Us915, PhyPreset::ShortFast);
    cli_range.tdma_overlap = 9;
    assert!(build_sim_config_from_cli(cli_range)
        .unwrap_err()
        .contains("tdma_overlap_beacons"));

    let bad_lbt = serde_json::json!({
        "id": 12,
        "lbt_max_retries": 99,
        "profiles": us_prof,
    });
    assert!(serde_json::from_value::<BatchCandidateSpec>(bad_lbt)
        .unwrap()
        .into_sim_config(RegionConfig::Us915, PhyPreset::ShortFast)
        .unwrap_err()
        .contains("lbt_max_retries"));

    // 6. Top-level canonical chunk_parity_mode=none cleanly overrides legacy profile enable_xor_fec=true
    let mut xor_prof = us_prof;
    xor_prof.anchor_always_on.enable_xor_fec = true;
    let override_cand = serde_json::json!({
        "id": 13,
        "chunk_parity_mode": "none",
        "reconcile_mode": "negentropy",
        "enable_scoped_sync": false,
        "profiles": xor_prof,
    });
    let cfg_override = serde_json::from_value::<BatchCandidateSpec>(override_cand)
        .unwrap()
        .into_sim_config(RegionConfig::Us915, PhyPreset::ShortFast)
        .expect(
            "top-level canonical enum must symmetrically override legacy profile bool defaults",
        );
    assert_eq!(cfg_override.chunk_parity_mode, SimChunkParityMode::None);
    assert_eq!(cfg_override.reconcile_mode, SimReconcileMode::Negentropy);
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
}

#[test]
fn two_value_cli_and_batch_propagation_reaches_anchor_agent_and_matches_knob_inventory() {
    // 1. Verify machine-readable knob inventory is complete and every optuna_param appears in tune_scoped_cohorts.py
    let inv_raw = std::fs::read_to_string("../../tools/optuna/knob_inventory.json")
        .expect("tools/optuna/knob_inventory.json must exist");
    let inv: KnobInventoryFile =
        serde_json::from_str(&inv_raw).expect("knob_inventory.json must parse");
    assert_eq!(inv.schema_version, 1);
    assert!(
        inv.knobs.len() >= 40,
        "expected full tunable knob inventory (>= 40 knobs), got {}",
        inv.knobs.len()
    );
    let tuner_src = std::fs::read_to_string("../../tools/optuna/tune_scoped_cohorts.py")
        .expect("tune_scoped_cohorts.py must exist");
    for knob in &inv.knobs {
        assert!(!knob.name.is_empty() && !knob.json_path.is_empty());
        assert!(!knob.units.is_empty() && !knob.activating_mode.is_empty());
        assert!(!knob.rust_consumer.is_empty() && !knob.cli_flag.is_empty());
        for param in knob.optuna_param.split('/').map(str::trim) {
            assert!(
                tuner_src.contains(&format!("\"{param}\"")),
                "knob '{}' optuna_param '{}' missing from tools/optuna/tune_scoped_cohorts.py",
                knob.name,
                param
            );
        }
    }

    // 2. Build two distinct legal EU868 125 kHz configs through BOTH BatchCandidateSpec AND CLI,
    //    and assert every mode enum and numeric knob propagates to AnchorBeaconedAgent::config()
    //    (and SimConfig for ether-level knobs).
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
    let nd = &scenario.nodes[0];

    let mut prof_a = RoleTuningProfileSet::for_region(RegionConfig::Eu868);
    prof_a.anchor_always_on.beacon_interval_s = 60;
    prof_a.anchor_always_on.inter_anchor_sync_interval_s = 16;
    prof_a.anchor_always_on.bundle_max_items_per_frame = 10;
    prof_a.anchor_always_on.bundle_burst_cap = 32;
    prof_a.anchor_always_on.disc_dwell_ms = 1_100;
    prof_a.anchor_always_on.p2_suppress_util_pct = 35;
    prof_a.anchor_always_on.neg_mode1_split_k = 4;
    prof_a.anchor_always_on.immediate_flush_delay_ms = 150;
    prof_a.micro_anchor_proxy.upstream_sync_interval_s = 10;
    prof_a.micro_anchor_proxy.max_bundle_burst = 16;
    prof_a.micro_anchor_proxy.micro_anchor_coalesce_delay_ms = 150;
    prof_a.micro_anchor_proxy.micro_pull_min_interval_ms = 20_000;
    prof_a.micro_anchor_proxy.ma_reply_cooldown_ms = 2_000;
    prof_a.micro_anchor_proxy.ma_suppress_when_hilltop_heard = false;
    prof_a.micro_anchor_proxy.ferry_sync_interval_ms = 14_000;
    prof_a.leaf_handheld_battery.cursor_backoff_base_ms = 60;
    prof_a.leaf_handheld_battery.cursor_backoff_snr_scale_ms = 15;
    prof_a.leaf_handheld_battery.anchor_hyst_db = 3.0;
    prof_a.leaf_handheld_battery.uplink_retry_limit = 1;
    prof_a.leaf_handheld_battery.p2_defer_backoff_ms = 1_500;
    prof_a.leaf_handheld_battery.direct_p2p_snr_margin_db = 3.5;
    prof_a.leaf_handheld_battery.cad_wake_window_ms = 100;
    prof_a.leaf_handheld_battery.cad_wake_cooldown_ms = 2_000;
    prof_a.leaf_handheld_battery.active_chat_hold_ms = 1_000;
    prof_a.leaf_handheld_battery.leaf_slot_rx_window_ms = 800;
    prof_a.leaf_handheld_battery.adaptive_phy_snr_margin_qdb = -4;
    prof_a.leaf_handheld_battery.alligator_cooldown_ms = 20_000;

    let mut prof_b = RoleTuningProfileSet::for_region(RegionConfig::Eu868);
    prof_b.anchor_always_on.beacon_interval_s = 100;
    prof_b.anchor_always_on.inter_anchor_sync_interval_s = 40;
    prof_b.anchor_always_on.bundle_max_items_per_frame = 20;
    prof_b.anchor_always_on.bundle_burst_cap = 72;
    prof_b.anchor_always_on.disc_dwell_ms = 1_600;
    prof_b.anchor_always_on.p2_suppress_util_pct = 55;
    prof_b.anchor_always_on.neg_mode1_split_k = 8;
    prof_b.anchor_always_on.immediate_flush_delay_ms = 600;
    prof_b.micro_anchor_proxy.upstream_sync_interval_s = 24;
    prof_b.micro_anchor_proxy.max_bundle_burst = 40;
    prof_b.micro_anchor_proxy.micro_anchor_coalesce_delay_ms = 550;
    prof_b.micro_anchor_proxy.micro_pull_min_interval_ms = 90_000;
    prof_b.micro_anchor_proxy.ma_reply_cooldown_ms = 12_000;
    prof_b.micro_anchor_proxy.ma_suppress_when_hilltop_heard = true;
    prof_b.micro_anchor_proxy.ferry_sync_interval_ms = 32_000;
    prof_b.leaf_handheld_battery.cursor_backoff_base_ms = 240;
    prof_b.leaf_handheld_battery.cursor_backoff_snr_scale_ms = 45;
    prof_b.leaf_handheld_battery.anchor_hyst_db = 7.0;
    prof_b.leaf_handheld_battery.uplink_retry_limit = 3;
    prof_b.leaf_handheld_battery.p2_defer_backoff_ms = 3_500;
    prof_b.leaf_handheld_battery.direct_p2p_snr_margin_db = 7.5;
    prof_b.leaf_handheld_battery.cad_wake_window_ms = 260;
    prof_b.leaf_handheld_battery.cad_wake_cooldown_ms = 5_000;
    prof_b.leaf_handheld_battery.active_chat_hold_ms = 5_000;
    prof_b.leaf_handheld_battery.leaf_slot_rx_window_ms = 1_900;
    prof_b.leaf_handheld_battery.adaptive_phy_snr_margin_qdb = 20;
    prof_b.leaf_handheld_battery.alligator_cooldown_ms = 45_000;

    let batch_a = serde_json::from_value::<BatchCandidateSpec>(serde_json::json!({
        "id": 100,
        "enable_scoped_sync": false,
        "reconcile_mode": "negentropy",
        "chunk_parity_mode": "xor_fec",
        "channel_plan": "eu868_h17_ma_split125k",
        "enable_sack_rlnc": false,
        "coalesce_mode": "immediate",
        "enable_ma_coalesce": false,
        "enable_cell_tdma": false,
        "tdma_overlap_beacons": 1,
        "enable_uplink_ack": false,
        "enable_adaptive_phy": false,
        "enable_fsk_local": false,
        "enable_cad_wake": false,
        "enable_eu_sf7_upshift": false,
        "enable_lbt_cad": false,
        "lbt_max_retries": 2,
        "lbt_backoff_max_ms": 200,
        "enable_graph_color_beacons": false,
        "profiles": prof_a,
    }))
    .unwrap()
    .into_sim_config(RegionConfig::Eu868, PhyPreset::EuDefFast)
    .unwrap();

    let batch_b = serde_json::from_value::<BatchCandidateSpec>(serde_json::json!({
        "id": 101,
        "enable_scoped_sync": true,
        "reconcile_mode": "rateless_iblt",
        "chunk_parity_mode": "rlnc_broadcast",
        "channel_plan": "eu868_h17_dual_cell125k",
        "enable_sack_rlnc": true,
        "coalesce_mode": "post-beacon",
        "enable_ma_coalesce": true,
        "enable_cell_tdma": true,
        "tdma_overlap_beacons": 3,
        "enable_uplink_ack": true,
        "enable_adaptive_phy": true,
        "enable_fsk_local": true,
        "enable_cad_wake": true,
        "enable_eu_sf7_upshift": true,
        "enable_lbt_cad": true,
        "lbt_max_retries": 7,
        "lbt_backoff_max_ms": 1500,
        "enable_graph_color_beacons": true,
        "profiles": prof_b,
    }))
    .unwrap()
    .into_sim_config(RegionConfig::Eu868, PhyPreset::EuDefFast)
    .unwrap();

    let cli_a = build_sim_config_from_cli(CliSimConfigInputs {
        region: RegionConfig::Eu868,
        phy: PhyPreset::EuDefFast,
        no_scoped_sync: true,
        reconcile_mode: Some(SimReconcileMode::Negentropy),
        chunk_parity_mode: Some(SimChunkParityMode::XorFec),
        channel_plan: Some(SimChannelPlan::Eu868H17MaSplit125k),
        no_sack_rlnc: true,
        coalesce_mode: SimCoalesceSchedule::Immediate,
        no_cell_tdma: true,
        tdma_overlap: 1,
        no_uplink_ack: true,
        no_adaptive_phy: true,
        no_fsk_local: true,
        lbt_max_retries: 2,
        lbt_backoff_max_ms: 200,
        profiles: prof_a.clone(),
        ..default_cli_inputs(RegionConfig::Eu868, PhyPreset::EuDefFast)
    })
    .unwrap();

    let cli_b = build_sim_config_from_cli(CliSimConfigInputs {
        region: RegionConfig::Eu868,
        phy: PhyPreset::EuDefFast,
        scoped_sync: true,
        reconcile_mode: Some(SimReconcileMode::RatelessIblt),
        chunk_parity_mode: Some(SimChunkParityMode::RlncBroadcast),
        channel_plan: Some(SimChannelPlan::Eu868H17DualCell125k),
        coalesce_mode: SimCoalesceSchedule::PostBeacon,
        ma_coalesce: true,
        cell_tdma: true,
        tdma_overlap: 3,
        uplink_ack: true,
        adaptive_phy: true,
        fsk_local: true,
        cad_wake: true,
        eu_sf7_upshift: true,
        lbt_cad: true,
        lbt_max_retries: 7,
        lbt_backoff_max_ms: 1500,
        graph_color_beacons: true,
        profiles: prof_b.clone(),
        ..default_cli_inputs(RegionConfig::Eu868, PhyPreset::EuDefFast)
    })
    .unwrap();

    // Verify CLI and Batch produce identical effective AnchorAgentConfig values for both A and B
    for (cfg_a, cfg_b) in [(&batch_a, &batch_b), (&cli_a, &cli_b)] {
        let a = AnchorBeaconedSimAgent::for_node(nd, &scenario, cfg_a, Some((0, 2)));
        let b = AnchorBeaconedSimAgent::for_node(nd, &scenario, cfg_b, Some((0, 2)));
        let ca = a.inner().config();
        let cb = b.inner().config();

        assert_eq!(ca.reconcile_mode, InterAnchorReconcileMode::Negentropy);
        assert_eq!(cb.reconcile_mode, InterAnchorReconcileMode::RatelessIblt);
        assert_eq!(ca.chunk_parity_mode, ChunkParityMode::XorFec);
        assert_eq!(cb.chunk_parity_mode, ChunkParityMode::RlncBroadcast);
        assert_eq!(ca.channel_plan, RegionalChannelPlan::Eu868H17MaSplit125k);
        assert_eq!(cb.channel_plan, RegionalChannelPlan::Eu868H17DualCell125k);
        assert!(!ca.enable_scoped_sync && cb.enable_scoped_sync);
        assert!(!ca.enable_sack_rlnc && cb.enable_sack_rlnc);
        assert_eq!(ca.coalesce_schedule, CoalesceSchedule::Immediate);
        assert_eq!(cb.coalesce_schedule, CoalesceSchedule::PostBeaconSlot);
        assert!(!ca.enable_ma_coalesce && cb.enable_ma_coalesce);
        assert!(!ca.enable_cell_tdma && cb.enable_cell_tdma);
        assert_eq!(ca.tdma_overlap_beacons, 1);
        assert_eq!(cb.tdma_overlap_beacons, 3);
        assert!(!ca.enable_uplink_ack && cb.enable_uplink_ack);
        assert!(!ca.enable_adaptive_phy && cb.enable_adaptive_phy);
        assert!(!ca.enable_fsk_local && cb.enable_fsk_local);
        assert!(!ca.enable_cad_wake && cb.enable_cad_wake);
        assert!(!ca.enable_eu_sf7_upshift && cb.enable_eu_sf7_upshift);
        assert!(!cfg_a.enable_lbt_cad && cfg_b.enable_lbt_cad);
        assert_eq!(cfg_a.lbt_max_retries, 2);
        assert_eq!(cfg_b.lbt_max_retries, 7);
        assert_eq!(cfg_a.lbt_backoff_max_ms, 200);
        assert_eq!(cfg_b.lbt_backoff_max_ms, 1500);
        assert!(!cfg_a.enable_graph_color_beacons && cfg_b.enable_graph_color_beacons);

        // Numeric profile knobs
        assert_ne!(
            ca.inter_anchor_sync_interval_s,
            cb.inter_anchor_sync_interval_s
        );
        assert_ne!(ca.bundle_max_items_per_frame, cb.bundle_max_items_per_frame);
        assert_ne!(ca.bundle_burst_cap, cb.bundle_burst_cap);
        assert_ne!(ca.disc_dwell_ms, cb.disc_dwell_ms);
        assert_ne!(ca.p2_suppress_util_pct, cb.p2_suppress_util_pct);
        assert_ne!(ca.neg_mode1_split_k, cb.neg_mode1_split_k);
        assert_ne!(ca.immediate_flush_delay_ms, cb.immediate_flush_delay_ms);
        assert_ne!(ca.upstream_sync_interval_s, cb.upstream_sync_interval_s);
        assert_ne!(ca.ma_bundle_burst_cap, cb.ma_bundle_burst_cap);
        assert_ne!(
            ca.micro_anchor_coalesce_delay_ms,
            cb.micro_anchor_coalesce_delay_ms
        );
        assert_ne!(ca.micro_pull_min_interval_ms, cb.micro_pull_min_interval_ms);
        assert_ne!(ca.ma_reply_cooldown_ms, cb.ma_reply_cooldown_ms);
        assert_ne!(
            ca.ma_suppress_when_hilltop_heard,
            cb.ma_suppress_when_hilltop_heard
        );
        assert_eq!(ca.ferry_sync_interval_ms, 14_000);
        assert_eq!(cb.ferry_sync_interval_ms, 32_000);
        assert_ne!(ca.cursor_backoff_base_ms, cb.cursor_backoff_base_ms);
        assert_ne!(
            ca.cursor_backoff_snr_scale_ms,
            cb.cursor_backoff_snr_scale_ms
        );
        assert_ne!(ca.anchor_hyst_db_x4, cb.anchor_hyst_db_x4);
        assert_ne!(ca.uplink_retry_limit, cb.uplink_retry_limit);
        assert_ne!(ca.p2_defer_backoff_ms, cb.p2_defer_backoff_ms);
        assert_ne!(
            ca.direct_p2p_snr_margin_db_x4,
            cb.direct_p2p_snr_margin_db_x4
        );
        assert_ne!(ca.cad_wake_window_ms, cb.cad_wake_window_ms);
        assert_ne!(ca.cad_wake_cooldown_ms, cb.cad_wake_cooldown_ms);
        assert_ne!(ca.active_chat_hold_ms, cb.active_chat_hold_ms);
        assert_ne!(ca.leaf_slot_rx_window_ms, cb.leaf_slot_rx_window_ms);
        assert_ne!(
            ca.adaptive_phy_snr_margin_qdb,
            cb.adaptive_phy_snr_margin_qdb
        );
        assert_eq!(ca.alligator_cooldown_ms, 20_000);
        assert_eq!(cb.alligator_cooldown_ms, 45_000);
        assert_eq!(ca.sim.sim_duration_ms, 120_000);
        assert!(ca.sim.skip_join_pow);
    }
}
