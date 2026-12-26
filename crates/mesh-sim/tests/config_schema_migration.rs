//! Slice 2 schema, SSOT, legacy-JSON migration, conflict-rejection, knob inventory,
//! and two-value CLI + batch consumer propagation tests.

use mesh_sim::agents::AnchorBeaconedSimAgent;
use mesh_sim::protocols::{
    build_sim_config_from_cli, AnchorAlwaysOnProfile, BatchCandidateSpec, CliSimConfigInputs,
    LeafHandheldBatteryProfile, MicroAnchorProxyProfile, RoleTuningProfileSet, SimChannelPlan,
    SimChunkParityMode, SimCoalesceSchedule, SimConfig, SimReconcileMode,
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
use std::collections::BTreeSet;
use std::process::Command;

#[derive(Deserialize)]
struct BestProfilesFile {
    us915: RoleTuningProfileSet,
    eu868: RoleTuningProfileSet,
}

#[derive(Deserialize)]
struct KnobInventoryFile {
    schema_version: u32,
    phy_catalog: Vec<PhyCatalogEntry>,
    exempt_fields: Vec<ExemptFieldEntry>,
    knobs: Vec<KnobInventoryEntry>,
}

#[derive(Deserialize)]
struct PhyCatalogEntry {
    cli_name: String,
    bw_khz: u16,
}

#[derive(Deserialize)]
struct ExemptFieldEntry {
    field: String,
    reason: String,
}

#[derive(Deserialize)]
struct KnobInventoryEntry {
    name: String,
    json_path: String,
    units: String,
    activating_mode: String,
    rust_consumer: String,
    sim_field: String,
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
        no_sack_rlnc: false,
        coalesce_mode: SimCoalesceSchedule::Immediate,
        ma_coalesce: false,
        eu_sf7_upshift: false,
        lbt_cad: false,
        lbt_max_retries: 4,
        lbt_backoff_max_ms: 400,
        scoped_sync: false,
        no_scoped_sync: false,
        graph_color_beacons: false,
        tpc: false,
        no_tpc: false,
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

    // Canonical batch candidate JSON using promoted US915 T52 fixture
    let canonical_us = serde_json::json!({
        "id": 52,
        "enable_scoped_sync": true,
        "reconcile_mode": "rateless_iblt",
        "chunk_parity_mode": "none",
        "channel_plan": "us915_fhss",
        "enable_sack_rlnc": true,
        "coalesce_mode": "post-beacon",
        "enable_ma_coalesce": true,
        "profiles": best.us915,
    });
    let spec_us: BatchCandidateSpec = serde_json::from_value(canonical_us).unwrap();
    let cfg_us = spec_us
        .into_sim_config(RegionConfig::Us915, PhyPreset::ShortFast)
        .expect("US915 T52 canonical candidate must validate");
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

    // 2. Batch: deleted legacy boolean keys MUST be rejected by #[serde(deny_unknown_fields)]
    for legacy_key in [
        "enable_rateless_iblt",
        "enable_iblt_sync",
        "enable_rlnc_broadcast",
        "enable_eu_ma_split_ch",
        "enable_eu_h17_dual_cell",
    ] {
        let mut obj = serde_json::json!({
            "id": 11,
            "profiles": us_prof,
        });
        obj[legacy_key] = serde_json::json!(true);
        assert!(
            serde_json::from_value::<BatchCandidateSpec>(obj).is_err(),
            "legacy field {legacy_key} must be rejected by deny_unknown_fields"
        );
    }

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

    // 6. Conflicting top-level chunk_parity_mode=none vs profile chunk_parity_mode=xor_fec MUST fail
    let mut xor_prof = us_prof;
    xor_prof.anchor_always_on.chunk_parity_mode = Some(SimChunkParityMode::XorFec);
    let override_cand = serde_json::json!({
        "id": 13,
        "chunk_parity_mode": "none",
        "reconcile_mode": "negentropy",
        "enable_scoped_sync": false,
        "profiles": xor_prof,
    });
    let err_conflict = serde_json::from_value::<BatchCandidateSpec>(override_cand)
        .unwrap()
        .into_sim_config(RegionConfig::Us915, PhyPreset::ShortFast)
        .unwrap_err();
    assert!(
        err_conflict.contains("conflicting fields"),
        "expected conflict error, got: {err_conflict}"
    );
}

#[test]
fn rejects_conflicting_old_new_fields_and_illegal_phy_channel_combos() {
    let us_prof = RoleTuningProfileSet::for_region(RegionConfig::Us915);
    let eu_prof = RoleTuningProfileSet::for_region(RegionConfig::Eu868);

    // 1. Deleted legacy profile keys MUST be rejected by #[serde(deny_unknown_fields)]
    let bad_anchor_prof = serde_json::json!({ "enable_xor_fec": true });
    assert!(serde_json::from_value::<AnchorAlwaysOnProfile>(bad_anchor_prof).is_err());
    let bad_ma_prof = serde_json::json!({ "pull_backoff_ms": 500 });
    assert!(serde_json::from_value::<MicroAnchorProxyProfile>(bad_ma_prof).is_err());
    let bad_leaf_prof = serde_json::json!({ "slotted_rx_stride": 2 });
    assert!(serde_json::from_value::<LeafHandheldBatteryProfile>(bad_leaf_prof).is_err());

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
    // 1. Verify machine-readable knob inventory is bidirectionally complete against
    //    exhaustive Rust struct destructuring, PhyPreset::ALL_CLI, and tune_scoped_cohorts.py.
    let inv_raw = std::fs::read_to_string("../../tools/optuna/knob_inventory.json")
        .expect("tools/optuna/knob_inventory.json must exist");
    let inv: KnobInventoryFile =
        serde_json::from_str(&inv_raw).expect("knob_inventory.json must parse");
    assert_eq!(inv.schema_version, 2);

    // 1a. PHY catalog matches PhyPreset::ALL_CLI 1-to-1 (name + bw_khz)
    assert_eq!(inv.phy_catalog.len(), PhyPreset::ALL_CLI.len());
    for phy in PhyPreset::ALL_CLI {
        let entry = inv
            .phy_catalog
            .iter()
            .find(|e| e.cli_name == phy.cli_name())
            .unwrap_or_else(|| panic!("PhyPreset {:?} missing from phy_catalog", phy));
        assert_eq!(
            entry.bw_khz,
            phy.to_modulation().bw_khz(),
            "bw_khz mismatch for PHY {}",
            phy.cli_name()
        );
        assert_eq!(PhyPreset::parse_cli_name(&entry.cli_name), Some(phy));
    }

    // 1b. Exhaustive compile-time destructuring (ZERO `..` wildcards!) of every config struct:
    //     adding any new field anywhere in these 5 structs is a compile error until registered
    //     in `knob_inventory.json` (either `knobs` or `exempt_fields` with a reason).
    let mut rust_fields: BTreeSet<String> = BTreeSet::new();
    {
        let AnchorAgentConfig {
            node_uid: _,
            node_idx: _,
            role: _,
            board: _,
            idle_sleep_policy: _,
            power_source: _,
            join_time_ms: _,
            region: _,
            base_phy: _,
            working_freq_hz: _,
            discovery_freq_hz: _,
            tx_power_cb: _,
            antenna_gain_cb: _,
            xtal_ppm: _,
            beacon_interval_s: _,
            beacon_slot_offset_ms: _,
            inter_anchor_sync_interval_s: _,
            upstream_sync_interval_s: _,
            ferry_sync_interval_ms: _,
            bundle_max_items_per_frame: _,
            bundle_burst_cap: _,
            ma_bundle_burst_cap: _,
            disc_dwell_ms: _,
            p2_suppress_util_pct: _,
            neg_mode1_split_k: _,
            tdma_overlap_beacons: _,
            enable_cell_tdma: _,
            enable_uplink_ack: _,
            enable_adaptive_phy: _,
            enable_fsk_local: _,
            enable_cad_wake: _,
            enable_tpc: _,
            tpc_target_snr_margin_qdb: _,
            tpc_min_power_dbm: _,
            tpc_step_db: _,
            tpc_hysteresis_frames: _,
            tpc_fail_restore_misses: _,
            cad_wake_window_ms: _,
            cad_wake_cooldown_ms: _,
            cursor_backoff_base_ms: _,
            cursor_backoff_snr_scale_ms: _,
            anchor_hyst_db_x4: _,
            uplink_retry_limit: _,
            p2_defer_backoff_ms: _,
            direct_p2p_snr_margin_db_x4: _,
            alligator_cooldown_ms: _,
            active_chat_hold_ms: _,
            clock_source: _,
            enable_inter_anchor_state_sync: _,
            state_sync_max_items: _,
            enable_fast_backbone: _,
            backbone_phy_mode: _,
            backbone_period_ms: _,
            backbone_window_ms: _,
            enable_sync_circuit: _,
            circuit_p2_suppress_util_pct: _,
            enable_compact_bundle: _,
            chunk_parity_mode: _,
            reconcile_mode: _,
            enable_sack_rlnc: _,
            coalesce_schedule: _,
            enable_ma_coalesce: _,
            enable_eu_sf7_upshift: _,
            channel_plan: _,
            immediate_flush_delay_ms: _,
            micro_anchor_coalesce_delay_ms: _,
            micro_pull_min_interval_ms: _,
            leaf_slot_rx_window_ms: _,
            adaptive_phy_snr_margin_qdb: _,
            ma_reply_cooldown_ms: _,
            ma_suppress_when_hilltop_heard: _,
            enable_scoped_sync: _,
            local_scope_mask: _,
            is_concentrator: _,
            sim: _,
        } = AnchorAgentConfig::default_us915(0, 0, NodeRoleKind::HilltopAnchor);
        for f in [
            "node_uid",
            "node_idx",
            "role",
            "board",
            "idle_sleep_policy",
            "power_source",
            "join_time_ms",
            "region",
            "base_phy",
            "working_freq_hz",
            "discovery_freq_hz",
            "tx_power_cb",
            "antenna_gain_cb",
            "xtal_ppm",
            "beacon_interval_s",
            "beacon_slot_offset_ms",
            "inter_anchor_sync_interval_s",
            "upstream_sync_interval_s",
            "ferry_sync_interval_ms",
            "bundle_max_items_per_frame",
            "bundle_burst_cap",
            "ma_bundle_burst_cap",
            "disc_dwell_ms",
            "p2_suppress_util_pct",
            "neg_mode1_split_k",
            "tdma_overlap_beacons",
            "enable_cell_tdma",
            "enable_uplink_ack",
            "enable_adaptive_phy",
            "enable_fsk_local",
            "enable_cad_wake",
            "enable_tpc",
            "tpc_target_snr_margin_qdb",
            "tpc_min_power_dbm",
            "tpc_step_db",
            "tpc_hysteresis_frames",
            "tpc_fail_restore_misses",
            "cad_wake_window_ms",
            "cad_wake_cooldown_ms",
            "cursor_backoff_base_ms",
            "cursor_backoff_snr_scale_ms",
            "anchor_hyst_db_x4",
            "uplink_retry_limit",
            "p2_defer_backoff_ms",
            "direct_p2p_snr_margin_db_x4",
            "alligator_cooldown_ms",
            "active_chat_hold_ms",
            "clock_source",
            "enable_inter_anchor_state_sync",
            "state_sync_max_items",
            "enable_fast_backbone",
            "backbone_phy_mode",
            "backbone_period_ms",
            "backbone_window_ms",
            "enable_sync_circuit",
            "circuit_p2_suppress_util_pct",
            "enable_compact_bundle",
            "chunk_parity_mode",
            "reconcile_mode",
            "enable_sack_rlnc",
            "coalesce_schedule",
            "enable_ma_coalesce",
            "enable_eu_sf7_upshift",
            "channel_plan",
            "immediate_flush_delay_ms",
            "micro_anchor_coalesce_delay_ms",
            "micro_pull_min_interval_ms",
            "leaf_slot_rx_window_ms",
            "adaptive_phy_snr_margin_qdb",
            "ma_reply_cooldown_ms",
            "ma_suppress_when_hilltop_heard",
            "enable_scoped_sync",
            "local_scope_mask",
            "is_concentrator",
            "sim",
        ] {
            rust_fields.insert(format!("AnchorAgentConfig::{f}"));
        }

        let SimConfig {
            region: _,
            phy: _,
            enable_fsk_local: _,
            enable_cad_wake: _,
            enable_adaptive_phy: _,
            enable_uplink_ack: _,
            enable_cell_tdma: _,
            tdma_overlap_beacons: _,
            enable_concentrator_anchors: _,
            concentrator_anchor_pct: _,
            reconcile_mode: _,
            chunk_parity_mode: _,
            enable_sack_rlnc: _,
            coalesce_schedule: _,
            enable_ma_coalesce: _,
            enable_eu_sf7_upshift: _,
            channel_plan: _,
            enable_lbt_cad: _,
            lbt_max_retries: _,
            lbt_backoff_max_ms: _,
            enable_scoped_sync: _,
            enable_graph_color_beacons: _,
            enable_tpc: _,
            beacon_interval_s: _,
            profiles,
        } = SimConfig::default();
        for f in [
            "region",
            "phy",
            "enable_fsk_local",
            "enable_cad_wake",
            "enable_adaptive_phy",
            "enable_uplink_ack",
            "enable_cell_tdma",
            "tdma_overlap_beacons",
            "enable_concentrator_anchors",
            "concentrator_anchor_pct",
            "reconcile_mode",
            "chunk_parity_mode",
            "enable_sack_rlnc",
            "coalesce_schedule",
            "enable_ma_coalesce",
            "enable_eu_sf7_upshift",
            "channel_plan",
            "enable_lbt_cad",
            "lbt_max_retries",
            "lbt_backoff_max_ms",
            "enable_scoped_sync",
            "enable_graph_color_beacons",
            "enable_tpc",
            "beacon_interval_s",
            "profiles",
        ] {
            rust_fields.insert(format!("SimConfig::{f}"));
        }

        let RoleTuningProfileSet {
            anchor_always_on,
            micro_anchor_proxy,
            leaf_handheld_battery,
        } = profiles;
        let AnchorAlwaysOnProfile {
            beacon_interval_s: _,
            inter_anchor_sync_interval_s: _,
            bundle_max_items_per_frame: _,
            bundle_burst_cap: _,
            disc_dwell_ms: _,
            p2_suppress_util_pct: _,
            neg_mode1_split_k: _,
            enable_inter_anchor_state_sync: _,
            state_sync_max_items: _,
            enable_fast_backbone: _,
            backbone_phy_mode: _,
            backbone_period_ms: _,
            backbone_window_ms: _,
            enable_sync_circuit: _,
            circuit_p2_suppress_util_pct: _,
            enable_compact_bundle: _,
            chunk_parity_mode: _,
            reconcile_mode: _,
            immediate_flush_delay_ms: _,
        } = anchor_always_on;
        for f in [
            "beacon_interval_s",
            "inter_anchor_sync_interval_s",
            "bundle_max_items_per_frame",
            "bundle_burst_cap",
            "disc_dwell_ms",
            "p2_suppress_util_pct",
            "neg_mode1_split_k",
            "enable_inter_anchor_state_sync",
            "state_sync_max_items",
            "enable_fast_backbone",
            "backbone_phy_mode",
            "backbone_period_ms",
            "backbone_window_ms",
            "enable_sync_circuit",
            "circuit_p2_suppress_util_pct",
            "enable_compact_bundle",
            "chunk_parity_mode",
            "reconcile_mode",
            "immediate_flush_delay_ms",
        ] {
            rust_fields.insert(format!("AnchorAlwaysOnProfile::{f}"));
        }

        let MicroAnchorProxyProfile {
            upstream_sync_interval_s: _,
            max_bundle_burst: _,
            micro_anchor_coalesce_delay_ms: _,
            micro_pull_min_interval_ms: _,
            ma_reply_cooldown_ms: _,
            ma_suppress_when_hilltop_heard: _,
            ferry_sync_interval_ms: _,
        } = micro_anchor_proxy;
        for f in [
            "upstream_sync_interval_s",
            "max_bundle_burst",
            "micro_anchor_coalesce_delay_ms",
            "micro_pull_min_interval_ms",
            "ma_reply_cooldown_ms",
            "ma_suppress_when_hilltop_heard",
            "ferry_sync_interval_ms",
        ] {
            rust_fields.insert(format!("MicroAnchorProxyProfile::{f}"));
        }

        let LeafHandheldBatteryProfile {
            wor_cad_interval_ms: _,
            cursor_backoff_base_ms: _,
            cursor_backoff_snr_scale_ms: _,
            anchor_hyst_db: _,
            uplink_retry_limit: _,
            p2_defer_backoff_ms: _,
            direct_p2p_snr_margin_db: _,
            cad_wake_window_ms: _,
            cad_wake_cooldown_ms: _,
            active_chat_hold_ms: _,
            leaf_slot_rx_window_ms: _,
            adaptive_phy_snr_margin_qdb: _,
            alligator_cooldown_ms: _,
            enable_tpc: _,
            tpc_target_snr_margin_qdb: _,
            tpc_min_power_dbm: _,
            tpc_step_db: _,
            tpc_hysteresis_frames: _,
            tpc_fail_restore_misses: _,
        } = leaf_handheld_battery;
        for f in [
            "wor_cad_interval_ms",
            "cursor_backoff_base_ms",
            "cursor_backoff_snr_scale_ms",
            "anchor_hyst_db",
            "uplink_retry_limit",
            "p2_defer_backoff_ms",
            "direct_p2p_snr_margin_db",
            "cad_wake_window_ms",
            "cad_wake_cooldown_ms",
            "active_chat_hold_ms",
            "leaf_slot_rx_window_ms",
            "adaptive_phy_snr_margin_qdb",
            "alligator_cooldown_ms",
            "enable_tpc",
            "tpc_target_snr_margin_qdb",
            "tpc_min_power_dbm",
            "tpc_step_db",
            "tpc_hysteresis_frames",
            "tpc_fail_restore_misses",
        ] {
            rust_fields.insert(format!("LeafHandheldBatteryProfile::{f}"));
        }
    }

    // 1c. Bidirectional parity between Rust fields and knob_inventory.json
    let mut inv_fields: BTreeSet<String> = BTreeSet::new();
    for ex in &inv.exempt_fields {
        assert!(
            !ex.reason.is_empty(),
            "exempt field {} needs a reason",
            ex.field
        );
        assert!(
            inv_fields.insert(ex.field.clone()),
            "duplicate exempt field {}",
            ex.field
        );
    }
    let tuner_src = std::fs::read_to_string("../../tools/optuna/tune_scoped_cohorts.py")
        .expect("tune_scoped_cohorts.py must exist");
    for knob in &inv.knobs {
        assert!(!knob.name.is_empty() && !knob.json_path.is_empty());
        assert!(!knob.units.is_empty() && !knob.activating_mode.is_empty());
        assert!(!knob.rust_consumer.is_empty() && !knob.cli_flag.is_empty());
        assert!(!knob.sim_field.is_empty());
        inv_fields.insert(knob.sim_field.clone());
        if knob.rust_consumer.starts_with("AnchorAgentConfig::") {
            inv_fields.insert(knob.rust_consumer.clone());
        }
        for param in knob.optuna_param.split('/').map(str::trim) {
            assert!(
                tuner_src.contains(&format!("\"{param}\"")),
                "knob '{}' optuna_param '{}' missing from tools/optuna/tune_scoped_cohorts.py",
                knob.name,
                param
            );
        }
    }
    let missing_from_inventory: Vec<&String> = rust_fields.difference(&inv_fields).collect();
    let stale_in_inventory: Vec<&String> = inv_fields.difference(&rust_fields).collect();
    assert!(
        missing_from_inventory.is_empty(),
        "Rust config fields missing from knob_inventory.json: {missing_from_inventory:?}"
    );
    assert!(
        stale_in_inventory.is_empty(),
        "Stale fields in knob_inventory.json not in Rust structs: {stale_in_inventory:?}"
    );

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
    prof_a.leaf_handheld_battery.enable_tpc = false;
    prof_a.leaf_handheld_battery.tpc_target_snr_margin_qdb = 16;
    prof_a.leaf_handheld_battery.tpc_min_power_dbm = 4;
    prof_a.leaf_handheld_battery.tpc_step_db = 1;
    prof_a.leaf_handheld_battery.tpc_hysteresis_frames = 3;
    prof_a.leaf_handheld_battery.tpc_fail_restore_misses = 1;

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
    prof_b.leaf_handheld_battery.enable_tpc = true;
    prof_b.leaf_handheld_battery.tpc_target_snr_margin_qdb = 32;
    prof_b.leaf_handheld_battery.tpc_min_power_dbm = 8;
    prof_b.leaf_handheld_battery.tpc_step_db = 3;
    prof_b.leaf_handheld_battery.tpc_hysteresis_frames = 6;
    prof_b.leaf_handheld_battery.tpc_fail_restore_misses = 3;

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
        "enable_tpc": false,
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
        "enable_tpc": true,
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
        no_tpc: true,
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
        tpc: true,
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
        assert!(!cfg_a.enable_tpc && cfg_b.enable_tpc);
        assert!(!ca.enable_tpc && cb.enable_tpc);
        assert_eq!(ca.tpc_target_snr_margin_qdb, 16);
        assert_eq!(cb.tpc_target_snr_margin_qdb, 32);
        assert_eq!(ca.tpc_min_power_dbm, 4);
        assert_eq!(cb.tpc_min_power_dbm, 8);
        assert_eq!(ca.tpc_step_db, 1);
        assert_eq!(cb.tpc_step_db, 3);
        assert_eq!(ca.tpc_hysteresis_frames, 3);
        assert_eq!(cb.tpc_hysteresis_frames, 6);
        assert_eq!(ca.tpc_fail_restore_misses, 1);
        assert_eq!(cb.tpc_fail_restore_misses, 3);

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

#[test]
fn cli_and_batch_defaults_match_across_all_reconcile_modes_and_canonicalize_legacy_bools() {
    let us_prof = RoleTuningProfileSet::for_region(RegionConfig::Us915);

    // 1. Omitted enable_scoped_sync defaults to `true` in BOTH CLI and Batch for every reconcile mode
    for (mode_str, mode_enum) in [
        ("negentropy", SimReconcileMode::Negentropy),
        ("unfiltered_iblt20", SimReconcileMode::UnfilteredIblt20),
        ("scoped_iblt20", SimReconcileMode::ScopedIblt20),
        ("rateless_iblt", SimReconcileMode::RatelessIblt),
    ] {
        let batch_cfg = serde_json::from_value::<BatchCandidateSpec>(serde_json::json!({
            "id": 1,
            "reconcile_mode": mode_str,
            "chunk_parity_mode": "none",
            "profiles": us_prof,
        }))
        .unwrap()
        .into_sim_config(RegionConfig::Us915, PhyPreset::ShortFast)
        .unwrap();

        let mut cli = default_cli_inputs(RegionConfig::Us915, PhyPreset::ShortFast);
        cli.reconcile_mode = Some(mode_enum);
        cli.chunk_parity_mode = Some(SimChunkParityMode::None);
        let cli_cfg = build_sim_config_from_cli(cli).unwrap();

        assert!(batch_cfg.enable_scoped_sync);
        assert!(cli_cfg.enable_scoped_sync);
        assert_eq!(batch_cfg.reconcile_mode, mode_enum);
        assert_eq!(cli_cfg.reconcile_mode, mode_enum);
        assert_eq!(batch_cfg.chunk_parity_mode, SimChunkParityMode::None);
        assert_eq!(cli_cfg.chunk_parity_mode, SimChunkParityMode::None);
    }
}

#[test]
fn adversarial_optuna_sampling_validates_across_every_region_and_phy() {
    let script = r#"
import json, sys, optuna
sys.path.insert(0, "../../tools/optuna")
import tune_scoped_cohorts as tsc
optuna.logging.set_verbosity(optuna.logging.WARNING)
out = []
for region in ("us915", "eu868"):
    for entry in json.load(open("../../tools/optuna/knob_inventory.json"))["phy_catalog"]:
        phy = entry["cli_name"]
        study = optuna.create_study(sampler=optuna.samplers.RandomSampler(seed=42))
        cands = []
        for _ in range(25):
            tr = study.ask()
            cands.append(tsc.sample_candidate(tr, region, phy))
        out.append({"region": region, "phy": phy, "candidates": cands})
print(json.dumps(out))
"#;
    let output = if std::path::Path::new("../../tools/optuna/.venv/bin/python").exists() {
        Command::new("../../tools/optuna/.venv/bin/python")
            .arg("-c")
            .arg(script)
            .output()
    } else if Command::new("uv")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        Command::new("uv")
            .args([
                "run",
                "--locked",
                "--project",
                "../../tools/optuna",
                "python",
                "-c",
                script,
            ])
            .output()
    } else {
        Command::new("python3").arg("-c").arg(script).output()
    }
    .expect("failed to invoke Python Optuna sampler");
    assert!(
        output.status.success(),
        "Optuna sampler script failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let groups: Vec<serde_json::Value> =
        serde_json::from_slice(&output.stdout).expect("sampler output must be valid JSON");
    assert_eq!(groups.len(), 2 * PhyPreset::ALL_CLI.len());

    let mut total_validated = 0usize;
    let mut saw_scoped_negentropy = false;
    let mut saw_scoped_unfiltered = false;
    let mut saw_ma_coalesce_checked = 0usize;

    for group in groups {
        let region_str = group["region"].as_str().unwrap();
        let phy_str = group["phy"].as_str().unwrap();
        let region = if region_str == "eu868" {
            RegionConfig::Eu868
        } else {
            RegionConfig::Us915
        };
        let phy = PhyPreset::parse_cli_name(phy_str).expect("phy must parse");
        for cand_val in group["candidates"].as_array().unwrap() {
            let spec: BatchCandidateSpec =
                serde_json::from_value(cand_val.clone()).expect("candidate must deserialize");
            let cfg = spec.into_sim_config(region, phy).unwrap_or_else(|err| {
                panic!("invalid Optuna candidate for ({region_str}, {phy_str}): {err}\n{cand_val}")
            });
            if cfg.enable_scoped_sync && cfg.reconcile_mode == SimReconcileMode::Negentropy {
                saw_scoped_negentropy = true;
            }
            if cfg.enable_scoped_sync && cfg.reconcile_mode == SimReconcileMode::UnfilteredIblt20 {
                saw_scoped_unfiltered = true;
            }
            if cfg.enable_ma_coalesce {
                saw_ma_coalesce_checked += 1;
                assert!(
                    cfg.profiles.micro_anchor_proxy.ma_reply_cooldown_ms
                        <= cfg.profiles.leaf_handheld_battery.leaf_slot_rx_window_ms,
                    "enable_ma_coalesce=true violated cooldown <= leaf_slot_rx_window_ms: {} > {}",
                    cfg.profiles.micro_anchor_proxy.ma_reply_cooldown_ms,
                    cfg.profiles.leaf_handheld_battery.leaf_slot_rx_window_ms
                );
            }
            total_validated += 1;
        }
    }
    assert_eq!(total_validated, 2 * PhyPreset::ALL_CLI.len() * 25);
    assert!(
        saw_scoped_negentropy && saw_scoped_unfiltered,
        "enable_scoped_sync=true must independently sample negentropy and unfiltered_iblt20"
    );
    assert!(
        saw_ma_coalesce_checked > 0,
        "must have exercised enable_ma_coalesce=true cooldown constraint"
    );
}
