//! Acceptance tests for paired burst threads, terrain exposure presets, and passive
//! awake-pair loss diagnostics (`MA-44`).

use std::collections::HashMap;
use std::process::Command;

use mesh_sim::cohorts::{
    build_cohort_scenario, build_paired_uniform_and_burst, CohortScenarioOptions, MobilityProfile,
    SpatialPreset, KIND_MAP_SLICE_SYNTH, MAP_SLICE_MAX_WIRE_LEN, MAP_SLICE_MIN_WIRE_LEN,
};
use mesh_sim::loss_diagnostics::{
    compute_pair_loss_report, rx_outcome_awake_status, PairedControlsReport,
};
use mesh_sim::parquet_report::{RxOutcomeRow, SimTraceCollector, TxFrameRow};
use mesh_sim::protocols::ProtocolKind;
use mesh_sim::scoped_scoring::{AudienceMetadata, UserCohort};
use mesh_sim::terrain::TerrainGrid;
use mesh_sim::workload::{AppEvent, NodeRole, Scenario, SimBoardTarget, SimNode};
use mesh_sim_scoring::{
    check_burst_quiet_gap_ms, check_burst_turn_gap_ms, classify_pair_loss, PairLossCounts,
    BURST_PARTICIPANTS_MAX, BURST_PARTICIPANTS_MIN, BURST_TURNS_MAX, BURST_TURNS_MIN,
};
use meshanthrope_apps::KIND_POSITION;

fn hill_terrain() -> TerrainGrid {
    TerrainGrid::procedural_hill_country(8_000.0, 8_000.0, 48, 48)
}

#[allow(clippy::type_complexity)]
fn event_inventory_key(
    ev: &AppEvent,
    scope: Option<u32>,
) -> (
    u32,
    usize,
    Option<usize>,
    Option<u32>,
    u8,
    String,
    usize,
    bool,
    Option<[u8; 16]>,
    Vec<u8>,
) {
    (
        ev.event_id,
        ev.origin_idx,
        ev.dest_idx,
        scope,
        ev.priority as u8,
        ev.portnum.clone(),
        ev.payload_bytes,
        ev.is_pli,
        Some(ev.record_index.record_id),
        ev.payload.clone(),
    )
}

#[test]
fn spatial_presets_geometry_and_exposure_separation() {
    let terrain = hill_terrain();
    let presets = [
        SpatialPreset::Default,
        SpatialPreset::Clustered,
        SpatialPreset::CommonObstruction,
        SpatialPreset::DifferingExposure,
    ];

    assert_eq!(SpatialPreset::parse("default"), Ok(SpatialPreset::Default));
    assert_eq!(
        SpatialPreset::parse("clustered"),
        Ok(SpatialPreset::Clustered)
    );
    assert_eq!(
        SpatialPreset::parse("common-obstruction"),
        Ok(SpatialPreset::CommonObstruction)
    );
    assert_eq!(
        SpatialPreset::parse("differing-exposure"),
        Ok(SpatialPreset::DifferingExposure)
    );
    assert!(SpatialPreset::parse("bogus").is_err());

    let mut bundles = Vec::new();
    let mut exo_digests = Vec::new();
    for preset in presets {
        let bundle = build_cohort_scenario(
            &terrain,
            &CohortScenarioOptions {
                seed: 42,
                duration_s: 300,
                spatial_preset: preset,
                ..CohortScenarioOptions::default()
            },
        )
        .expect("build spatial preset");

        assert_eq!(bundle.meta.spatial_preset, preset);
        assert_eq!(bundle.meta.spatial_centers.len(), 4);
        exo_digests.push(bundle.meta.exogenous_digest.clone());

        for center in &bundle.meta.spatial_centers {
            assert!(
                (1_000..=3_000).contains(&center.radius_m),
                "preset {preset:?} squad {} radius {} out of 1-3 km",
                center.squad_id,
                center.radius_m
            );
            assert!(center.x_m as f64 >= 0.0 && center.x_m as f64 <= terrain.width_m);
            assert!(center.y_m as f64 >= 0.0 && center.y_m as f64 <= terrain.height_m);
            if preset == SpatialPreset::Clustered {
                assert!(center.radius_m <= 2_000);
            }
            if preset == SpatialPreset::CommonObstruction {
                assert!(center.radius_m <= 1_500);
            }
            if preset == SpatialPreset::DifferingExposure {
                assert!((1_200..=2_800).contains(&center.radius_m));
            }
        }

        // Non-default pedestrian tactical nodes and every waypoint stay strictly inside radius_m.
        if preset != SpatialPreset::Default {
            for p in &bundle.meta.personas {
                if let MobilityProfile::PedestrianCluster {
                    cluster_idx,
                    radius_m,
                } = p.mobility
                {
                    let center = &bundle.meta.spatial_centers[cluster_idx as usize];
                    assert_eq!(center.radius_m, radius_m);
                    let nd = &bundle.scenario.nodes[p.node_idx];
                    let dist0 = ((nd.x_m - center.x_m as f64).powi(2)
                        + (nd.y_m - center.y_m as f64).powi(2))
                    .sqrt();
                    assert!(
                        dist0 <= radius_m as f64 + 1.5,
                        "preset {preset:?} node {} initial dist {dist0:.1} > {radius_m}",
                        nd.id
                    );
                    for wp in &nd.waypoints {
                        let d_wp = ((wp.x_m - center.x_m as f64).powi(2)
                            + (wp.y_m - center.y_m as f64).powi(2))
                        .sqrt();
                        assert!(
                            d_wp <= radius_m as f64 + 1.5,
                            "preset {preset:?} node {} waypoint dist {d_wp:.1} > {radius_m}",
                            nd.id
                        );
                    }
                }
            }
        }

        bundles.push(bundle);
    }

    // All 4 presets produce distinct exogenous digests while keeping event demand fixed.
    let mut uniq_exo = exo_digests.clone();
    uniq_exo.sort();
    uniq_exo.dedup();
    assert_eq!(uniq_exo.len(), 4);

    let base_ev_meta: Vec<_> = bundles[0]
        .scenario
        .events
        .iter()
        .map(|e| {
            (
                e.event_id,
                e.tx_time_ms,
                e.origin_idx,
                e.dest_idx,
                e.priority as u8,
                e.portnum.clone(),
                e.payload_bytes,
            )
        })
        .collect();
    for b in &bundles[1..] {
        let other_ev_meta: Vec<_> = b
            .scenario
            .events
            .iter()
            .map(|e| {
                (
                    e.event_id,
                    e.tx_time_ms,
                    e.origin_idx,
                    e.dest_idx,
                    e.priority as u8,
                    e.portnum.clone(),
                    e.payload_bytes,
                )
            })
            .collect();
        assert_eq!(
            base_ev_meta, other_ev_meta,
            "spatial preset {:?} must keep demand fixed",
            b.meta.spatial_preset
        );
    }

    // CommonObstruction centers sit in lower terrain valleys; DifferingExposure centers sit on
    // steeper high-relief ridges.
    let common_elev: f64 = bundles[2]
        .meta
        .spatial_centers
        .iter()
        .map(|c| c.elev_dm as f64)
        .sum::<f64>()
        / 4.0;
    let diff_elev: f64 = bundles[3]
        .meta
        .spatial_centers
        .iter()
        .map(|c| c.elev_dm as f64)
        .sum::<f64>()
        / 4.0;
    assert!(
        common_elev < diff_elev,
        "common obstruction mean elev ({common_elev}) should be below differing exposure ({diff_elev})"
    );
    let common_relief: f64 = bundles[2]
        .meta
        .spatial_centers
        .iter()
        .map(|c| c.local_relief_dm as f64)
        .sum::<f64>()
        / 4.0;
    let diff_relief: f64 = bundles[3]
        .meta
        .spatial_centers
        .iter()
        .map(|c| c.local_relief_dm as f64)
        .sum::<f64>()
        / 4.0;
    assert!(
        diff_relief > common_relief,
        "differing exposure mean relief ({diff_relief}) should exceed common obstruction ({common_relief})"
    );
}

#[test]
fn paired_uniform_and_burst_share_exact_inventory_and_obey_thread_bounds() {
    let terrain = hill_terrain();
    let opts = CohortScenarioOptions {
        seed: 42,
        duration_s: 300,
        include_p2_map_slices: true,
        ..CohortScenarioOptions::default()
    };
    let (uniform, burst) =
        build_paired_uniform_and_burst(&terrain, &opts).expect("paired uniform and burst");

    assert!(!uniform.meta.burst_threads);
    assert!(burst.meta.burst_threads);
    assert_eq!(uniform.meta.exogenous_digest, burst.meta.exogenous_digest);
    assert_eq!(burst.meta.truncated_event_count, 0);
    assert_eq!(uniform.meta.inventory_digest, burst.meta.inventory_digest);
    assert_ne!(uniform.meta.workload_digest, burst.meta.workload_digest);
    assert_eq!(uniform.scenario.events.len(), burst.scenario.events.len());

    // Exact inventory multiset equality (same event_id, origin, dest, scope, priority, portnum,
    // payload bytes, is_pli, record_id, and payload — ONLY tx_time_ms changed!).
    let mut inv_u: Vec<_> = uniform
        .scenario
        .events
        .iter()
        .zip(uniform.audience.event_scopes().iter().copied())
        .map(|(ev, sc)| event_inventory_key(ev, sc))
        .collect();
    let mut inv_b: Vec<_> = burst
        .scenario
        .events
        .iter()
        .zip(burst.audience.event_scopes().iter().copied())
        .map(|(ev, sc)| event_inventory_key(ev, sc))
        .collect();
    inv_u.sort_by_key(|k| k.0);
    inv_b.sort_by_key(|k| k.0);
    assert_eq!(inv_u, inv_b);

    // Every emitted event also has identical RecordIndex verbatim.
    let mut ridx_u: Vec<_> = uniform
        .scenario
        .events
        .iter()
        .map(|e| (e.event_id, e.record_index))
        .collect();
    let mut ridx_b: Vec<_> = burst
        .scenario
        .events
        .iter()
        .map(|e| (e.event_id, e.record_index))
        .collect();
    ridx_u.sort_by_key(|x| x.0);
    ridx_b.sort_by_key(|x| x.0);
    assert_eq!(ridx_u, ridx_b);

    // Check scoped PLI and optional P2 map slices.
    assert!(burst
        .scenario
        .events
        .iter()
        .any(|e| e.record_index.kind == KIND_POSITION));
    assert!(burst.scenario.events.iter().any(|e| {
        e.record_index.kind == KIND_MAP_SLICE_SYNTH
            && (MAP_SLICE_MIN_WIRE_LEN..=MAP_SLICE_MAX_WIRE_LEN).contains(&e.payload_bytes)
    }));

    let no_maps = build_cohort_scenario(
        &terrain,
        &CohortScenarioOptions {
            include_p2_map_slices: false,
            burst_threads: true,
            ..opts.clone()
        },
    )
    .expect("no p2 maps");
    assert!(!no_maps
        .scenario
        .events
        .iter()
        .any(|e| e.record_index.kind == KIND_MAP_SLICE_SYNTH));

    // Verify thread metadata, alternating speakers, turn gaps (4-12 s), and quiet intervals (45-120 s).
    assert!(!burst.meta.threads.is_empty());
    let mut by_thread: HashMap<u32, Vec<(u8, u64, usize)>> = HashMap::new();
    for sched in &burst.meta.event_schedule {
        assert!(sched.tx_time_ms < burst.scenario.duration_ms);
        if let Some(tid) = sched.thread_id {
            by_thread.entry(tid).or_default().push((
                sched.turn_index.unwrap(),
                sched.tx_time_ms,
                sched.origin_idx,
            ));
        }
    }

    let mut lane_threads: HashMap<u32, Vec<(u64, u64)>> = HashMap::new();
    for th in &burst.meta.threads {
        assert!(
            (BURST_PARTICIPANTS_MIN as usize..=BURST_PARTICIPANTS_MAX as usize)
                .contains(&th.participant_indices.len()),
            "thread {} participants {}",
            th.thread_id,
            th.participant_indices.len()
        );
        let mut uniq_p = th.participant_indices.clone();
        uniq_p.sort_unstable();
        uniq_p.dedup();
        assert_eq!(uniq_p.len(), th.participant_indices.len());
        assert!((BURST_TURNS_MIN..=BURST_TURNS_MAX).contains(&th.planned_turns));
        assert_eq!(th.emitted_turns, th.planned_turns);
        assert_eq!(th.truncated_turns, 0);

        let mut turns = by_thread.remove(&th.thread_id).expect("thread events");
        turns.sort_by_key(|&(t_idx, _, _)| t_idx);
        assert_eq!(turns.len(), th.emitted_turns as usize);

        for w in turns.windows(2) {
            assert_ne!(w[0].2, w[1].2, "consecutive speakers must alternate");
            assert!(
                check_burst_turn_gap_ms(w[0].1, w[1].1, burst.scenario.duration_ms).is_ok(),
                "invalid turn gap in thread {}: {} -> {}",
                th.thread_id,
                w[0].1,
                w[1].1
            );
        }
        lane_threads
            .entry(th.scope_id)
            .or_default()
            .push((th.start_ms.unwrap(), th.end_ms.unwrap()));
    }

    let mut saw_quiet_gap = false;
    for spans in lane_threads.values_mut() {
        spans.sort_unstable();
        for w in spans.windows(2) {
            assert!(
                check_burst_quiet_gap_ms(w[0].1, w[1].0, burst.scenario.duration_ms).is_ok(),
                "invalid quiet gap: {} -> {}",
                w[0].1,
                w[1].0
            );
            saw_quiet_gap = true;
        }
    }
    assert!(saw_quiet_gap, "expected at least one 45-120 s quiet gap");
}

#[test]
fn burst_truncation_at_short_horizon_never_exceeds_duration_and_preserves_subset() {
    let terrain = hill_terrain();
    let opts = CohortScenarioOptions {
        seed: 42,
        duration_s: 90,
        traffic_intensity_pct: 200,
        ..CohortScenarioOptions::default()
    };
    let (uniform, burst) =
        build_paired_uniform_and_burst(&terrain, &opts).expect("short horizon pair");

    assert!(
        burst.meta.truncated_event_count > 0,
        "expected horizon truncation at duration_s=90, traffic=200%"
    );
    assert!(burst.scenario.events.len() < uniform.scenario.events.len());
    assert_eq!(
        burst.scenario.events.len() + burst.meta.truncated_event_count,
        uniform.scenario.events.len()
    );

    let uniform_map: HashMap<u32, _> = uniform
        .scenario
        .events
        .iter()
        .zip(uniform.audience.event_scopes().iter().copied())
        .map(|(ev, sc)| (ev.event_id, event_inventory_key(ev, sc)))
        .collect();

    for (ev, sc) in burst
        .scenario
        .events
        .iter()
        .zip(burst.audience.event_scopes().iter().copied())
    {
        assert!(
            ev.tx_time_ms < burst.scenario.duration_ms,
            "event {} exceeded horizon {} >= {}",
            ev.event_id,
            ev.tx_time_ms,
            burst.scenario.duration_ms
        );
        assert_eq!(
            uniform_map.get(&ev.event_id),
            Some(&event_inventory_key(ev, sc)),
            "surviving burst event {} diverged from uniform inventory",
            ev.event_id
        );
    }

    let mut by_thread: HashMap<u32, Vec<(u8, u64)>> = HashMap::new();
    for s in &burst.meta.event_schedule {
        if let Some(tid) = s.thread_id {
            by_thread
                .entry(tid)
                .or_default()
                .push((s.turn_index.unwrap(), s.tx_time_ms));
        }
    }
    let mut sum_truncated = 0usize;
    for th in &burst.meta.threads {
        sum_truncated += th.truncated_turns as usize;
        assert_eq!(th.emitted_turns + th.truncated_turns, th.planned_turns);
        if let Some(mut turns) = by_thread.remove(&th.thread_id) {
            turns.sort_by_key(|&(ti, _)| ti);
            for w in turns.windows(2) {
                assert!(
                    check_burst_turn_gap_ms(w[0].1, w[1].1, burst.scenario.duration_ms).is_ok()
                );
            }
        } else {
            assert_eq!(th.emitted_turns, 0);
        }
    }
    assert_eq!(sum_truncated, burst.meta.truncated_event_count);
}

fn make_tx_row(tx_seq: u64, msg_type: &str, is_beacon: bool) -> TxFrameRow {
    TxFrameRow {
        protocol: "AnchorBeaconed".to_string(),
        tx_seq,
        agent_tx_id: tx_seq,
        src_idx: 0,
        src_uid: 1,
        src_label: "R0".to_string(),
        src_role: "RepeaterHilltop".to_string(),
        dst_idx: None,
        start_ms: tx_seq * 1000,
        end_ms: tx_seq * 1000 + 100,
        toa_ms: 100,
        freq_hz: 906_875_000,
        phy: "ShortFast".to_string(),
        frame_bytes: 80,
        tx_power_dbm: 20,
        admitted: true,
        denial_reason: None,
        msg_type: msg_type.to_string(),
        wire_intent: msg_type.to_string(),
        proto_ver: Some(1),
        is_beacon,
        cursor_base_seq: None,
        cursor_end_seq: None,
        bundle_flags: None,
        audible_neighbors: 0,
        rx_delivered_count: 0,
        rx_collision_count: 0,
        rx_per_loss_count: 0,
        rx_phy_mismatch_count: 0,
        rx_half_duplex_count: 0,
        rx_asleep_count: 0,
    }
}

fn make_rx_row(tx_seq: u64, rx_idx: u32, outcome: &str) -> RxOutcomeRow {
    RxOutcomeRow {
        protocol: "AnchorBeaconed".to_string(),
        tx_seq,
        tx_start_ms: tx_seq * 1000,
        src_idx: 0,
        rx_idx,
        rx_role: "HandheldOutdoor".to_string(),
        freq_hz: 906_875_000,
        phy: "ShortFast".to_string(),
        rssi_dbm: -90.0,
        snr_db: 5.0,
        outcome: outcome.to_string(),
        rx_mode: "RxListen".to_string(),
        tx_end_ms: tx_seq * 1000 + 100,
        frame_bytes: 80,
        attribution_kind: "relevant".to_string(),
        relevant_bytes: 0,
        irrelevant_bytes: 0,
        mixed_overhead_bytes: 0,
        control_bytes: 0,
        unknown_bytes: 0,
        bundle_item_count: 0,
        rx_wire_intent: (outcome == "Received").then(|| "DataBundle".to_string()),
        rx_decode_outcome: if outcome == "Received" {
            "accepted".to_string()
        } else {
            "unavailable".to_string()
        },
    }
}

fn tiny_audience(cohorts: Vec<UserCohort>) -> AudienceMetadata {
    let nodes: Vec<SimNode> = cohorts
        .iter()
        .enumerate()
        .map(|(i, &c)| SimNode {
            id: i,
            node_uid: i as u32 + 1,
            label: format!("N{i}"),
            role: if c == UserCohort::Anchor {
                NodeRole::RepeaterHilltop
            } else {
                NodeRole::HandheldOutdoor
            },
            is_micro_anchor: false,
            board: SimBoardTarget::XiaoNrf52840Sx1262,
            x_m: 0.0,
            y_m: 0.0,
            elev_m: 100.0,
            mast_m: 2.0,
            tx_power_dbm: 20,
            antenna_gain_dbi: 0.0,
            noise_floor_offset_db: 0.0,
            join_time_ms: 0,
            waypoints: Vec::new(),
            subscribed_scopes: Vec::new(),
        })
        .collect();
    let scenario = Scenario {
        duration_ms: 10_000,
        nodes,
        events: Vec::new(),
        roadways: Vec::new(),
    };
    let scopes = vec![vec![1]; cohorts.len()];
    AudienceMetadata::new(&scenario, cohorts, scopes, Vec::new())
}

#[test]
fn pair_loss_diagnostics_conserves_awake_pairs_and_preserves_zero_coding_opportunities() {
    // Fixture 1: Zero coding opportunities (common miss & both received only + non-awake rows + dup).
    let mut trace_zero = SimTraceCollector::new();
    trace_zero
        .tx_frames
        .push(make_tx_row(1, "DataBundle", false));
    trace_zero
        .tx_frames
        .push(make_tx_row(2, "DataBundle", false));
    trace_zero.rx_outcomes.extend([
        make_rx_row(1, 1, "Received"),
        make_rx_row(1, 2, "Received"),
        make_rx_row(1, 2, "Received"), // duplicate skipped
        make_rx_row(1, 3, "Asleep"),
        make_rx_row(1, 4, "PhyMismatch"),
        make_rx_row(2, 1, "Collision"),
        make_rx_row(2, 2, "PerLoss"),
        make_rx_row(2, 3, "HalfDuplexTx"),
        make_rx_row(2, 4, "NotJoined"),
    ]);
    let rep_zero = compute_pair_loss_report(ProtocolKind::AnchorBeaconed, &trace_zero, None);
    assert_eq!(rep_zero.transmitted_frames_observed, 2);
    assert_eq!(rep_zero.frames_with_comparable_pairs, 2);
    assert_eq!(rep_zero.frames_with_zero_complementary, 2);
    assert!(rep_zero.zero_coding_opportunities);
    assert_eq!(rep_zero.duplicate_rx_rows_skipped, 1);
    assert!(!rep_zero.all_receivers_awake_only);
    assert_eq!(rep_zero.not_awake_breakdown.asleep, 1);
    assert_eq!(rep_zero.not_awake_breakdown.phy_mismatch, 1);
    assert_eq!(rep_zero.not_awake_breakdown.half_duplex_tx, 1);
    assert_eq!(rep_zero.not_awake_breakdown.not_joined, 1);
    assert_eq!(rep_zero.non_beacon_frames.both_received, 1);
    assert_eq!(rep_zero.non_beacon_frames.common_miss, 1);
    assert_eq!(rep_zero.non_beacon_frames.complementary_total, 0);
    assert_eq!(
        rep_zero.non_beacon_frames.complementary_fraction_pct,
        Some(0.0)
    );
    assert_eq!(
        rep_zero.non_beacon_frames.complementary_of_misses_pct,
        Some(0.0)
    );
    assert!(rep_zero.non_beacon_frames.conserved);

    // Fixture 2: Zero comparable pairs (all non-awake) returns None percentages.
    let mut trace_empty = SimTraceCollector::new();
    trace_empty
        .tx_frames
        .push(make_tx_row(1, "AppUplink", false));
    trace_empty.rx_outcomes.push(make_rx_row(1, 1, "Asleep"));
    trace_empty.rx_outcomes.push(make_rx_row(1, 2, "NotJoined"));
    let rep_empty = compute_pair_loss_report(ProtocolKind::AnchorBeaconed, &trace_empty, None);
    assert_eq!(rep_empty.non_beacon_frames.comparable_pairs, 0);
    assert_eq!(rep_empty.non_beacon_frames.skipped_not_both_awake, 1);
    assert_eq!(rep_empty.non_beacon_frames.complementary_fraction_pct, None);
    assert_eq!(
        rep_empty.non_beacon_frames.complementary_of_misses_pct,
        None
    );
    assert!(rep_empty.zero_coding_opportunities);

    // Fixture 3: Mixed beacon + data frame with tactical subset verified against naive oracle.
    let aud = tiny_audience(vec![
        UserCohort::Anchor,
        UserCohort::TacticalSquad(1),
        UserCohort::TacticalSquad(1),
        UserCohort::TacticalSquad(1),
        UserCohort::CivicPublic,
    ]);
    let mut trace_mix = SimTraceCollector::new();
    trace_mix.tx_frames.push(make_tx_row(1, "Beacon", true));
    trace_mix
        .tx_frames
        .push(make_tx_row(2, "DataBundle", false));
    let frame2_rows = [
        (1u32, "Received"),
        (2u32, "Collision"),
        (3u32, "PerLoss"),
        (4u32, "Received"),
    ];
    trace_mix.rx_outcomes.push(make_rx_row(1, 1, "Received"));
    trace_mix.rx_outcomes.push(make_rx_row(1, 2, "Collision"));
    for &(rx, st) in &frame2_rows {
        trace_mix.rx_outcomes.push(make_rx_row(2, rx, st));
    }
    let mut naive_tac = PairLossCounts::default();
    let tac_rows = &frame2_rows[..3];
    for a in 0..tac_rows.len() {
        for b in (a + 1)..tac_rows.len() {
            let sa = rx_outcome_awake_status(tac_rows[a].1);
            let sb = rx_outcome_awake_status(tac_rows[b].1);
            naive_tac.observe(sa.0, sb.0, sa.1, sb.1);
            let _ = classify_pair_loss(sa.0, sb.0, sa.1, sb.1);
        }
    }
    let rep_mix = compute_pair_loss_report(ProtocolKind::AnchorBeaconed, &trace_mix, Some(&aud));
    assert!(!rep_mix.zero_coding_opportunities);
    let tac = rep_mix
        .tactical_non_beacon_frames
        .expect("tactical pair loss");
    assert_eq!(tac.comparable_pairs, naive_tac.comparable_pairs);
    assert_eq!(tac.both_received, naive_tac.both_received);
    assert_eq!(tac.common_miss, naive_tac.common_miss);
    assert_eq!(tac.complementary_a_only, naive_tac.complementary_a_only);
    assert_eq!(tac.complementary_b_only, naive_tac.complementary_b_only);
    assert!(tac.conserved);
    // Beacon is included in all_frames (comparable 1 + 6 = 7) and excluded from non_beacon_frames (6).
    assert_eq!(rep_mix.all_frames.comparable_pairs, 7);
    assert_eq!(rep_mix.non_beacon_frames.comparable_pairs, 6);
}

#[test]
fn cli_paired_controls_smoke_and_legacy_json_unchanged() {
    let bin = env!("CARGO_BIN_EXE_mesh-sim");
    let tmp_dir = std::env::temp_dir().join(format!("ma44_cli_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).expect("create temp dir");

    // 1. Conflicting flags fail closed, mentioning --trace-replay cleanly.
    let bad_replay = Command::new(bin)
        .args([
            "benchmark",
            "--cohorts-burst",
            "--trace-replay",
            "missing.jsonl",
        ])
        .output()
        .expect("spawn bad replay");
    assert!(!bad_replay.status.success());
    let stderr_replay = String::from_utf8_lossy(&bad_replay.stderr);
    assert!(
        stderr_replay.contains("--trace-replay"),
        "expected --trace-replay in error: {stderr_replay}"
    );
    for bad_args in [
        &["benchmark", "--cohorts-burst", "--cohorts-uniform"][..],
        &[
            "benchmark",
            "--cohorts",
            "--include-p2-maps",
            "--no-p2-maps",
        ][..],
        &["benchmark", "--cohorts", "--spatial-preset", "bogus"][..],
        &[
            "benchmark",
            "--trace",
            "missing.jsonl",
            "--controls-out-json",
            "out.json",
        ][..],
    ] {
        let out = Command::new(bin)
            .args(bad_args)
            .output()
            .expect("spawn bad cli");
        assert!(
            !out.status.success(),
            "expected CLI rejection for {bad_args:?}"
        );
    }

    // 2. Legacy --out-json leaves pair_loss absent.
    let legacy_json = tmp_dir.join("legacy.json");
    let legacy_out = Command::new(bin)
        .args([
            "benchmark",
            "--terrain",
            "hill",
            "--region",
            "eu868",
            "--duration-s",
            "30",
            "--seed",
            "42",
            "--out-json",
            legacy_json.to_str().unwrap(),
        ])
        .output()
        .expect("run legacy");
    assert!(
        legacy_out.status.success(),
        "legacy stderr: {}",
        String::from_utf8_lossy(&legacy_out.stderr)
    );
    let legacy_val: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&legacy_json).unwrap()).unwrap();
    for run in legacy_val["runs"].as_array().unwrap() {
        assert!(run.get("pair_loss").is_none());
    }

    // 3. Paired --cohorts vs --cohorts-burst smoke controls export identical exogenous_digest
    //    (and inventory_digest at duration_s=300; here check distinct workload_digest + conserved pair_loss).
    let uniform_ctrl = tmp_dir.join("uniform.json");
    let burst_ctrl = tmp_dir.join("burst.json");
    let u_out = Command::new(bin)
        .args([
            "benchmark",
            "--terrain",
            "hill",
            "--region",
            "eu868",
            "--duration-s",
            "30",
            "--seed",
            "42",
            "--cohorts",
            "--controls-out-json",
            uniform_ctrl.to_str().unwrap(),
        ])
        .output()
        .expect("run uniform controls");
    assert!(
        u_out.status.success(),
        "uniform stderr: {}",
        String::from_utf8_lossy(&u_out.stderr)
    );
    let b_out = Command::new(bin)
        .args([
            "benchmark",
            "--terrain",
            "hill",
            "--region",
            "eu868",
            "--duration-s",
            "30",
            "--seed",
            "42",
            "--cohorts-burst",
            "--include-p2-maps",
            "--spatial-preset",
            "common-obstruction",
            "--controls-out-json",
            burst_ctrl.to_str().unwrap(),
        ])
        .output()
        .expect("run burst controls");
    assert!(
        b_out.status.success(),
        "burst stderr: {}",
        String::from_utf8_lossy(&b_out.stderr)
    );
    let u_rep: PairedControlsReport =
        serde_json::from_str(&std::fs::read_to_string(&uniform_ctrl).unwrap()).unwrap();
    let b_rep: PairedControlsReport =
        serde_json::from_str(&std::fs::read_to_string(&burst_ctrl).unwrap()).unwrap();
    assert!(!u_rep.cohort_meta.burst_threads);
    assert!(b_rep.cohort_meta.burst_threads);
    assert_eq!(
        b_rep.cohort_meta.spatial_preset,
        SpatialPreset::CommonObstruction
    );
    assert_ne!(
        u_rep.cohort_meta.workload_digest,
        b_rep.cohort_meta.workload_digest
    );
    assert_eq!(u_rep.protocol_results.len(), 3);
    assert_eq!(b_rep.protocol_results.len(), 3);
    for pr in u_rep
        .protocol_results
        .iter()
        .chain(b_rep.protocol_results.iter())
    {
        assert!(pr.pair_loss.all_frames.conserved);
        assert!(pr.pair_loss.non_beacon_frames.conserved);
        assert_eq!(pr.summary.legal_tx_violations, 0);
    }

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn multi_hour_burst_threads_span_full_horizon_and_absence_windows() {
    let terrain = hill_terrain();
    let b_3600 = build_cohort_scenario(
        &terrain,
        &CohortScenarioOptions {
            seed: 42,
            duration_s: 3_600,
            burst_threads: true,
            ..CohortScenarioOptions::default()
        },
    )
    .expect("build 3600s burst");
    let max_chat_3600 = b_3600
        .scenario
        .events
        .iter()
        .filter(|e| {
            matches!(
                e.portnum.as_str(),
                "TEXT_MESSAGE_APP" | "BOARD_POST" | "DM_APP"
            )
        })
        .map(|e| e.tx_time_ms)
        .max()
        .unwrap_or(0);
    assert!(
        max_chat_3600 > 2_500_000,
        "3600s burst chat collapsed early at {max_chat_3600} ms"
    );

    let b_10800 = build_cohort_scenario(
        &terrain,
        &CohortScenarioOptions {
            seed: 42,
            duration_s: 10_800,
            burst_threads: true,
            ..CohortScenarioOptions::default()
        },
    )
    .expect("build 10800s burst");
    let chats_during_absence = b_10800
        .scenario
        .events
        .iter()
        .filter(|e| {
            matches!(
                e.portnum.as_str(),
                "TEXT_MESSAGE_APP" | "BOARD_POST" | "DM_APP"
            ) && (600_000..7_800_000).contains(&e.tx_time_ms)
        })
        .count();
    let chats_during_open = b_10800
        .scenario
        .events
        .iter()
        .filter(|e| {
            matches!(
                e.portnum.as_str(),
                "TEXT_MESSAGE_APP" | "BOARD_POST" | "DM_APP"
            ) && (7_800_000..9_600_000).contains(&e.tx_time_ms)
        })
        .count();
    assert!(
        chats_during_absence > 0,
        "10800s burst must emit chat during 2h absence [600s, 7800s)"
    );
    assert!(
        chats_during_open > 0,
        "10800s burst must emit chat during 30m LocalAppOpen [7800s, 9600s)"
    );

    // Every burst thread obeys strict 4-12 s turn spacing and 45-120 s quiet gaps.
    let mut by_thread: HashMap<u32, Vec<(u8, u64)>> = HashMap::new();
    for sched in &b_10800.meta.event_schedule {
        assert!(sched.tx_time_ms < b_10800.scenario.duration_ms);
        if let Some(tid) = sched.thread_id {
            by_thread
                .entry(tid)
                .or_default()
                .push((sched.turn_index.unwrap(), sched.tx_time_ms));
        }
    }
    let mut lane_threads: HashMap<u32, Vec<(u64, u64)>> = HashMap::new();
    for th in &b_10800.meta.threads {
        if th.emitted_turns == 0 {
            continue;
        }
        let mut turns = by_thread.remove(&th.thread_id).expect("thread turns");
        turns.sort_by_key(|&(t_idx, _)| t_idx);
        for w in turns.windows(2) {
            assert!(
                check_burst_turn_gap_ms(w[0].1, w[1].1, b_10800.scenario.duration_ms).is_ok(),
                "invalid turn gap in 10800s thread {}",
                th.thread_id
            );
        }
        lane_threads
            .entry(th.scope_id)
            .or_default()
            .push((th.start_ms.unwrap(), th.end_ms.unwrap()));
    }
    for spans in lane_threads.values_mut() {
        spans.sort_unstable();
        for w in spans.windows(2) {
            assert!(check_burst_quiet_gap_ms(w[0].1, w[1].0, b_10800.scenario.duration_ms).is_ok());
        }
    }
}
