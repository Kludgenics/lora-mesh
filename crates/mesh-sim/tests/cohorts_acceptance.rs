//! Acceptance tests for deterministic multi-cohort generation (`MA-42`).

use std::process::Command;

use mesh_sim::cohorts::{
    build_codec_size_audit, build_cohort_scenario, encode_contact_card_body, encode_geochat_body,
    encode_map_slice_body, encode_position_fix_body, encode_telemetry_req_body, ActivityProfile,
    CohortBuildError, CohortScenarioOptions, MobilityProfile, CONTACT_CARD_WIRE_LEN,
    GEOCHAT_MAX_WIRE_LEN, GEOCHAT_MIN_WIRE_LEN, KIND_MAP_SLICE_SYNTH, MAP_SLICE_MAGIC,
    MAP_SLICE_MAX_WIRE_LEN, MAP_SLICE_MIN_WIRE_LEN, SCOPE_SENSOR, SCOPE_SQUAD_BASE,
};
use mesh_sim::protocols::{run_head_to_head_with_audience, SimConfig};
use mesh_sim::scoped_scoring::{UserCohort, SCOPE_PUBLIC};
use mesh_sim::terrain::TerrainGrid;
use mesh_sim::workload::NodeRole;
use mesh_sim_scoring::{
    validate_benchmark_generator_flags, validate_encoded_record_fit, BenchmarkGeneratorFlags,
    CohortAllocationError, GeneratorFlagError, GeneratorMode, RecordWireFitInput, WireFitError,
    ADAPTER_ANCHOR_UPLINK_MAX_PAYLOAD, ADAPTER_FLOODING_MAX_PAYLOAD, ADAPTER_MESHCORE_MAX_PAYLOAD,
};
use meshanthrope_apps::board::{open_board_record, BoardRecord};
use meshanthrope_apps::location::PositionFix;
use meshanthrope_apps::roster::RosterStub;
use meshanthrope_apps::telemetry::TelemetryRequest;
use meshanthrope_apps::{KIND_CHAT_MSG, KIND_NODE_INFO, KIND_POSITION, KIND_TELEMETRY_REQ};
use meshanthrope_core::codec::{encode_frame, FrameHeader, HeaderProfile, MsgType, MAX_INNER_MTU};
use meshanthrope_core::records::encode_inline_record;
use meshanthrope_crypto::RustCryptoProvider;

fn hill_terrain() -> TerrainGrid {
    TerrainGrid::procedural_hill_country(8_000.0, 8_000.0, 48, 48)
}

#[test]
fn digest_snapshot_is_deterministic_twice_per_seed_and_differs_across_seeds() {
    let terrain = hill_terrain();
    let opts42 = CohortScenarioOptions {
        seed: 42,
        duration_s: 120,
        ..CohortScenarioOptions::default()
    };
    let a = build_cohort_scenario(&terrain, &opts42).expect("build A");
    let b = build_cohort_scenario(&terrain, &opts42).expect("build B");
    assert_eq!(a.meta.exogenous_digest, b.meta.exogenous_digest);
    assert_eq!(a.meta.workload_digest, b.meta.workload_digest);
    assert_eq!(a.meta.stream_seeds, b.meta.stream_seeds);
    assert_eq!(a.meta.personas, b.meta.personas);
    assert_eq!(a.scenario.events.len(), b.scenario.events.len());
    for (ea, eb) in a.scenario.events.iter().zip(&b.scenario.events) {
        assert_eq!(ea.event_id, eb.event_id);
        assert_eq!(ea.tx_time_ms, eb.tx_time_ms);
        assert_eq!(ea.origin_idx, eb.origin_idx);
        assert_eq!(ea.dest_idx, eb.dest_idx);
        assert_eq!(ea.record_index, eb.record_index);
        assert_eq!(ea.payload, eb.payload);
    }

    let opts43 = CohortScenarioOptions {
        seed: 43,
        duration_s: 120,
        ..CohortScenarioOptions::default()
    };
    let c = build_cohort_scenario(&terrain, &opts43).expect("build C");
    assert_ne!(a.meta.exogenous_digest, c.meta.exogenous_digest);
    assert_ne!(a.meta.workload_digest, c.meta.workload_digest);
    assert_ne!(a.meta.stream_seeds.placement, c.meta.stream_seeds.placement);
    assert_ne!(a.meta.stream_seeds.mobility, c.meta.stream_seeds.mobility);
    assert_ne!(a.meta.stream_seeds.traffic, c.meta.stream_seeds.traffic);
    assert_ne!(a.meta.stream_seeds.activity, c.meta.stream_seeds.activity);
    assert_ne!(
        a.meta.stream_seeds.rf_variation,
        c.meta.stream_seeds.rf_variation
    );
}

#[test]
fn varying_traffic_intensity_keeps_positions_roles_memberships_and_mobility_bit_identical() {
    let terrain = hill_terrain();
    let base = build_cohort_scenario(
        &terrain,
        &CohortScenarioOptions {
            seed: 42,
            duration_s: 120,
            traffic_intensity_pct: 100,
            ..CohortScenarioOptions::default()
        },
    )
    .expect("baseline");
    let heavy = build_cohort_scenario(
        &terrain,
        &CohortScenarioOptions {
            seed: 42,
            duration_s: 120,
            traffic_intensity_pct: 200,
            ..CohortScenarioOptions::default()
        },
    )
    .expect("heavy");
    let zero = build_cohort_scenario(
        &terrain,
        &CohortScenarioOptions {
            seed: 42,
            duration_s: 120,
            traffic_intensity_pct: 0,
            ..CohortScenarioOptions::default()
        },
    )
    .expect("zero traffic");

    assert_eq!(base.meta.exogenous_digest, heavy.meta.exogenous_digest);
    assert_eq!(base.meta.exogenous_digest, zero.meta.exogenous_digest);
    assert_ne!(base.meta.workload_digest, heavy.meta.workload_digest);
    assert_ne!(base.meta.workload_digest, zero.meta.workload_digest);
    assert!(heavy.scenario.events.len() > base.scenario.events.len());
    assert!(zero.scenario.events.is_empty());

    for variant in [&heavy, &zero] {
        assert_eq!(base.scenario.nodes.len(), variant.scenario.nodes.len());
        assert_eq!(
            base.audience.node_cohorts(),
            variant.audience.node_cohorts()
        );
        for idx in 0..base.scenario.nodes.len() {
            assert_eq!(
                base.audience.node_scopes(idx),
                variant.audience.node_scopes(idx)
            );
        }
        assert_eq!(base.meta.personas, variant.meta.personas);
        for (na, nb) in base.scenario.nodes.iter().zip(&variant.scenario.nodes) {
            assert_eq!(na.node_uid, nb.node_uid);
            assert_eq!(na.role, nb.role);
            assert_eq!(na.is_micro_anchor, nb.is_micro_anchor);
            assert_eq!(na.join_time_ms, nb.join_time_ms);
            assert_eq!(na.x_m.to_bits(), nb.x_m.to_bits());
            assert_eq!(na.y_m.to_bits(), nb.y_m.to_bits());
            assert_eq!(na.elev_m.to_bits(), nb.elev_m.to_bits());
            assert_eq!(na.mast_m.to_bits(), nb.mast_m.to_bits());
            assert_eq!(na.antenna_gain_dbi.to_bits(), nb.antenna_gain_dbi.to_bits());
            assert_eq!(
                na.noise_floor_offset_db.to_bits(),
                nb.noise_floor_offset_db.to_bits()
            );
            assert_eq!(na.waypoints.len(), nb.waypoints.len());
            for (wa, wb) in na.waypoints.iter().zip(&nb.waypoints) {
                assert_eq!(wa.time_ms, wb.time_ms);
                assert_eq!(wa.x_m.to_bits(), wb.x_m.to_bits());
                assert_eq!(wa.y_m.to_bits(), wb.y_m.to_bits());
            }
        }
    }
}

#[test]
fn preset_200_node_counts_optional_roles_small_populations_and_overlapping_squads() {
    let terrain = hill_terrain();

    // Default 200-node preset: 8 anchors, 104 civic (103 ordinary + 1 new client),
    // 56 tactical (4 squads of 14 on 101..=104), 32 quiet sensors (scope 200).
    let def = build_cohort_scenario(&terrain, &CohortScenarioOptions::default()).expect("default");
    assert_eq!(def.scenario.nodes.len(), 200);
    assert_eq!(def.meta.counts.anchors, 8);
    assert_eq!(def.meta.counts.civic_ordinary, 103);
    assert_eq!(def.meta.counts.civic_new_client, 1);
    assert_eq!(def.meta.counts.spammer, 0);
    assert_eq!(def.meta.counts.tactical_squads, [14, 14, 14, 14]);
    assert_eq!(def.meta.counts.quiet_sensors, 32);
    assert_eq!(def.meta.counts.total, 200);

    // Check memberships and decoupled persona dimensions.
    for (idx, p) in def.meta.personas.iter().enumerate() {
        let scopes = def.audience.node_scopes(idx);
        assert_eq!(scopes, p.memberships.as_slice());
        match p.cohort {
            UserCohort::Anchor => {
                assert!(scopes.is_empty());
                assert_eq!(p.radio_role, NodeRole::RepeaterHilltop);
                assert_eq!(p.activity, ActivityProfile::InfrastructureBeacon);
            }
            UserCohort::CivicPublic | UserCohort::NewClient => {
                assert_eq!(scopes, &[SCOPE_PUBLIC]);
                assert_eq!(p.activity, ActivityProfile::CivicCasual);
            }
            UserCohort::TacticalSquad(sq) => {
                assert!((1..=4).contains(&sq));
                assert_eq!(scopes, &[SCOPE_PUBLIC, SCOPE_SQUAD_BASE + (sq - 1) as u32]);
                assert_eq!(p.activity, ActivityProfile::TacticalActive);
                assert!(matches!(
                    p.mobility,
                    MobilityProfile::PedestrianCluster { .. }
                        | MobilityProfile::VehicleRoadway { .. }
                ));
            }
            UserCohort::QuietSensor => {
                assert_eq!(scopes, &[SCOPE_PUBLIC, SCOPE_SENSOR]);
                assert_eq!(p.activity, ActivityProfile::QuietSensor);
                assert_eq!(p.mobility, MobilityProfile::StaticIndoor);
            }
            UserCohort::Spammer => panic!("default preset must not contain spammer"),
        }
    }
    // Verify at least one tactical leaf rides a vehicle without changing squad membership.
    assert!(def.meta.personas.iter().any(|p| {
        matches!(p.cohort, UserCohort::TacticalSquad(_))
            && matches!(p.mobility, MobilityProfile::VehicleRoadway { .. })
    }));

    // Optional spammer replaces exactly 1 ordinary civic leaf.
    let spam = build_cohort_scenario(
        &terrain,
        &CohortScenarioOptions {
            inject_spammer: true,
            ..CohortScenarioOptions::default()
        },
    )
    .expect("with spammer");
    assert_eq!(spam.scenario.nodes.len(), 200);
    assert_eq!(spam.meta.counts.civic_ordinary, 102);
    assert_eq!(spam.meta.counts.civic_new_client, 1);
    assert_eq!(spam.meta.counts.spammer, 1);
    assert_eq!(spam.meta.counts.tactical_squads, [14, 14, 14, 14]);
    assert_eq!(spam.meta.counts.quiet_sensors, 32);
    let spam_idx = spam
        .meta
        .personas
        .iter()
        .position(|p| p.cohort == UserCohort::Spammer)
        .expect("spammer persona");
    assert!(spam.audience.node_scopes(spam_idx).is_empty());
    assert!(spam
        .scenario
        .events
        .iter()
        .any(|e| e.origin_idx == spam_idx && e.portnum == "SPAM_FLOOD"));

    // Small populations conserve total node count deterministically.
    for (n, anchors) in [(2, 1), (6, 2), (12, 2), (24, 4), (50, 4)] {
        let small = build_cohort_scenario(
            &terrain,
            &CohortScenarioOptions {
                num_nodes: n,
                num_anchors: anchors,
                duration_s: 30,
                seed: 7,
                inject_new_client: true,
                inject_spammer: true,
                ..CohortScenarioOptions::default()
            },
        )
        .expect("small population");
        assert_eq!(small.scenario.nodes.len(), n);
        assert_eq!(small.meta.counts.anchors as usize, anchors);
        assert_eq!(small.meta.counts.total as usize, n);
    }

    // Fail-closed error arms.
    assert_eq!(
        build_cohort_scenario(
            &terrain,
            &CohortScenarioOptions {
                num_nodes: 0,
                num_anchors: 0,
                ..CohortScenarioOptions::default()
            }
        )
        .unwrap_err(),
        CohortBuildError::Allocation(CohortAllocationError::EmptyPopulation)
    );
    assert_eq!(
        build_cohort_scenario(
            &terrain,
            &CohortScenarioOptions {
                num_nodes: 4,
                num_anchors: 4,
                ..CohortScenarioOptions::default()
            }
        )
        .unwrap_err(),
        CohortBuildError::Allocation(CohortAllocationError::NoLeavesAvailable)
    );

    // Overlapping squads opt-in preset: selected tactical leaves carry 2 distinct squad scopes
    // without changing their radio role or cohort label.
    let overlap = build_cohort_scenario(
        &terrain,
        &CohortScenarioOptions::with_overlapping_squads(42, 120, 6),
    )
    .expect("overlap");
    let two_squad_nodes: Vec<_> = overlap
        .meta
        .personas
        .iter()
        .filter(|p| {
            p.memberships
                .iter()
                .filter(|&&s| (SCOPE_SQUAD_BASE..SCOPE_SENSOR).contains(&s))
                .count()
                == 2
        })
        .collect();
    assert_eq!(two_squad_nodes.len(), 6);
    for p in two_squad_nodes {
        assert_eq!(p.memberships.len(), 3); // public + 2 squads
        assert!(matches!(p.cohort, UserCohort::TacticalSquad(_)));
        assert_eq!(p.memberships, overlap.audience.node_scopes(p.node_idx));
    }
    assert!(matches!(
        build_cohort_scenario(
            &terrain,
            &CohortScenarioOptions::with_overlapping_squads(42, 120, 999),
        ),
        Err(CohortBuildError::InvalidOverlapCount { .. })
    ));
}

#[test]
fn real_codecs_zero_unsolicited_telemetry_destination_validity_and_short_runs() {
    let terrain = hill_terrain();
    for duration_s in [15u64, 30, 180] {
        let bundle = build_cohort_scenario(
            &terrain,
            &CohortScenarioOptions {
                seed: 42,
                duration_s,
                inject_spammer: false,
                ..CohortScenarioOptions::default()
            },
        )
        .expect("short/medium run");

        assert!(
            !bundle
                .scenario
                .events
                .iter()
                .any(|e| e.portnum == "TELEMETRY_APP"),
            "zero unsolicited TELEMETRY_APP allowed"
        );
        assert!(bundle
            .scenario
            .events
            .iter()
            .any(|e| e.portnum == "TELEMETRY_REQ" && e.dest_idx.is_some()));

        let mut saw_pos = false;
        let mut saw_contact = false;
        let mut saw_chat = false;
        let mut saw_map = false;
        let mut saw_treq = false;

        for (ev_idx, ev) in bundle.scenario.events.iter().enumerate() {
            assert!(
                ev.tx_time_ms < bundle.scenario.duration_ms,
                "event {} exceeds duration_ms",
                ev.event_id
            );
            assert!(ev.origin_idx < bundle.scenario.nodes.len());
            assert_ne!(
                bundle.scenario.nodes[ev.origin_idx].role,
                NodeRole::RepeaterHilltop
            );
            assert!(
                ev.tx_time_ms >= bundle.scenario.nodes[ev.origin_idx].join_time_ms,
                "event {} precedes origin join_time_ms",
                ev.event_id
            );
            assert!(!ev.payload.is_empty());
            assert!(ev.payload.iter().any(|&b| b != 0));
            assert_eq!(ev.payload_bytes, ev.payload.len());

            if let Some(dest) = ev.dest_idx {
                assert!(dest < bundle.scenario.nodes.len());
                assert_ne!(dest, ev.origin_idx, "self-DM forbidden");
                let dest_role = bundle.scenario.nodes[dest].role;
                assert!(
                    !matches!(
                        dest_role,
                        NodeRole::RepeaterHilltop | NodeRole::Spammer | NodeRole::NewClient
                    ),
                    "directed destination must be a joined app leaf"
                );
            }

            let idx = ev.record_index;
            assert_eq!(idx.body_len as usize, ev.payload.len());
            let scope = bundle.audience.scope_for_event(ev_idx, ev);
            assert_eq!(scope, idx.scope_id);

            // Cross-adapter wire preflight (ManagedFlooding, MeshCore, AnchorBeaconed).
            let fit = validate_encoded_record_fit(RecordWireFitInput {
                outer_header_len: HeaderProfile::Baseline.header_len() as u16,
                index_wire_len: idx.wire_len() as u16,
                body_len: ev.payload.len() as u16,
                require_inline_single_frame: true,
            })
            .expect("emitted event must pass cross-adapter wire preflight");
            assert!(fit <= MAX_INNER_MTU as u16);
            assert!(idx.wire_len() + ev.payload.len() <= ADAPTER_FLOODING_MAX_PAYLOAD as usize);
            assert!(idx.wire_len() + ev.payload.len() <= ADAPTER_MESHCORE_MAX_PAYLOAD as usize);
            assert!(idx.wire_len() + ev.payload.len() < ADAPTER_ANCHOR_UPLINK_MAX_PAYLOAD as usize);

            // Actually encode through `meshanthrope_core` inline record + frame codecs.
            let mut inline_buf = [0u8; MAX_INNER_MTU];
            let inline_len =
                encode_inline_record(&idx, &ev.payload, &mut inline_buf).expect("inline encode");
            let mut frame_buf = [0u8; MAX_INNER_MTU];
            let hdr = FrameHeader {
                msg_type: MsgType::AppUplink as u8,
                proto_ver: 1,
                src_node: idx.origin_uid,
                dst_node: u32::MAX,
                epoch: 1,
                flags_suite: 0x01,
                scope_id: None,
            };
            let flen = encode_frame(
                HeaderProfile::Baseline,
                &hdr,
                &inline_buf[..inline_len],
                &mut frame_buf,
            )
            .expect("frame encode");
            assert!(flen <= MAX_INNER_MTU);

            // Verify actual codec decode roundtrip per kind.
            match idx.kind {
                KIND_POSITION => {
                    assert_eq!(ev.payload.len(), 20);
                    let fix = PositionFix::decode(&ev.payload).expect("PositionFix decode");
                    assert!(fix.validate().is_ok());
                    saw_pos = true;
                }
                KIND_NODE_INFO => {
                    assert_eq!(ev.payload.len(), CONTACT_CARD_WIRE_LEN);
                    RosterStub::decode(&ev.payload[..10]).expect("RosterStub decode");
                    saw_contact = true;
                }
                KIND_CHAT_MSG => {
                    assert!(
                        (GEOCHAT_MIN_WIRE_LEN..=GEOCHAT_MAX_WIRE_LEN).contains(&ev.payload.len())
                    );
                    let rec = open_board_record(&ev.payload, scope, None, &RustCryptoProvider)
                        .expect("open_board_record");
                    assert!(matches!(rec, BoardRecord::Chat(_)));
                    saw_chat = true;
                }
                KIND_MAP_SLICE_SYNTH => {
                    assert!((MAP_SLICE_MIN_WIRE_LEN..=MAP_SLICE_MAX_WIRE_LEN)
                        .contains(&ev.payload.len()));
                    assert_eq!(&ev.payload[..4], MAP_SLICE_MAGIC);
                    saw_map = true;
                }
                KIND_TELEMETRY_REQ => {
                    assert_eq!(ev.payload.len(), 14);
                    let req = TelemetryRequest::decode(&ev.payload).expect("TelemetryReq decode");
                    assert_eq!(req.requester_uid, idx.origin_uid);
                    saw_treq = true;
                }
                other => panic!("unexpected record kind {other}"),
            }
        }
        assert!(saw_pos && saw_contact && saw_chat && saw_map && saw_treq);
    }

    // Verify codec size audit reports both supported sizes and unsupported probes explicitly.
    let audit = build_codec_size_audit().expect("audit");
    assert!(audit.entries.iter().all(|e| e.supported_single_frame));
    assert!(audit
        .unsupported_probes
        .iter()
        .all(|e| !e.supported_single_frame && e.unsupported_reason.is_some()));

    // Verify encoder boundary helpers directly.
    assert!(encode_position_fix_body(30.3, -97.7, 150.0, 0, 0, 1, false).is_ok());
    assert!(encode_contact_card_body(
        1,
        *b"TEST",
        Default::default(),
        meshanthrope_core::reconcile::NodeRoleKind::BatteryLeaf,
        42,
        1,
        "TEST-1"
    )
    .is_ok());
    assert!(
        encode_geochat_body(1, 42, 1, 1000, 26, "HI:")
            .unwrap()
            .len()
            == 60
    );
    assert!(
        encode_geochat_body(1, 42, 1, 1000, 116, "HI:")
            .unwrap()
            .len()
            == 150
    );
    assert!(encode_map_slice_body(101, 1, 16).unwrap().len() == 16);
    assert!(encode_map_slice_body(101, 1, 120).unwrap().len() == 120);
    assert!(encode_map_slice_body(101, 1, 15).is_err());
    assert!(encode_telemetry_req_body(1, 10, 20).is_ok());

    // Direct wire-fit MTU boundaries.
    assert_eq!(
        validate_encoded_record_fit(RecordWireFitInput {
            outer_header_len: 19,
            index_wire_len: 38,
            body_len: 184,
            require_inline_single_frame: true,
        }),
        Err(WireFitError::BodyExceedsInlineLimit)
    );
    assert_eq!(
        validate_encoded_record_fit(RecordWireFitInput {
            outer_header_len: 19,
            index_wire_len: 38,
            body_len: 212,
            require_inline_single_frame: false,
        }),
        Err(WireFitError::FrameExceedsLoraMtu)
    );
}

#[test]
fn uniform_control_shares_baseline_inventory_and_runs_head_to_head() {
    let terrain = hill_terrain();
    let scoped = build_cohort_scenario(
        &terrain,
        &CohortScenarioOptions {
            num_nodes: 48,
            num_anchors: 4,
            duration_s: 30,
            seed: 99,
            uniform_control: false,
            ..CohortScenarioOptions::default()
        },
    )
    .expect("scoped");
    let uniform = build_cohort_scenario(
        &terrain,
        &CohortScenarioOptions {
            num_nodes: 48,
            num_anchors: 4,
            duration_s: 30,
            seed: 99,
            uniform_control: true,
            ..CohortScenarioOptions::default()
        },
    )
    .expect("uniform");

    assert_eq!(scoped.meta.exogenous_digest, uniform.meta.exogenous_digest);
    assert_eq!(
        scoped.audience.node_cohorts(),
        uniform.audience.node_cohorts()
    );
    assert_eq!(scoped.scenario.events.len(), uniform.scenario.events.len());
    let mut inv_scoped: Vec<_> = scoped
        .scenario
        .events
        .iter()
        .map(|e| (e.origin_idx, e.record_index.kind, e.payload_bytes))
        .collect();
    let mut inv_uniform: Vec<_> = uniform
        .scenario
        .events
        .iter()
        .map(|e| (e.origin_idx, e.record_index.kind, e.payload_bytes))
        .collect();
    inv_scoped.sort_unstable();
    inv_uniform.sort_unstable();
    assert_eq!(inv_scoped, inv_uniform);
    for (ev_idx, ev) in uniform.scenario.events.iter().enumerate() {
        if ev.portnum != "TELEMETRY_REQ" {
            assert_eq!(uniform.audience.scope_for_event(ev_idx, ev), SCOPE_PUBLIC);
            assert!(ev.dest_idx.is_none());
        }
    }

    // Smoke-run all 3 protocols on the exact shared immutable cohort scenario.
    let cfg = SimConfig::default();
    let res =
        run_head_to_head_with_audience(&terrain, &scoped.scenario, &cfg, &scoped.audience, &[]);
    assert_eq!(res.runs.len(), 3);
    for run in &res.runs {
        assert!(run.scoped_score.is_some());
    }
    assert_eq!(res.runs[2].summary.legal_tx_violations, 0);
}

#[test]
fn cli_rejects_conflicting_generator_flags() {
    assert_eq!(
        validate_benchmark_generator_flags(BenchmarkGeneratorFlags {
            cohorts: false,
            cohorts_uniform: false,
            cohorts_burst: false,
            has_trace: false,
        }),
        Ok(GeneratorMode::CohortsBurst)
    );
    assert_eq!(
        validate_benchmark_generator_flags(BenchmarkGeneratorFlags {
            cohorts: false,
            cohorts_uniform: false,
            cohorts_burst: true,
            has_trace: false,
        }),
        Ok(GeneratorMode::CohortsBurst)
    );
    assert_eq!(
        validate_benchmark_generator_flags(BenchmarkGeneratorFlags {
            cohorts: true,
            cohorts_uniform: true,
            cohorts_burst: false,
            has_trace: false,
        }),
        Err(GeneratorFlagError::CohortsWithUniform)
    );
    assert_eq!(
        validate_benchmark_generator_flags(BenchmarkGeneratorFlags {
            cohorts: true,
            cohorts_uniform: false,
            cohorts_burst: true,
            has_trace: false,
        }),
        Err(GeneratorFlagError::CohortsWithBurst)
    );
    assert_eq!(
        validate_benchmark_generator_flags(BenchmarkGeneratorFlags {
            cohorts: false,
            cohorts_uniform: true,
            cohorts_burst: true,
            has_trace: false,
        }),
        Err(GeneratorFlagError::BurstWithUniform)
    );
    assert_eq!(
        validate_benchmark_generator_flags(BenchmarkGeneratorFlags {
            cohorts: false,
            cohorts_uniform: true,
            cohorts_burst: false,
            has_trace: true,
        }),
        Err(GeneratorFlagError::CohortsWithTrace)
    );
    assert_eq!(
        validate_benchmark_generator_flags(BenchmarkGeneratorFlags {
            cohorts: false,
            cohorts_uniform: false,
            cohorts_burst: true,
            has_trace: true,
        }),
        Err(GeneratorFlagError::CohortsWithTrace)
    );

    let bin = env!("CARGO_BIN_EXE_mesh-sim");
    for bad_args in [
        &["benchmark", "--cohorts", "--cohorts-uniform"][..],
        &["benchmark", "--cohorts", "--cohorts-burst"][..],
        &["benchmark", "--cohorts-burst", "--cohorts-uniform"][..],
        &["benchmark", "--cohorts", "--trace", "missing.jsonl"][..],
        &["benchmark", "--cohorts-burst", "--trace", "missing.jsonl"][..],
    ] {
        let out = Command::new(bin)
            .args(bad_args)
            .output()
            .expect("spawn cli");
        assert!(
            !out.status.success(),
            "expected CLI conflict rejection for {bad_args:?}"
        );
    }
}
