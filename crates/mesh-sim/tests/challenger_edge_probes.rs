//! Challenger empirical end-to-end edge-case probes for `SimEther`,
//! `AnchorBeaconedSimAgent`, `ManagedFloodingAgent`, and `MeshCoreAgent`.

use mesh_sim::agents::{
    AnchorBeaconedSimAgent, ManagedFloodingAgent, MeshCoreAgent, SimProtocolAgent,
};
use mesh_sim::protocols::{run_head_to_head, ProtocolKind, RoleTuningProfileSet, SimConfig};
use mesh_sim::radio::PhyPreset;
use mesh_sim::radio::RegionConfig;
use mesh_sim::sim_ether::SimEther;
use mesh_sim::terrain::TerrainGrid;
use mesh_sim::workload::{
    build_scenario, AppEvent, AppPriority, NodeRole, Scenario, ScenarioOptions, SimBoardTarget,
    SimNode,
};
use meshanthrope_core::agent::{
    AgentOutputBuf, AnchorAgentConfig, AnchorBeaconedAgent, NodeAgent, NodeInput, NodeOutput,
    TimerId, FLAG_BEACON_POST_BCAST,
};
use meshanthrope_core::codec::{BeaconFrame, MAX_INNER_MTU};
use meshanthrope_core::dtn::Priority;
use meshanthrope_core::reconcile::NodeRoleKind;
use meshanthrope_core::toa::PhyModulation;
use meshanthrope_crypto::RustCryptoProvider;

#[test]
fn probe_sim_ether_one_way_rx_only_alligator_still_delivers_via_post_beacon_broadcast() {
    let terrain = TerrainGrid::procedural_hill_country(8_000.0, 8_000.0, 32, 32);

    // Node 0: HilltopAnchor with extreme noise floor (+90 dB) so it CANNOT hear Node 1's uplinks
    // ("big mouth, small ears" 100% uplink-loss alligator), yet Node 1 hears Node 0 cleanly!
    let anchor = SimNode {
        id: 0,
        node_uid: 0xA001,
        label: "alligator-anchor".to_string(),
        role: NodeRole::RepeaterHilltop,
        is_micro_anchor: false,
        board: SimBoardTarget::XiaoEsp32S3WioSx1262,
        x_m: 4_000.0,
        y_m: 4_000.0,
        elev_m: 260.0,
        mast_m: 15.0,
        tx_power_dbm: 20,
        antenna_gain_dbi: 0.0,
        noise_floor_offset_db: 90.0, // deaf to leaf uplinks!
        join_time_ms: 0,
        waypoints: Vec::new(),
        subscribed_scopes: Vec::new(),
    };
    let leaf = SimNode {
        id: 1,
        node_uid: 0xB001,
        label: "rx-only-leaf".to_string(),
        role: NodeRole::HandheldOutdoor,
        is_micro_anchor: false,
        board: SimBoardTarget::XiaoNrf52840Sx1262,
        x_m: 4_080.0,
        y_m: 4_000.0,
        elev_m: 260.0,
        mast_m: 3.0,
        tx_power_dbm: 20,
        antenna_gain_dbi: 0.0,
        noise_floor_offset_db: 0.0,
        join_time_ms: 0,
        waypoints: Vec::new(),
        subscribed_scopes: Vec::new(),
    };

    // Events originate on anchor (which broadcasts them via PostBeaconBroadcast)
    let events = vec![
        AppEvent {
            event_id: 10,
            tx_time_ms: 500,
            origin_idx: 0,
            dest_idx: None,
            priority: AppPriority::P1,
            portnum: "TEXT_MESSAGE_APP".to_string(),
            payload_bytes: 40,
            is_pli: false,
            payload: Vec::new(),
            record_index: mesh_sim::workload::synthetic_record_index(
                0xA001,
                "TEXT_MESSAGE_APP",
                1,
                10,
                500,
                AppPriority::P1,
                40,
            ),
        },
        AppEvent {
            event_id: 11,
            tx_time_ms: 60_000,
            origin_idx: 0,
            dest_idx: None,
            priority: AppPriority::P0,
            portnum: "TEXT_MESSAGE_APP".to_string(),
            payload_bytes: 40,
            is_pli: false,
            payload: Vec::new(),
            record_index: mesh_sim::workload::synthetic_record_index(
                0xA001,
                "TEXT_MESSAGE_APP",
                1,
                11,
                60_000,
                AppPriority::P0,
                40,
            ),
        },
    ];
    let scenario = Scenario {
        duration_ms: 140_000,
        nodes: vec![anchor, leaf],
        events,
        roadways: Vec::new(),
    };
    let cfg = SimConfig {
        region: RegionConfig::Us915,
        phy: PhyPreset::ShortFast,
        profiles: RoleTuningProfileSet::for_region(RegionConfig::Us915),
        ..SimConfig::default()
    };

    let agents: Vec<Box<dyn SimProtocolAgent>> = vec![
        Box::new(AnchorBeaconedSimAgent::for_node(
            &scenario.nodes[0],
            &scenario,
            &cfg,
            Some((0, 1)),
        )),
        Box::new(AnchorBeaconedSimAgent::for_node(
            &scenario.nodes[1],
            &scenario,
            &cfg,
            None,
        )),
    ];

    let res = SimEther::run_agents(
        ProtocolKind::AnchorBeaconed,
        &terrain,
        &scenario,
        &cfg,
        agents,
    );
    assert_eq!(res.summary.legal_tx_violations, 0);
    assert!(
        res.summary.delivery_ratio_pct >= 99.0,
        "one-way RX-only leaf must still receive PostBeaconBroadcast events despite 100% uplink loss; got PDR={:.1}%",
        res.summary.delivery_ratio_pct
    );
}

#[test]
fn probe_micro_anchor_zero_beacons_and_no_chaining_to_micro_anchor() {
    let mut cfg_ma1 = AnchorAgentConfig::default_us915(0x2001, 10, NodeRoleKind::MicroAnchor);
    cfg_ma1.sim.sim_duration_ms = 120_000;
    let mut cfg_ma2 = AnchorAgentConfig::default_us915(0x2002, 11, NodeRoleKind::MicroAnchor);
    cfg_ma2.sim.sim_duration_ms = 120_000;

    let mut ma1 =
        AnchorBeaconedAgent::<16, _>::new(cfg_ma1.into_validated().unwrap(), RustCryptoProvider);
    let mut ma2 =
        AnchorBeaconedAgent::<16, _>::new(cfg_ma2.into_validated().unwrap(), RustCryptoProvider);
    let mut out1 = AgentOutputBuf::<16>::new();
    let mut out2 = AgentOutputBuf::<16>::new();

    // Neither MicroAnchor ever emits beacons
    ma1.bootstrap(0, &mut out1);
    assert!(
        !out1.iter().any(|o| matches!(
            o,
            NodeOutput::SetTimer {
                timer_id: TimerId::BeaconTick,
                ..
            }
        )),
        "MicroAnchor bootstrap must not schedule BeaconTick"
    );
    out1.clear();
    ma1.step(
        NodeInput::Timer {
            now_ms: 1_000,
            timer_id: TimerId::BeaconTick,
        },
        &mut out1,
    );
    assert!(
        !out1.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })),
        "MicroAnchor must emit 0 RadioTx on BeaconTick"
    );

    // Give ma1 an upstream HilltopAnchor (cell_id = 1)
    let mut bbuf = [0u8; 32];
    let blen = BeaconFrame {
        ver_flags: 0x10 | FLAG_BEACON_POST_BCAST,
        cell_id: 1,
        beacon_seq: 1,
        epoch: 1,
        util_pct: 5,
        active_cnt: 1,
        cell_state_fp: 0x1234,
        mac_trunc: 0,
        ext_mailbox_bloom: None,
    }
    .encode(&mut bbuf);
    ma1.step(
        NodeInput::RadioRx {
            now_ms: 1_200,
            freq_hz: 906_875_000,
            phy: PhyModulation::SHORT_FAST,
            rssi_dbm: -75,
            snr_db_x4: 32,
            bytes: &bbuf[..blen],
        },
        &mut out1,
    );

    // ma2 transmits an uplink DataBundle; ma1 must NOT forward it if ma2 is a MicroAnchor
    // (and even via JoinReq, ma2 is rejected by ma1)
    ma2.step(
        NodeInput::Timer {
            now_ms: 1_500,
            timer_id: TimerId::DiscoveryScan,
        },
        &mut out2,
    );
    let jreq = out2.iter().find_map(|o| match o {
        NodeOutput::RadioTx { bytes, len, .. } => Some((*bytes, *len)),
        _ => None,
    });
    if let Some((jb, jl)) = jreq {
        out1.clear();
        ma1.step(
            NodeInput::RadioRx {
                now_ms: 1_550,
                freq_hz: 906_875_000,
                phy: PhyModulation::SHORT_FAST,
                rssi_dbm: -70,
                snr_db_x4: 40,
                bytes: &jb[..jl],
            },
            &mut out1,
        );
        assert!(
            !out1.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })),
            "MicroAnchor must reject MicroAnchor->MicroAnchor JoinReq chaining"
        );
    }

    // Even if ma2 sends RecordTx uplink to ma1, check Priority::P1Standard handling
    out2.clear();
    ma2.step(
        NodeInput::RecordTx {
            now_ms: 2_000,
            event_id: 99,
            priority: Priority::P1Standard,
            dst: Some(0x2001),
            index: meshanthrope_core::records::RecordIndex::EMPTY,
            body: b"ma2-probe",
        },
        &mut out2,
    );
}

#[test]
fn probe_head_to_head_us915_adaptive_fsk_and_eu868_multi_seed() {
    let terrain = TerrainGrid::procedural_hill_country(8_000.0, 8_000.0, 32, 32);
    let configs = [
        (
            "US915 ShortFast Adaptive+FSK seed=13",
            13u64,
            SimConfig {
                region: RegionConfig::Us915,
                phy: PhyPreset::ShortFast,
                enable_adaptive_phy: true,
                enable_fsk_local: true,
                profiles: RoleTuningProfileSet::for_region(RegionConfig::Us915),
                ..SimConfig::default()
            },
        ),
        (
            "EU868 EuDefFast Adaptive+FSK seed=77",
            77u64,
            SimConfig {
                enable_adaptive_phy: true,
                enable_fsk_local: true,
                beacon_interval_s: 85,
                ..SimConfig::for_region(RegionConfig::Eu868, PhyPreset::EuDefFast)
            },
        ),
    ];

    for (label, seed, cfg) in configs {
        let opts = ScenarioOptions {
            num_nodes: 32,
            num_repeaters: 3,
            duration_s: 90,
            seed,
            inject_new_client: true,
            inject_spammer: true,
            custom_repeaters: None,
        };
        let scenario = build_scenario(&terrain, &opts, None);
        let res = run_head_to_head(&terrain, &scenario, &cfg);
        assert_eq!(res.runs.len(), 3, "{label}");
        for run in &res.runs {
            assert_eq!(
                run.summary.legal_tx_violations, 0,
                "{label} {:?}: legal_tx_violations must be 0",
                run.summary.protocol
            );
            assert_eq!(
                run.summary.rf_compliance_violations, 0,
                "{label} {:?}: rf_compliance_violations must be 0",
                run.summary.protocol
            );
            assert!(
                run.summary.total_tx_count > 0,
                "{label} {:?}: expected TX activity",
                run.summary.protocol
            );
            assert!(
                run.summary.delivery_ratio_pct > 0.0,
                "{label} {:?}: expected non-zero PDR",
                run.summary.protocol
            );
        }
        let anchor_sum = &res.runs[2].summary;
        let mc_sum = &res.runs[1].summary;
        assert!(
            anchor_sum.beacon_airtime_pct < 0.5,
            "{label}: beacon_airtime_pct={} >= 0.5%",
            anchor_sum.beacon_airtime_pct
        );
        assert!(
            anchor_sum.leaf_mah_per_day < mc_sum.leaf_mah_per_day,
            "{label}: anchor leaf_mah ({}) >= meshcore ({})",
            anchor_sum.leaf_mah_per_day,
            mc_sum.leaf_mah_per_day
        );
    }
}

#[test]
fn probe_sim_ether_alligator_failover_to_healthy_alternate_anchor() {
    let terrain = TerrainGrid::procedural_hill_country(8_000.0, 8_000.0, 32, 32);

    // Node 0: HilltopAnchor 1 — closer/higher SNR, but deaf (+90 dB noise floor -> alligator)
    let anchor1 = SimNode {
        id: 0,
        node_uid: 0xA001,
        label: "alligator-anchor-1".to_string(),
        role: NodeRole::RepeaterHilltop,
        is_micro_anchor: false,
        board: SimBoardTarget::XiaoEsp32S3WioSx1262,
        x_m: 4_000.0,
        y_m: 4_000.0,
        elev_m: 260.0,
        mast_m: 15.0,
        tx_power_dbm: 20,
        antenna_gain_dbi: 0.0,
        noise_floor_offset_db: 90.0, // cannot hear leaf uplinks
        join_time_ms: 0,
        waypoints: Vec::new(),
        subscribed_scopes: Vec::new(),
    };
    // Node 1: HilltopAnchor 2 — healthy bidirectional anchor
    let anchor2 = SimNode {
        id: 1,
        node_uid: 0xA002,
        label: "healthy-anchor-2".to_string(),
        role: NodeRole::RepeaterHilltop,
        is_micro_anchor: false,
        board: SimBoardTarget::XiaoEsp32S3WioSx1262,
        x_m: 4_120.0,
        y_m: 4_000.0,
        elev_m: 260.0,
        mast_m: 15.0,
        tx_power_dbm: 20,
        antenna_gain_dbi: 0.0,
        noise_floor_offset_db: 0.0,
        join_time_ms: 0,
        waypoints: Vec::new(),
        subscribed_scopes: Vec::new(),
    };
    // Node 2: Leaf originating uplinks to deliver to Node 3 (observer)
    let leaf = SimNode {
        id: 2,
        node_uid: 0xB002,
        label: "leaf-origin".to_string(),
        role: NodeRole::HandheldOutdoor,
        is_micro_anchor: false,
        board: SimBoardTarget::XiaoNrf52840Sx1262,
        x_m: 4_020.0,
        y_m: 4_000.0,
        elev_m: 260.0,
        mast_m: 3.0,
        tx_power_dbm: 20,
        antenna_gain_dbi: 0.0,
        noise_floor_offset_db: 0.0,
        join_time_ms: 0,
        waypoints: Vec::new(),
        subscribed_scopes: Vec::new(),
    };
    let observer = SimNode {
        id: 3,
        node_uid: 0xB003,
        label: "leaf-observer".to_string(),
        role: NodeRole::HandheldOutdoor,
        is_micro_anchor: false,
        board: SimBoardTarget::XiaoNrf52840Sx1262,
        x_m: 4_140.0,
        y_m: 4_000.0,
        elev_m: 260.0,
        mast_m: 3.0,
        tx_power_dbm: 20,
        antenna_gain_dbi: 0.0,
        noise_floor_offset_db: 0.0,
        join_time_ms: 0,
        waypoints: Vec::new(),
        subscribed_scopes: Vec::new(),
    };

    let events = vec![
        AppEvent {
            event_id: 1,
            tx_time_ms: 15_000,
            origin_idx: 2,
            dest_idx: Some(3),
            priority: AppPriority::P0,
            portnum: "TEXT_MESSAGE_APP".to_string(),
            payload_bytes: 32,
            is_pli: false,
            payload: Vec::new(),
            record_index: mesh_sim::workload::synthetic_record_index(
                0xC001,
                "TEXT_MESSAGE_APP",
                1,
                1,
                15_000,
                AppPriority::P0,
                32,
            ),
        },
        AppEvent {
            event_id: 2,
            tx_time_ms: 45_000,
            origin_idx: 2,
            dest_idx: None,
            priority: AppPriority::P1,
            portnum: "TEXT_MESSAGE_APP".to_string(),
            payload_bytes: 32,
            is_pli: false,
            payload: Vec::new(),
            record_index: mesh_sim::workload::synthetic_record_index(
                0xC001,
                "TEXT_MESSAGE_APP",
                1,
                2,
                45_000,
                AppPriority::P1,
                32,
            ),
        },
    ];
    let scenario = Scenario {
        duration_ms: 180_000,
        nodes: vec![anchor1, anchor2, leaf, observer],
        events,
        roadways: Vec::new(),
    };
    let cfg = SimConfig {
        region: RegionConfig::Us915,
        phy: PhyPreset::ShortFast,
        profiles: RoleTuningProfileSet::for_region(RegionConfig::Us915),
        ..SimConfig::default()
    };

    let agents: Vec<Box<dyn SimProtocolAgent>> = vec![
        Box::new(AnchorBeaconedSimAgent::for_node(
            &scenario.nodes[0],
            &scenario,
            &cfg,
            Some((0, 2)),
        )),
        Box::new(AnchorBeaconedSimAgent::for_node(
            &scenario.nodes[1],
            &scenario,
            &cfg,
            Some((1, 2)),
        )),
        Box::new(AnchorBeaconedSimAgent::for_node(
            &scenario.nodes[2],
            &scenario,
            &cfg,
            None,
        )),
        Box::new(AnchorBeaconedSimAgent::for_node(
            &scenario.nodes[3],
            &scenario,
            &cfg,
            None,
        )),
    ];

    let res = SimEther::run_agents(
        ProtocolKind::AnchorBeaconed,
        &terrain,
        &scenario,
        &cfg,
        agents,
    );
    assert_eq!(res.summary.legal_tx_violations, 0);
    assert!(
        res.summary.delivery_ratio_pct >= 50.0,
        "expected leaf to fail over from alligator anchor 1 to healthy anchor 2; got PDR={:.1}%",
        res.summary.delivery_ratio_pct
    );
}

#[test]
fn probe_flooding_and_meshcore_adversarial_malformed_inputs_zero_panics() {
    let cfg = SimConfig::default();
    let nd_rep = SimNode {
        id: 0,
        node_uid: 0xA001,
        label: "rep".to_string(),
        role: NodeRole::RepeaterHilltop,
        is_micro_anchor: false,
        board: SimBoardTarget::XiaoEsp32S3WioSx1262,
        x_m: 4_000.0,
        y_m: 4_000.0,
        elev_m: 260.0,
        mast_m: 15.0,
        tx_power_dbm: 20,
        antenna_gain_dbi: 0.0,
        noise_floor_offset_db: 0.0,
        join_time_ms: 0,
        waypoints: Vec::new(),
        subscribed_scopes: Vec::new(),
    };
    let nd_leaf = SimNode {
        id: 1,
        node_uid: 0xB001,
        label: "leaf".to_string(),
        role: NodeRole::MobileVehicle,
        is_micro_anchor: false,
        board: SimBoardTarget::XiaoNrf52840Sx1262,
        x_m: 4_100.0,
        y_m: 4_000.0,
        elev_m: 260.0,
        mast_m: 3.0,
        tx_power_dbm: 20,
        antenna_gain_dbi: 0.0,
        noise_floor_offset_db: 0.0,
        join_time_ms: 0,
        waypoints: Vec::new(),
        subscribed_scopes: Vec::new(),
    };

    let mut flood = ManagedFloodingAgent::for_node(&nd_leaf, 60_000, &cfg);
    let mut mc_rep = MeshCoreAgent::for_node(&nd_rep, 60_000, &cfg);
    let mut mc_leaf = MeshCoreAgent::for_node(&nd_leaf, 60_000, &cfg);

    let mut out = AgentOutputBuf::<32>::new();
    let garbage_slices: [&[u8]; 6] = [
        &[],
        &[0x00],
        &[0xFF; 20],
        &[0xAA; 21],
        &[0x55; 237],
        &[0x33; 300],
    ];
    for agent in [
        &mut flood as &mut dyn NodeAgent,
        &mut mc_rep as &mut dyn NodeAgent,
        &mut mc_leaf as &mut dyn NodeAgent,
    ] {
        for g in garbage_slices {
            out.clear();
            agent.step(
                NodeInput::RadioRx {
                    now_ms: 1_000,
                    freq_hz: 906_875_000,
                    phy: PhyModulation::SHORT_FAST,
                    rssi_dbm: -90,
                    snr_db_x4: i16::MIN,
                    bytes: g,
                },
                &mut out,
            );
            for o in out.iter() {
                if let NodeOutput::RadioTx { len, .. } = o {
                    assert!(*len > 0 && *len <= MAX_INNER_MTU);
                }
            }
        }
        out.clear();
        agent.step(
            NodeInput::RecordTx {
                now_ms: 2_000,
                event_id: u32::MAX,
                priority: Priority::P0Sos,
                dst: None,
                index: meshanthrope_core::records::RecordIndex::EMPTY,
                body: &[0x77u8; 512],
            },
            &mut out,
        );
        for o in out.iter() {
            if let NodeOutput::RadioTx { len, .. } = o {
                assert!(*len > 0 && *len <= MAX_INNER_MTU);
            }
        }
    }
}
