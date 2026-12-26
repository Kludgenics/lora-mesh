use mesh_sim::agents::RadioAdmission;
use mesh_sim::{
    agents::{
        meshtastic_channel::{Channel, Psk},
        ExperimentalMeshtasticAgent, ManagedFloodingAgent, SimProtocolAgent,
    },
    protocols::{run_protocol, ProtocolKind, RoleTuningProfileSet, SimConfig},
    radio::{PhyPreset, RegionConfig},
    sim_ether::SimEther,
    terrain::TerrainGrid,
    workload::{AppEvent, AppPriority, NodeRole, Scenario, SimBoardTarget, SimNode},
};
use meshanthrope_core::agent::{AgentStats, NodeAgent, NodeInput, OutputSink, TxId, TxTelemetry};
use meshtastic_forwarding::Role;
use std::sync::{Arc, Mutex};
fn node(id: usize) -> SimNode {
    SimNode {
        id,
        node_uid: id as u32 + 1,
        label: format!("n{id}"),
        role: NodeRole::HandheldOutdoor,
        is_micro_anchor: false,
        board: SimBoardTarget::XiaoNrf52840Sx1262,
        x_m: 4000.0 + id as f64 * 10.0,
        y_m: 4000.0,
        elev_m: 260.0,
        mast_m: 3.0,
        tx_power_dbm: 14,
        antenna_gain_dbi: 0.0,
        noise_floor_offset_db: 0.0,
        join_time_ms: 0,
        waypoints: vec![],
        subscribed_scopes: Vec::new(),
    }
}

struct ObserveAdmission {
    agent: ExperimentalMeshtasticAgent,
    results: Arc<Mutex<Vec<RadioAdmission>>>,
}
impl NodeAgent for ObserveAdmission {
    fn step(&mut self, input: NodeInput<'_>, out: &mut dyn OutputSink) {
        self.agent.step(input, out);
    }
    fn last_tx_telemetry(&self) -> Option<TxTelemetry> {
        self.agent.last_tx_telemetry()
    }
    fn telemetry_stats(&self) -> AgentStats {
        self.agent.telemetry_stats()
    }
}
impl SimProtocolAgent for ObserveAdmission {
    fn bootstrap(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        self.agent.bootstrap(now_ms, out);
    }
    fn radio_admission(
        &mut self,
        now_ms: u64,
        tx_id: TxId,
        result: RadioAdmission,
        out: &mut dyn OutputSink,
    ) {
        self.results.lock().unwrap().push(result);
        self.agent.radio_admission(now_ms, tx_id, result, out);
    }
}

#[test]
fn sim_ether_reports_permanent_regulatory_denial_to_meshtastic_agent() {
    let terrain = TerrainGrid::procedural_hill_country(8000.0, 8000.0, 32, 32);
    let mut sender = node(0);
    sender.antenna_gain_dbi = 80.0;
    let scenario = Scenario {
        duration_ms: 5000,
        nodes: vec![sender, node(1)],
        events: vec![AppEvent {
            event_id: 42,
            tx_time_ms: 1000,
            origin_idx: 0,
            dest_idx: Some(1),
            priority: AppPriority::P1,
            portnum: "synthetic".into(),
            payload_bytes: 12,
            is_pli: false,
            payload: Vec::new(),
            record_index: mesh_sim::workload::synthetic_record_index(
                1,
                "TEXT_MESSAGE_APP",
                1,
                42,
                1000,
                AppPriority::P1,
                12,
            ),
        }],
        roadways: vec![],
    };
    let cfg = SimConfig::for_region(RegionConfig::Eu868, PhyPreset::ShortFast);
    let results = Arc::new(Mutex::new(Vec::new()));
    let agents: Vec<Box<dyn SimProtocolAgent>> = scenario
        .nodes
        .iter()
        .map(|n| {
            Box::new(ObserveAdmission {
                agent: ExperimentalMeshtasticAgent::new(
                    n.node_uid,
                    0,
                    scenario.duration_ms,
                    cfg.region,
                    cfg.phy.to_modulation(),
                    Role::Client,
                )
                .with_channel(Channel::new(b"simulation", Psk::Aes128([7; 16]))),
                results: results.clone(),
            }) as Box<dyn SimProtocolAgent>
        })
        .collect();
    let actual = SimEther::run_agents(
        ProtocolKind::ExperimentalMeshtastic,
        &terrain,
        &scenario,
        &cfg,
        agents,
    );
    assert!(actual.summary.legal_tx_violations > 0);
    let results = results.lock().unwrap();
    assert!(results
        .iter()
        .any(|result| matches!(result, RadioAdmission::Rejected(_))));
    assert!(!results
        .iter()
        .any(|result| matches!(result, RadioAdmission::Accepted)));
    assert_eq!(actual.summary.total_tx_count, 0);
}
#[test]
fn sim_ether_experimental_mode_is_legal_and_delivers_in_both_regions() {
    let terrain = TerrainGrid::procedural_hill_country(8000.0, 8000.0, 32, 32);
    let scenario = Scenario {
        duration_ms: 10_000,
        nodes: vec![node(0), node(1)],
        events: vec![AppEvent {
            event_id: 42,
            tx_time_ms: 1000,
            origin_idx: 0,
            dest_idx: Some(1),
            priority: AppPriority::P1,
            portnum: "synthetic".into(),
            payload_bytes: 12,
            is_pli: false,
            payload: Vec::new(),
            record_index: mesh_sim::workload::synthetic_record_index(
                1,
                "TEXT_MESSAGE_APP",
                1,
                42,
                1000,
                AppPriority::P1,
                12,
            ),
        }],
        roadways: vec![],
    };
    for region in [RegionConfig::Eu868, RegionConfig::Us915] {
        let cfg = SimConfig {
            region,
            phy: if region == RegionConfig::Eu868 {
                PhyPreset::ShortFast
            } else {
                PhyPreset::ShortTurbo
            },
            profiles: RoleTuningProfileSet::for_region(region),
            ..SimConfig::default()
        };
        let agents: Vec<Box<dyn SimProtocolAgent>> = scenario
            .nodes
            .iter()
            .map(|n| {
                Box::new(ExperimentalMeshtasticAgent::new(
                    n.node_uid,
                    0,
                    scenario.duration_ms,
                    region,
                    cfg.phy.to_modulation(),
                    Role::Client,
                )) as Box<dyn SimProtocolAgent>
            })
            .collect();
        let actual = SimEther::run_agents(
            ProtocolKind::ExperimentalMeshtastic,
            &terrain,
            &scenario,
            &cfg,
            agents,
        );
        let agents: Vec<Box<dyn SimProtocolAgent>> = scenario
            .nodes
            .iter()
            .map(|n| {
                Box::new(ManagedFloodingAgent::for_node(
                    n,
                    scenario.duration_ms,
                    &cfg,
                )) as Box<dyn SimProtocolAgent>
            })
            .collect();
        let baseline = SimEther::run_agents(
            ProtocolKind::ManagedFlooding,
            &terrain,
            &scenario,
            &cfg,
            agents,
        );
        assert_eq!(actual.summary.legal_tx_violations, 0, "{region:?}");
        assert_eq!(actual.summary.phy_mismatch_drops, 0);
        assert!(
            actual.summary.total_tx_count > 0,
            "{region:?}: no transmission"
        );
        assert!(
            actual.summary.delivery_ratio_pct >= 99.0,
            "{region:?}: delivery {}",
            actual.summary.delivery_ratio_pct
        );
        assert!(
            actual.summary.delivery_ratio_pct >= baseline.summary.delivery_ratio_pct,
            "{region:?}: actual {:?}, baseline {:?}",
            actual.summary.delivery_ratio_pct,
            baseline.summary.delivery_ratio_pct
        );
        assert!(
            actual.summary.shadowed_indoor_reconstruction_pct
                >= baseline.summary.shadowed_indoor_reconstruction_pct
        );
        let channel = Channel::new(b"simulation", Psk::Aes128([7; 16]));
        let agents: Vec<Box<dyn SimProtocolAgent>> = scenario
            .nodes
            .iter()
            .map(|n| {
                Box::new(
                    ExperimentalMeshtasticAgent::new(
                        n.node_uid,
                        0,
                        scenario.duration_ms,
                        region,
                        cfg.phy.to_modulation(),
                        Role::Client,
                    )
                    .with_channel(channel.clone()),
                ) as Box<dyn SimProtocolAgent>
            })
            .collect();
        let encrypted = SimEther::run_agents(
            ProtocolKind::ExperimentalMeshtastic,
            &terrain,
            &scenario,
            &cfg,
            agents,
        );
        assert_eq!(encrypted.summary.legal_tx_violations, 0, "{region:?}");
        assert_eq!(encrypted.summary.phy_mismatch_drops, 0, "{region:?}");
        assert!(
            encrypted.summary.delivery_ratio_pct >= 99.0,
            "{region:?}: encrypted delivery {}",
            encrypted.summary.delivery_ratio_pct
        );
        assert!(
            encrypted.summary.total_tx_count >= 2,
            "{region:?}: expected data and routing ACK"
        );
        let factory = run_protocol(
            ProtocolKind::ExperimentalMeshtastic,
            &terrain,
            &scenario,
            &cfg,
        );
        assert_eq!(factory.summary.legal_tx_violations, 0);
        assert_eq!(factory.summary.phy_mismatch_drops, 0);
        assert!(factory.summary.delivery_ratio_pct >= 99.0);
        assert!(factory.summary.total_tx_count >= 2);
    }
}
