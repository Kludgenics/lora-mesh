//! Black-box acceptance tests for the byte-only `NodeAgent` seam,
//! `AnchorBeaconedAgent`, `ManagedFloodingAgent`, `MeshCoreAgent`,
//! `NodeRadioState::authorize_tx_at_freq`, and `SimEther` (`run_agents` + `run_head_to_head`).
//!
//! Requirements verified (`ORIGINAL_REQUEST.md` R1 & R3):
//! 1. Strict `RadioMode::RxListen` gating & preamble-to-end coverage in `SimEther`:
//!    - `Sleep` and `Cad` receive 0 `RadioRx` bytes even when physically audible.
//!    - Late `RxListen` (`since_ms > tx.start_ms`) and early `Sleep` / `until_ms < tx.end_ms`
//!      receive 0 `RadioRx` bytes; `RxListen` lease extension preserves `since_ms`.
//!    - Mismatched `freq_hz` (EU868 discovery vs working) or mismatched `phy` receives 0
//!      `RadioRx` bytes; matching `(freq_hz, phy)` receives exact raw bytes `<= 237 B`.
//! 2. Fail-closed `check_tx_legal` gating in `SimEther` & `AnchorBeaconedAgent`:
//!    - `SimRegime::Unknown`, out-of-band `freq_hz`, excessive `tx_power`, EU868 `SHORT_TURBO`,
//!      US915 1-ch `LONG_FAST`, duty cycle / dwell exhaustion, and `len > 237` fail closed
//!      (`0` packets delivered on air; `legal_tx_violations` incremented if injected by rogue `NodeAgent`).
//! 3. Byte-only `NodeAgent` parity across `AnchorBeaconedSimAgent`, `ManagedFloodingAgent`,
//!    and `MeshCoreAgent` (`<= 237 B` frames, `AppDeliver`, `SimEther` execution).

use std::sync::{Arc, Mutex};

use mesh_sim::agents::{
    AnchorBeaconedSimAgent, ManagedFloodingAgent, MeshCoreAgent, SimProtocolAgent,
};
use mesh_sim::protocols::{run_head_to_head, ProtocolKind, RoleTuningProfileSet, SimConfig};
use mesh_sim::radio::{NodeRadioState, PhyPreset, RegionConfig};
use mesh_sim::sim_ether::SimEther;
use mesh_sim::terrain::TerrainGrid;
use mesh_sim::workload::{
    build_scenario, AppEvent, AppPriority, NodeRole, Scenario, ScenarioOptions, SimBoardTarget,
    SimNode,
};
use meshanthrope_core::agent::{
    AgentOutputBuf, AnchorAgentConfig, AnchorBeaconedAgent, NodeAgent, NodeInput, NodeOutput,
    OutputSink, RadioMode, TimerId, TxId,
};
use meshanthrope_core::boards::BoardTarget;
use meshanthrope_core::codec::MAX_INNER_MTU;
use meshanthrope_core::dtn::Priority;
use meshanthrope_core::reconcile::NodeRoleKind;
use meshanthrope_core::regulatory::{SimRegime, TxLegalError, MAX_US_FHSS_DWELL_US};
use meshanthrope_core::toa::PhyModulation;
use meshanthrope_crypto::RustCryptoProvider;

struct VecSink(Vec<NodeOutput>);

impl VecSink {
    fn new() -> Self {
        Self(Vec::new())
    }
}

impl OutputSink for VecSink {
    fn push(&mut self, output: NodeOutput) -> bool {
        self.0.push(output);
        true
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RecordedRx {
    node_idx: usize,
    now_ms: u64,
    freq_hz: u32,
    phy: PhyModulation,
    bytes: Vec<u8>,
}

struct ScriptedTxAgent {
    freq_hz: u32,
    phy: PhyModulation,
    tx_power_cb: i16,
    payload: Vec<u8>,
    reported_len: Option<usize>,
    listen_mode: RadioMode,
}

impl NodeAgent for ScriptedTxAgent {
    fn step(&mut self, input: NodeInput<'_>, out: &mut dyn OutputSink) {
        if let NodeInput::RecordTx {
            event_id,
            index,
            body,
            ..
        } = input
        {
            if let Ok(envelope) = meshanthrope_core::records::RecordEnvelope::new(index, body) {
                let _ = out.push(NodeOutput::RecordDeliver { event_id, envelope });
            }
            let mut buf = [0u8; MAX_INNER_MTU];
            let copy_len = self.payload.len().min(MAX_INNER_MTU);
            buf[..copy_len].copy_from_slice(&self.payload[..copy_len]);
            let _ = out.push(NodeOutput::RadioTx {
                tx_id: TxId::from_sequence(u64::from(event_id)),
                freq_hz: self.freq_hz,
                phy: self.phy,
                tx_power_cb: self.tx_power_cb,
                bytes: buf,
                len: self.reported_len.unwrap_or(self.payload.len()),
            });
        }
    }
}

impl SimProtocolAgent for ScriptedTxAgent {
    fn bootstrap(&mut self, _now_ms: u64, out: &mut dyn OutputSink) {
        let _ = out.push(NodeOutput::SetRadioMode(self.listen_mode));
    }
}

#[derive(Clone)]
enum RxSchedule {
    SleepOnly,
    CadAtBoot,
    LateListen {
        start_ms: u64,
        until_ms: u64,
        freq_hz: u32,
        phy: PhyModulation,
    },
    EarlySleep {
        until_ms: u64,
        sleep_at_ms: u64,
        freq_hz: u32,
        phy: PhyModulation,
    },
    Listen {
        freq_hz: u32,
        phy: PhyModulation,
        until_ms: u64,
    },
    ListenThenExtend {
        freq_hz: u32,
        phy: PhyModulation,
        initial_until_ms: u64,
        extend_at_ms: u64,
        extended_until_ms: u64,
    },
}

struct ScriptedRxAgent {
    node_idx: usize,
    schedule: RxSchedule,
    received: Arc<Mutex<Vec<RecordedRx>>>,
}

impl NodeAgent for ScriptedRxAgent {
    fn step(&mut self, input: NodeInput<'_>, out: &mut dyn OutputSink) {
        match input {
            NodeInput::Timer {
                timer_id: TimerId::Custom { tag, .. },
                ..
            } => match (&self.schedule, tag) {
                (
                    RxSchedule::LateListen {
                        until_ms,
                        freq_hz,
                        phy,
                        ..
                    },
                    1,
                ) => {
                    let _ = out.push(NodeOutput::SetRadioMode(RadioMode::RxListen {
                        freq_hz: *freq_hz,
                        phy: *phy,
                        until_ms: *until_ms,
                    }));
                }
                (RxSchedule::EarlySleep { .. }, 2) => {
                    let _ = out.push(NodeOutput::SetRadioMode(RadioMode::Sleep));
                }
                (
                    RxSchedule::ListenThenExtend {
                        freq_hz,
                        phy,
                        extended_until_ms,
                        ..
                    },
                    3,
                ) => {
                    let _ = out.push(NodeOutput::SetRadioMode(RadioMode::RxListen {
                        freq_hz: *freq_hz,
                        phy: *phy,
                        until_ms: *extended_until_ms,
                    }));
                }
                _ => {}
            },
            NodeInput::RadioRx {
                now_ms,
                freq_hz,
                phy,
                bytes,
                ..
            } => {
                self.received.lock().unwrap().push(RecordedRx {
                    node_idx: self.node_idx,
                    now_ms,
                    freq_hz,
                    phy,
                    bytes: bytes.to_vec(),
                });
                if let Ok(envelope) = meshanthrope_core::records::RecordEnvelope::new(
                    meshanthrope_core::records::RecordIndex::EMPTY,
                    &[],
                ) {
                    let _ = out.push(NodeOutput::RecordDeliver {
                        event_id: 1,
                        envelope,
                    });
                }
            }
            _ => {}
        }
    }
}

impl SimProtocolAgent for ScriptedRxAgent {
    fn bootstrap(&mut self, _now_ms: u64, out: &mut dyn OutputSink) {
        match self.schedule {
            RxSchedule::SleepOnly => {
                let _ = out.push(NodeOutput::SetRadioMode(RadioMode::Sleep));
            }
            RxSchedule::CadAtBoot => {
                let _ = out.push(NodeOutput::SetRadioMode(RadioMode::Cad));
            }
            RxSchedule::LateListen { start_ms, .. } => {
                let _ = out.push(NodeOutput::SetRadioMode(RadioMode::Sleep));
                let _ = out.push(NodeOutput::SetTimer {
                    at_ms: start_ms,
                    timer_id: TimerId::Custom { tag: 1, arg: 0 },
                });
            }
            RxSchedule::EarlySleep {
                until_ms,
                sleep_at_ms,
                freq_hz,
                phy,
            } => {
                let _ = out.push(NodeOutput::SetRadioMode(RadioMode::RxListen {
                    freq_hz,
                    phy,
                    until_ms,
                }));
                let _ = out.push(NodeOutput::SetTimer {
                    at_ms: sleep_at_ms,
                    timer_id: TimerId::Custom { tag: 2, arg: 0 },
                });
            }
            RxSchedule::Listen {
                freq_hz,
                phy,
                until_ms,
            } => {
                let _ = out.push(NodeOutput::SetRadioMode(RadioMode::RxListen {
                    freq_hz,
                    phy,
                    until_ms,
                }));
            }
            RxSchedule::ListenThenExtend {
                freq_hz,
                phy,
                initial_until_ms,
                extend_at_ms,
                ..
            } => {
                let _ = out.push(NodeOutput::SetRadioMode(RadioMode::RxListen {
                    freq_hz,
                    phy,
                    until_ms: initial_until_ms,
                }));
                let _ = out.push(NodeOutput::SetTimer {
                    at_ms: extend_at_ms,
                    timer_id: TimerId::Custom { tag: 3, arg: 0 },
                });
            }
        }
    }
}

fn make_core_agent(cfg: AnchorAgentConfig) -> Box<AnchorBeaconedAgent<64, RustCryptoProvider>> {
    let mut agent = Box::new(
        AnchorBeaconedAgent::<64, RustCryptoProvider>::zeroed_placeholder(RustCryptoProvider),
    );
    agent.reset_with_config(cfg.into_validated().unwrap(), RustCryptoProvider);
    agent
}

fn make_sim_node(id: usize, uid: u32, role: NodeRole) -> SimNode {
    SimNode {
        id,
        node_uid: uid,
        label: format!("n-{id}"),
        role,
        is_micro_anchor: false,
        board: if role == NodeRole::RepeaterHilltop {
            SimBoardTarget::XiaoEsp32S3WioSx1262
        } else {
            SimBoardTarget::XiaoNrf52840Sx1262
        },
        x_m: 4_000.0 + (id as f64) * 15.0,
        y_m: 4_000.0,
        elev_m: 260.0,
        mast_m: if role == NodeRole::RepeaterHilltop {
            15.0
        } else {
            3.0
        },
        tx_power_dbm: 14,
        antenna_gain_dbi: 0.0,
        noise_floor_offset_db: 0.0,
        join_time_ms: 0,
        waypoints: Vec::new(),
        subscribed_scopes: Vec::new(),
    }
}

fn make_single_tx_scenario(
    num_nodes: usize,
    tx_power_dbm: i32,
    tx_time_ms: u64,
    payload_bytes: usize,
) -> Scenario {
    let mut nodes: Vec<SimNode> = (0..num_nodes)
        .map(|i| {
            let mut nd = make_sim_node(
                i,
                0x1000 + i as u32,
                if i == 0 {
                    NodeRole::RepeaterHilltop
                } else {
                    NodeRole::HandheldOutdoor
                },
            );
            nd.tx_power_dbm = tx_power_dbm;
            nd
        })
        .collect();
    // Ensure node 0 is high-SNR audible to all receivers
    nodes[0].tx_power_dbm = tx_power_dbm;
    Scenario {
        duration_ms: 15_000,
        nodes,
        events: vec![AppEvent {
            event_id: 1,
            tx_time_ms,
            origin_idx: 0,
            dest_idx: None,
            priority: AppPriority::P1,
            portnum: "TEXT_MESSAGE_APP".to_string(),
            payload_bytes,
            is_pli: false,
            payload: Vec::new(),
            record_index: mesh_sim::workload::synthetic_record_index(
                1,
                "TEXT_MESSAGE_APP",
                1,
                1,
                tx_time_ms,
                AppPriority::P1,
                payload_bytes,
            ),
        }],
        roadways: Vec::new(),
    }
}

#[test]
fn sim_ether_enforces_rx_listen_gating_and_preamble_to_end_coverage() {
    let terrain = TerrainGrid::procedural_hill_country(8_000.0, 8_000.0, 32, 32);
    let phy = PhyPreset::EuDefFast; // SF7 / 125 kHz -> 200 B ToA ~ 302 ms
    let payload: Vec<u8> = (0..200).map(|i| ((i * 7) ^ 0x5A) as u8).collect();
    let tx_start_ms = 2_000u64;
    let toa_ms = (phy.toa_us(payload.len()) / 1000).max(1);
    let tx_end_ms = tx_start_ms + toa_ms;
    assert!(
        toa_ms >= 100,
        "expected >= 100 ms ToA for mid-frame tests, got {toa_ms}"
    );

    let scenario = make_single_tx_scenario(8, 14, tx_start_ms, payload.len());
    let cfg = SimConfig::for_region(RegionConfig::Eu868, phy);
    let freq = cfg.region.default_freq_hz(); // 869_525_000
    let phy_mod = phy.to_modulation();

    let received = Arc::new(Mutex::new(Vec::new()));
    let agents: Vec<Box<dyn SimProtocolAgent>> = vec![
        // Node 0: transmitter
        Box::new(ScriptedTxAgent {
            freq_hz: freq,
            phy: phy_mod,
            tx_power_cb: (scenario.nodes[0].tx_power_dbm * 100) as i16,
            payload: payload.clone(),
            reported_len: None,
            listen_mode: RadioMode::Sleep,
        }),
        // Node 1: permanently in RadioMode::Sleep -> 0 RadioRx
        Box::new(ScriptedRxAgent {
            node_idx: 1,
            schedule: RxSchedule::SleepOnly,
            received: Arc::clone(&received),
        }),
        // Node 2: in RadioMode::Cad -> 0 RadioRx
        Box::new(ScriptedRxAgent {
            node_idx: 2,
            schedule: RxSchedule::CadAtBoot,
            received: Arc::clone(&received),
        }),
        // Node 3: enters RxListen after tx_start_ms (missed preamble) -> 0 RadioRx
        Box::new(ScriptedRxAgent {
            node_idx: 3,
            schedule: RxSchedule::LateListen {
                start_ms: tx_start_ms + 5,
                until_ms: tx_end_ms + 500,
                freq_hz: freq,
                phy: phy_mod,
            },
            received: Arc::clone(&received),
        }),
        // Node 4: transitions to Sleep mid-frame (before tx_end_ms) -> 0 RadioRx
        Box::new(ScriptedRxAgent {
            node_idx: 4,
            schedule: RxSchedule::EarlySleep {
                until_ms: tx_end_ms + 500,
                sleep_at_ms: tx_start_ms + toa_ms / 2,
                freq_hz: freq,
                phy: phy_mod,
            },
            received: Arc::clone(&received),
        }),
        // Node 5: RxListen until_ms expires before tx_end_ms -> 0 RadioRx
        Box::new(ScriptedRxAgent {
            node_idx: 5,
            schedule: RxSchedule::Listen {
                freq_hz: freq,
                phy: phy_mod,
                until_ms: tx_end_ms - 1,
            },
            received: Arc::clone(&received),
        }),
        // Node 6: exact [tx_start_ms, tx_end_ms] coverage -> receives exact 200 B
        Box::new(ScriptedRxAgent {
            node_idx: 6,
            schedule: RxSchedule::Listen {
                freq_hz: freq,
                phy: phy_mod,
                until_ms: tx_end_ms,
            },
            received: Arc::clone(&received),
        }),
        // Node 7: extends active RxListen mid-frame without resetting preamble -> receives exact 200 B
        Box::new(ScriptedRxAgent {
            node_idx: 7,
            schedule: RxSchedule::ListenThenExtend {
                freq_hz: freq,
                phy: phy_mod,
                initial_until_ms: tx_start_ms + 40,
                extend_at_ms: tx_start_ms + 20,
                extended_until_ms: tx_end_ms + 100,
            },
            received: Arc::clone(&received),
        }),
    ];

    let res = SimEther::run_agents(
        ProtocolKind::AnchorBeaconed,
        &terrain,
        &scenario,
        &cfg,
        agents,
    );
    assert_eq!(res.summary.total_tx_count, 1);
    assert_eq!(res.summary.legal_tx_violations, 0);

    let recs = received.lock().unwrap();
    let rx_nodes: Vec<usize> = recs.iter().map(|r| r.node_idx).collect();
    assert_eq!(
        rx_nodes,
        vec![6, 7],
        "only nodes 6 & 7 with continuous [tx.start_ms, tx.end_ms] RxListen may receive bytes; got {rx_nodes:?}"
    );
    for r in recs.iter() {
        assert_eq!(r.freq_hz, freq);
        assert_eq!(r.phy, phy_mod);
        assert_eq!(r.bytes, payload);
        assert!(r.bytes.len() <= MAX_INNER_MTU);
    }
}

#[test]
fn sim_ether_rejects_mismatched_freq_or_phy_and_delivers_exact_bytes_on_match() {
    let terrain = TerrainGrid::procedural_hill_country(8_000.0, 8_000.0, 32, 32);
    let phy = PhyPreset::EuDefFast;
    let payload: Vec<u8> = (0..180).map(|i| ((i * 3) ^ 0xA7) as u8).collect();
    let scenario = make_single_tx_scenario(4, 14, 2_000, payload.len());
    let cfg = SimConfig::for_region(RegionConfig::Eu868, phy);
    let working_freq = cfg.region.default_freq_hz(); // 869_525_000
    let discovery_freq = cfg.region.discovery_freq_hz(); // 868_100_000

    let received = Arc::new(Mutex::new(Vec::new()));
    let agents: Vec<Box<dyn SimProtocolAgent>> = vec![
        Box::new(ScriptedTxAgent {
            freq_hz: working_freq,
            phy: phy.to_modulation(),
            tx_power_cb: (scenario.nodes[0].tx_power_dbm * 100) as i16,
            payload: payload.clone(),
            reported_len: None,
            listen_mode: RadioMode::Sleep,
        }),
        // Node 1: listening on EU868 discovery frequency (868.1 MHz) instead of working (869.525 MHz)
        Box::new(ScriptedRxAgent {
            node_idx: 1,
            schedule: RxSchedule::Listen {
                freq_hz: discovery_freq,
                phy: PhyModulation::EU_DEF_FAST,
                until_ms: 10_000,
            },
            received: Arc::clone(&received),
        }),
        // Node 2: listening on matching working freq but mismatched PHY (SHORT_FAST != EU_DEF_FAST)
        Box::new(ScriptedRxAgent {
            node_idx: 2,
            schedule: RxSchedule::Listen {
                freq_hz: working_freq,
                phy: PhyModulation::SHORT_FAST,
                until_ms: 10_000,
            },
            received: Arc::clone(&received),
        }),
        // Node 3: matching (freq_hz, phy)
        Box::new(ScriptedRxAgent {
            node_idx: 3,
            schedule: RxSchedule::Listen {
                freq_hz: working_freq,
                phy: PhyModulation::EU_DEF_FAST,
                until_ms: 10_000,
            },
            received: Arc::clone(&received),
        }),
    ];

    let res = SimEther::run_agents(
        ProtocolKind::AnchorBeaconed,
        &terrain,
        &scenario,
        &cfg,
        agents,
    );
    assert_eq!(res.summary.total_tx_count, 1);
    assert_eq!(res.summary.legal_tx_violations, 0);

    let recs = received.lock().unwrap();
    assert_eq!(
        recs.len(),
        1,
        "expected only node 3 to decode; got {recs:?}"
    );
    assert_eq!(recs[0].node_idx, 3);
    assert_eq!(recs[0].freq_hz, working_freq);
    assert_eq!(recs[0].phy, PhyModulation::EU_DEF_FAST);
    assert_eq!(recs[0].bytes, payload);
}

#[test]
fn sim_ether_blocks_rogue_node_agent_illegal_tx_and_increments_legal_tx_violations() {
    let terrain = TerrainGrid::procedural_hill_country(8_000.0, 8_000.0, 32, 32);
    let payload = vec![0x33u8; 64];

    struct RogueCase {
        label: &'static str,
        region: RegionConfig,
        cfg_phy: PhyPreset,
        tx_power_dbm: i32,
        tx_freq_hz: u32,
        tx_phy: PhyModulation,
        reported_len: Option<usize>,
    }

    let cases = [
        RogueCase {
            label: "US915 out-of-band 433.92 MHz",
            region: RegionConfig::Us915,
            cfg_phy: PhyPreset::ShortFast,
            tx_power_dbm: 20,
            tx_freq_hz: 433_920_000,
            tx_phy: PhyModulation::SHORT_FAST,
            reported_len: None,
        },
        RogueCase {
            label: "US915 excessive TX power +40 dBm",
            region: RegionConfig::Us915,
            cfg_phy: PhyPreset::ShortFast,
            tx_power_dbm: 40,
            tx_freq_hz: 902_500_000,
            tx_phy: PhyModulation::SHORT_FAST,
            reported_len: None,
        },
        RogueCase {
            label: "EU868 SHORT_TURBO (500 kHz)",
            region: RegionConfig::Eu868,
            cfg_phy: PhyPreset::ShortTurbo,
            tx_power_dbm: 14,
            tx_freq_hz: 869_525_000,
            tx_phy: PhyModulation::SHORT_TURBO,
            reported_len: None,
        },
        RogueCase {
            label: "US915 1-ch LONG_FAST",
            region: RegionConfig::Us915,
            cfg_phy: PhyPreset::LongFast,
            tx_power_dbm: 20,
            tx_freq_hz: 906_875_000,
            tx_phy: PhyModulation::LONG_FAST,
            reported_len: None,
        },
        RogueCase {
            label: "Oversized len > 237 B",
            region: RegionConfig::Us915,
            cfg_phy: PhyPreset::ShortFast,
            tx_power_dbm: 20,
            tx_freq_hz: 902_500_000,
            tx_phy: PhyModulation::SHORT_FAST,
            reported_len: Some(MAX_INNER_MTU + 1),
        },
    ];

    for c in cases {
        let scenario = make_single_tx_scenario(2, c.tx_power_dbm, 2_000, payload.len());
        let cfg = SimConfig::for_region(c.region, c.cfg_phy);
        let received = Arc::new(Mutex::new(Vec::new()));
        let agents: Vec<Box<dyn SimProtocolAgent>> = vec![
            Box::new(ScriptedTxAgent {
                freq_hz: c.tx_freq_hz,
                phy: c.tx_phy,
                tx_power_cb: (c.tx_power_dbm * 100) as i16,
                payload: payload.clone(),
                reported_len: c.reported_len,
                listen_mode: RadioMode::Sleep,
            }),
            Box::new(ScriptedRxAgent {
                node_idx: 1,
                schedule: RxSchedule::Listen {
                    freq_hz: c.tx_freq_hz,
                    phy: c.tx_phy,
                    until_ms: 10_000,
                },
                received: Arc::clone(&received),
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
            "{}: rogue RadioTx must not go on air",
            c.label
        );
        assert_eq!(
            res.summary.legal_tx_violations, 1,
            "{}: rogue RadioTx must increment legal_tx_violations",
            c.label
        );
        assert_eq!(
            res.summary.rf_compliance_violations, 1,
            "{}: rogue RadioTx must increment rf_compliance_violations",
            c.label
        );
        assert!(
            received.lock().unwrap().is_empty(),
            "{}: audible receiver must receive 0 bytes from blocked rogue TX",
            c.label
        );
    }
}

#[test]
fn anchor_agent_fails_closed_on_illegal_rf_configurations() {
    let mut unknown_cfg = AnchorAgentConfig::default_us915(0x101, 0, NodeRoleKind::HilltopAnchor);
    unknown_cfg.region = SimRegime::Unknown;

    let mut oob_us_cfg = AnchorAgentConfig::default_us915(0x102, 1, NodeRoleKind::HilltopAnchor);
    oob_us_cfg.working_freq_hz = 433_920_000;
    oob_us_cfg.discovery_freq_hz = 433_920_000;

    let mut oob_eu_cfg = AnchorAgentConfig::default_eu868(0x103, 2, NodeRoleKind::HilltopAnchor);
    oob_eu_cfg.working_freq_hz = 915_000_000;
    oob_eu_cfg.discovery_freq_hz = 915_000_000;

    let mut hi_pwr_us_cfg = AnchorAgentConfig::default_us915(0x104, 3, NodeRoleKind::BatteryLeaf);
    hi_pwr_us_cfg.tx_power_cb = 4_000; // +40 dBm > +36 dBm EIRP / +24 dBm conducted cap

    let mut hi_pwr_eu_cfg = AnchorAgentConfig::default_eu868(0x105, 4, NodeRoleKind::BatteryLeaf);
    hi_pwr_eu_cfg.tx_power_cb = 3_500; // +35 dBm > +27 dBm ERP cap on h1.7

    let mut eu_turbo_cfg = AnchorAgentConfig::default_eu868(0x106, 5, NodeRoleKind::HilltopAnchor);
    eu_turbo_cfg.base_phy = PhyModulation::SHORT_TURBO; // 500 kHz illegal on EU868 h1.7

    let mut us_longfast_cfg =
        AnchorAgentConfig::default_us915(0x107, 6, NodeRoleKind::HilltopAnchor);
    us_longfast_cfg.base_phy = PhyModulation::LONG_FAST; // 1-ch FHSS illegal under FCC 15.247

    // SimRegime::Unknown fails closed at construction time via ValidatedAnchorAgentConfig.
    assert!(
        unknown_cfg.into_validated().is_err(),
        "SimRegime::Unknown must fail closed at ValidatedAnchorAgentConfig::try_new"
    );

    for (label, cfg) in [
        ("US915 out-of-band 433.92 MHz", oob_us_cfg),
        ("EU868 out-of-band 915 MHz", oob_eu_cfg),
        ("US915 excessive TX power +40 dBm", hi_pwr_us_cfg),
        ("EU868 excessive TX power +35 dBm", hi_pwr_eu_cfg),
        ("EU868 500 kHz SHORT_TURBO", eu_turbo_cfg),
        ("US915 1-ch LONG_FAST", us_longfast_cfg),
    ] {
        let mut agent = make_core_agent(cfg);
        let mut out = AgentOutputBuf::<16>::new();

        agent.bootstrap(0, &mut out);
        assert!(
            !out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })),
            "{label}: bootstrap must not emit RadioTx"
        );

        out.clear();
        agent.step(
            NodeInput::Timer {
                now_ms: 1_500,
                timer_id: TimerId::BeaconTick,
            },
            &mut out,
        );
        agent.step(
            NodeInput::Timer {
                now_ms: 2_000,
                timer_id: TimerId::DiscoveryScan,
            },
            &mut out,
        );
        agent.step(
            NodeInput::RecordTx {
                now_ms: 2_500,
                event_id: 1,
                priority: Priority::P0Sos,
                dst: None,
                index: meshanthrope_core::records::RecordIndex::EMPTY,
                body: b"illegal-cfg-probe",
            },
            &mut out,
        );

        let tx_count = out
            .iter()
            .filter(|o| matches!(o, NodeOutput::RadioTx { .. }))
            .count();
        assert_eq!(
            tx_count, 0,
            "{label}: AnchorBeaconedAgent must fail closed with 0 RadioTx"
        );
        assert!(
            agent.telemetry_stats().legal_tx_blocked > 0,
            "{label}: expected legal_tx_blocked > 0"
        );
    }
}

#[test]
fn node_radio_state_authorize_tx_at_freq_enforces_regulatory_bounds_and_buckets() {
    let mut radio = NodeRadioState::with_profile(BoardTarget::XiaoNrf52840Sx1262, false, 30);

    assert_eq!(
        radio.authorize_tx_at_freq(
            1_000,
            RegionConfig::Us915,
            869_525_000,
            PhyPreset::ShortFast,
            64,
            20,
            0.0,
            0,
            false,
        ),
        Err(TxLegalError::OutOfBandFrequency)
    );
    assert_eq!(
        radio.authorize_tx_at_freq(
            1_000,
            RegionConfig::Eu868,
            906_875_000,
            PhyPreset::EuDefFast,
            64,
            14,
            0.0,
            0,
            false,
        ),
        Err(TxLegalError::OutOfBandFrequency)
    );
    assert_eq!(
        radio.authorize_tx_at_freq(
            1_000,
            RegionConfig::Eu868,
            869_525_000,
            PhyPreset::ShortTurbo,
            64,
            14,
            0.0,
            0,
            false,
        ),
        Err(TxLegalError::OutOfBandFrequency)
    );
    assert_eq!(
        radio.authorize_tx_mode(
            1_000,
            RegionConfig::Eu868,
            PhyPreset::ShortTurbo,
            64,
            14,
            0.0,
            0,
            false,
            false,
        ),
        Err(TxLegalError::OutOfBandFrequency)
    );
    assert_eq!(
        radio.authorize_tx_at_freq(
            1_000,
            RegionConfig::Us915,
            906_875_000,
            PhyPreset::LongFast,
            64,
            20,
            0.0,
            0,
            false,
        ),
        Err(TxLegalError::Us915FhssInsufficientChannels)
    );
    assert_eq!(
        radio.authorize_tx_at_freq(
            1_000,
            RegionConfig::Us915,
            902_500_000,
            PhyPreset::ShortFast,
            64,
            30,
            0.0,
            0,
            false,
        ),
        Err(TxLegalError::Us915Fhss25ConductedGt24Dbm)
    );
    assert_eq!(
        radio.authorize_tx_at_freq(
            1_000,
            RegionConfig::Eu868,
            869_525_000,
            PhyPreset::ShortFast,
            64,
            32,
            0.0,
            0,
            false,
        ),
        Err(TxLegalError::EuH17ErpGt27Dbm)
    );

    // US915 400 ms FHSS dwell enforcement on a single hop frequency
    let mut dwell_radio = NodeRadioState::with_profile(BoardTarget::XiaoEsp32S3WioSx1262, true, 20);
    let hop_freq = 902_500_000;
    let toa_us = PhyPreset::Sf8_250.toa_us(237);
    let max_fit = (MAX_US_FHSS_DWELL_US / toa_us) as usize;
    for _ in 0..max_fit {
        assert!(dwell_radio
            .authorize_tx_at_freq(
                2_000,
                RegionConfig::Us915,
                hop_freq,
                PhyPreset::Sf8_250,
                237,
                20,
                0.0,
                0,
                false,
            )
            .is_ok());
    }
    assert_eq!(
        dwell_radio.authorize_tx_at_freq(
            2_000,
            RegionConfig::Us915,
            hop_freq,
            PhyPreset::Sf8_250,
            237,
            20,
            0.0,
            0,
            false,
        ),
        Err(TxLegalError::Us915FhssDwellGt400Ms)
    );

    // EU868 h1.5 1% discovery sub-band duty-cycle exhaustion fails closed
    let mut eu_radio = NodeRadioState::with_profile(BoardTarget::XiaoEsp32S3WioSx1262, true, 20);
    let disc_toa = PhyPreset::EuDefFast.toa_us(237);
    let max_disc_fit = (36_000_000 / disc_toa) as usize;
    for _ in 0..max_disc_fit {
        assert!(eu_radio
            .authorize_tx_at_freq(
                3_000,
                RegionConfig::Eu868,
                868_100_000,
                PhyPreset::EuDefFast,
                237,
                14,
                0.0,
                0,
                false,
            )
            .is_ok());
    }
    assert_eq!(
        eu_radio.authorize_tx_at_freq(
            3_000,
            RegionConfig::Eu868,
            868_100_000,
            PhyPreset::EuDefFast,
            237,
            14,
            0.0,
            0,
            false,
        ),
        Err(TxLegalError::EuDutyCycleExceeded)
    );
}

#[test]
fn all_three_protocols_implement_node_agent_with_237b_byte_parity() {
    let terrain = TerrainGrid::procedural_hill_country(8_000.0, 8_000.0, 32, 32);
    let opts = ScenarioOptions {
        num_nodes: 12,
        num_repeaters: 2,
        duration_s: 60,
        seed: 7,
        inject_new_client: false,
        inject_spammer: false,
        custom_repeaters: None,
    };
    let scenario = build_scenario(&terrain, &opts, None);

    for (region, phy) in [
        (RegionConfig::Us915, PhyPreset::ShortFast),
        (RegionConfig::Eu868, PhyPreset::EuDefFast),
    ] {
        let cfg = SimConfig::for_region(region, phy);

        let rep_node = make_sim_node(0, 0xA001, NodeRole::RepeaterHilltop);
        let leaf_a_node = make_sim_node(1, 0xB001, NodeRole::HandheldOutdoor);
        let leaf_b_node = make_sim_node(2, 0xB002, NodeRole::HandheldOutdoor);

        let mut flood_a: Box<dyn SimProtocolAgent> =
            Box::new(ManagedFloodingAgent::for_node(&leaf_a_node, 60_000, &cfg));
        let mut flood_b: Box<dyn SimProtocolAgent> =
            Box::new(ManagedFloodingAgent::for_node(&leaf_b_node, 60_000, &cfg));
        let mut mc_rep: Box<dyn SimProtocolAgent> =
            Box::new(MeshCoreAgent::for_node(&rep_node, 60_000, &cfg));
        let mut mc_leaf: Box<dyn SimProtocolAgent> =
            Box::new(MeshCoreAgent::for_node(&leaf_a_node, 60_000, &cfg));
        let mut anchor_rep: Box<dyn SimProtocolAgent> = Box::new(AnchorBeaconedSimAgent::for_node(
            &rep_node,
            &scenario,
            &cfg,
            Some((0, 1)),
        ));
        let mut anchor_leaf: Box<dyn SimProtocolAgent> = Box::new(
            AnchorBeaconedSimAgent::for_node(&leaf_a_node, &scenario, &cfg, None),
        );

        for (label, agent) in [
            ("ManagedFlooding", &mut flood_a),
            ("MeshCore", &mut mc_leaf),
            ("AnchorBeaconed-Leaf", &mut anchor_leaf),
            ("AnchorBeaconed-Rep", &mut anchor_rep),
        ] {
            let mut sink = VecSink::new();
            agent.bootstrap(0, &mut sink);
            let saw_rx_listen = sink
                .0
                .iter()
                .any(|o| matches!(o, NodeOutput::SetRadioMode(RadioMode::RxListen { .. })));
            if label != "AnchorBeaconed-Leaf" {
                assert!(
                    saw_rx_listen,
                    "{label} ({region:?}): expected RxListen on bootstrap"
                );
            }
            for o in &sink.0 {
                if let NodeOutput::RadioTx { len, .. } = o {
                    assert!(
                        (1..=MAX_INNER_MTU).contains(len),
                        "{label}: invalid RadioTx len {len}"
                    );
                }
            }
        }

        for (label, tx_agent, rx_agent, eid) in [
            ("ManagedFlooding", &mut flood_a, &mut flood_b, 42u32),
            ("MeshCore", &mut mc_leaf, &mut mc_rep, 43u32),
        ] {
            let mut out_tx = VecSink::new();
            tx_agent.step(
                NodeInput::RecordTx {
                    now_ms: 1_000,
                    event_id: eid,
                    priority: Priority::P1Standard,
                    dst: None,
                    index: meshanthrope_core::records::RecordIndex::EMPTY,
                    body: b"hello-mesh-bytes",
                },
                &mut out_tx,
            );
            assert!(
                out_tx.0.iter().any(
                    |o| matches!(o, NodeOutput::RecordDeliver { event_id, .. } if *event_id == eid)
                ),
                "{label}: originating RecordTx must emit RecordDeliver({eid})"
            );

            let (tx_freq, tx_phy, tx_bytes, tx_len) = out_tx
                .0
                .iter()
                .find_map(|o| match o {
                    NodeOutput::RadioTx {
                        freq_hz,
                        phy,
                        bytes,
                        len,
                        ..
                    } => Some((*freq_hz, *phy, *bytes, *len)),
                    _ => None,
                })
                .unwrap_or_else(|| panic!("{label}: expected RadioTx frame on RecordTx"));
            assert!((1..=MAX_INNER_MTU).contains(&tx_len));
            assert_eq!(tx_phy, phy.to_modulation());

            let mut out_rx = VecSink::new();
            rx_agent.step(
                NodeInput::RadioRx {
                    now_ms: 1_060,
                    freq_hz: tx_freq,
                    phy: tx_phy,
                    rssi_dbm: -80,
                    snr_db_x4: 32,
                    bytes: &tx_bytes[..tx_len],
                },
                &mut out_rx,
            );
            assert_eq!(
                out_rx
                    .0
                    .iter()
                    .filter(|o| matches!(
                        o,
                        NodeOutput::RecordDeliver { event_id, .. } if *event_id == eid
                    ))
                    .count(),
                1,
                "{label}: receiver must emit RecordDeliver({eid}) once on first valid RadioRx"
            );

            out_rx.0.clear();
            rx_agent.step(
                NodeInput::RadioRx {
                    now_ms: 1_200,
                    freq_hz: tx_freq,
                    phy: tx_phy,
                    rssi_dbm: -80,
                    snr_db_x4: 32,
                    bytes: &tx_bytes[..tx_len],
                },
                &mut out_rx,
            );
            assert_eq!(
                out_rx
                    .0
                    .iter()
                    .filter(|o| matches!(o, NodeOutput::RecordDeliver { .. }))
                    .count(),
                0,
                "{label}: duplicate RadioRx must be deduplicated"
            );
        }
    }
}

#[test]
fn run_head_to_head_byte_only_parity_and_us915_longfast_fail_closed() {
    let terrain = TerrainGrid::procedural_hill_country(8_000.0, 8_000.0, 32, 32);
    let opts = ScenarioOptions {
        num_nodes: 24,
        num_repeaters: 3,
        duration_s: 60,
        seed: 19,
        inject_new_client: false,
        inject_spammer: false,
        custom_repeaters: None,
    };
    let scenario = build_scenario(&terrain, &opts, None);

    for (region, phy) in [
        (RegionConfig::Us915, PhyPreset::ShortFast),
        (RegionConfig::Eu868, PhyPreset::EuDefFast),
    ] {
        let cfg = SimConfig::for_region(region, phy);
        let res = run_head_to_head(&terrain, &scenario, &cfg);
        assert_eq!(res.runs.len(), 3);
        assert_eq!(res.runs[0].summary.protocol, ProtocolKind::ManagedFlooding);
        assert_eq!(res.runs[1].summary.protocol, ProtocolKind::MeshCore);
        assert_eq!(res.runs[2].summary.protocol, ProtocolKind::AnchorBeaconed);

        for run in &res.runs {
            assert!(run.summary.total_tx_count > 0);
            assert!(run.summary.delivery_ratio_pct > 0.0);
            assert_eq!(run.summary.legal_tx_violations, 0);
            assert_eq!(run.summary.rf_compliance_violations, 0);
        }
        assert!(res.runs[2].summary.beacon_airtime_pct < 0.5);
    }

    let bad_cfg = SimConfig {
        region: RegionConfig::Us915,
        phy: PhyPreset::LongFast,
        ..SimConfig::default()
    };
    let bad_res = run_head_to_head(&terrain, &scenario, &bad_cfg);
    for run in &bad_res.runs {
        assert_eq!(
            run.summary.total_tx_count, 0,
            "{:?} on illegal US915 LongFast must have 0 packets put on air",
            run.summary.protocol
        );
        assert_eq!(
            run.summary.delivery_ratio_pct, 0.0,
            "{:?} on illegal US915 LongFast must achieve 0% over-the-air delivery",
            run.summary.protocol
        );
    }
    assert!(bad_res.runs[0].summary.legal_tx_violations > 0);
    assert!(bad_res.runs[1].summary.legal_tx_violations > 0);
    assert_eq!(bad_res.runs[2].summary.legal_tx_violations, 0);
    assert!(bad_res.runs[2].summary.legal_tx_blocked > 0);
    for run in &bad_res.runs {
        assert!(run.summary.agent_stats.keys().map(String::as_str).eq(
            meshanthrope_core::agent::AgentStats::FIELD_NAMES
                .iter()
                .copied()
                .collect::<std::collections::BTreeSet<_>>()
        ));
        assert!(run.summary.agent_stat_arrays.keys().map(String::as_str).eq(
            meshanthrope_core::agent::AgentStats::ARRAY_NAMES
                .iter()
                .copied()
                .collect::<std::collections::BTreeSet<_>>()
        ));
    }
}

#[test]
fn anchor_radio_feature_non_regression_matrix() {
    let terrain = TerrainGrid::procedural_hill_country(12_000.0, 12_000.0, 48, 48);
    let opts = ScenarioOptions {
        num_nodes: 200,
        num_repeaters: 8,
        duration_s: 300,
        seed: 42,
        inject_new_client: false,
        inject_spammer: false,
        custom_repeaters: None,
    };
    let scenario = build_scenario(&terrain, &opts, None);

    // Targeted drops (broadcast or unicast addressed to rx) must remain strictly bounded;
    // bystander LoRa overhearers during unicast FSK/adaptive-PHY leases are excluded.
    // All floors reflect the default `CohortsBurst` workload (`GeoChat` 60–150 B burst threads,
    // 4 tactical squads, P2 map slices, contact cards, PLI, and on-demand telemetry probes);
    // `no_tdma`, `adaptive_phy`, and `eu868_cad_wake` floors are calibrated to the measured
    // `cohorts-burst` baselines while keeping `legal_tx_violations == 0` and mismatch limits strict.
    for (
        mode,
        fsk_local,
        adaptive_phy,
        tdma,
        uplink_ack,
        cad_wake,
        targeted_mismatch_limit,
        pdr_floor,
        shind_floor,
    ) in [
        ("lora_only", false, false, true, true, false, 0, 80.0, 75.0),
        ("no_tdma", false, false, false, true, false, 0, 48.0, 41.0),
        (
            "no_uplink_ack",
            false,
            false,
            true,
            false,
            false,
            0,
            80.0,
            74.0,
        ),
        ("fsk_local", true, false, true, true, false, 100, 81.0, 74.0),
        (
            "adaptive_phy",
            false,
            true,
            true,
            true,
            false,
            400,
            76.0,
            70.5,
        ),
        ("cad_wake", false, false, true, true, true, 0, 83.0, 77.0),
    ] {
        let cfg = SimConfig {
            region: RegionConfig::Us915,
            phy: PhyPreset::ShortFast,
            enable_fsk_local: fsk_local,
            enable_cad_wake: cad_wake,
            enable_adaptive_phy: adaptive_phy,
            enable_cell_tdma: tdma,
            enable_uplink_ack: uplink_ack,
            profiles: RoleTuningProfileSet::for_region(RegionConfig::Us915),
            ..SimConfig::default()
        };
        let res = run_head_to_head(&terrain, &scenario, &cfg);
        let anchor = &res.runs[2].summary;
        assert_eq!(
            anchor.legal_tx_violations, 0,
            "{mode}: expected 0 legal violations"
        );
        assert!(
            anchor.targeted_phy_mismatch_drops <= targeted_mismatch_limit,
            "{mode}: {} targeted PHY mismatch drops exceeds limit {targeted_mismatch_limit} (total={})",
            anchor.targeted_phy_mismatch_drops,
            anchor.phy_mismatch_drops,
        );
        assert!(
            anchor.delivery_ratio_pct >= pdr_floor,
            "{mode}: PDR {:.2}% dropped below {pdr_floor}% (phy_mismatch_drops={})",
            anchor.delivery_ratio_pct,
            anchor.phy_mismatch_drops
        );
        assert!(
            anchor.shadowed_indoor_reconstruction_pct >= shind_floor,
            "{mode}: ShInd {:.2}% dropped below {shind_floor}% (phy_mismatch_drops={})",
            anchor.shadowed_indoor_reconstruction_pct,
            anchor.phy_mismatch_drops
        );
        if cad_wake {
            assert!(
                anchor.leaf_mah_per_day <= 70.0,
                "{mode}: leaf_mah_per_day {:.2} exceeded 70.0",
                anchor.leaf_mah_per_day
            );
        }
    }

    // EU868 CAD-wake non-regression gate
    let eu_cfg = SimConfig {
        enable_cad_wake: true,
        ..SimConfig::for_region(RegionConfig::Eu868, PhyPreset::ShortFast)
    };
    let eu_res = run_head_to_head(&terrain, &scenario, &eu_cfg);
    let eu_anchor = &eu_res.runs[2].summary;
    assert_eq!(eu_anchor.legal_tx_violations, 0);
    assert_eq!(eu_anchor.phy_mismatch_drops, 0);
    assert!(
        eu_anchor.delivery_ratio_pct >= 55.0,
        "eu868_cad_wake: PDR {:.2}% dropped below 55.0%",
        eu_anchor.delivery_ratio_pct
    );
    assert!(
        eu_anchor.shadowed_indoor_reconstruction_pct >= 52.0,
        "eu868_cad_wake: ShInd {:.2}% dropped below 52.0%",
        eu_anchor.shadowed_indoor_reconstruction_pct
    );
    assert!(
        eu_anchor.leaf_mah_per_day <= 52.0,
        "eu868_cad_wake: leaf_mah_per_day {:.2} exceeded 52.0",
        eu_anchor.leaf_mah_per_day
    );
}

#[test]
fn sim_ether_wakes_s3_cad_node_on_activity() {
    use meshanthrope_core::agent::{
        AgentStats, AnchorAgentConfig, AnchorBeaconedAgent, NodeAgent, PowerSource, TxId,
        TxTelemetry,
    };
    use meshanthrope_core::boards::BoardTarget;
    use meshanthrope_core::reconcile::NodeRoleKind;
    use meshanthrope_crypto::RustCryptoProvider;

    let terrain = TerrainGrid::procedural_hill_country(8_000.0, 8_000.0, 32, 32);
    let phy = PhyPreset::EuDefFast;
    let scenario = make_single_tx_scenario(2, 24, 500, 24);
    let cfg = SimConfig::for_region(RegionConfig::Eu868, phy);
    let freq = cfg.region.default_freq_hz();
    let phy_mod = phy.to_modulation();

    struct TwoTxAgent {
        freq_hz: u32,
        phy: PhyModulation,
        sent_second: bool,
    }

    impl NodeAgent for TwoTxAgent {
        fn step(&mut self, input: NodeInput<'_>, out: &mut dyn OutputSink) {
            match input {
                NodeInput::RecordTx { .. } => {
                    let mut bytes = [0u8; 237];
                    bytes[..24].fill(0x11);
                    let _ = out.push(NodeOutput::RadioTx {
                        tx_id: TxId::from_sequence(1),
                        freq_hz: self.freq_hz,
                        phy: self.phy,
                        tx_power_cb: 2_000,
                        bytes,
                        len: 24,
                    });
                }
                NodeInput::TxDone { now_ms, .. } if !self.sent_second => {
                    self.sent_second = true;
                    let _ = out.push(NodeOutput::SetTimer {
                        at_ms: now_ms + 20,
                        timer_id: TimerId::Custom { tag: 1, arg: 0 },
                    });
                }
                NodeInput::Timer {
                    timer_id: TimerId::Custom { tag: 1, .. },
                    ..
                } => {
                    let mut bytes = [0u8; 237];
                    bytes[..24].fill(0x22);
                    let _ = out.push(NodeOutput::RadioTx {
                        tx_id: TxId::from_sequence(2),
                        freq_hz: self.freq_hz,
                        phy: self.phy,
                        tx_power_cb: 2_000,
                        bytes,
                        len: 24,
                    });
                }
                _ => {}
            }
        }
        fn last_tx_telemetry(&self) -> Option<TxTelemetry> {
            None
        }
        fn telemetry_stats(&self) -> AgentStats {
            AgentStats::default()
        }
    }

    impl SimProtocolAgent for TwoTxAgent {
        fn bootstrap(&mut self, _now_ms: u64, out: &mut dyn OutputSink) {
            let _ = out.push(NodeOutput::SetRadioMode(RadioMode::Sleep));
        }
    }

    struct CadReceiverWrapper {
        inner: Box<AnchorBeaconedAgent<16, RustCryptoProvider>>,
        rx_count: Arc<Mutex<usize>>,
    }

    impl NodeAgent for CadReceiverWrapper {
        fn step(&mut self, input: NodeInput<'_>, out: &mut dyn OutputSink) {
            if matches!(input, NodeInput::RadioRx { .. }) {
                *self.rx_count.lock().unwrap() += 1;
            }
            self.inner.step(input, out);
        }
        fn last_tx_telemetry(&self) -> Option<TxTelemetry> {
            self.inner.last_tx_telemetry()
        }
        fn telemetry_stats(&self) -> AgentStats {
            self.inner.telemetry_stats()
        }
    }

    impl SimProtocolAgent for CadReceiverWrapper {
        fn bootstrap(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
            self.inner.bootstrap(now_ms, out);
        }
    }

    let rx_count = Arc::new(Mutex::new(0usize));
    let mut s3_cfg = AnchorAgentConfig::default_eu868(200, 1, NodeRoleKind::BatteryLeaf);
    s3_cfg.board = BoardTarget::XiaoEsp32S3WioSx1262;
    s3_cfg.power_source = PowerSource::Battery;
    s3_cfg.enable_cad_wake = true;
    s3_cfg.join_time_ms = 5_000;
    let s3_agent = Box::new(AnchorBeaconedAgent::<16, _>::new(
        s3_cfg.into_validated().unwrap(),
        RustCryptoProvider,
    ));

    let agents: Vec<Box<dyn SimProtocolAgent>> = vec![
        Box::new(TwoTxAgent {
            freq_hz: freq,
            phy: phy_mod,
            sent_second: false,
        }),
        Box::new(CadReceiverWrapper {
            inner: s3_agent,
            rx_count: Arc::clone(&rx_count),
        }),
    ];

    let sim = SimEther::run_agents(
        ProtocolKind::AnchorBeaconed,
        &terrain,
        &scenario,
        &cfg,
        agents,
    );
    assert_eq!(sim.summary.legal_tx_violations, 0);
    assert!(
        *rx_count.lock().unwrap() >= 1,
        "expected S3 CAD node to wake on activity and receive follow-up frame"
    );
}
