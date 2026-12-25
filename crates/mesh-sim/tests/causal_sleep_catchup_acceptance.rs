//! Acceptance tests for MA-46: causal sleep gating, generation fencing, sink-rejection
//! rollback + retry, atomic reset, 2-hour absence (`7_200_000 ms` inside `10_800 s`),
//! separate state vs. unread-message catch-up, obsolete bytes, right-censored `CatchUp95`,
//! concurrent chat deadlines, battery delta, and multi-mode `SimEther` regressions.

use std::collections::BTreeMap;

use mesh_sim::agents::SimProtocolAgent;
use mesh_sim::causal_sleep::{
    CausalSleepAgent, UserAction, UserActionKind, UserActionSchedule, ABSENCE_SCENARIO_DURATION_MS,
    TAG_CAUSAL_WINDOW_EXPIRE, TWO_HOUR_ABSENCE_MS,
};
use mesh_sim::protocols::{
    run_head_to_head, run_head_to_head_with_schedule_vs_control, run_protocol_with_schedule,
    ProtocolKind, SimConfig,
};
use mesh_sim::radio::{PhyPreset, RegionConfig};
use mesh_sim::scoped_scoring::{AudienceMetadata, UserCohort, SCOPE_PUBLIC};
use mesh_sim::sim_ether::SimEther;
use mesh_sim::terrain::TerrainGrid;
use mesh_sim::workload::{AppEvent, AppPriority, NodeRole, Scenario, SimBoardTarget, SimNode};
use mesh_sim_scoring::catchup::{
    summarize_catchup_sessions, CatchUpSession, CausalSleepState, SleepGateDecision, SleepTarget,
    StateCatchUpEvent, WakeTrigger,
};
use mesh_sim_scoring::VersionStamp;
use meshanthrope_apps::{KIND_CHAT_MSG, KIND_POSITION};
use meshanthrope_core::agent::{
    AgentStats, NodeAgent, NodeInput, NodeOutput, OutputSink, RadioMode, TimerId, TxTelemetry,
};
use meshanthrope_core::dtn::Priority;
use meshanthrope_core::records::{RecordIndex, RECORD_FLAG_HAS_KEY, RECORD_FLAG_LATEST_WINS};
use meshanthrope_core::toa::PhyModulation;

struct ProbeAgent {
    steps: usize,
    radio_rx_seen: usize,
    cad_seen: usize,
    working_freq_hz: u32,
    phy: PhyModulation,
    duration_ms: u64,
}

impl ProbeAgent {
    fn new(working_freq_hz: u32, phy: PhyModulation, duration_ms: u64) -> Self {
        Self {
            steps: 0,
            radio_rx_seen: 0,
            cad_seen: 0,
            working_freq_hz,
            phy,
            duration_ms,
        }
    }
}

impl NodeAgent for ProbeAgent {
    fn step(&mut self, input: NodeInput<'_>, _out: &mut dyn OutputSink) {
        self.steps += 1;
        match input {
            NodeInput::RadioRx { .. } => self.radio_rx_seen += 1,
            NodeInput::CadActivity { .. } => self.cad_seen += 1,
            NodeInput::ClockSourceUpdated { .. } => {}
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

impl SimProtocolAgent for ProbeAgent {
    fn bootstrap(&mut self, _now_ms: u64, out: &mut dyn OutputSink) {
        let _ = out.push(NodeOutput::SetRadioMode(RadioMode::RxListen {
            freq_hz: self.working_freq_hz,
            phy: self.phy,
            until_ms: self.duration_ms,
        }));
    }
}

struct RecordingSink {
    reject_next: usize,
    outputs: Vec<NodeOutput>,
}

impl RecordingSink {
    fn accepting() -> Self {
        Self {
            reject_next: 0,
            outputs: Vec::new(),
        }
    }

    fn rejecting(n: usize) -> Self {
        Self {
            reject_next: n,
            outputs: Vec::new(),
        }
    }
}

impl OutputSink for RecordingSink {
    fn push(&mut self, output: NodeOutput) -> bool {
        if self.reject_next > 0 {
            self.reject_next -= 1;
            return false;
        }
        self.outputs.push(output);
        true
    }
}

fn make_node(id: usize, role: NodeRole, x_m: f64, y_m: f64, join_time_ms: u64) -> SimNode {
    SimNode {
        id,
        node_uid: 0x1000 + id as u32,
        label: format!("node-{id}"),
        role,
        is_micro_anchor: false,
        board: if role == NodeRole::RepeaterHilltop {
            SimBoardTarget::XiaoEsp32S3WioSx1262
        } else {
            SimBoardTarget::XiaoNrf52840Sx1262
        },
        x_m,
        y_m,
        elev_m: if role == NodeRole::RepeaterHilltop {
            250.0
        } else {
            160.0
        },
        mast_m: if role == NodeRole::RepeaterHilltop {
            20.0
        } else {
            2.0
        },
        tx_power_dbm: if role == NodeRole::RepeaterHilltop {
            22
        } else {
            20
        },
        antenna_gain_dbi: if role == NodeRole::RepeaterHilltop {
            5.0
        } else {
            0.0
        },
        noise_floor_offset_db: 0.0,
        join_time_ms,
        waypoints: Vec::new(),
        subscribed_scopes: Vec::new(),
    }
}

fn build_absence_fixture() -> (TerrainGrid, Scenario, AudienceMetadata, UserActionSchedule) {
    let terrain = TerrainGrid::procedural_hill_country(7_680.0, 7_680.0, 128, 128);
    let cx = 3_840.0;
    let cy = 3_840.0;

    // 0: hilltop repeater, 1: sender A, 2: absent leaf, 3: always-awake peer, 4: late joiner.
    let nodes = vec![
        make_node(0, NodeRole::RepeaterHilltop, cx, cy, 0),
        make_node(1, NodeRole::HandheldOutdoor, cx - 220.0, cy + 120.0, 0),
        make_node(2, NodeRole::HandheldOutdoor, cx + 220.0, cy + 120.0, 0),
        make_node(3, NodeRole::HandheldOutdoor, cx + 100.0, cy - 220.0, 0),
        make_node(4, NodeRole::NewClient, cx - 120.0, cy - 220.0, 4_200_000),
    ];

    let absence_start_ms = 600_000;
    let open_ms = absence_start_ms + TWO_HOUR_ABSENCE_MS; // 7_800_000 ms
    let open_dur_ms = 600_000; // 10 min open window [7_800 s, 8_400 s)

    let mut events = Vec::new();
    let mut next_id = 1u32;

    // Pre-absence baseline PLI (v1) so absent leaf starts with state before going offline.
    let mk_pli = |event_id: u32, tx_time_ms: u64, origin_idx: usize, ver: u16| -> AppEvent {
        let body = [
            0x50, ver as u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
        ];
        let mut rid = [0u8; 16];
        rid[0..4].copy_from_slice(&event_id.to_le_bytes());
        AppEvent {
            event_id,
            tx_time_ms,
            origin_idx,
            dest_idx: None,
            priority: AppPriority::P1,
            portnum: "POSITION_APP".to_string(),
            payload_bytes: body.len(),
            is_pli: true,
            payload: body.to_vec(),
            record_index: RecordIndex {
                origin_uid: 0x1000 + origin_idx as u32,
                ts_delta_ms: 0,
                record_id: rid,
                scope_id: SCOPE_PUBLIC,
                kind: KIND_POSITION,
                flags: RECORD_FLAG_LATEST_WINS | RECORD_FLAG_HAS_KEY,
                key: 100,
                recipient_tag: 0,
                version: ver,
                body_len: body.len() as u16,
            },
        }
    };

    let mk_chat = |event_id: u32, tx_time_ms: u64, origin_idx: usize| -> AppEvent {
        let mut body = vec![0x43u8; 40];
        body[0..4].copy_from_slice(&event_id.to_le_bytes());
        let mut rid = [0u8; 16];
        rid[0..4].copy_from_slice(&event_id.to_le_bytes());
        AppEvent {
            event_id,
            tx_time_ms,
            origin_idx,
            dest_idx: None,
            priority: AppPriority::P1,
            portnum: "TEXT_MESSAGE_APP".to_string(),
            payload_bytes: body.len(),
            is_pli: false,
            payload: body,
            record_index: RecordIndex {
                origin_uid: 0x1000 + origin_idx as u32,
                ts_delta_ms: 0,
                record_id: rid,
                scope_id: SCOPE_PUBLIC,
                kind: KIND_CHAT_MSG,
                flags: 0,
                key: 0,
                recipient_tag: 0,
                version: 0,
                body_len: 40,
            },
        }
    };

    // Pre-absence PLI (t=100s, v1).
    events.push(mk_pli(next_id, 100_000, 1, 1));
    next_id += 1;

    // Intervening PLI updates during the 2-hour absence (v2, v3, v4).
    events.push(mk_pli(next_id, 1_200_000, 1, 2));
    next_id += 1;
    events.push(mk_pli(next_id, 3_000_000, 1, 3));
    next_id += 1;
    events.push(mk_pli(next_id, 5_400_000, 1, 4));
    next_id += 1;

    // Intervening immutable chat during absence:
    // - early message at 900s expires before open_ms with msg_expiry_ms = 3_600_000 (expires 4_500s < 7_800s)
    // - later message at 6_000s is unexpired at open_ms (expires 9_600s > 7_800s)
    events.push(mk_chat(next_id, 900_000, 1));
    next_id += 1;
    events.push(mk_chat(next_id, 6_000_000, 1));
    next_id += 1;

    // Post-open concurrent chat inside [7_800s, 8_400s) and post-open PLI v5.
    events.push(mk_chat(next_id, open_ms + 30_000, 3));
    next_id += 1;
    events.push(mk_chat(next_id, open_ms + 120_000, 1));
    next_id += 1;
    events.push(mk_pli(next_id, open_ms + 90_000, 1, 5));

    let scenario = Scenario {
        duration_ms: ABSENCE_SCENARIO_DURATION_MS,
        nodes,
        events,
        roadways: Vec::new(),
    };
    let audience = AudienceMetadata::new(
        &scenario,
        vec![
            UserCohort::Anchor,
            UserCohort::CivicPublic,
            UserCohort::CivicPublic,
            UserCohort::CivicPublic,
            UserCohort::NewClient,
        ],
        vec![
            vec![],
            vec![SCOPE_PUBLIC],
            vec![SCOPE_PUBLIC],
            vec![SCOPE_PUBLIC],
            vec![SCOPE_PUBLIC],
        ],
        Vec::new(),
    );
    let schedule = UserActionSchedule::two_hour_absence(
        2,
        absence_start_ms,
        &[(3_000_000, 30_000)],
        open_dur_ms,
        Some(3_600_000),
    );
    (terrain, scenario, audience, schedule)
}

#[test]
fn remote_rf_burst_and_cad_cannot_wake_power_down_or_deep_sleep() {
    let freq = RegionConfig::Us915.default_freq_hz();
    let phy = PhyPreset::ShortFast.to_modulation();

    for target in [SleepTarget::PowerDown, SleepTarget::DeepSleep] {
        let mut agent = CausalSleepAgent::new(
            Box::new(ProbeAgent::new(freq, phy, 60_000)),
            Some(target),
            freq,
            phy,
            60_000,
            Vec::new(),
        );
        let mut sink = RecordingSink::accepting();
        agent.bootstrap(0, &mut sink);
        assert_eq!(agent.sleep_state(), target.to_state());
        assert_eq!(agent.active_gen(), 0);
        assert!(sink
            .outputs
            .contains(&NodeOutput::SetRadioMode(RadioMode::Sleep)));

        sink.outputs.clear();
        agent.step(
            NodeInput::RadioRx {
                now_ms: 1_000,
                freq_hz: freq,
                phy,
                rssi_dbm: -70,
                snr_db_x4: 32,
                bytes: b"wake-me-up",
            },
            &mut sink,
        );
        agent.step(
            NodeInput::CadActivity {
                now_ms: 1_500,
                freq_hz: freq,
                phy,
            },
            &mut sink,
        );
        // Remote bursts & CAD MUST leave node asleep with zero outputs.
        assert_eq!(agent.sleep_state(), target.to_state());
        assert_eq!(agent.active_gen(), 0);
        assert!(sink.outputs.is_empty());
        let counters = agent.counters_snapshot();
        assert_eq!(counters.ignored_remote_bursts, 1);
        assert_eq!(counters.ignored_remote_cad, 1);
    }

    // Physical SimEther test: sleeping node stays in RadioMode::Sleep while sender transmits.
    let terrain = TerrainGrid::procedural_hill_country(3_840.0, 3_840.0, 64, 64);
    let nodes = vec![
        make_node(0, NodeRole::RepeaterHilltop, 1_920.0, 1_920.0, 0),
        make_node(1, NodeRole::HandheldOutdoor, 1_820.0, 1_920.0, 0),
        make_node(2, NodeRole::HandheldOutdoor, 2_020.0, 1_920.0, 0),
    ];
    let scenario = Scenario {
        duration_ms: 60_000,
        nodes,
        events: vec![AppEvent {
            event_id: 1,
            tx_time_ms: 5_000,
            origin_idx: 1,
            dest_idx: Some(2),
            priority: AppPriority::P1,
            portnum: "TEXT_MESSAGE_APP".to_string(),
            payload_bytes: 24,
            is_pli: false,
            payload: vec![0xAB; 24],
            record_index: mesh_sim::workload::synthetic_record_index(
                0x1001,
                "TEXT_MESSAGE_APP",
                SCOPE_PUBLIC,
                1,
                5_000,
                AppPriority::P1,
                24,
            ),
        }],
        roadways: Vec::new(),
    };
    let mut initial = BTreeMap::new();
    initial.insert(2, SleepTarget::PowerDown);
    let schedule = UserActionSchedule::new(Vec::new(), initial, None);
    let cfg = SimConfig::for_region(RegionConfig::Us915, PhyPreset::ShortFast);
    let agents: Vec<Box<dyn SimProtocolAgent>> = vec![
        Box::new(mesh_sim::agents::ManagedFloodingAgent::for_node(
            &scenario.nodes[0],
            scenario.duration_ms,
            &cfg,
        )),
        Box::new(mesh_sim::agents::ManagedFloodingAgent::for_node(
            &scenario.nodes[1],
            scenario.duration_ms,
            &cfg,
        )),
        Box::new(mesh_sim::agents::ManagedFloodingAgent::for_node(
            &scenario.nodes[2],
            scenario.duration_ms,
            &cfg,
        )),
    ];
    let res = SimEther::run_agents_with_schedule(
        ProtocolKind::ManagedFlooding,
        &terrain,
        &scenario,
        &cfg,
        agents,
        None,
        &[],
        &schedule,
    );
    assert_eq!(res.summary.legal_tx_violations, 0);
    // Node 2 never woke up for node 1's RF burst.
    assert_eq!(res.node_reconstructed_pct[2], 0);
}

#[test]
fn sink_rejection_rollback_retry_stale_timer_fencing_and_atomic_reset() {
    let freq = RegionConfig::Us915.default_freq_hz();
    let phy = PhyPreset::ShortFast.to_modulation();
    let mut agent = CausalSleepAgent::new(
        Box::new(ProbeAgent::new(freq, phy, 60_000)),
        Some(SleepTarget::DeepSleep),
        freq,
        phy,
        60_000,
        Vec::new(),
    );
    let mut sink = RecordingSink::accepting();
    agent.bootstrap(0, &mut sink);

    // 1. Reject LocalAppOpen -> rollback preserves DeepSleep and retryable pending wake.
    let mut reject_sink = RecordingSink::rejecting(1);
    let dec = agent.apply_local_trigger(
        1_000,
        WakeTrigger::LocalAppOpen { gen: 1 },
        5_000,
        &mut reject_sink,
    );
    assert_eq!(dec, SleepGateDecision::OutputRejectedRollback);
    assert_eq!(agent.sleep_state(), CausalSleepState::DeepSleep);
    assert_eq!(agent.active_gen(), 0);
    assert!(agent.has_pending_retry());

    // 2. Remote RF burst MUST NOT flush the pending local wake or wake the radio!
    let mut accept_sink = RecordingSink::accepting();
    agent.step(
        NodeInput::RadioRx {
            now_ms: 1_100,
            freq_hz: freq,
            phy,
            rssi_dbm: -60,
            snr_db_x4: 40,
            bytes: b"no-wake",
        },
        &mut accept_sink,
    );
    assert_eq!(agent.sleep_state(), CausalSleepState::DeepSleep);
    assert!(agent.has_pending_retry());
    assert!(accept_sink.outputs.is_empty());

    // 3. Explicit retry commits AppOpenActive { gen: 1 }.
    agent.retry_pending(1_200, &mut accept_sink);
    assert_eq!(agent.sleep_state(), CausalSleepState::AppOpenActive);
    assert_eq!(agent.active_gen(), 1);
    assert!(!agent.has_pending_retry());
    assert!(accept_sink
        .outputs
        .iter()
        .any(|o| matches!(o, NodeOutput::SetRadioMode(RadioMode::RxListen { .. }))));

    // 4. Stale WindowExpired and ScheduledWake downgrade are fenced.
    accept_sink.outputs.clear();
    assert_eq!(
        agent.apply_local_trigger(
            1_300,
            WakeTrigger::WindowExpired { gen: 99 },
            0,
            &mut accept_sink,
        ),
        SleepGateDecision::FencedStaleGeneration
    );
    assert_eq!(
        agent.apply_local_trigger(
            1_350,
            WakeTrigger::ScheduledWake { gen: 2 },
            2_000,
            &mut accept_sink,
        ),
        SleepGateDecision::AlreadyAwakeNoDowngrade
    );
    assert_eq!(agent.sleep_state(), CausalSleepState::AppOpenActive);
    assert_eq!(agent.active_gen(), 1);

    // 5. Reject WindowExpired { gen: 1 } -> stays awake, retry sleeps cleanly.
    let mut reject_sleep = RecordingSink::rejecting(1);
    assert_eq!(
        agent.apply_local_trigger(
            6_000,
            WakeTrigger::WindowExpired { gen: 1 },
            0,
            &mut reject_sleep,
        ),
        SleepGateDecision::OutputRejectedRollback
    );
    assert_eq!(agent.sleep_state(), CausalSleepState::AppOpenActive);
    assert!(agent.has_pending_retry());
    accept_sink.outputs.clear();
    agent.retry_pending(6_100, &mut accept_sink);
    assert_eq!(agent.sleep_state(), CausalSleepState::DeepSleep);
    assert_eq!(agent.active_gen(), 0);
    assert!(accept_sink
        .outputs
        .contains(&NodeOutput::SetRadioMode(RadioMode::Sleep)));

    // 6. Late stale timer for gen 1 is fenced cleanly while sleeping.
    accept_sink.outputs.clear();
    agent.step(
        NodeInput::Timer {
            now_ms: 6_200,
            timer_id: TimerId::Custom {
                tag: TAG_CAUSAL_WINDOW_EXPIRE,
                arg: 1,
            },
        },
        &mut accept_sink,
    );
    assert_eq!(agent.sleep_state(), CausalSleepState::DeepSleep);
    assert!(accept_sink.outputs.is_empty());

    // 7. Atomic reset clears high-water gen, active window, and pending retry.
    assert_eq!(
        agent.apply_local_trigger(
            7_000,
            WakeTrigger::LocalAppOpen { gen: 5 },
            5_000,
            &mut accept_sink,
        ),
        SleepGateDecision::Accepted {
            next_state: CausalSleepState::AppOpenActive,
            active_gen: 5,
        }
    );
    let mut rej = RecordingSink::rejecting(1);
    let _ = agent.apply_local_trigger(7_500, WakeTrigger::WindowExpired { gen: 5 }, 0, &mut rej);
    assert!(agent.has_pending_retry());

    accept_sink.outputs.clear();
    agent.reset(8_000, &mut accept_sink);
    assert_eq!(agent.sleep_state(), CausalSleepState::PowerDown);
    assert_eq!(agent.active_gen(), 0);
    assert!(!agent.has_pending_retry());
    assert!(accept_sink
        .outputs
        .contains(&NodeOutput::SetRadioMode(RadioMode::Sleep)));
    // Pre-reset gen 5 timer is fenced; post-reset gen 1 succeeds.
    assert_eq!(
        agent.apply_local_trigger(
            8_100,
            WakeTrigger::WindowExpired { gen: 5 },
            0,
            &mut accept_sink,
        ),
        SleepGateDecision::FencedStaleGeneration
    );
    assert_eq!(
        agent.apply_local_trigger(
            8_200,
            WakeTrigger::ScheduledWake { gen: 1 },
            2_000,
            &mut accept_sink,
        ),
        SleepGateDecision::Accepted {
            next_state: CausalSleepState::ScheduledAwake,
            active_gen: 1,
        }
    );
    let c = agent.counters_snapshot();
    assert_eq!(c.ignored_remote_bursts, 1);
    assert_eq!(c.rejected_outputs, 3);
    assert!(c.retried_outputs_accepted >= 2);
    assert_eq!(c.fenced_stale_timers, 3);
    assert_eq!(c.resets, 1);

    // Unused imports sanity check (Priority used via RecordTx edge check).
    let mut dummy_sink = RecordingSink::accepting();
    agent.step(
        NodeInput::RecordTx {
            now_ms: 8_300,
            event_id: 99,
            priority: Priority::P1Standard,
            dst: None,
            index: RecordIndex::EMPTY,
            body: b"hello",
        },
        &mut dummy_sink,
    );
}

#[test]
fn catchup_session_freezes_target_tracks_obsolete_bytes_and_right_censors() {
    let open_ms = 600_000 + TWO_HOUR_ABSENCE_MS; // 7_800_000 ms
    let horizon_ms = ABSENCE_SCENARIO_DURATION_MS; // 10_800_000 ms

    let v1 = VersionStamp {
        record_version: Some(1),
        tx_time_ms: 1_000_000,
        ev_order: 1,
    };
    let v2 = VersionStamp {
        record_version: Some(2),
        tx_time_ms: 3_000_000,
        ev_order: 2,
    };
    let v3 = VersionStamp {
        record_version: Some(3),
        tx_time_ms: 5_000_000,
        ev_order: 3,
    };
    let v4_post_open = VersionStamp {
        record_version: Some(4),
        tx_time_ms: open_ms + 5_000,
        ev_order: 4,
    };

    let mut s1 = CatchUpSession::new(2, open_ms, horizon_ms);
    assert!(s1.freeze_state_update(10, v1, false));
    assert!(s1.freeze_state_update(10, v2, false));
    assert!(s1.freeze_state_update(10, v3, false));
    // Post-open update rejected by freeze!
    assert!(!s1.freeze_state_update(10, v4_post_open, false));
    // Unread unexpired chat accepted; expired, pre-read, and post-open rejected!
    assert!(s1.freeze_msg(101, 2_000_000, Some(9_000_000), false));
    assert!(!s1.freeze_msg(102, 1_000_000, Some(5_000_000), false));
    assert!(!s1.freeze_msg(103, 1_500_000, Some(9_000_000), true));
    assert!(!s1.freeze_msg(104, open_ms + 1, Some(9_000_000), false));
    assert!(s1.finalize_freeze());

    // Superseded v1 arrives first (20 B obsolete, does NOT resolve state!).
    assert_eq!(
        s1.observe_state_rx(10, v1, open_ms + 1_000, 20),
        StateCatchUpEvent::SupersededObsolete { bytes: 20 }
    );
    assert_eq!(s1.state_catchup_ms(), None);

    // Unread message resolves separately from state.
    assert!(s1.observe_msg_rx(101, open_ms + 4_000));
    assert_eq!(s1.unread_msg_catchup_ms(), Some(4_000));
    assert_eq!(s1.state_catchup_ms(), None);
    // Ignored expired/post-open message cannot change catch-up time.
    assert!(!s1.observe_msg_rx(102, open_ms + 5_000));
    assert!(!s1.observe_msg_rx(104, open_ms + 5_000));

    // Frozen target v3 arrives -> resolves state catch-up at 12_000 ms.
    assert_eq!(
        s1.observe_state_rx(10, v3, open_ms + 12_000, 20),
        StateCatchUpEvent::ResolvedTarget
    );
    assert_eq!(s1.state_catchup_ms(), Some(12_000));

    // Superseded v2 arrives late -> +20 B obsolete (total 40 B).
    assert_eq!(
        s1.observe_state_rx(10, v2, open_ms + 13_000, 20),
        StateCatchUpEvent::SupersededObsolete { bytes: 20 }
    );
    assert_eq!(s1.obsolete_bytes(), 40);

    // Second session resolves state, leaves unread message unfinished -> right-censored p95!
    let mut s2 = CatchUpSession::new(3, open_ms, horizon_ms);
    assert!(s2.freeze_state_update(10, v3, false));
    assert!(s2.freeze_msg(101, 2_000_000, Some(9_000_000), false));
    assert!(s2.finalize_freeze());
    assert_eq!(
        s2.observe_state_rx(10, v3, open_ms + 20_000, 20),
        StateCatchUpEvent::ResolvedTarget
    );

    let summary = summarize_catchup_sessions(&[s1, s2]);
    assert_eq!(summary.completed_state_sessions, 2);
    assert_eq!(summary.unfinished_state_sessions, 0);
    assert_eq!(summary.state_catchup_p95_ms, Some(20_000));
    assert_eq!(summary.completed_msg_sessions, 1);
    assert_eq!(summary.unfinished_msg_sessions, 1);
    assert_eq!(summary.unread_msg_catchup_p95_ms, None);
    assert_eq!(summary.obsolete_bytes, 40);
}

#[test]
fn two_hour_absence_head_to_head_all_three_protocols_10800s() {
    let (terrain, scenario, audience, schedule) = build_absence_fixture();
    let cfg = SimConfig::for_region(RegionConfig::Us915, PhyPreset::ShortFast);

    let (scheduled, control) = run_head_to_head_with_schedule_vs_control(
        &terrain,
        &scenario,
        &cfg,
        Some(&audience),
        &[],
        &schedule,
    );
    assert_eq!(scheduled.runs.len(), 3);
    assert_eq!(control.runs.len(), 3);

    for (sched_run, ctrl_run) in scheduled.runs.iter().zip(&control.runs) {
        let proto = sched_run.summary.protocol;
        assert_eq!(
            sched_run.summary.legal_tx_violations, 0,
            "{proto:?} legal violations"
        );
        assert_eq!(
            ctrl_run.summary.legal_tx_violations, 0,
            "{proto:?} ctrl legal violations"
        );
        // Legacy control without schedule must omit catchup_report.
        assert!(ctrl_run.catchup_report.is_none());
        let ctrl_json = serde_json::to_string(ctrl_run).expect("serialize control");
        assert!(!ctrl_json.contains("catchup_report"));

        let report = sched_run
            .catchup_report
            .as_ref()
            .expect("scheduled run must emit catchup_report");
        assert_eq!(report.causal_counters.local_scheduled_wakes, 1, "{proto:?}");
        assert_eq!(report.causal_counters.local_app_opens, 1, "{proto:?}");
        assert_eq!(
            report.completed_state_sessions + report.unfinished_state_sessions,
            1,
            "{proto:?} state sessions conserved"
        );
        assert_eq!(
            report.completed_msg_sessions + report.unfinished_msg_sessions,
            1,
            "{proto:?} msg sessions conserved"
        );
        // Right-censoring invariant: if unfinished > 0, p95 MUST be None.
        if report.unfinished_state_sessions > 0 {
            assert!(report.state_catchup_p95_ms.is_none(), "{proto:?}");
        }
        if report.unfinished_msg_sessions > 0 {
            assert!(report.unread_msg_catchup_p95_ms.is_none(), "{proto:?}");
        }
        let delta = report
            .battery_mah_delta
            .expect("battery_mah_delta computed");
        assert!(delta.is_finite(), "{proto:?} finite battery delta");
        if matches!(
            proto,
            ProtocolKind::ManagedFlooding | ProtocolKind::MeshCore
        ) {
            assert!(
                delta < 0.0,
                "{proto:?} sleeping 2h of 3h must reduce leaf mAh/day vs always-awake (got {delta})"
            );
        }
        assert_eq!(report.concurrent_chat_deadline_pdr.len(), 3, "{proto:?}");
        for w in &report.concurrent_chat_deadline_pdr {
            assert!(w.delivered_within <= w.eligible_in_window);
        }
        let scoped = sched_run
            .scoped_score
            .as_ref()
            .expect("scoped_score present");
        assert!(
            scoped.pre_join_backlog_eligible > 0,
            "{proto:?} late joiner pre-join backlog tracked separately"
        );
    }

    // Legacy head-to-head without schedule remains clean & omit-serialized.
    let legacy = run_head_to_head(&terrain, &scenario, &cfg);
    assert!(legacy.runs.iter().all(|r| r.catchup_report.is_none()));
}

#[test]
fn multi_mode_sim_ether_regression_zero_legal_violations() {
    let terrain = TerrainGrid::procedural_hill_country(3_840.0, 3_840.0, 64, 64);
    let nodes = vec![
        make_node(0, NodeRole::RepeaterHilltop, 1_920.0, 1_920.0, 0),
        make_node(1, NodeRole::HandheldOutdoor, 1_780.0, 1_920.0, 0),
        make_node(2, NodeRole::HandheldOutdoor, 2_060.0, 1_920.0, 0),
        make_node(3, NodeRole::HandheldOutdoor, 1_920.0, 1_780.0, 0),
    ];
    let scenario = Scenario {
        duration_ms: 180_000,
        nodes,
        events: vec![
            AppEvent {
                event_id: 1,
                tx_time_ms: 30_000,
                origin_idx: 1,
                dest_idx: None,
                priority: AppPriority::P1,
                portnum: "POSITION_APP".to_string(),
                payload_bytes: 20,
                is_pli: true,
                payload: vec![0x50; 20],
                record_index: mesh_sim::workload::synthetic_record_index(
                    0x1001,
                    "POSITION_APP",
                    SCOPE_PUBLIC,
                    1,
                    30_000,
                    AppPriority::P1,
                    20,
                ),
            },
            AppEvent {
                event_id: 2,
                tx_time_ms: 60_000,
                origin_idx: 1,
                dest_idx: None,
                priority: AppPriority::P1,
                portnum: "TEXT_MESSAGE_APP".to_string(),
                payload_bytes: 32,
                is_pli: false,
                payload: vec![0x43; 32],
                record_index: mesh_sim::workload::synthetic_record_index(
                    0x1001,
                    "TEXT_MESSAGE_APP",
                    SCOPE_PUBLIC,
                    2,
                    60_000,
                    AppPriority::P1,
                    32,
                ),
            },
            AppEvent {
                event_id: 3,
                tx_time_ms: 120_000,
                origin_idx: 3,
                dest_idx: None,
                priority: AppPriority::P1,
                portnum: "TEXT_MESSAGE_APP".to_string(),
                payload_bytes: 32,
                is_pli: false,
                payload: vec![0x44; 32],
                record_index: mesh_sim::workload::synthetic_record_index(
                    0x1003,
                    "TEXT_MESSAGE_APP",
                    SCOPE_PUBLIC,
                    3,
                    120_000,
                    AppPriority::P1,
                    32,
                ),
            },
        ],
        roadways: Vec::new(),
    };
    let schedule = UserActionSchedule::new(
        vec![
            UserAction {
                node_idx: 2,
                at_ms: 10_000,
                kind: UserActionKind::AbsenceWindow {
                    duration_ms: 90_000,
                },
            },
            UserAction {
                node_idx: 2,
                at_ms: 100_000,
                kind: UserActionKind::LocalAppOpen {
                    duration_ms: 50_000,
                },
            },
            UserAction {
                node_idx: 2,
                at_ms: 150_000,
                kind: UserActionKind::CloseApp,
            },
        ],
        BTreeMap::new(),
        None,
    );

    let mut cfg_adaptive = SimConfig::for_region(RegionConfig::Us915, PhyPreset::ShortFast);
    cfg_adaptive.enable_adaptive_phy = true;
    let mut cfg_fsk = SimConfig::for_region(RegionConfig::Us915, PhyPreset::ShortFast);
    cfg_fsk.enable_fsk_local = true;
    let mut cfg_no_tdma = SimConfig::for_region(RegionConfig::Us915, PhyPreset::ShortFast);
    cfg_no_tdma.enable_cell_tdma = false;
    let mut cfg_no_ack = SimConfig::for_region(RegionConfig::Us915, PhyPreset::ShortFast);
    cfg_no_ack.enable_uplink_ack = false;
    let mut cfg_eu_cad = SimConfig::for_region(RegionConfig::Eu868, PhyPreset::EuDefFast);
    cfg_eu_cad.enable_cad_wake = true;

    for (label, cfg) in [
        (
            "us915_baseline",
            SimConfig::for_region(RegionConfig::Us915, PhyPreset::ShortFast),
        ),
        ("us915_adaptive_phy", cfg_adaptive),
        ("us915_fsk_local", cfg_fsk),
        ("us915_no_cell_tdma", cfg_no_tdma),
        ("us915_no_uplink_ack", cfg_no_ack),
        ("eu868_cad_wake", cfg_eu_cad),
    ] {
        let res = run_protocol_with_schedule(
            ProtocolKind::AnchorBeaconed,
            &terrain,
            &scenario,
            &cfg,
            None,
            &[],
            &schedule,
        );
        assert_eq!(res.summary.legal_tx_violations, 0, "{label}");
        assert!(
            res.summary.targeted_phy_mismatch_drops <= 16,
            "{label} phy mismatches: {}",
            res.summary.targeted_phy_mismatch_drops
        );
        let report = res.catchup_report.as_ref().expect("catchup report");
        assert_eq!(report.causal_counters.local_app_opens, 1, "{label}");
    }
}
