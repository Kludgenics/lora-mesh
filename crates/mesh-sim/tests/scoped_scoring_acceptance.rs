//! Acceptance tests for MA-41: recipient eligibility, scoped delivery/freshness
//! scoring on tiny fixtures, independent set-based oracle parity, and legacy
//! summary invariance when no `AudienceMetadata` is attached.

use std::collections::{HashMap, HashSet};

use mesh_sim::agents::{ManagedFloodingAgent, SimProtocolAgent};
use mesh_sim::protocols::{
    run_head_to_head, run_head_to_head_with_audience, ProtocolKind, SimConfig,
};
use mesh_sim::radio::{PhyPreset, RegionConfig};
use mesh_sim::scoped_scoring::{
    AudienceMetadata, FreshnessKey, ScopedAudienceIndex, ScopedScoreReport, UserCohort,
};
use mesh_sim::sim_ether::SimEther;
use mesh_sim::terrain::TerrainGrid;
use mesh_sim::workload::{
    build_realistic_scenario, AppEvent, AppPriority, NodeRole, Scenario, ScenarioOptions,
    SimBoardTarget, SimNode,
};
use meshanthrope_apps::{KIND_BULLETIN_POST, KIND_NODE_INFO, KIND_POSITION};
use meshanthrope_core::agent::{NodeAgent, NodeInput, NodeOutput, OutputSink, RadioMode};
use meshanthrope_core::records::{RecordIndex, RECORD_FLAG_HAS_KEY, RECORD_FLAG_LATEST_WINS};

fn make_leaf(id: usize, uid: u32, join_time_ms: u64, x_m: f64, y_m: f64) -> SimNode {
    SimNode {
        id,
        node_uid: uid,
        label: format!("N{id}"),
        role: NodeRole::RooftopNode,
        is_micro_anchor: false,
        board: SimBoardTarget::XiaoNrf52840Sx1262,
        x_m,
        y_m,
        elev_m: 150.0,
        mast_m: 2.0,
        tx_power_dbm: 20,
        antenna_gain_dbi: 2.0,
        noise_floor_offset_db: 0.0,
        join_time_ms,
        waypoints: Vec::new(),
        subscribed_scopes: Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn make_event(
    event_id: u32,
    tx_time_ms: u64,
    origin_idx: usize,
    dest_idx: Option<usize>,
    portnum: &str,
    is_pli: bool,
    scope_id: u32,
    version: u16,
) -> AppEvent {
    let (kind, flags) = if portnum == "POSITION_APP" || is_pli {
        (KIND_POSITION, RECORD_FLAG_LATEST_WINS)
    } else if portnum == "NODEINFO_APP" {
        (KIND_NODE_INFO, RECORD_FLAG_LATEST_WINS)
    } else {
        (KIND_BULLETIN_POST, 0)
    };
    let mut r_idx = RecordIndex::EMPTY;
    r_idx.origin_uid = origin_idx as u32 + 1;
    r_idx.ts_delta_ms = tx_time_ms as u32;
    r_idx.scope_id = scope_id;
    r_idx.key = 0;
    r_idx.version = version;
    r_idx.kind = kind;
    r_idx.flags = flags | RECORD_FLAG_HAS_KEY;
    r_idx.body_len = 24;
    AppEvent {
        event_id,
        tx_time_ms,
        origin_idx,
        dest_idx,
        priority: AppPriority::P1,
        portnum: portnum.to_string(),
        payload_bytes: 24,
        is_pli,
        payload: vec![0x42; 24],
        record_index: Some(r_idx),
    }
}

fn pack_receipts(
    num_nodes: usize,
    num_events: usize,
    receipts: &[(usize, usize)],
) -> (Vec<u64>, usize) {
    let ev_words = num_events.div_ceil(64).max(1);
    let mut bits = vec![0u64; num_nodes * ev_words];
    for &(u, ev_idx) in receipts {
        bits[u * ev_words + (ev_idx >> 6)] |= 1u64 << (ev_idx & 63);
    }
    (bits, ev_words)
}

/// Completely independent `HashSet`-based reference oracle for MA-41 scoring rules.
fn independent_set_oracle(
    scenario: &Scenario,
    meta: &AudienceMetadata,
    receipts: &[(usize, usize, u64)],
    sample_ticks_ms: &[u64],
) -> ScopedScoreReport {
    let horizon_ms = scenario.duration_ms;
    let mut first_rx: HashMap<(usize, usize), u64> = HashMap::new();
    for &(u, ev_idx, t_ms) in receipts {
        first_rx
            .entry((u, ev_idx))
            .and_modify(|cur| *cur = (*cur).min(t_ms))
            .or_insert(t_ms);
    }
    first_rx.retain(|&(_, e), t| (scenario.events[e].tx_time_ms..horizon_ms).contains(t));
    let unique_rx_set: HashSet<(usize, usize)> = first_rx
        .iter()
        .filter_map(|(&pair, &t)| (t < horizon_ms).then_some(pair))
        .collect();

    let cohorts = meta.node_cohorts();
    let is_app_leaf = |u: usize| -> bool {
        !matches!(
            scenario.nodes[u].role,
            NodeRole::RepeaterHilltop | NodeRole::Spammer
        ) && !matches!(cohorts[u], UserCohort::Anchor | UserCohort::Spammer)
    };

    let is_scored = |ev: &AppEvent| -> bool {
        ev.tx_time_ms < horizon_ms
            && scenario.nodes[ev.origin_idx].role != NodeRole::Spammer
            && cohorts[ev.origin_idx] != UserCohort::Spammer
    };

    let is_newer = |cand_idx: usize, cur_idx: usize| -> bool {
        let cand = &scenario.events[cand_idx];
        let cur = &scenario.events[cur_idx];
        let vc = cand
            .record_index
            .and_then(|r| r.has_key().then_some(r.version));
        let vr = cur
            .record_index
            .and_then(|r| r.has_key().then_some(r.version));
        (vc.is_some(), vc.unwrap_or(0), cand.tx_time_ms, cand_idx)
            >= (vr.is_some(), vr.unwrap_or(0), cur.tx_time_ms, cur_idx)
    };

    let mut scoped_deliveries = 0u64;
    let mut scoped_eligible = 0u64;
    let mut scoped_msg_deliveries = 0u64;
    let mut scoped_msg_eligible = 0u64;
    let mut pre_join_backlog_deliveries = 0u64;
    let mut pre_join_backlog_eligible = 0u64;

    let mut elig_sets: Vec<HashSet<usize>> = Vec::with_capacity(scenario.events.len());
    let mut ev_scopes: Vec<u32> = Vec::with_capacity(scenario.events.len());

    for (ev_idx, ev) in scenario.events.iter().enumerate() {
        let scope = meta.scope_for_event(ev_idx, ev);
        ev_scopes.push(scope);

        let mut elig = HashSet::new();
        let mut pre_join = HashSet::new();
        if is_scored(ev) {
            if let Some(dest) = ev.dest_idx {
                if dest < scenario.nodes.len() && dest != ev.origin_idx && is_app_leaf(dest) {
                    if scenario.nodes[dest].join_time_ms <= ev.tx_time_ms {
                        elig.insert(dest);
                    } else {
                        pre_join.insert(dest);
                    }
                }
            } else {
                for (u, nd) in scenario.nodes.iter().enumerate() {
                    let sub_set: HashSet<u32> = meta.node_scopes(u).iter().copied().collect();
                    if u != ev.origin_idx && is_app_leaf(u) && sub_set.contains(&scope) {
                        if nd.join_time_ms <= ev.tx_time_ms {
                            elig.insert(u);
                        } else {
                            pre_join.insert(u);
                        }
                    }
                }
            }

            let delivered: u64 = elig
                .iter()
                .filter(|&&u| unique_rx_set.contains(&(u, ev_idx)))
                .count() as u64;
            let pre_delivered: u64 = pre_join
                .iter()
                .filter(|&&u| unique_rx_set.contains(&(u, ev_idx)))
                .count() as u64;

            scoped_eligible += elig.len() as u64;
            scoped_deliveries += delivered;
            pre_join_backlog_eligible += pre_join.len() as u64;
            pre_join_backlog_deliveries += pre_delivered;

            let is_state = match ev.record_index {
                Some(r) => r.kind == KIND_POSITION || (r.flags & RECORD_FLAG_LATEST_WINS) != 0,
                None => ev.portnum == "POSITION_APP" || ev.is_pli || ev.portnum == "NODEINFO_APP",
            };
            if !is_state {
                scoped_msg_eligible += elig.len() as u64;
                scoped_msg_deliveries += delivered;
            }
        }
        elig_sets.push(elig);
    }

    let ticks: Vec<u64> = if sample_ticks_ms.is_empty() {
        vec![horizon_ms]
    } else {
        sample_ticks_ms
            .iter()
            .copied()
            .filter(|&t| t < horizon_ms)
            .collect()
    };

    let pos_key_of = |ev_idx: usize, ev: &AppEvent| -> Option<FreshnessKey> {
        if !is_scored(ev) {
            return None;
        }
        let is_pos = match ev.record_index {
            Some(r) => r.kind == KIND_POSITION,
            None => ev.portnum == "POSITION_APP" || (ev.is_pli && ev.portnum != "NODEINFO_APP"),
        };
        if !is_pos {
            return None;
        }
        let (kind, logical_key) = ev.record_index.map_or((KIND_POSITION, None), |r| {
            (r.kind, r.has_key().then_some(r.key))
        });
        Some(FreshnessKey {
            origin_idx: ev.origin_idx,
            scope_id: ev_scopes[ev_idx],
            kind,
            logical_key,
        })
    };

    let mut fresh_hits = 0u64;
    let mut fresh_stale = 0u64;
    let mut fresh_missing = 0u64;
    let mut fresh_total = 0u64;
    let mut ages: Vec<u64> = Vec::new();

    for tick in ticks {
        let mut latest_per_pair: HashMap<(FreshnessKey, usize), usize> = HashMap::new();
        for (ev_idx, ev) in scenario.events.iter().enumerate() {
            if ev.tx_time_ms > tick {
                continue;
            }
            let Some(key) = pos_key_of(ev_idx, ev) else {
                continue;
            };
            for &u in &elig_sets[ev_idx] {
                latest_per_pair
                    .entry((key, u))
                    .and_modify(|cur| {
                        if is_newer(ev_idx, *cur) {
                            *cur = ev_idx;
                        }
                    })
                    .or_insert(ev_idx);
            }
        }

        for ((key, u), latest_ev_idx) in latest_per_pair {
            fresh_total += 1;
            let mut best_rx: Option<usize> = None;
            for (ev_idx, ev) in scenario.events.iter().enumerate() {
                if !elig_sets[ev_idx].contains(&u)
                    || ev.tx_time_ms > tick
                    || pos_key_of(ev_idx, ev) != Some(key)
                {
                    continue;
                }
                if first_rx.get(&(u, ev_idx)).is_some_and(|&rt| rt <= tick)
                    && best_rx.is_none_or(|b| is_newer(ev_idx, b))
                {
                    best_rx = Some(ev_idx);
                }
            }
            match best_rx {
                None => {
                    fresh_missing += 1;
                    fresh_stale += 1;
                }
                Some(rx_idx) => {
                    ages.push(tick.saturating_sub(scenario.events[rx_idx].tx_time_ms));
                    let same_ver = rx_idx == latest_ev_idx
                        || match (
                            scenario.events[rx_idx].record_index,
                            scenario.events[latest_ev_idx].record_index,
                        ) {
                            (Some(a), Some(b)) => {
                                a.has_key() && b.has_key() && a.version >= b.version
                            }
                            _ => false,
                        };
                    if same_ver {
                        fresh_hits += 1;
                    } else {
                        fresh_stale += 1;
                    }
                }
            }
        }
    }

    let pct = |n: u64, d: u64| {
        if d == 0 {
            None
        } else {
            Some((n as f64 / d as f64) * 100.0)
        }
    };
    let aoi_p95_ms = if fresh_total == 0 {
        None
    } else {
        let rank = ((fresh_total * 95).div_ceil(100)).saturating_sub(1) as usize;
        if rank < ages.len() {
            ages.sort_unstable();
            Some(ages[rank])
        } else {
            None
        }
    };

    ScopedScoreReport {
        scoped_deliveries,
        scoped_eligible,
        scoped_pdr_pct: pct(scoped_deliveries, scoped_eligible),
        scoped_msg_deliveries,
        scoped_msg_eligible,
        scoped_msg_pdr_pct: pct(scoped_msg_deliveries, scoped_msg_eligible),
        pre_join_backlog_deliveries,
        pre_join_backlog_eligible,
        scoped_fresh_hits: fresh_hits,
        scoped_fresh_stale: fresh_stale,
        scoped_fresh_missing: fresh_missing,
        scoped_fresh_total: fresh_total,
        scoped_fresh_pct: pct(fresh_hits, fresh_total),
        aoi_p95_ms,
        extended_metrics: None,
    }
}

/// Always-asleep agent used to verify that a sleeping subscriber stays eligible.
struct AlwaysSleepAgent;

impl NodeAgent for AlwaysSleepAgent {
    fn step(&mut self, _input: NodeInput<'_>, out: &mut dyn OutputSink) {
        out.push(NodeOutput::SetRadioMode(RadioMode::Sleep));
    }
}

impl SimProtocolAgent for AlwaysSleepAgent {
    fn bootstrap(&mut self, _now_ms: u64, out: &mut dyn OutputSink) {
        out.push(NodeOutput::SetRadioMode(RadioMode::Sleep));
    }
    fn channel_utilization(&mut self, _percent: u8) {}
}

/// Non-application RF relay (`participates_in_workload() == false`) used to verify
/// that passive relays are excluded from recipient eligibility.
struct PassiveRelayAgent;

impl NodeAgent for PassiveRelayAgent {
    fn step(&mut self, _input: NodeInput<'_>, _out: &mut dyn OutputSink) {}
}

impl SimProtocolAgent for PassiveRelayAgent {
    fn bootstrap(&mut self, _now_ms: u64, out: &mut dyn OutputSink) {
        out.push(NodeOutput::SetRadioMode(RadioMode::Sleep));
    }
    fn channel_utilization(&mut self, _percent: u8) {}
    fn participates_in_workload(&self) -> bool {
        false
    }
}

#[test]
fn fixture_broadcast_sender_a_subscribers_b_c_outsider_d_and_duplicates() {
    let scenario = Scenario {
        duration_ms: 30_000,
        nodes: vec![
            make_leaf(0, 1, 0, 100.0, 100.0),
            make_leaf(1, 2, 0, 200.0, 100.0),
            make_leaf(2, 3, 0, 300.0, 100.0),
            make_leaf(3, 4, 0, 400.0, 100.0),
        ],
        events: vec![make_event(1, 5_000, 0, None, "BOARD_POST", false, 101, 1)],
        roadways: Vec::new(),
    };
    let meta = AudienceMetadata::new(
        &scenario,
        vec![
            UserCohort::TacticalSquad(1),
            UserCohort::TacticalSquad(1),
            UserCohort::TacticalSquad(1),
            UserCohort::CivicPublic,
        ],
        vec![vec![101, 1, 101], vec![1, 101], vec![101, 1], vec![1]],
        Vec::new(),
    );

    // Also verify Serde deserialization normalizes unsorted/duplicate scopes identically!
    let raw_json = r#"{
        "node_cohorts": [{"TacticalSquad":1},{"TacticalSquad":1},{"TacticalSquad":1},"CivicPublic"],
        "node_scopes": [[101, 1, 101], [101, 1], [101, 1], [1]]
    }"#;
    let deser_meta: AudienceMetadata = serde_json::from_str(raw_json).unwrap();
    assert_eq!(deser_meta, meta);
    assert!(deser_meta.is_subscribed(1, 1));
    assert!(deser_meta.is_subscribed(1, 101));

    // Receipts: A + B + D + duplicate B => must score 1/2 (only B is eligible).
    let receipts = vec![(0, 0, 5_000), (1, 0, 5_200), (3, 0, 5_300), (1, 0, 5_400)];
    let (bits, ev_words) = pack_receipts(4, 1, &[(0, 0), (1, 0), (3, 0), (1, 0)]);
    let mut rx_map = HashMap::new();
    rx_map.insert((0, 0), 5_000);
    rx_map.insert((1, 0), 5_200);
    rx_map.insert((3, 0), 5_300);

    let index = ScopedAudienceIndex::build(&scenario, &meta);
    let report = index.score_at_ticks(&bits, ev_words, &rx_map, &[], scenario.duration_ms);
    let oracle = independent_set_oracle(&scenario, &meta, &receipts, &[]);

    assert_eq!(report, oracle);
    assert_eq!(report.scoped_deliveries, 1);
    assert_eq!(report.scoped_eligible, 2);
    assert_eq!(report.scoped_pdr_pct, Some(50.0));
    assert_eq!(report.scoped_msg_deliveries, 1);
    assert_eq!(report.scoped_msg_eligible, 2);
    assert_eq!(report.scoped_msg_pdr_pct, Some(50.0));
}

#[test]
fn fixture_directed_dm_to_c_yields_0_of_1_until_c_receives() {
    let scenario = Scenario {
        duration_ms: 30_000,
        nodes: vec![
            make_leaf(0, 1, 0, 100.0, 100.0),
            make_leaf(1, 2, 0, 200.0, 100.0),
            make_leaf(2, 3, 0, 300.0, 100.0),
            make_leaf(3, 4, 0, 400.0, 100.0),
        ],
        events: vec![make_event(1, 5_000, 0, Some(2), "DM_APP", false, 1, 1)],
        roadways: Vec::new(),
    };
    let meta = AudienceMetadata::new(
        &scenario,
        vec![UserCohort::CivicPublic; 4],
        vec![vec![1]; 4],
        Vec::new(),
    );
    let index = ScopedAudienceIndex::build(&scenario, &meta);

    let before_receipts = vec![(0, 0, 5_000), (1, 0, 5_100), (3, 0, 5_200)];
    let (bits_before, ev_words) = pack_receipts(4, 1, &[(0, 0), (1, 0), (3, 0)]);
    let rep_before = index.score_end_of_run(&bits_before, ev_words);
    let ora_before = independent_set_oracle(&scenario, &meta, &before_receipts, &[]);
    assert_eq!(rep_before, ora_before);
    assert_eq!(rep_before.scoped_deliveries, 0);
    assert_eq!(rep_before.scoped_eligible, 1);
    assert_eq!(rep_before.scoped_pdr_pct, Some(0.0));

    let after_receipts = vec![(0, 0, 5_000), (1, 0, 5_100), (3, 0, 5_200), (2, 0, 5_500)];
    let (bits_after, _) = pack_receipts(4, 1, &[(0, 0), (1, 0), (3, 0), (2, 0)]);
    let rep_after = index.score_end_of_run(&bits_after, ev_words);
    let ora_after = independent_set_oracle(&scenario, &meta, &after_receipts, &[]);
    assert_eq!(rep_after, ora_after);
    assert_eq!(rep_after.scoped_deliveries, 1);
    assert_eq!(rep_after.scoped_eligible, 1);
    assert_eq!(rep_after.scoped_pdr_pct, Some(100.0));
}

#[test]
fn fixture_pre_join_no_audience_post_horizon_and_spammer_exclusions() {
    let mut spammer = make_leaf(3, 4, 0, 400.0, 100.0);
    spammer.role = NodeRole::Spammer;

    let scenario = Scenario {
        duration_ms: 40_000,
        nodes: vec![
            make_leaf(0, 1, 0, 100.0, 100.0),      // A: joined
            make_leaf(1, 2, 0, 200.0, 100.0),      // B: joined
            make_leaf(2, 3, 20_000, 300.0, 100.0), // C: joins AFTER ev 0 (t=5s)
            spammer,                               // D: spammer
        ],
        events: vec![
            make_event(1, 5_000, 0, None, "BOARD_POST", false, 101, 1),
            // No subscribers on scope 999 => 0 eligible.
            make_event(2, 6_000, 0, None, "BOARD_POST", false, 999, 1),
            // Post-horizon event (tx_time_ms == duration_ms) => excluded!
            make_event(3, 40_000, 0, None, "BOARD_POST", false, 101, 1),
            // Spammer-originated PLI => excluded from both PDR and freshness!
            make_event(4, 7_000, 3, None, "POSITION_APP", true, 101, 99),
            // NODEINFO_APP => latest-wins state (excluded from ScopedMsgPDR, excluded from position ScopedFresh).
            make_event(5, 8_000, 0, None, "NODEINFO_APP", false, 101, 1),
        ],
        roadways: Vec::new(),
    };
    let meta = AudienceMetadata::new(
        &scenario,
        vec![
            UserCohort::TacticalSquad(1),
            UserCohort::TacticalSquad(1),
            UserCohort::TacticalSquad(1),
            UserCohort::Spammer,
        ],
        vec![
            vec![1, 101],
            vec![1, 101],
            vec![1, 101],
            vec![1, 101], // cleared automatically for Spammer!
        ],
        Vec::new(),
    );
    assert!(meta.node_scopes(3).is_empty());

    let index = ScopedAudienceIndex::build(&scenario, &meta);
    let receipts = vec![(1, 0, 5_200), (2, 0, 22_000), (1, 4, 8_500)];
    let (bits, ev_words) = pack_receipts(4, 5, &[(1, 0), (2, 0), (1, 4)]);
    let rep = index.score_end_of_run(&bits, ev_words);
    let ora = independent_set_oracle(&scenario, &meta, &receipts, &[]);
    assert_eq!(rep, ora);
    // ev 0 (BOARD_POST, 1 elig) + ev 4 (NODEINFO_APP, 1 elig) = 2 total scoped eligible, 1 immutable msg eligible.
    assert_eq!(rep.scoped_eligible, 2);
    assert_eq!(rep.scoped_deliveries, 2);
    assert_eq!(rep.scoped_msg_eligible, 1);
    assert_eq!(rep.scoped_msg_deliveries, 1);
    assert_eq!(rep.pre_join_backlog_eligible, 2); // C was pre-join for both ev 0 and ev 4
    assert_eq!(rep.pre_join_backlog_deliveries, 1);
    assert_eq!(rep.scoped_fresh_total, 0); // Spammer PLI ignored; NODEINFO is not position!
    assert_eq!(rep.scoped_fresh_pct, None);

    // Pure no-audience scenario must yield None (unavailable) for all ratios.
    let empty_aud_scenario = Scenario {
        duration_ms: 10_000,
        nodes: vec![
            make_leaf(0, 1, 0, 100.0, 100.0),
            make_leaf(1, 2, 0, 200.0, 100.0),
        ],
        events: vec![make_event(1, 2_000, 0, None, "BOARD_POST", false, 999, 1)],
        roadways: Vec::new(),
    };
    let empty_meta = AudienceMetadata::new(
        &empty_aud_scenario,
        vec![UserCohort::CivicPublic; 2],
        vec![vec![1], vec![1]],
        Vec::new(),
    );
    let empty_idx = ScopedAudienceIndex::build(&empty_aud_scenario, &empty_meta);
    let (empty_bits, empty_words) = pack_receipts(2, 1, &[]);
    let empty_rep = empty_idx.score_end_of_run(&empty_bits, empty_words);
    let empty_ora = independent_set_oracle(&empty_aud_scenario, &empty_meta, &[], &[]);
    assert_eq!(empty_rep, empty_ora);
    assert_eq!(empty_rep.scoped_eligible, 0);
    assert_eq!(empty_rep.scoped_pdr_pct, None);
    assert_eq!(empty_rep.scoped_msg_pdr_pct, None);
    assert_eq!(empty_rep.scoped_fresh_pct, None);
    assert_eq!(empty_rep.aoi_p95_ms, None);
}

#[test]
fn fixture_two_scopes_version_ordering_and_directed_update_preservation() {
    // Origin A emits:
    //   ev 0: broadcast PLI on scope 101, version=2 at t=10s (newer version!)
    //   ev 1: broadcast PLI on scope 102, version=1 at t=12s
    //   ev 2: out-of-order replay PLI on scope 101, version=1 at t=15s (older version despite later tx_time!)
    //   ev 3: directed PLI to B only on scope 101, version=3 at t=18s (must NOT erase C's v2 target!)
    let scenario = Scenario {
        duration_ms: 25_000,
        nodes: vec![
            make_leaf(0, 1, 0, 100.0, 100.0),
            make_leaf(1, 2, 0, 200.0, 100.0),
            make_leaf(2, 3, 0, 300.0, 100.0),
        ],
        events: vec![
            make_event(1, 10_000, 0, None, "POSITION_APP", true, 101, 2),
            make_event(2, 12_000, 0, None, "POSITION_APP", true, 102, 1),
            make_event(3, 15_000, 0, None, "POSITION_APP", true, 101, 1),
            make_event(4, 18_000, 0, Some(1), "POSITION_APP", true, 101, 3),
        ],
        roadways: Vec::new(),
    };
    let meta = AudienceMetadata::new(
        &scenario,
        vec![
            UserCohort::TacticalSquad(1),
            UserCohort::TacticalSquad(1),
            UserCohort::TacticalSquad(2),
        ],
        vec![vec![101, 102], vec![101], vec![101, 102]],
        Vec::new(),
    );

    // At tick = 20_000 ms (plus an out-of-horizon tick 30_000 ms that must be ignored!):
    // - (scope 101, B): latest eligible for B is ev 3 (v3 @ 18s); B only received ev 2 (v1 @ 15s) => STALE (age 5_000 ms)
    // - (scope 101, C): latest eligible for C is ev 0 (v2 @ 10s, since ev 3 was directed to B!);
    //                   C received BOTH ev 0 (v2) and delayed ev 2 (v1) => holds v2 => FRESH (age 10_000 ms)
    // - (scope 102, C): latest eligible for C is ev 1 (v1 @ 12s); C missed it => MISSING + STALE
    let receipts = vec![(1, 2, 15_500), (2, 0, 10_400), (2, 2, 16_000)];
    let (bits, ev_words) = pack_receipts(3, 4, &[(1, 2), (2, 0), (2, 2)]);
    let mut rx_map = HashMap::new();
    rx_map.insert((1, 2), 15_500);
    rx_map.insert((2, 0), 10_400);
    rx_map.insert((2, 2), 16_000);

    let index = ScopedAudienceIndex::build(&scenario, &meta);
    let rep = index.score_at_ticks(&bits, ev_words, &rx_map, &[20_000, 30_000], 25_000);
    let ora = independent_set_oracle(&scenario, &meta, &receipts, &[20_000, 30_000]);

    assert_eq!(rep, ora);
    assert_eq!(rep.scoped_fresh_total, 3);
    assert_eq!(rep.scoped_fresh_hits, 1);
    assert_eq!(rep.scoped_fresh_missing, 1);
    assert_eq!(rep.scoped_fresh_stale, 2);
    assert_eq!(rep.aoi_p95_ms, None);

    // Once C also receives ev 1 on scope 102 at t=12_500 => 0 missing, ages = [5_000, 8_000, 10_000], p95 = 10_000!
    let receipts_full = vec![
        (1, 2, 15_500),
        (2, 0, 10_400),
        (2, 2, 16_000),
        (2, 1, 12_500),
    ];
    let (bits_full, _) = pack_receipts(3, 4, &[(1, 2), (2, 0), (2, 2), (2, 1)]);
    rx_map.insert((2, 1), 12_500);
    let rep_full = index.score_at_ticks(&bits_full, ev_words, &rx_map, &[20_000], 25_000);
    let ora_full = independent_set_oracle(&scenario, &meta, &receipts_full, &[20_000]);
    assert_eq!(rep_full, ora_full);
    assert_eq!(rep_full.scoped_fresh_hits, 2);
    assert_eq!(rep_full.scoped_fresh_missing, 0);
    assert_eq!(rep_full.scoped_fresh_stale, 1);
    assert_eq!(rep_full.aoi_p95_ms, Some(10_000));
}

#[test]
fn sim_ether_sleeping_and_passive_nodes_and_legacy_summary_invariance() {
    let terrain = TerrainGrid::procedural_hill_country(2_000.0, 2_000.0, 16, 16);
    let cfg = SimConfig::for_region(RegionConfig::Us915, PhyPreset::ShortFast);

    // 4 close-range nodes:
    //   0 = A (sender), 1 = B (awake subscriber), 2 = C (sleeping subscriber => MUST stay eligible!),
    //   3 = D (WorkloadPassive non-application relay => MUST be excluded from audience!).
    let scenario = Scenario {
        duration_ms: 20_000,
        nodes: vec![
            make_leaf(0, 10, 0, 500.0, 500.0),
            make_leaf(1, 11, 0, 550.0, 500.0),
            make_leaf(2, 12, 0, 600.0, 500.0),
            make_leaf(3, 13, 0, 650.0, 500.0),
        ],
        events: vec![make_event(1, 2_000, 0, None, "BOARD_POST", false, 101, 1)],
        roadways: Vec::new(),
    };
    let meta = AudienceMetadata::new(
        &scenario,
        vec![UserCohort::TacticalSquad(1); 4],
        vec![vec![1, 101]; 4],
        Vec::new(),
    );

    let make_agents = || -> Vec<Box<dyn SimProtocolAgent>> {
        vec![
            Box::new(ManagedFloodingAgent::for_node(
                &scenario.nodes[0],
                scenario.duration_ms,
                &cfg,
            )),
            Box::new(ManagedFloodingAgent::for_node(
                &scenario.nodes[1],
                scenario.duration_ms,
                &cfg,
            )),
            Box::new(AlwaysSleepAgent),
            Box::new(PassiveRelayAgent),
        ]
    };

    let run_with_aud = SimEther::run_agents_with_audience(
        ProtocolKind::ManagedFlooding,
        &terrain,
        &scenario,
        &cfg,
        make_agents(),
        &meta,
        &[],
    );
    let run_without_aud = SimEther::run_agents(
        ProtocolKind::ManagedFlooding,
        &terrain,
        &scenario,
        &cfg,
        make_agents(),
    );

    // Sleeping C stays eligible, passive D excluded => denominator = 2 (B and C), B receives (1/2).
    let scoped = run_with_aud
        .scoped_score
        .expect("scoped_score must be populated when AudienceMetadata is provided");
    assert_eq!(scoped.scoped_eligible, 2);
    assert_eq!(scoped.scoped_deliveries, 1);
    assert_eq!(scoped.scoped_pdr_pct, Some(50.0));
    assert!(run_without_aud.scoped_score.is_none());

    // Attaching read-only AudienceMetadata must NEVER change any legacy summary metric!
    assert_eq!(
        run_with_aud.summary.delivery_ratio_pct,
        run_without_aud.summary.delivery_ratio_pct
    );
    assert_eq!(
        run_with_aud.summary.msg_pdr_pct,
        run_without_aud.summary.msg_pdr_pct
    );
    assert_eq!(
        run_with_aud.summary.state_fresh_pct,
        run_without_aud.summary.state_fresh_pct
    );
    assert_eq!(
        run_with_aud.summary.total_tx_count,
        run_without_aud.summary.total_tx_count
    );
    assert_eq!(
        run_with_aud.summary.legal_tx_violations,
        run_without_aud.summary.legal_tx_violations
    );

    // Verify 3-protocol head-to-head parity with and without AudienceMetadata.
    let hill = TerrainGrid::procedural_hill_country(8_000.0, 8_000.0, 32, 32);
    let opts = ScenarioOptions {
        num_nodes: 40,
        num_repeaters: 4,
        duration_s: 60,
        seed: 42,
        inject_new_client: true,
        inject_spammer: false,
        custom_repeaters: None,
    };
    let sc = build_realistic_scenario(&hill, &opts);
    let h2h_plain = run_head_to_head(&hill, &sc, &cfg);
    let cohorts: Vec<UserCohort> = sc
        .nodes
        .iter()
        .map(|nd| match nd.role {
            NodeRole::RepeaterHilltop => UserCohort::Anchor,
            NodeRole::Spammer => UserCohort::Spammer,
            NodeRole::NewClient => UserCohort::NewClient,
            _ => UserCohort::CivicPublic,
        })
        .collect();
    let scopes: Vec<Vec<u32>> = sc.nodes.iter().map(|_| vec![1, 2]).collect();
    let sc_meta = AudienceMetadata::new(&sc, cohorts, scopes, Vec::new());
    let h2h_scoped = run_head_to_head_with_audience(&hill, &sc, &cfg, &sc_meta, &[30_000, 60_000]);

    assert_eq!(h2h_plain.runs.len(), 3);
    assert_eq!(h2h_scoped.runs.len(), 3);
    for (plain, scoped_run) in h2h_plain.runs.iter().zip(h2h_scoped.runs.iter()) {
        assert_eq!(
            serde_json::to_value(&plain.summary).unwrap(),
            serde_json::to_value(&scoped_run.summary).unwrap(),
            "attaching an audience changed the legacy summary"
        );
        assert!(plain.scoped_score.is_none());
        assert!(scoped_run.scoped_score.is_some());
        assert_eq!(plain.summary.legal_tx_violations, 0);
        assert_eq!(
            plain.summary.delivery_ratio_pct,
            scoped_run.summary.delivery_ratio_pct
        );
        assert_eq!(plain.summary.msg_pdr_pct, scoped_run.summary.msg_pdr_pct);
        assert_eq!(
            plain.summary.state_fresh_pct,
            scoped_run.summary.state_fresh_pct
        );
        assert_eq!(
            plain.summary.total_tx_count,
            scoped_run.summary.total_tx_count
        );
    }
}

#[test]
fn directed_overhear_and_cutoff_cannot_supply_freshness() {
    let scenario = Scenario {
        duration_ms: 100,
        nodes: (0..3)
            .map(|i| make_leaf(i, i as u32 + 1, 0, 0., 0.))
            .collect(),
        events: vec![
            make_event(1, 10, 0, None, "POSITION_APP", true, 1, 1),
            make_event(2, 20, 0, Some(1), "POSITION_APP", true, 1, 2),
        ],
        roadways: vec![],
    };
    let meta = AudienceMetadata::new(
        &scenario,
        vec![UserCohort::CivicPublic; 3],
        vec![vec![1]; 3],
        vec![],
    );
    let index = ScopedAudienceIndex::build(&scenario, &meta);
    // B gets the DM at 25, C overhears it but misses the broadcast.
    let (bits, words) = pack_receipts(3, 2, &[(1, 1), (2, 1)]);
    let times = HashMap::from([((1, 1), 25), ((2, 1), 24)]);
    let at = |ticks: &[u64], end| index.score_at_ticks(&bits, words, &times, ticks, end);
    let report = at(&[25], 100);
    assert_eq!(
        report,
        independent_set_oracle(&scenario, &meta, &[(1, 1, 25), (2, 1, 24)], &[25])
    );
    assert_eq!(report.scoped_fresh_hits, 1);
    assert_eq!(report.scoped_fresh_missing, 1);
    assert_eq!(report.aoi_p95_ms, None);
    assert_eq!(at(&[24, 25], 25).scoped_fresh_total, 2);
    assert_eq!(at(&[], 25).scoped_deliveries, 0);
    assert_eq!(at(&[], 20).scoped_eligible, 2);
    assert_eq!(at(&[100], 100).scoped_fresh_total, 0);
    assert_eq!(at(&[], 0).scoped_eligible, 0);
}

#[test]
fn malformed_audience_is_a_deserialization_error() {
    assert!(
        serde_json::from_str::<AudienceMetadata>(r#"{"node_cohorts":[],"node_scopes":[[1]]}"#)
            .is_err()
    );
}

#[test]
fn unkeyed_positions_do_not_share_a_phantom_version_zero() {
    let mut scenario = Scenario {
        duration_ms: 100,
        nodes: vec![make_leaf(0, 1, 0, 0., 0.), make_leaf(1, 2, 0, 0., 0.)],
        events: vec![
            make_event(1, 10, 0, None, "POSITION_APP", true, 1, 0),
            make_event(2, 20, 0, None, "POSITION_APP", true, 1, 0),
        ],
        roadways: vec![],
    };
    for e in &mut scenario.events {
        e.record_index.as_mut().unwrap().flags = RECORD_FLAG_LATEST_WINS;
    }
    let meta = AudienceMetadata::new(
        &scenario,
        vec![UserCohort::CivicPublic; 2],
        vec![vec![1]; 2],
        vec![],
    );
    let index = ScopedAudienceIndex::build(&scenario, &meta);
    let (bits, words) = pack_receipts(2, 2, &[(1, 0)]);
    let r = index.score_at_ticks(&bits, words, &HashMap::from([((1, 0), 15)]), &[30], 100);
    assert_eq!(r.scoped_fresh_stale, 1);
    assert_eq!(r.aoi_p95_ms, Some(20));
}

#[test]
fn explicit_wire_kind_overrides_stale_fallback_flags_and_out_of_bounds_dest_has_zero_audience() {
    // 1. An immutable wire record (`KIND_BULLETIN_POST`, `flags = 0`) that happens to carry
    //    `is_pli = true` or `portnum = "POSITION_APP"` MUST obey its explicit wire `RecordIndex`
    //    (`ImmutableMessage`, NOT `LatestWinsPosition`), so wire schema is authoritative.
    let mut non_pos_with_pli_flag = make_event(1, 5_000, 0, None, "POSITION_APP", true, 1, 1);
    let r_idx = non_pos_with_pli_flag.record_index.as_mut().unwrap();
    r_idx.kind = KIND_BULLETIN_POST;
    r_idx.flags = RECORD_FLAG_HAS_KEY; // immutable append-only bulletin/chat wire flags

    // 2. An out-of-bounds `dest_idx` (including `u16::MAX` and `usize::MAX`) MUST yield 0 eligible
    //    recipients and never alias a valid node via `u16` truncation.
    let oob_dm_u16_max = make_event(2, 6_000, 0, Some(u16::MAX as usize), "DM_APP", false, 1, 1);
    let oob_dm_huge = make_event(3, 7_000, 0, Some(999_999), "DM_APP", false, 1, 1);

    let scenario = Scenario {
        duration_ms: 20_000,
        nodes: vec![make_leaf(0, 1, 0, 0.0, 0.0), make_leaf(1, 2, 0, 100.0, 0.0)],
        events: vec![non_pos_with_pli_flag, oob_dm_u16_max, oob_dm_huge],
        roadways: Vec::new(),
    };
    let meta = AudienceMetadata::new(
        &scenario,
        vec![UserCohort::CivicPublic; 2],
        vec![vec![1]; 2],
        Vec::new(),
    );
    let index = ScopedAudienceIndex::build(&scenario, &meta);
    assert_eq!(index.num_nodes(), 2);
    assert_eq!(index.duration_ms(), 20_000);
    assert_eq!(index.events().len(), 3);
    assert!(index.events()[0].freshness_key().is_none());

    let receipts = vec![(1, 0, 5_500), (1, 1, 6_500), (1, 2, 7_500)];
    let (bits, words) = pack_receipts(2, 3, &[(1, 0), (1, 1), (1, 2)]);
    let rx_times = HashMap::from([((1, 0), 5_500), ((1, 1), 6_500), ((1, 2), 7_500)]);

    let rep = index.score_at_ticks(&bits, words, &rx_times, &[10_000], 20_000);
    let ora = independent_set_oracle(&scenario, &meta, &receipts, &[10_000]);
    assert_eq!(rep, ora);
    assert_eq!(rep.scoped_eligible, 1);
    assert_eq!(rep.scoped_deliveries, 1);
    assert_eq!(rep.scoped_msg_eligible, 1);
    assert_eq!(rep.scoped_msg_deliveries, 1);
    assert_eq!(rep.scoped_fresh_total, 0);
}

#[test]
fn unsorted_and_duplicate_multi_tick_streaming_matches_set_oracle_with_mixed_keys() {
    // Exercises unsorted eventos, mixed keyed (`Some(0)` and `Some(7)`) + unkeyed (`None`)
    // position streams from the same origin/scope, delayed receipts arriving between ticks,
    // Causal violation (`rx < tx`, ignored), and unsorted + duplicate sampling ticks.
    let mut unkeyed_early = make_event(1, 10_000, 0, None, "POSITION_APP", true, 101, 0);
    unkeyed_early.record_index.as_mut().unwrap().flags = RECORD_FLAG_LATEST_WINS;

    let mut unkeyed_late = make_event(2, 25_000, 0, None, "POSITION_APP", true, 101, 0);
    unkeyed_late.record_index.as_mut().unwrap().flags = RECORD_FLAG_LATEST_WINS;

    let keyed_zero_v2 = make_event(3, 12_000, 0, None, "POSITION_APP", true, 101, 2);
    let keyed_zero_v1_replay = make_event(4, 22_000, 0, None, "POSITION_APP", true, 101, 1);

    let mut keyed_seven = make_event(5, 18_000, 0, None, "POSITION_APP", true, 101, 1);
    keyed_seven.record_index.as_mut().unwrap().key = 7;

    // Deliberately place events out of chronological `tx_time_ms` order in `Scenario.events`.
    let scenario = Scenario {
        duration_ms: 50_000,
        nodes: vec![
            make_leaf(0, 1, 0, 0.0, 0.0),
            make_leaf(1, 2, 0, 100.0, 0.0),
            make_leaf(2, 3, 0, 200.0, 0.0),
        ],
        events: vec![
            unkeyed_late,         // ev_idx 0 @ 25s (unkeyed None)
            keyed_zero_v1_replay, // ev_idx 1 @ 22s (key Some(0), v1)
            keyed_seven,          // ev_idx 2 @ 18s (key Some(7), v1)
            keyed_zero_v2,        // ev_idx 3 @ 12s (key Some(0), v2)
            unkeyed_early,        // ev_idx 4 @ 10s (unkeyed None)
        ],
        roadways: Vec::new(),
    };
    let meta = AudienceMetadata::new(
        &scenario,
        vec![UserCohort::TacticalSquad(1); 3],
        vec![vec![101]; 3],
        Vec::new(),
    );
    let index = ScopedAudienceIndex::build(&scenario, &meta);

    let raw_receipts = vec![
        (1, 4, 11_000), // B gets unkeyed_early @ 11s
        (1, 0, 30_000), // B gets unkeyed_late @ 30s (stale at tick 26s, fresh at tick 35s!)
        (1, 3, 14_000), // B gets keyed_zero v2 @ 14s
        (1, 1, 23_000), // B also gets older replay v1 @ 23s (must stay fresh on v2!)
        (1, 2, 19_000), // B gets keyed_seven @ 19s
        (2, 3, 11_000), // C non-causal timestamp (11s < tx 12s) => rejected by receipt_visible!
        (2, 1, 24_000), // C gets keyed_zero v1 @ 24s (stale vs v2)
    ];
    let bit_pairs: Vec<(usize, usize)> = raw_receipts.iter().map(|&(u, e, _)| (u, e)).collect();
    let (bits, words) = pack_receipts(3, 5, &bit_pairs);
    let rx_map: HashMap<(usize, usize), u64> =
        raw_receipts.iter().map(|&(u, e, t)| ((u, e), t)).collect();

    // Unsorted + duplicate tick schedule + post-horizon tick 50_000.
    let ticks = [35_000, 15_000, 26_000, 15_000, 50_000];
    let rep = index.score_at_ticks(&bits, words, &rx_map, &ticks, 50_000);
    let ora = independent_set_oracle(&scenario, &meta, &raw_receipts, &ticks);
    assert_eq!(rep, ora);
}

#[test]
fn full_u16_node_count_keeps_last_recipient_distinct_from_invalid_destinations() {
    let n = usize::from(u16::MAX);
    let scenario = Scenario {
        nodes: (0..n)
            .map(|i| make_leaf(i, i as u32 + 1, 0, 0., 0.))
            .collect(),
        duration_ms: 100,
        events: [n - 1, n, n + 2, usize::MAX]
            .into_iter()
            .enumerate()
            .map(|(i, d)| make_event(i as u32 + 1, 10, 0, Some(d), "DM_APP", false, 1, 1))
            .collect(),
        roadways: vec![],
    };
    let meta = AudienceMetadata::new(
        &scenario,
        vec![UserCohort::CivicPublic; n],
        vec![vec![]; n],
        vec![],
    );
    let index = ScopedAudienceIndex::build(&scenario, &meta);
    let (bits, words) = pack_receipts(n, 4, &[(n - 1, 0), (n - 1, 1), (1, 2), (n - 1, 3)]);
    let report = index.score_end_of_run(&bits, words);
    assert_eq!(report.scoped_eligible, 1);
    assert_eq!(report.scoped_deliveries, 1);
}
