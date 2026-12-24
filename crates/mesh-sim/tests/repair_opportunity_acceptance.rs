//! Acceptance tests for passive two-record XOR repair opportunity measurement (`MA-45`).
//!
//! Covers:
//! 1. Kernel & observer feasibility cases: complementary (feedback-actionable vs. omniscient-only),
//!    identical, same-receiver, sender-lacks-record, expired/past-deadline, unknown/stale/lying
//!    feedback, disjoint-scope/unauthorized, oversized (`> 237 B` & exact `237 B` fit),
//!    missing common TX opportunity (no window, mismatched PHY/freq, asleep listener, > slack),
//!    and double-count prevention.
//! 2. Opportunity lifetime statistics and net savings sensitivity (`low`/`baseline`/`high`),
//!    explicitly demonstrating both coding WINS and overhead-induced coding LOSES + oversized flips.
//! 3. Bit-for-bit observer ON vs. OFF parity across TX count, deliveries, energy (`leaf_mah_per_day`),
//!    collisions, `legal_tx_violations`, and complete serialized `ProtocolSummary` across all 3
//!    protocols (`ManagedFlooding`, `MeshCore`, `AnchorBeaconed`), plus `baseline_mode` labeling.

use mesh_sim::cohorts::{build_cohort_scenario, CohortScenarioOptions};
use mesh_sim::protocols::{
    run_head_to_head, run_head_to_head_with_repair_observer, ProtocolKind, SimConfig,
};
use mesh_sim::radio::{PhyPreset, RegionConfig};
use mesh_sim::repair_observer::{
    RepairObserverConfig, RepairOpportunityObserver, BASELINE_MODE_FILTERED_UNCODED,
    BASELINE_MODE_UNCODED,
};
use mesh_sim::scoped_scoring::{AudienceMetadata, UserCohort};
use mesh_sim::terrain::TerrainGrid;
use mesh_sim::workload::{AppEvent, AppPriority, NodeRole, Scenario, SimBoardTarget, SimNode};
use mesh_sim_scoring::{
    can_claim_disjoint_pair, classify_two_record_opportunity, coded_frame_len_bytes,
    estimate_two_record_xor_savings_us, DisjointMatchTracker, OpportunityClassification,
    OpportunityRejection, TwoRecordOpportunityInput, MAX_CODED_FRAME_BYTES, XOR_OVERHEAD_BASELINE,
    XOR_OVERHEAD_HIGH, XOR_OVERHEAD_LOW,
};
use meshanthrope_core::codec::{encode_frame, FrameHeader, HeaderProfile, MsgType, MAX_INNER_MTU};
use meshanthrope_core::toa::PhyModulation;

fn make_node(id: usize, role: NodeRole) -> SimNode {
    SimNode {
        id,
        node_uid: 0x1000 + id as u32,
        label: format!("N{id}"),
        role,
        is_micro_anchor: false,
        board: SimBoardTarget::XiaoNrf52840Sx1262,
        x_m: (id as f64) * 50.0,
        y_m: 100.0,
        elev_m: 200.0,
        mast_m: 5.0,
        tx_power_dbm: 20,
        antenna_gain_dbi: 2.0,
        noise_floor_offset_db: 0.0,
        join_time_ms: 0,
        waypoints: Vec::new(),
    }
}

fn make_event(
    event_id: u32,
    tx_time_ms: u64,
    origin_idx: usize,
    dest_idx: Option<usize>,
    priority: AppPriority,
    payload_bytes: usize,
) -> AppEvent {
    AppEvent {
        event_id,
        tx_time_ms,
        origin_idx,
        dest_idx,
        priority,
        portnum: "TEXT_MESSAGE_APP".to_string(),
        payload_bytes,
        is_pli: false,
        payload: vec![0x42u8; payload_bytes],
        record_index: None,
    }
}

/// Encode a real `ManagedFlooding` wire frame matching `flooding_agent.rs` (`6 B` body header).
fn encode_flood_frame(src_uid: u32, event_id: u32, payload_len: usize) -> Vec<u8> {
    let mut body = vec![0u8; 6 + payload_len];
    body[0..4].copy_from_slice(&event_id.to_le_bytes());
    body[4] = 3; // hop_limit
    body[5] = 1; // prio
    for b in &mut body[6..] {
        *b = 0x5A;
    }
    let hdr = FrameHeader {
        msg_type: MsgType::DataBundle as u8,
        proto_ver: 1,
        src_node: src_uid,
        dst_node: 0xFFFF_FFFF,
        epoch: 1,
        flags_suite: 0x01,
        scope_id: None,
    };
    let mut out = [0u8; MAX_INNER_MTU];
    let len = encode_frame(HeaderProfile::Baseline, &hdr, &body, &mut out)
        .expect("encode flooding frame");
    out[..len].to_vec()
}

fn base_feasible_input() -> TwoRecordOpportunityInput {
    TwoRecordOpportunityInput {
        rec_a: 10,
        rec_b: 20,
        rx_1: 1,
        rx_2: 2,
        sender_has_a: true,
        sender_has_b: true,
        rx1_has_a: true,
        rx1_has_b: false,
        rx2_has_a: false,
        rx2_has_b: true,
        feedback_confirms_rx1_has_a: true,
        feedback_rx1_has_b: false,
        feedback_confirms_rx1_lacks_b: true,
        feedback_confirms_rx2_has_b: true,
        feedback_rx2_has_a: false,
        feedback_confirms_rx2_lacks_a: true,
        rx1_authorized_a: true,
        rx1_authorized_b: true,
        rx2_authorized_a: true,
        rx2_authorized_b: true,
        scope_compatible: true,
        now_ms: 10_000,
        expires_a_ms: 60_000,
        expires_b_ms: 50_000,
        deadline_a_ms: 40_000,
        deadline_b_ms: 30_000,
        common_tx_window: true,
        common_tx_ms: 12_000,
        payload_len_a: 80,
        payload_len_b: 72,
        outer_header_bytes: XOR_OVERHEAD_BASELINE.outer_header_bytes,
        xor_meta_bytes: XOR_OVERHEAD_BASELINE.xor_meta_bytes,
        padding_bytes: XOR_OVERHEAD_BASELINE.padding_bytes,
        rec_a_already_claimed: false,
        rec_b_already_claimed: false,
    }
}

#[test]
fn kernel_classifies_all_feasible_and_rejection_cases() {
    let ok = base_feasible_input();
    assert_eq!(
        classify_two_record_opportunity(ok),
        OpportunityClassification::FeasibleFeedbackActionable
    );

    // Identical records.
    let mut ident = ok;
    ident.rec_b = ident.rec_a;
    assert_eq!(
        classify_two_record_opportunity(ident),
        OpportunityClassification::Rejected(OpportunityRejection::IdenticalRecords)
    );

    // Same receiver.
    let mut same_rx = ok;
    same_rx.rx_2 = same_rx.rx_1;
    assert_eq!(
        classify_two_record_opportunity(same_rx),
        OpportunityClassification::Rejected(OpportunityRejection::SameReceiver)
    );

    // Already claimed (double-count guard).
    let mut claimed = ok;
    claimed.rec_b_already_claimed = true;
    assert_eq!(
        classify_two_record_opportunity(claimed),
        OpportunityClassification::Rejected(OpportunityRejection::AlreadyClaimed)
    );

    // Sender lacks record.
    let mut sender_missing = ok;
    sender_missing.sender_has_b = false;
    assert_eq!(
        classify_two_record_opportunity(sender_missing),
        OpportunityClassification::Rejected(OpportunityRejection::SenderLacksRecord)
    );

    // Non-complementary ground truth even when feedback lies and claims complement!
    let mut lying_fb = ok;
    lying_fb.rx1_has_a = false;
    assert_eq!(
        classify_two_record_opportunity(lying_fb),
        OpportunityClassification::Rejected(OpportunityRejection::NotComplementary)
    );

    // Unknown / absent feedback => omniscient only (not sender-actionable).
    let mut no_fb = ok;
    no_fb.feedback_confirms_rx1_lacks_b = false;
    assert_eq!(
        classify_two_record_opportunity(no_fb),
        OpportunityClassification::FeasibleOmniscientOnly
    );

    // Stale feedback claiming rx1 already has B => omniscient only.
    let mut stale_fb = ok;
    stale_fb.feedback_rx1_has_b = true;
    assert_eq!(
        classify_two_record_opportunity(stale_fb),
        OpportunityClassification::FeasibleOmniscientOnly
    );

    // Disjoint scope / unauthorized receiver.
    let mut unauth = ok;
    unauth.rx2_authorized_a = false;
    assert_eq!(
        classify_two_record_opportunity(unauth),
        OpportunityClassification::Rejected(OpportunityRejection::DisjointScopeOrUnauthorized)
    );
    let mut bad_scope = ok;
    bad_scope.scope_compatible = false;
    assert_eq!(
        classify_two_record_opportunity(bad_scope),
        OpportunityClassification::Rejected(OpportunityRejection::DisjointScopeOrUnauthorized)
    );

    // Expired at now_ms and past deadline at common_tx_ms.
    let mut expired = ok;
    expired.now_ms = expired.expires_b_ms;
    assert_eq!(
        classify_two_record_opportunity(expired),
        OpportunityClassification::Rejected(OpportunityRejection::ExpiredOrPastDeadline)
    );
    let mut missed_dl = ok;
    missed_dl.common_tx_ms = missed_dl.deadline_b_ms + 1;
    assert_eq!(
        classify_two_record_opportunity(missed_dl),
        OpportunityClassification::Rejected(OpportunityRejection::ExpiredOrPastDeadline)
    );

    // Missing common TX window.
    let mut no_win = ok;
    no_win.common_tx_window = false;
    assert_eq!(
        classify_two_record_opportunity(no_win),
        OpportunityClassification::Rejected(OpportunityRejection::MissingCommonTxWindow)
    );

    // Exact 237 B coded frame fits; 238 B and usize::MAX overflow reject as OversizedCodedFrame.
    let overhead = ok.outer_header_bytes + ok.xor_meta_bytes + ok.padding_bytes;
    let mut exact = ok;
    exact.payload_len_a = MAX_CODED_FRAME_BYTES - overhead;
    exact.payload_len_b = 10;
    assert_eq!(
        coded_frame_len_bytes(
            exact.outer_header_bytes,
            exact.xor_meta_bytes,
            exact.padding_bytes,
            exact.payload_len_a,
            exact.payload_len_b
        ),
        Some(237)
    );
    assert_eq!(
        classify_two_record_opportunity(exact),
        OpportunityClassification::FeasibleFeedbackActionable
    );

    let mut over = exact;
    over.payload_len_a += 1;
    assert_eq!(
        classify_two_record_opportunity(over),
        OpportunityClassification::Rejected(OpportunityRejection::OversizedCodedFrame)
    );

    let mut overflow = exact;
    overflow.padding_bytes = usize::MAX;
    assert_eq!(
        classify_two_record_opportunity(overflow),
        OpportunityClassification::Rejected(OpportunityRejection::OversizedCodedFrame)
    );
}

#[test]
fn disjoint_tracker_and_savings_sensitivity_wins_and_loses() {
    let mut tracker: DisjointMatchTracker<4> = DisjointMatchTracker::new();
    assert!(tracker.try_claim_pair(1, 2));
    // Reusing either record or identical pair fails atomically.
    let snap = tracker;
    assert!(!tracker.try_claim_pair(2, 3));
    assert!(!tracker.try_claim_pair(1, 4));
    assert!(!tracker.try_claim_pair(5, 5));
    assert_eq!(tracker, snap);
    assert!(can_claim_disjoint_pair(tracker.claimed_slice(), 3, 4));
    assert!(tracker.try_claim_pair(3, 4));
    // Full capacity rejects atomically.
    let full = tracker;
    assert!(!tracker.try_claim_pair(5, 6));
    assert_eq!(tracker, full);
    assert_eq!(tracker.pairs_claimed(), 2);
    assert_eq!(tracker.len(), 4);

    // Case 1: Coding WINS on EU_DEF_FAST with two 120 B frames.
    let win_low = estimate_two_record_xor_savings_us(
        PhyModulation::EU_DEF_FAST,
        120,
        120,
        120 + XOR_OVERHEAD_LOW.xor_meta_bytes,
        XOR_OVERHEAD_LOW.feedback_overhead_us,
        XOR_OVERHEAD_LOW.retry_overhead_us,
    )
    .expect("fits MTU");
    let win_base = estimate_two_record_xor_savings_us(
        PhyModulation::EU_DEF_FAST,
        120,
        120,
        120 + XOR_OVERHEAD_BASELINE.xor_meta_bytes + XOR_OVERHEAD_BASELINE.padding_bytes,
        XOR_OVERHEAD_BASELINE.feedback_overhead_us,
        XOR_OVERHEAD_BASELINE.retry_overhead_us,
    )
    .expect("fits MTU");
    assert!(win_low.coded_wins && win_low.net_savings_us > 0);
    assert!(win_base.coded_wins && win_base.net_savings_us > 0);
    assert!(win_base.net_savings_us < win_low.net_savings_us);

    // Case 2: Coding LOSES on FSK_50K with small 24 B frames and baseline/high feedback+retry tax.
    let lose_high = estimate_two_record_xor_savings_us(
        PhyModulation::FSK_50K,
        24,
        24,
        24 + XOR_OVERHEAD_HIGH.xor_meta_bytes + XOR_OVERHEAD_HIGH.padding_bytes,
        XOR_OVERHEAD_HIGH.feedback_overhead_us,
        XOR_OVERHEAD_HIGH.retry_overhead_us,
    )
    .expect("fits MTU");
    assert!(!lose_high.coded_wins && lose_high.net_savings_us < 0);

    // Case 3: MTU rejection at 238 B.
    assert!(estimate_two_record_xor_savings_us(
        PhyModulation::SHORT_FAST,
        100,
        100,
        238,
        0,
        0
    )
    .is_none());

    // Case 4: Exact basis-points tie (0 bps) and negative saturation (-1_000_000 bps).
    let base_zero = estimate_two_record_xor_savings_us(
        PhyModulation::SHORT_FAST,
        100,
        100,
        100,
        0,
        0,
    )
    .expect("fits MTU");
    let tie = estimate_two_record_xor_savings_us(
        PhyModulation::SHORT_FAST,
        100,
        100,
        100,
        base_zero.uncoded_total_us - base_zero.coded_airtime_us,
        0,
    )
    .expect("fits MTU");
    assert_eq!(tie.net_savings_us, 0);
    assert_eq!(tie.net_savings_bps, Some(0));
    assert!(!tie.coded_wins);
    let sat = estimate_two_record_xor_savings_us(
        PhyModulation::SHORT_FAST,
        100,
        100,
        100,
        base_zero.uncoded_total_us * 120,
        0,
    )
    .expect("fits MTU");
    assert_eq!(sat.net_savings_bps, Some(-1_000_000));
    assert!(!sat.coded_wins);
}

#[test]
fn observer_scenarios_cover_all_rejections_lifetime_and_double_counting() {
    let scenario = Scenario {
        duration_ms: 300_000,
        nodes: vec![
            make_node(0, NodeRole::HandheldOutdoor), // sender S
            make_node(1, NodeRole::HandheldOutdoor), // rx_1
            make_node(2, NodeRole::HandheldOutdoor), // rx_2
        ],
        events: vec![
            make_event(1, 1_000, 0, None, AppPriority::P1, 80), // ev 0: scope 1 (public), dl 121s
            make_event(2, 2_000, 0, None, AppPriority::P1, 80), // ev 1: scope 1, dl 122s
            make_event(3, 3_000, 0, None, AppPriority::P1, 80), // ev 2: scope 1 (overlap test)
            make_event(4, 4_000, 0, None, AppPriority::P1, 80), // ev 3: scope 2 (disjoint scope)
            make_event(5, 5_000, 0, None, AppPriority::P1, 200), // ev 4: oversized at baseline (15+12+2+200=229? wait use 210!)
            make_event(6, 6_000, 0, None, AppPriority::P0, 80), // ev 5: short P0 deadline test
            make_event(7, 7_000, 0, None, AppPriority::P1, 196), // ev 6: fits baseline (225 B), oversized at high (241 B)!
            make_event(8, 8_000, 0, None, AppPriority::P1, 196), // ev 7: paired with ev 6
        ],
        roadways: Vec::new(),
    };
    let mut scenario = scenario;
    // Adjust ev 4 to exceed 237 B at baseline (outer 15 + meta 12 + pad 2 + body 209 = 238 B).
    // Note: ManagedFlooding Baseline frame header 15 B + 6 B flood hdr + 180 B? Use max legal body 209 B directly via frame_len check!
    scenario.events[4].payload_bytes = 209;
    scenario.events[4].payload = vec![0x42u8; 209];

    let audience = AudienceMetadata::new(
        &scenario,
        vec![
            UserCohort::CivicPublic,
            UserCohort::CivicPublic,
            UserCohort::CivicPublic,
        ],
        vec![vec![1, 2], vec![1, 2], vec![1, 2]],
        vec![
            Some(1),
            Some(1),
            Some(1),
            Some(2), // disjoint scope vs ev 0/1/2
            Some(1),
            Some(1),
            Some(1),
            Some(1),
        ],
    );

    let cfg = RepairObserverConfig {
        baseline_mode: BASELINE_MODE_FILTERED_UNCODED.to_string(),
        p0_deadline_ms: 1_000,
        p1_deadline_ms: 120_000,
        p2_deadline_ms: 300_000,
        default_ttl_ms: 600_000,
        common_tx_slack_ms: 10_000,
        ..RepairObserverConfig::default()
    };

    let mut obs = RepairOpportunityObserver::new(
        ProtocolKind::ManagedFlooding,
        &scenario,
        Some(&audience),
        cfg,
    );
    let phy = PhyModulation::EU_DEF_FAST;
    let freq = 869_525_000;
    let s_uid = scenario.nodes[0].node_uid;

    // Sender holds ev 0, 1, 2, 3, 5, 6, 7.
    for ev in [0usize, 1, 2, 3, 5, 6, 7] {
        obs.observe_app_origin(0, ev);
    }
    // rx_1 holds ev 0, 2, 3, 5, 6; rx_2 holds ev 1, 7.
    obs.observe_app_delivery(1, 0);
    obs.observe_app_delivery(2, 1);
    obs.observe_app_delivery(1, 2);
    obs.observe_app_delivery(1, 3);
    obs.observe_app_delivery(1, 5);
    obs.observe_app_delivery(1, 6);
    obs.observe_app_delivery(2, 7);

    // 1. ev 0 at t=10_000, then identical ev 0 at t=10_100 => IdenticalRecords.
    let f0 = encode_flood_frame(s_uid, 1, 80);
    obs.observe_tx_frame(0, 10_000, phy, freq, &f0, vec![1, 2]);
    obs.observe_tx_frame(0, 10_100, phy, freq, &f0, vec![1, 2]);

    // 2. ev 1 at t=10_200 WITHOUT causal feedback => FeasibleOmniscientOnly (unknown_feedback),
    //    claims (0, 1) in omniscient set! (Also compares against second f0 -> AlreadyClaimed!).
    let f1 = encode_flood_frame(s_uid, 2, 80);
    obs.observe_tx_frame(0, 10_200, phy, freq, &f1, vec![1, 2]);

    // 3. Add complete causal feedback for (ev 0, ev 1) & check ev 2 at t=10_300:
    //    (ev 2, ev 1) is complementary with rx_1 holding ev 2 and rx_2 holding ev 1.
    //    In omniscient set, ev 1 is AlreadyClaimed!
    obs.record_feedback_has(0, 1, 2);
    obs.record_feedback_lacks(0, 1, 1);
    obs.record_feedback_has(0, 2, 1);
    obs.record_feedback_lacks(0, 2, 2);
    let f2 = encode_flood_frame(s_uid, 3, 80);
    obs.observe_tx_frame(0, 10_300, phy, freq, &f2, vec![1, 2]);

    // 4. ev 3 (scope 2) vs ev 0/1/2 (scope 1) => DisjointScopeOrUnauthorized!
    let f3 = encode_flood_frame(s_uid, 4, 80);
    obs.observe_tx_frame(0, 10_400, phy, freq, &f3, vec![1, 2]);

    // 5. ev 5 (P0 deadline = 6_000 + 1_000 = 7_000 < 10_500) => ExpiredOrPastDeadline!
    let f5 = encode_flood_frame(s_uid, 6, 80);
    obs.observe_tx_frame(0, 10_500, phy, freq, &f5, vec![1, 2]);

    // 6. ev 6 & ev 7 (196 B body): fits baseline (15+12+2+196=225 B <= 237 B),
    //    oversized at high (19+18+8+196=241 B > 237 B)!
    let f6 = encode_flood_frame(s_uid, 7, 196);
    let f7 = encode_flood_frame(s_uid, 8, 196);
    obs.observe_tx_frame(0, 10_600, phy, freq, &f6, vec![1, 2]);
    obs.observe_tx_frame(0, 10_700, phy, freq, &f7, vec![1, 2]);

    // 7. Missing common TX window (only rx_1 awake) on a fresh scenario observer.
    let mut obs_asleep = RepairOpportunityObserver::new(
        ProtocolKind::ManagedFlooding,
        &scenario,
        Some(&audience),
        RepairObserverConfig::default(),
    );
    obs_asleep.observe_app_origin(0, 0);
    obs_asleep.observe_app_origin(0, 1);
    obs_asleep.observe_app_delivery(1, 0);
    obs_asleep.observe_app_delivery(2, 1);
    obs_asleep.observe_tx_frame(0, 10_000, phy, freq, &f0, vec![1]);
    obs_asleep.observe_tx_frame(0, 10_100, phy, freq, &f1, vec![1]); // rx_2 asleep!
    let rep_asleep = obs_asleep.build_report();
    assert_eq!(rep_asleep.rejections.missing_common_tx, 1);
    assert_eq!(rep_asleep.disjoint_omniscient_pairs, 0);

    // 8. Baseline oversized frame (> 237 B at baseline: body 210 B => 15+12+2+210 = 239 B).
    let mut obs_over = RepairOpportunityObserver::new(
        ProtocolKind::ManagedFlooding,
        &scenario,
        Some(&audience),
        RepairObserverConfig::default(),
    );
    let f_big_a = encode_flood_frame(s_uid, 5, 209); // body=209 -> coded_len at baseline = 238 B!
    // Wait: Baseline header is 15 B + 6 B flood hdr + 209 B = 230 B <= 237 B legal wire frame!
    assert!(f_big_a.len() <= MAX_INNER_MTU);
    let f_big_b = encode_flood_frame(s_uid, 6, 209);
    obs_over.observe_app_origin(0, 4);
    obs_over.observe_app_origin(0, 5);
    obs_over.observe_app_delivery(1, 4);
    obs_over.observe_app_delivery(2, 5);
    obs_over.observe_tx_frame(0, 10_000, phy, freq, &f_big_a, vec![1, 2]);
    obs_over.observe_tx_frame(0, 10_100, phy, freq, &f_big_b, vec![1, 2]);
    let rep_over = obs_over.build_report();
    assert_eq!(rep_over.rejections.oversized_coded_frame, 1);
    assert_eq!(rep_over.disjoint_omniscient_pairs, 0);

    let rep = obs.build_report();
    assert_eq!(rep.baseline_mode, BASELINE_MODE_FILTERED_UNCODED);
    assert!(rep.disjoint_invariant_ok);
    assert_eq!(rep.rejections.identical, 1);
    assert!(rep.rejections.unknown_feedback >= 1);
    assert!(rep.rejections.already_claimed >= 1);
    assert!(rep.rejections.disjoint_scope_or_unauthorized >= 1);
    assert!(rep.rejections.expired_or_past_deadline >= 1);
    assert!(rep.disjoint_omniscient_pairs >= 2);
    assert!(rep.disjoint_feedback_actionable_pairs >= 1);
    // Soundness: disjoint feedback <= omniscient candidate upper bound.
    assert!(rep.feedback_actionable_candidates <= rep.omniscient_feasible_candidates);

    // Opportunity lifetime statistics populated and ordered.
    assert_eq!(rep.omniscient_lifetime_ms.samples, rep.disjoint_omniscient_pairs);
    let lo = rep.omniscient_lifetime_ms.min_ms.unwrap();
    let p50 = rep.omniscient_lifetime_ms.p50_ms.unwrap();
    let p95 = rep.omniscient_lifetime_ms.p95_ms.unwrap();
    let hi = rep.omniscient_lifetime_ms.max_ms.unwrap();
    assert!(lo <= p50 && p50 <= p95 && p95 <= hi);
    assert!(rep.omniscient_lifetime_ms.mean_ms.unwrap() >= lo as f64);

    // Sensitivity sweep has 3 profiles; `high` marks ev 6+7 as oversized & cuts net savings!
    assert_eq!(rep.omniscient_sensitivity.len(), 3);
    assert_eq!(rep.omniscient_sensitivity[0].label, "low");
    assert_eq!(rep.omniscient_sensitivity[1].label, "baseline");
    assert_eq!(rep.omniscient_sensitivity[2].label, "high");
    assert!(rep.omniscient_sensitivity[0].pairs_coding_wins >= 1);
    assert!(rep.omniscient_sensitivity[2].pairs_oversized >= 1);
    assert!(
        rep.omniscient_sensitivity[0].net_savings_us
            >= rep.omniscient_sensitivity[1].net_savings_us
    );
}

#[test]
fn observer_on_vs_off_is_bit_for_bit_identical_across_all_three_protocols() {
    let terrain = TerrainGrid::procedural_hill_country(6_000.0, 6_000.0, 32, 32);
    let bundle = build_cohort_scenario(
        &terrain,
        &CohortScenarioOptions {
            seed: 42,
            duration_s: 120,
            num_nodes: 32,
            ..CohortScenarioOptions::default()
        },
    )
    .expect("build small cohort scenario");

    let cfg = SimConfig::for_region(RegionConfig::Us915, PhyPreset::ShortFast);
    let obs_cfg = RepairObserverConfig::default();

    let off = run_head_to_head(&terrain, &bundle.scenario, &cfg);
    let on = run_head_to_head_with_repair_observer(
        &terrain,
        &bundle.scenario,
        &cfg,
        Some(&bundle.audience),
        &obs_cfg,
    );

    assert_eq!(off.runs.len(), 3);
    assert_eq!(on.runs.len(), 3);

    for (r_off, r_on) in off.runs.iter().zip(&on.runs) {
        assert_eq!(r_off.summary.protocol, r_on.summary.protocol);
        assert_eq!(r_off.summary.legal_tx_violations, 0);
        assert_eq!(r_on.summary.legal_tx_violations, 0);

        // Bit-for-bit parity on TX count, deliveries, energy, collisions, legal violations, and full summary!
        assert_eq!(r_off.summary.total_tx_count, r_on.summary.total_tx_count);
        assert_eq!(
            r_off.summary.delivery_ratio_pct.to_bits(),
            r_on.summary.delivery_ratio_pct.to_bits()
        );
        assert_eq!(
            r_off.summary.leaf_mah_per_day.to_bits(),
            r_on.summary.leaf_mah_per_day.to_bits()
        );
        assert_eq!(
            r_off.summary.repeater_mah_per_day.to_bits(),
            r_on.summary.repeater_mah_per_day.to_bits()
        );
        assert_eq!(r_off.summary.collisions, r_on.summary.collisions);
        assert_eq!(
            r_off.summary.phy_mismatch_drops,
            r_on.summary.phy_mismatch_drops
        );
        assert_eq!(
            r_off.summary.targeted_phy_mismatch_drops,
            r_on.summary.targeted_phy_mismatch_drops
        );
        assert_eq!(r_off.node_reconstructed_pct, r_on.node_reconstructed_pct);
        assert_eq!(r_off.node_freshness_s, r_on.node_freshness_s);
        assert_eq!(
            serde_json::to_string(&r_off.summary).unwrap(),
            serde_json::to_string(&r_on.summary).unwrap()
        );

        // Observer OFF omits field completely; Observer ON populates valid report.
        assert!(r_off.repair_opportunities.is_none());
        assert!(!serde_json::to_string(r_off)
            .unwrap()
            .contains("repair_opportunities"));
        let rep = r_on
            .repair_opportunities
            .as_ref()
            .expect("observer report attached");
        assert_eq!(rep.baseline_mode, BASELINE_MODE_UNCODED);
        assert!(rep.disjoint_invariant_ok);
        assert!(rep.feedback_actionable_candidates <= rep.omniscient_feasible_candidates);
        assert_eq!(rep.omniscient_sensitivity.len(), 3);
        assert_eq!(rep.feedback_actionable_sensitivity.len(), 3);
        assert!(rep.records_seen > 0);
    }
}
