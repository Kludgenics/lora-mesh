//! Bounded `< 30 s` (`~1 s`) Kani CBMC proofs for `mesh-sim-scoring` (`MA-41`).
//!
//! Follows `.agents/skills/rust-formal-verification/SKILL.md`:
//! - Explicit `while` loops, zero `Debug` formatting (`assert!(a == b)`),
//! - `kani::cover!` non-vacuity checks on every boundary and rejection arm,
//! - Independent relational & widened-integer oracles (never restating production helpers).

use crate::{
    aoi_p95_rank_index, bit_has, classify_event, classify_recipient, evaluate_pair_freshness,
    is_version_newer_or_equal, ratio_pct, EventClassInput, EventScoreClass, FreshnessOutcome,
    RecipientCheckInput, RecipientDisposition, VersionStamp,
};
use meshanthrope_apps::KIND_POSITION;
use meshanthrope_core::records::RECORD_FLAG_LATEST_WINS;

/// Proof 1: Across all symbolic `(origin, candidate, dest, tx_time, horizon, role, join_time)`
/// combinations, `classify_recipient` and `classify_event` match an independent flat predicate,
/// partition matching leaves disjointly into `Eligible` vs. `PreJoinBacklog`, keep sleeping
/// joined leaves `Eligible`, and admit at most 1 recipient on directed DMs.
#[kani::proof]
fn proof_recipient_eligibility_partition_and_exclusions() {
    let inp = RecipientCheckInput {
        origin_idx: kani::any(),
        candidate_idx: kani::any(),
        dest_idx: kani::any(),
        tx_time_ms: kani::any(),
        horizon_ms: kani::any(),
        origin_is_adversary: kani::any(),
        candidate_is_app_leaf: kani::any(),
        candidate_is_subscribed: kani::any(),
        candidate_join_time_ms: kani::any(),
    };

    let disp = classify_recipient(inp);

    // Independent flat boolean oracle.
    let valid_event_and_peer = inp.tx_time_ms < inp.horizon_ms
        && !inp.origin_is_adversary
        && inp.candidate_idx != inp.origin_idx
        && inp.candidate_is_app_leaf;
    let audience_hit = match inp.dest_idx {
        Some(d) => inp.candidate_idx == d,
        None => inp.candidate_is_subscribed,
    };
    let expected_eligible =
        valid_event_and_peer && audience_hit && inp.candidate_join_time_ms <= inp.tx_time_ms;
    let expected_prejoin =
        valid_event_and_peer && audience_hit && inp.candidate_join_time_ms > inp.tx_time_ms;

    assert!((disp == RecipientDisposition::Eligible) == expected_eligible);
    assert!((disp == RecipientDisposition::PreJoinBacklog) == expected_prejoin);
    assert!((disp == RecipientDisposition::Excluded) == (!expected_eligible && !expected_prejoin));

    // Directed DM exclusivity: two distinct candidates cannot both be Eligible for one DM.
    if inp.dest_idx.is_some() && disp == RecipientDisposition::Eligible {
        let other: u16 = kani::any();
        kani::assume(other != inp.candidate_idx);
        let mut inp2 = inp;
        inp2.candidate_idx = other;
        assert!(classify_recipient(inp2) == RecipientDisposition::Excluded);
    }

    // Event classification check.
    let ev_inp = EventClassInput {
        tx_time_ms: inp.tx_time_ms,
        horizon_ms: inp.horizon_ms,
        origin_is_adversary: inp.origin_is_adversary,
        record_kind: kani::any(),
        record_flags: kani::any(),
        fallback_is_position: kani::any(),
        fallback_is_nodeinfo: kani::any(),
    };
    let ev_cls = classify_event(ev_inp);
    if inp.tx_time_ms >= inp.horizon_ms || inp.origin_is_adversary {
        assert!(ev_cls == EventScoreClass::Excluded);
    } else if let Some(kind) = ev_inp.record_kind {
        if kind == KIND_POSITION {
            assert!(ev_cls == EventScoreClass::LatestWinsPosition);
        } else if (ev_inp.record_flags & RECORD_FLAG_LATEST_WINS) != 0 {
            assert!(ev_cls == EventScoreClass::LatestWinsNonPosition);
        } else {
            assert!(ev_cls == EventScoreClass::ImmutableMessage);
        }
    } else if ev_inp.fallback_is_position && !ev_inp.fallback_is_nodeinfo {
        assert!(ev_cls == EventScoreClass::LatestWinsPosition);
    } else if (ev_inp.record_flags & RECORD_FLAG_LATEST_WINS) != 0
        || ev_inp.fallback_is_nodeinfo
        || ev_inp.fallback_is_position
    {
        assert!(ev_cls == EventScoreClass::LatestWinsNonPosition);
    } else {
        assert!(ev_cls == EventScoreClass::ImmutableMessage);
    }

    // Non-vacuity reachability witnesses across every boundary & rejection arm.
    kani::cover!(
        inp.dest_idx.is_none()
            && inp.candidate_join_time_ms == inp.tx_time_ms
            && disp == RecipientDisposition::Eligible
    );
    kani::cover!(inp.dest_idx.is_some() && disp == RecipientDisposition::Eligible);
    kani::cover!(inp.dest_idx.is_none() && disp == RecipientDisposition::PreJoinBacklog);
    kani::cover!(inp.dest_idx.is_some() && disp == RecipientDisposition::PreJoinBacklog);
    kani::cover!(inp.tx_time_ms == inp.horizon_ms && disp == RecipientDisposition::Excluded);
    kani::cover!(inp.origin_is_adversary && disp == RecipientDisposition::Excluded);
    kani::cover!(inp.candidate_idx == inp.origin_idx && disp == RecipientDisposition::Excluded);
    kani::cover!(!inp.candidate_is_app_leaf && disp == RecipientDisposition::Excluded);
}

/// Proof 2: Across a symbolic 4-node, 2-event trace with arbitrary duplicate receipts,
/// sender self-receipts, outsider receipts, and `f64` ratio conversion:
/// - `deliveries <= eligible` for total, immutable message, and pre-join counters,
/// - Replaying any duplicate receipt is strictly idempotent,
/// - Outsider / sender / pre-join receipts add 0 to `scoped_deliveries`,
/// - `ratio_pct` returns `None` iff `den == 0` and a finite, non-NaN `f64` in `[0.0, 100.0]` otherwise.
#[kani::proof]
#[kani::unwind(6)]
fn proof_delivery_idempotence_bounds_and_f64_ratios() {
    const NODES: usize = 4;
    const EVENTS: usize = 2;

    let horizon_ms: u64 = kani::any();
    kani::assume(horizon_ms > 0 && horizon_ms <= 100_000);

    let is_leaf: [bool; NODES] = kani::any();
    let join_ms: [u64; NODES] = kani::any();
    let sub_mask: [u8; NODES] = kani::any(); // bit 0 = scope 0, bit 1 = scope 1

    let origins: [u8; EVENTS] = kani::any();
    let dests: [u8; EVENTS] = kani::any(); // 0..4 = directed, >=4 = broadcast
    let scopes: [u8; EVENTS] = kani::any(); // 0 or 1
    let tx_ms: [u64; EVENTS] = kani::any();
    let adv_orig: [bool; EVENTS] = kani::any();
    let is_pos: [bool; EVENTS] = kani::any();

    kani::assume((origins[0] as usize) < NODES && (origins[1] as usize) < NODES);

    // Arbitrary receipt sequence of 4 deliveries (may contain duplicates, senders, outsiders).
    let rx_nodes: [u8; 4] = kani::any();
    let rx_evs: [u8; 4] = kani::any();
    let mut bits = [0u64; NODES];
    let mut step = 0usize;
    while step < 4 {
        let u = (rx_nodes[step] as usize) & 3;
        let e = (rx_evs[step] as usize) & 1;
        bits[u] |= 1u64 << e;
        step += 1;
    }

    let score_once = |b: &[u64; NODES]| -> (u64, u64, u64, u64, u64, u64) {
        let mut counts = crate::DeliveryCounts::default();
        let mut e = 0usize;
        while e < EVENTS {
            let cls = classify_event(EventClassInput {
                tx_time_ms: tx_ms[e],
                horizon_ms,
                origin_is_adversary: adv_orig[e],
                record_kind: if is_pos[e] { Some(KIND_POSITION) } else { None },
                record_flags: 0,
                fallback_is_position: is_pos[e],
                fallback_is_nodeinfo: false,
            });
            if cls != EventScoreClass::Excluded {
                let dest_opt = if (dests[e] as usize) < NODES {
                    Some(dests[e] as u16)
                } else {
                    None
                };
                let sc_bit = scopes[e] & 1;
                let mut u = 0usize;
                while u < NODES {
                    let disp = classify_recipient(RecipientCheckInput {
                        origin_idx: origins[e] as u16,
                        candidate_idx: u as u16,
                        dest_idx: dest_opt,
                        tx_time_ms: tx_ms[e],
                        horizon_ms,
                        origin_is_adversary: adv_orig[e],
                        candidate_is_app_leaf: is_leaf[u],
                        candidate_is_subscribed: ((sub_mask[u] >> sc_bit) & 1) != 0,
                        candidate_join_time_ms: join_ms[u],
                    });
                    let got = bit_has(b, 1, u, e);
                    counts.observe(cls, disp, got);
                    u += 1;
                }
            }
            e += 1;
        }
        (
            counts.scoped_deliveries,
            counts.scoped_eligible,
            counts.scoped_msg_deliveries,
            counts.scoped_msg_eligible,
            counts.pre_join_backlog_deliveries,
            counts.pre_join_backlog_eligible,
        )
    };

    let (d1, e1, md1, me1, pd1, pe1) = score_once(&bits);
    assert!(d1 <= e1);
    assert!(md1 <= me1);
    assert!(pd1 <= pe1);

    // Duplicate receipt idempotence: re-inserting an already-received pair leaves counts identical.
    let dup_u = (rx_nodes[0] as usize) & 3;
    let dup_e = (rx_evs[0] as usize) & 1;
    let mut bits_dup = bits;
    bits_dup[dup_u] |= 1u64 << dup_e;
    let (d2, e2, md2, me2, pd2, pe2) = score_once(&bits_dup);
    assert!(d1 == d2 && e1 == e2 && md1 == md2 && me1 == me2 && pd1 == pd2 && pe1 == pe2);

    // Injecting a receipt on a node classified as Excluded must not change `deliv` or `pre_deliv`.
    let probe_u: usize = kani::any();
    let probe_e: usize = kani::any();
    kani::assume(probe_u < NODES && probe_e < EVENTS);
    let probe_dest = if (dests[probe_e] as usize) < NODES {
        Some(dests[probe_e] as u16)
    } else {
        None
    };
    let probe_disp = classify_recipient(RecipientCheckInput {
        origin_idx: origins[probe_e] as u16,
        candidate_idx: probe_u as u16,
        dest_idx: probe_dest,
        tx_time_ms: tx_ms[probe_e],
        horizon_ms,
        origin_is_adversary: adv_orig[probe_e],
        candidate_is_app_leaf: is_leaf[probe_u],
        candidate_is_subscribed: ((sub_mask[probe_u] >> (scopes[probe_e] & 1)) & 1) != 0,
        candidate_join_time_ms: join_ms[probe_u],
    });
    if probe_disp == RecipientDisposition::Excluded {
        let mut bits_excl = bits;
        bits_excl[probe_u] |= 1u64 << probe_e;
        let (d3, _, md3, _, pd3, _) = score_once(&bits_excl);
        assert!(d3 == d1 && md3 == md1 && pd3 == pd1);
    }

    // Floating-point `f64` ratio properties: None iff den == 0; finite & in [0.0, 100.0] when den > 0.
    let pct = ratio_pct(d1, e1);
    if e1 == 0 {
        assert!(pct.is_none());
    } else {
        let Some(val) = pct else {
            panic!("non-zero denominator must yield Some");
        };
        assert!(!val.is_nan() && val.is_finite());
        assert!(val >= 0.0 && val <= 100.0);
        if d1 == 0 {
            assert!(val == 0.0);
        }
        if d1 == e1 {
            assert!(val == 100.0);
        }
    }

    kani::cover!(e1 == 0 && pct.is_none());
    kani::cover!(e1 == 2 && d1 == 1);
    kani::cover!(pe1 >= 1 && pd1 >= 1);
}

/// Proof 3: Monotonic `RecordIndex.version` precedence under out-of-order timestamps
/// and accounting conservation (`fresh + stale == total`, `missing <= stale`).
#[kani::proof]
fn proof_freshness_version_precedence_and_conservation() {
    let v_hi: u16 = kani::any();
    let v_lo: u16 = kani::any();
    kani::assume(v_hi > v_lo);

    let t_early: u64 = kani::any();
    let t_late: u64 = kani::any();
    let tick_ms: u64 = kani::any();
    kani::assume(t_early < t_late && t_late <= tick_ms);

    // Even when `v_lo` has a LATER timestamp (`t_late > t_early`, out-of-order replay),
    // `v_hi` MUST strictly dominate `v_lo`.
    let newer_ver = VersionStamp {
        record_version: Some(v_hi),
        tx_time_ms: t_early,
        ev_order: 0,
    };
    let older_ver_replayed = VersionStamp {
        record_version: Some(v_lo),
        tx_time_ms: t_late,
        ev_order: 1,
    };
    assert!(is_version_newer_or_equal(newer_ver, older_ver_replayed));
    assert!(!is_version_newer_or_equal(older_ver_replayed, newer_ver));

    // Evaluate arbitrary pair freshness and verify conservation + generation-time age.
    let latest = VersionStamp {
        record_version: kani::any(),
        tx_time_ms: kani::any(),
        ev_order: kani::any(),
    };
    let has_rx: bool = kani::any();
    let rx_stamp = VersionStamp {
        record_version: kani::any(),
        tx_time_ms: kani::any(),
        ev_order: kani::any(),
    };
    kani::assume(latest.tx_time_ms <= tick_ms && rx_stamp.tx_time_ms <= tick_ms);

    let out = evaluate_pair_freshness(tick_ms, latest, if has_rx { Some(rx_stamp) } else { None });
    let mut hits = 0u64;
    let mut stale = 0u64;
    let mut missing = 0u64;
    match out {
        FreshnessOutcome::Fresh { age_ms } => {
            assert!(age_ms == tick_ms - rx_stamp.tx_time_ms);
            hits += 1;
        }
        FreshnessOutcome::Stale { age_ms } => {
            assert!(age_ms == tick_ms - rx_stamp.tx_time_ms);
            stale += 1;
        }
        FreshnessOutcome::Missing => {
            missing += 1;
            stale += 1;
        }
    }
    assert!(hits + stale == 1);
    assert!(missing <= stale);

    kani::cover!(matches!(out, FreshnessOutcome::Fresh { .. }));
    kani::cover!(matches!(out, FreshnessOutcome::Stale { .. }));
    kani::cover!(matches!(out, FreshnessOutcome::Missing));
}

/// Proof 4: Right-censored `aoi_p95_rank_index` matches `ceil(0.95 * total)` and
/// censoring `95 * total <= 100 * resolved` across `[0..=65_535]`, and never overflows
/// at the top of the `u64` range (`u64::MAX - 4096 ..= u64::MAX`).
#[kani::proof]
#[kani::solver(kissat)]
fn proof_aoi_p95_right_censoring_and_no_overflow() {
    // Part A: Exact 95th-percentile & right-censoring equivalence over 16-bit counts
    // (avoiding 64-bit SAT multiplier-divider circuit blowup while covering all residue
    // classes mod 20/100 exhaustively).
    let total_u16: u16 = kani::any();
    let resolved_u16: u16 = kani::any();
    kani::assume(resolved_u16 <= total_u16);

    let total = total_u16 as u64;
    let resolved = resolved_u16 as usize;
    let res = aoi_p95_rank_index(total, resolved);

    let expected_available = total > 0 && (total * 95) <= ((resolved as u64) * 100);
    assert!(res.is_some() == expected_available);
    if let Some(idx) = res {
        assert!(idx < resolved);
        let r1 = (idx as u64) + 1;
        let lhs = total * 95;
        assert!(100 * (r1 - 1) < lhs && lhs <= 100 * r1);
    }

    // Part B: Top-of-range u64 overflow & monotonicity check near `u64::MAX`.
    let hi_offset: u16 = kani::any();
    kani::assume(hi_offset <= 4096);
    let hi_total = u64::MAX - (hi_offset as u64);
    let hi_res = aoi_p95_rank_index(hi_total, usize::MAX);
    if usize::BITS == 64 {
        assert!(hi_res.is_some());
    }

    kani::cover!(total == 0 && res.is_none());
    kani::cover!(total == 20 && resolved == 18 && res.is_none()); // 10% missing => censored!
    kani::cover!(total == 20 && resolved == 19 && res == Some(18)); // 5% missing => exact boundary!
    kani::cover!(hi_total == u64::MAX);
}

#[kani::proof]
fn proof_position_sample_cutoff_and_missing_version() {
    let tx: u64 = kani::any();
    let rx: u64 = kani::any();
    let tick: u64 = kani::any();
    let end: u64 = kani::any();
    let visible = crate::receipt_visible(tx, rx, tick, end);
    assert!(visible == !(rx < tx || rx > tick || end <= rx));
    kani::cover!(rx == end && tx < rx && tick == end && !visible);
    kani::cover!(tx == rx && rx == tick && visible);
    kani::cover!(rx < tx && tick >= tx && end > tick && !visible);
    kani::cover!(rx > tick && end > rx && tx <= tick && !visible);

    let mut sample = crate::PositionSample::default();
    assert!(sample.outcome(30).is_none());
    let old = VersionStamp {
        record_version: None,
        tx_time_ms: 10,
        ev_order: 0,
    };
    let new = VersionStamp {
        record_version: None,
        tx_time_ms: 20,
        ev_order: 1,
    };
    let got_old: bool = kani::any();
    let got_new: bool = kani::any();
    let reverse: bool = kani::any();
    if reverse {
        sample.observe(new, got_new);
        sample.observe(old, got_old);
    } else {
        sample.observe(old, got_old);
        sample.observe(new, got_new);
    }
    let expected = if got_new {
        FreshnessOutcome::Fresh { age_ms: 10 }
    } else if got_old {
        FreshnessOutcome::Stale { age_ms: 20 }
    } else {
        FreshnessOutcome::Missing
    };
    assert!(sample.outcome(30) == Some(expected));
    kani::cover!(got_old && !got_new && reverse);
    kani::cover!(got_new && got_old && !reverse);
    kani::cover!(!got_old && !got_new);
    let bits = [0, u64::MAX];
    let offset: usize = kani::any();
    assert!(!bit_has(&bits, 1, 0, offset));
    kani::cover!(offset == 64);
}

use crate::{PositionSample, PositionUpdate};
use meshanthrope_core::records::RecordIndex;

#[kani::proof]
fn proof_recipient_freshness_isolation() {
    let input = RecipientCheckInput {
        origin_idx: 0,
        candidate_idx: 1,
        dest_idx: kani::any(),
        tx_time_ms: 20,
        horizon_ms: 30,
        origin_is_adversary: kani::any(),
        candidate_is_app_leaf: kani::any(),
        candidate_is_subscribed: kani::any(),
        candidate_join_time_ms: kani::any(),
    };
    let disp = classify_recipient(input);
    let mut sample = PositionSample {
        key: None,
        required: kani::any::<Option<u64>>().map(|t| VersionStamp {
            record_version: None,
            tx_time_ms: t,
            ev_order: 0,
        }),
        received: kani::any::<Option<u64>>().map(|t| VersionStamp {
            record_version: None,
            tx_time_ms: t,
            ev_order: 1,
        }),
    };
    let before = PositionSample { ..sample };
    let got: bool = kani::any();
    sample.observe_update(disp, PositionUpdate::new(None, 20, 2), got);
    let addressed = match input.dest_idx {
        Some(d) => d == 1,
        None => input.candidate_is_subscribed,
    };
    if !addressed
        || input.origin_is_adversary
        || !input.candidate_is_app_leaf
        || input.candidate_join_time_ms > 20
    {
        assert!(sample == before);
    }
    let joined = input.candidate_is_app_leaf
        && input.candidate_join_time_ms <= 20
        && !input.origin_is_adversary;
    kani::cover!(joined && got && input.dest_idx == Some(2) && before.required.is_some());
    kani::cover!(joined && got && input.dest_idx.is_none() && !addressed);
    kani::cover!(got && disp == RecipientDisposition::PreJoinBacklog);
    kani::cover!(got && addressed && input.origin_is_adversary);
    kani::cover!(got && sample != before);
}

#[kani::proof]
fn proof_wire_key_version_semantics() {
    let mut a = RecordIndex::EMPTY;
    a.flags = kani::any();
    a.key = kani::any();
    a.version = kani::any();
    let mut b = a;
    b.version = kani::any();
    let x = PositionUpdate::new(Some(&a), 10, 0);
    let y = PositionUpdate::new(Some(&b), 20, 1);
    let keyed = a.flags & 1 != 0;
    assert!(x.logical_key() == if keyed { Some(a.key) } else { None });
    assert!(x.stamp.record_version == if keyed { Some(a.version) } else { None });
    let mut sample = PositionSample::for_key(x.logical_key());
    sample.observe_update(RecipientDisposition::Eligible, x, true);
    sample.observe_update(RecipientDisposition::Eligible, y, false);
    let fresh = keyed && a.version >= b.version;
    assert!(
        sample.outcome(30)
            == Some(if fresh {
                FreshnessOutcome::Fresh { age_ms: 20 }
            } else {
                FreshnessOutcome::Stale { age_ms: 20 }
            })
    );
    let before = PositionSample { ..sample };
    b.flags |= 1;
    b.key ^= 1;
    sample.observe_update(
        RecipientDisposition::Eligible,
        PositionUpdate::new(Some(&b), 25, 2),
        true,
    );
    assert!(sample == before);
    kani::cover!(keyed && a.version == b.version);
    kani::cover!(keyed && a.version > b.version);
    kani::cover!(keyed && a.version < b.version);
    kani::cover!(!keyed && a.version == 0 && b.version == 0);
}

// Independent lexicographic oracle. Pack version, time and stable identity
// into disjoint fields. Zero denotes absence; event IDs start at one.
#[kani::proof]
#[kani::unwind(4)]
fn proof_three_update_fold_equivalence() {
    let keyed: bool = kani::any();
    let inputs: [u8; 3] = kani::any();
    let mut items = [(
        RecipientDisposition::Excluded,
        PositionUpdate::new(None, 0, 0),
        false,
    ); 3];
    let mut target = 0u16;
    let mut best = 0u16;
    for i in 0..3 {
        let raw = inputs[i];
        let eligible = raw & 128 != 0;
        let got = raw & 64 != 0;
        let time = raw & 15;
        let version = (raw >> 4) & 3;
        let id = i as u32 + 1;
        let mut r = RecordIndex::EMPTY;
        r.flags = u8::from(keyed);
        r.version = version as u16;
        let disp = if eligible {
            RecipientDisposition::Eligible
        } else if kani::any() {
            RecipientDisposition::PreJoinBacklog
        } else {
            RecipientDisposition::Excluded
        };
        items[i] = (disp, PositionUpdate::new(Some(&r), time as u64, id), got);
        if eligible {
            let rank = (if keyed { version as u16 } else { 0 }) * 64 + time as u16 * 4 + id as u16;
            target = target.max(rank);
            if got {
                best = best.max(rank);
            }
        }
    }
    // Three optional adjacent swaps span every permutation.
    if kani::any() {
        items.swap(0, 1);
    }
    if kani::any() {
        items.swap(1, 2);
    }
    if kani::any() {
        items.swap(0, 1);
    }
    let mut sample = PositionSample::for_key(keyed.then_some(0));
    for (disp, update, got) in items {
        sample.observe_update(disp, update, got);
        sample.observe_update(disp, update, got);
    }
    let age_ms = 16 - u64::from((best >> 2) & 15);
    let expected = if target == 0 {
        None
    } else if best == 0 {
        Some(FreshnessOutcome::Missing)
    } else if best == target || (keyed && best / 64 == target / 64) {
        Some(FreshnessOutcome::Fresh { age_ms })
    } else {
        Some(FreshnessOutcome::Stale { age_ms })
    };
    assert!(sample.outcome(16) == expected);
    kani::cover!(target == 0);
    kani::cover!(target > 0 && best == 0);
    kani::cover!(best > 0 && best < target && keyed && best / 64 == target / 64);
    kani::cover!(!keyed && best > 0 && best < target);
    kani::cover!(
        items[0].1.stamp.ev_order == 3
            && items[2].1.stamp.ev_order == 1
            && best == target
            && best > 0
    );
}

/// Proof 9: `is_version_newer_or_equal` forms a total preorder (reflexive, total, transitive,
/// and antisymmetric on distinct `ev_order`) across all combinations of keyed (`Some(version)`)
/// and unkeyed (`None`) stamps, and `PositionSample::observe_update` preserves logical-key
/// isolation across mixed keyed (`Some(0)`, `Some(k)`) and unkeyed (`None`) streams in any order.
#[kani::proof]
fn proof_version_total_preorder_and_mixed_key_isolation() {
    let a = VersionStamp {
        record_version: kani::any(),
        tx_time_ms: kani::any(),
        ev_order: kani::any(),
    };
    let b = VersionStamp {
        record_version: kani::any(),
        tx_time_ms: kani::any(),
        ev_order: kani::any(),
    };
    let c = VersionStamp {
        record_version: kani::any(),
        tx_time_ms: kani::any(),
        ev_order: kani::any(),
    };

    // Reflexivity & totality.
    assert!(is_version_newer_or_equal(a, a));
    assert!(is_version_newer_or_equal(a, b) || is_version_newer_or_equal(b, a));

    // Antisymmetry (total order on unique event stamps).
    if is_version_newer_or_equal(a, b) && is_version_newer_or_equal(b, a) {
        assert!(a == b);
    }

    // Transitivity across arbitrary mixed `Some(v)` and `None` stamps.
    if is_version_newer_or_equal(a, b) && is_version_newer_or_equal(b, c) {
        assert!(is_version_newer_or_equal(a, c));
    }

    // Mixed keyed (`Some(0)`) vs unkeyed (`None`) isolation inside `PositionSample`.
    let target_key: Option<u32> = kani::any();
    let mut r_idx = RecordIndex::EMPTY;
    r_idx.flags = kani::any();
    r_idx.key = kani::any();
    r_idx.version = kani::any();
    let tx_ms: u64 = kani::any();
    let ev_ord: u32 = kani::any();
    let disp = match kani::any::<u8>() % 3 {
        0 => RecipientDisposition::Excluded,
        1 => RecipientDisposition::Eligible,
        _ => RecipientDisposition::PreJoinBacklog,
    };
    let got: bool = kani::any();

    let upd = PositionUpdate::new(Some(&r_idx), tx_ms, ev_ord);
    let mut sample = PositionSample::for_key(target_key);
    sample.observe_update(disp, upd, got);

    let effective_key = if (r_idx.flags & 1) != 0 {
        Some(r_idx.key)
    } else {
        None
    };
    if disp != RecipientDisposition::Eligible || effective_key != target_key {
        assert!(sample == PositionSample::for_key(target_key));
    } else {
        assert!(sample.required == Some(upd.stamp));
        assert!(sample.received == if got { Some(upd.stamp) } else { None });
    }

    kani::cover!(
        a.record_version.is_some() && b.record_version.is_none() && c.record_version.is_some()
    );
    kani::cover!(
        target_key == Some(0) && effective_key.is_none() && disp == RecipientDisposition::Eligible
    );
    kani::cover!(
        target_key.is_none() && effective_key == Some(0) && disp == RecipientDisposition::Eligible
    );
    kani::cover!(target_key == effective_key && disp == RecipientDisposition::Eligible && got);
}

/// Proof 10: Inductive arbitrary-length step proof for `PositionSample` and `DeliveryCounts`.
///
/// Starting from an arbitrary valid reachable `PositionSample` (`received <= required` when both
/// exist, and `key` fixed) and an arbitrary valid `DeliveryCounts` (`deliveries <= eligible`),
/// applying one arbitrary symbolic update preserves the structural representation invariants
/// and matches an independent single-step relational specification for **all** fold lengths `N`.
#[kani::proof]
fn proof_inductive_position_sample_and_delivery_counts_step() {
    let sample_key: Option<u32> = kani::any();
    let has_req: bool = kani::any();
    let has_got: bool = kani::any();
    kani::assume(!has_got || has_req);

    let req_ver: u16 = kani::any();
    let got_ver: u16 = kani::any();
    let req_stamp = VersionStamp {
        record_version: sample_key.map(|_| req_ver),
        tx_time_ms: kani::any(),
        ev_order: kani::any(),
    };
    let got_stamp = VersionStamp {
        record_version: sample_key.map(|_| got_ver),
        tx_time_ms: kani::any(),
        ev_order: kani::any(),
    };
    if has_got {
        kani::assume(is_version_newer_or_equal(req_stamp, got_stamp));
    }

    // Base case check.
    assert!(
        crate::DeliveryCounts::default()
            == crate::DeliveryCounts {
                scoped_deliveries: 0,
                scoped_eligible: 0,
                scoped_msg_deliveries: 0,
                scoped_msg_eligible: 0,
                pre_join_backlog_deliveries: 0,
                pre_join_backlog_eligible: 0,
            }
    );
    let empty_sample = PositionSample::for_key(sample_key);
    assert!(empty_sample.key == sample_key);
    assert!(empty_sample.required.is_none() && empty_sample.received.is_none());

    // Arbitrary valid inductive pre-state.
    let mut sample = PositionSample {
        key: sample_key,
        required: if has_req { Some(req_stamp) } else { None },
        received: if has_got { Some(got_stamp) } else { None },
    };
    let before = PositionSample { ..sample };

    let mut r_idx = RecordIndex::EMPTY;
    r_idx.flags = kani::any();
    r_idx.key = kani::any();
    r_idx.version = kani::any();
    let use_index: bool = kani::any();
    let upd = PositionUpdate::new(
        if use_index { Some(&r_idx) } else { None },
        kani::any(),
        kani::any(),
    );
    let disp = match kani::any::<u8>() % 3 {
        0 => RecipientDisposition::Excluded,
        1 => RecipientDisposition::Eligible,
        _ => RecipientDisposition::PreJoinBacklog,
    };
    let got_now: bool = kani::any();

    sample.observe_update(disp, upd, got_now);

    // Independent full-width rank. Reserve zero for absence and encode a
    // present version as 1..=65536 above the time and stable event identity.
    let rank = |v: Option<VersionStamp>| {
        v.map_or(0, |s| {
            let version = s.record_version.map_or(0, |n| u128::from(n) + 1);
            1 + ((version << 96) | (u128::from(s.tx_time_ms) << 32) | u128::from(s.ev_order))
        })
    };
    let accepted = disp == RecipientDisposition::Eligible && upd.logical_key() == sample_key;
    let candidate = if accepted { rank(Some(upd.stamp)) } else { 0 };
    assert!(rank(sample.required) == rank(before.required).max(candidate));
    assert!(
        rank(sample.received) == rank(before.received).max(if got_now { candidate } else { 0 })
    );
    kani::cover!(got_now && before.received.is_some() && candidate > rank(before.received));

    // Post-step structural invariant: key never mutates, `received.is_some()` implies
    // `required.is_some()`, `required >= received`, and neither maximum ever regresses.
    assert!(sample.key == sample_key);
    if let Some(rx_after) = sample.received {
        let Some(req_after) = sample.required else {
            panic!("received cannot exist without required");
        };
        assert!(is_version_newer_or_equal(req_after, rx_after));
    }
    if let Some(req_before) = before.required {
        let Some(req_after) = sample.required else {
            panic!("required maximum cannot disappear");
        };
        assert!(is_version_newer_or_equal(req_after, req_before));
    }
    if let Some(rx_before) = before.received {
        let Some(rx_after) = sample.received else {
            panic!("received maximum cannot disappear");
        };
        assert!(is_version_newer_or_equal(rx_after, rx_before));
    }
    if disp != RecipientDisposition::Eligible || upd.logical_key() != sample_key {
        assert!(sample == before);
    }

    // Inductive step on `DeliveryCounts`: preserves `deliveries <= eligible` and `msg <= total`.
    let mut counts = crate::DeliveryCounts {
        scoped_deliveries: kani::any(),
        scoped_eligible: kani::any(),
        scoped_msg_deliveries: kani::any(),
        scoped_msg_eligible: kani::any(),
        pre_join_backlog_deliveries: kani::any(),
        pre_join_backlog_eligible: kani::any(),
    };
    kani::assume(counts.scoped_deliveries <= counts.scoped_eligible);
    kani::assume(counts.scoped_msg_deliveries <= counts.scoped_msg_eligible);
    kani::assume(counts.scoped_msg_eligible <= counts.scoped_eligible);
    kani::assume(counts.scoped_msg_deliveries <= counts.scoped_deliveries);
    kani::assume(counts.pre_join_backlog_deliveries <= counts.pre_join_backlog_eligible);

    let cls = match kani::any::<u8>() & 3 {
        0 => EventScoreClass::Excluded,
        1 => EventScoreClass::ImmutableMessage,
        2 => EventScoreClass::LatestWinsNonPosition,
        _ => EventScoreClass::LatestWinsPosition,
    };
    let before_counts = counts;
    counts.observe(cls, disp, got_now);
    let eligible = cls != EventScoreClass::Excluded && disp == RecipientDisposition::Eligible;
    let message = eligible && cls == EventScoreClass::ImmutableMessage;
    let backlog = cls != EventScoreClass::Excluded && disp == RecipientDisposition::PreJoinBacklog;
    let next = |n: u64, inc: bool| if inc && n != u64::MAX { n + 1 } else { n };
    assert!(counts.scoped_eligible == next(before_counts.scoped_eligible, eligible));
    assert!(counts.scoped_deliveries == next(before_counts.scoped_deliveries, eligible && got_now));
    assert!(counts.scoped_msg_eligible == next(before_counts.scoped_msg_eligible, message));
    assert!(
        counts.scoped_msg_deliveries
            == next(before_counts.scoped_msg_deliveries, message && got_now)
    );
    assert!(
        counts.pre_join_backlog_eligible == next(before_counts.pre_join_backlog_eligible, backlog)
    );
    assert!(
        counts.pre_join_backlog_deliveries
            == next(
                before_counts.pre_join_backlog_deliveries,
                backlog && got_now
            )
    );
    kani::cover!(message && got_now && before_counts.scoped_msg_deliveries == u64::MAX);
    kani::cover!(backlog && got_now && before_counts.pre_join_backlog_deliveries == u64::MAX);

    assert!(counts.scoped_deliveries <= counts.scoped_eligible);
    assert!(counts.scoped_msg_deliveries <= counts.scoped_msg_eligible);
    assert!(counts.scoped_msg_eligible <= counts.scoped_eligible);
    assert!(counts.scoped_msg_deliveries <= counts.scoped_deliveries);
    assert!(counts.pre_join_backlog_deliveries <= counts.pre_join_backlog_eligible);
    if cls == EventScoreClass::Excluded || disp == RecipientDisposition::Excluded {
        assert!(counts == before_counts);
    }

    kani::cover!(
        has_req
            && has_got
            && disp == RecipientDisposition::Eligible
            && upd.logical_key() == sample_key
            && sample != before
    );
    kani::cover!(
        has_req
            && disp == RecipientDisposition::Eligible
            && upd.logical_key() != sample_key
            && sample == before
    );
    kani::cover!(
        cls == EventScoreClass::ImmutableMessage
            && disp == RecipientDisposition::Eligible
            && got_now
    );
    kani::cover!(
        cls == EventScoreClass::LatestWinsPosition
            && disp == RecipientDisposition::PreJoinBacklog
            && !got_now
    );
}

/// Proof 11: Deterministic injective identity mapping (`MA-47`).
///
/// Proves that across symbolic raw node IDs and bounded capacities (`0..=4`):
/// - Two distinct raw IDs (including pairs colliding modulo `available_leaves`) NEVER map
///   to the same leaf slot,
/// - Broadcast sentinel `0xFFFF_FFFF` never maps to a leaf slot and always resolves to
///   `DestinationMapOutcome::Broadcast`,
/// - Re-mapping an existing raw ID returns the identical slot without consuming capacity,
/// - Capacity overflow fails closed without overwriting any existing binding,
/// - Payload validation rejects `0` and `> max_payload_bytes` without clamping, and
/// - `mapped + exclusions.total() == total` conservation holds across all exclusion reasons.
#[kani::proof]
#[kani::unwind(6)]
fn proof_injective_identity_mapper_collision_freedom_and_conservation() {
    use crate::replay::{
        lookup_destination_injective, map_raw_node_injective, validate_replay_payload_len,
        DestinationMapOutcome, ReplayExclusionCounts, ReplayExclusionReason, ReplayMapError,
        BROADCAST_NODE_ID,
    };

    const CAP: usize = 4;
    let available_leaves: usize = kani::any();
    kani::assume(available_leaves <= CAP);

    let mut bindings = [None; CAP];
    let mut bound_len = 0usize;

    // Broadcast sentinel must never be mapped as an origin leaf and must not mutate state.
    let bc_res = map_raw_node_injective(
        BROADCAST_NODE_ID,
        &mut bindings,
        &mut bound_len,
        available_leaves,
    );
    assert!(bc_res == Err(ReplayMapError::ReservedBroadcastId));
    assert!(bound_len == 0 && bindings == [None; CAP]);
    assert!(
        lookup_destination_injective(BROADCAST_NODE_ID, &bindings, bound_len)
            == DestinationMapOutcome::Broadcast
    );

    // Distinct raw IDs (including explicit modulo collisions) never collide.
    let raw_a: u32 = kani::any();
    let raw_b: u32 = kani::any();
    let raw_c: u32 = kani::any();
    let raw_dest: u32 = kani::any();

    if available_leaves == 0 {
        let zero_res = map_raw_node_injective(raw_a, &mut bindings, &mut bound_len, 0);
        if raw_a == BROADCAST_NODE_ID {
            assert!(zero_res == Err(ReplayMapError::ReservedBroadcastId));
        } else {
            assert!(zero_res == Err(ReplayMapError::InvalidLeafCapacity));
        }
        assert!(bound_len == 0 && bindings == [None; CAP]);
    } else if raw_a != BROADCAST_NODE_ID {
        let Ok(slot_a) =
            map_raw_node_injective(raw_a, &mut bindings, &mut bound_len, available_leaves)
        else {
            panic!("first valid raw_a must bind");
        };
        assert!(slot_a == 0 && bound_len == 1 && bindings[0] == Some(raw_a));

        // Re-mapping raw_a is idempotent.
        let Ok(slot_a_again) =
            map_raw_node_injective(raw_a, &mut bindings, &mut bound_len, available_leaves)
        else {
            panic!("re-mapping raw_a must succeed");
        };
        assert!(slot_a_again == slot_a && bound_len == 1);

        if raw_b != BROADCAST_NODE_ID && raw_b != raw_a {
            let before_b = bindings;
            let len_before_b = bound_len;
            let res_b =
                map_raw_node_injective(raw_b, &mut bindings, &mut bound_len, available_leaves);
            if available_leaves == 1 {
                assert!(res_b == Err(ReplayMapError::CapacityOverflow));
                assert!(bindings == before_b && bound_len == len_before_b);
            } else {
                let Ok(slot_b) = res_b else {
                    panic!("second distinct raw_b must bind when capacity >= 2");
                };
                assert!(slot_b != slot_a);
                assert!((slot_b as usize) < available_leaves);
                assert!(bound_len == 2 && bindings[0] == Some(raw_a) && bindings[1] == Some(raw_b));

                kani::cover!(available_leaves == 2 && ((raw_a ^ raw_b) & 1) == 0);
                kani::cover!(available_leaves == 3 && raw_b == raw_a.wrapping_add(3));

                // Overflow check when available_leaves == 2 and raw_c is a third distinct node.
                if raw_c != BROADCAST_NODE_ID && raw_c != raw_a && raw_c != raw_b {
                    let before_c = bindings;
                    let len_before_c = bound_len;
                    let res_c = map_raw_node_injective(
                        raw_c,
                        &mut bindings,
                        &mut bound_len,
                        available_leaves,
                    );
                    if available_leaves == 2 {
                        assert!(res_c == Err(ReplayMapError::CapacityOverflow));
                        assert!(bindings == before_c && bound_len == len_before_c);
                        kani::cover!(res_c == Err(ReplayMapError::CapacityOverflow));
                    } else {
                        let Ok(slot_c) = res_c else {
                            panic!("third distinct raw_c must bind when capacity >= 3");
                        };
                        assert!(slot_c != slot_a && slot_c != slot_b);
                    }
                }
            }
        }

        // Destination lookup matches independent scan and never aliases unknown IDs.
        let dest_out = lookup_destination_injective(raw_dest, &bindings, bound_len);
        if raw_dest == BROADCAST_NODE_ID {
            assert!(dest_out == DestinationMapOutcome::Broadcast);
        } else {
            let mut found = None;
            let mut i = 0usize;
            while i < bound_len {
                if bindings[i] == Some(raw_dest) {
                    found = Some(i as u16);
                }
                i += 1;
            }
            match found {
                Some(idx) => {
                    assert!(dest_out == DestinationMapOutcome::Directed(idx));
                }
                None => {
                    assert!(dest_out == DestinationMapOutcome::UnknownRecipient);
                }
            }
        }
        kani::cover!(dest_out == DestinationMapOutcome::UnknownRecipient);
        kani::cover!(dest_out == DestinationMapOutcome::Directed(0));
    }

    // Conservation check across a 4-record symbolic replay sequence covering all 7 exclusion reasons.
    let max_bytes: usize = 237;
    let mut rec_bindings = [None; 2];
    let mut rec_bound = 0usize;
    let mut exclusions = ReplayExclusionCounts::default();
    let mut mapped = 0u64;
    let mut total = 0u64;

    let origins: [u32; 4] = kani::any();
    let dests: [u32; 4] = kani::any();
    let lens: [u16; 4] = kani::any();
    let flags: [u8; 4] = kani::any(); // bit0=malformed, bit1=control, bit2=missing_ch

    let mut idx = 0usize;
    while idx < 4 {
        total += 1;
        let f = flags[idx];
        if (f & 1) != 0 {
            exclusions.record(ReplayExclusionReason::Malformed);
        } else if (f & 2) != 0 {
            exclusions.record(ReplayExclusionReason::ControlPlane);
        } else if (f & 4) != 0 {
            exclusions.record(ReplayExclusionReason::MissingChannel);
        } else {
            match validate_replay_payload_len(lens[idx] as usize, max_bytes) {
                Err(reason) => exclusions.record(reason),
                Ok(validated_len) => {
                    assert!(validated_len == lens[idx] as usize && validated_len <= max_bytes);
                    match map_raw_node_injective(origins[idx], &mut rec_bindings, &mut rec_bound, 2)
                    {
                        Err(ReplayMapError::CapacityOverflow) => {
                            exclusions.record(ReplayExclusionReason::CapacityOverflow);
                        }
                        Err(
                            ReplayMapError::ReservedBroadcastId
                            | ReplayMapError::InvalidLeafCapacity,
                        ) => {
                            exclusions.record(ReplayExclusionReason::UnmappedOrigin);
                        }
                        Ok(origin_slot) => {
                            assert!((origin_slot as usize) < 2);
                            match lookup_destination_injective(dests[idx], &rec_bindings, rec_bound)
                            {
                                DestinationMapOutcome::Broadcast => mapped += 1,
                                DestinationMapOutcome::Directed(dst_slot) => {
                                    assert!((dst_slot as usize) < 2);
                                    mapped += 1;
                                }
                                DestinationMapOutcome::UnknownRecipient => {
                                    exclusions.record(ReplayExclusionReason::UnknownRecipient);
                                }
                            }
                        }
                    }
                }
            }
        }
        idx += 1;
    }

    assert!(exclusions.is_conserved(total, mapped));
    assert!(mapped + exclusions.total() == total);
    kani::cover!(exclusions.oversized > 0);
    kani::cover!(exclusions.unknown_recipient > 0);
    kani::cover!(exclusions.capacity_overflow > 0);
    kani::cover!(exclusions.missing_channel > 0);
    kani::cover!(exclusions.malformed > 0);
    kani::cover!(exclusions.control_plane > 0);
    kani::cover!(exclusions.unmapped_origin > 0);
    kani::cover!(mapped >= 2);
    kani::cover!(available_leaves == 0);
}

/// Proof 12: Deterministic cohort population allocation (`MA-42`).
///
/// Verifies exact 200-node preset counts against independent pinned literals, exact
/// rejection arms for empty/no-leaf requests, conservation across all `u16` inputs,
/// largest-remainder proportional bounds (`13:7:4 / 24`), balanced tactical squads,
/// optional spammer/new-client civic-leaf replacement, and overflow-freedom at `u16::MAX`.
#[kani::proof]
#[kani::unwind(6)]
fn proof_cohort_allocation_conservation_and_preset_counts() {
    use crate::cohorts::{
        allocate_cohort_counts, CohortAllocationError, CohortAllocationInput, CohortCounts,
    };

    let counts_match = |res: Result<CohortCounts, CohortAllocationError>,
                        anchors: u16,
                        civic_ord: u16,
                        civic_new: u16,
                        spam: u16,
                        sq: [u16; 4],
                        quiet: u16|
     -> bool {
        match res {
            Ok(c) => {
                c.anchors == anchors
                    && c.civic_ordinary == civic_ord
                    && c.civic_new_client == civic_new
                    && c.spammer == spam
                    && c.tactical_squads[0] == sq[0]
                    && c.tactical_squads[1] == sq[1]
                    && c.tactical_squads[2] == sq[2]
                    && c.tactical_squads[3] == sq[3]
                    && c.quiet_sensors == quiet
            }
            Err(_) => false,
        }
    };

    // Independent pinned 200-node preset checks.
    let preset_default = allocate_cohort_counts(CohortAllocationInput {
        total_nodes: 200,
        requested_anchors: 8,
        inject_new_client: true,
        inject_spammer: false,
    });
    assert!(counts_match(
        preset_default,
        8,
        103,
        1,
        0,
        [14, 14, 14, 14],
        32
    ));

    let preset_spammer = allocate_cohort_counts(CohortAllocationInput {
        total_nodes: 200,
        requested_anchors: 8,
        inject_new_client: true,
        inject_spammer: true,
    });
    assert!(counts_match(
        preset_spammer,
        8,
        102,
        1,
        1,
        [14, 14, 14, 14],
        32
    ));

    let preset_all_joined = allocate_cohort_counts(CohortAllocationInput {
        total_nodes: 200,
        requested_anchors: 8,
        inject_new_client: false,
        inject_spammer: false,
    });
    assert!(counts_match(
        preset_all_joined,
        8,
        104,
        0,
        0,
        [14, 14, 14, 14],
        32
    ));

    let inp = CohortAllocationInput {
        total_nodes: kani::any(),
        requested_anchors: kani::any(),
        inject_new_client: kani::any(),
        inject_spammer: kani::any(),
    };
    let res = allocate_cohort_counts(inp);

    if inp.total_nodes == 0 {
        assert!(res == Err(CohortAllocationError::EmptyPopulation));
    } else if inp.requested_anchors >= inp.total_nodes {
        assert!(res == Err(CohortAllocationError::NoLeavesAvailable));
    } else {
        let Ok(c) = res else {
            panic!("valid population must allocate");
        };
        let civic_pool =
            u32::from(c.civic_ordinary) + u32::from(c.civic_new_client) + u32::from(c.spammer);
        let tac_sum = u32::from(c.tactical_squads[0])
            + u32::from(c.tactical_squads[1])
            + u32::from(c.tactical_squads[2])
            + u32::from(c.tactical_squads[3]);
        let quiet = u32::from(c.quiet_sensors);
        let total = u32::from(c.anchors) + civic_pool + tac_sum + quiet;

        // Conservation and anchor exactness.
        assert!(total == u32::from(inp.total_nodes));
        assert!(c.anchors == inp.requested_anchors);

        // Independent proportional floor..=floor+1 bounds (ratios 13:7:4 / 24),
        // expressed via exact multiplication to avoid redundant SAT divider circuits.
        let leaves = u32::from(inp.total_nodes - inp.requested_anchors);
        let in_floor_or_ceil = |part: u32, weight: u32| -> bool {
            let num = leaves * weight;
            let p24 = part * 24;
            let is_floor = p24 <= num && num < p24 + 24;
            let is_ceil = part > 0 && (p24 - 24) < num && num < p24;
            is_floor || is_ceil
        };
        assert!(in_floor_or_ceil(civic_pool, 13));
        assert!(in_floor_or_ceil(tac_sum, 7));
        assert!(in_floor_or_ceil(quiet, 4));
        assert!(civic_pool >= tac_sum && tac_sum >= quiet);

        // Balanced tactical squads in descending remainder order.
        let s0 = c.tactical_squads[0];
        let s1 = c.tactical_squads[1];
        let s2 = c.tactical_squads[2];
        let s3 = c.tactical_squads[3];
        assert!(s0 >= s1 && s1 >= s2 && s2 >= s3);
        assert!(s0 - s3 <= 1);

        // Ordinary civic leaf invariant and optional role replacement.
        assert!(c.civic_ordinary >= 1);
        assert!(c.civic_new_client <= 1 && c.spammer <= 1);
        if !inp.inject_new_client {
            assert!(c.civic_new_client == 0);
        }
        if !inp.inject_spammer {
            assert!(c.spammer == 0);
            let mut with_spam = inp;
            with_spam.inject_spammer = true;
            let Ok(c2) = allocate_cohort_counts(with_spam) else {
                panic!("spammer toggle must preserve feasibility");
            };
            if c.civic_ordinary >= 2 {
                assert!(c2.spammer == 1);
                assert!(c2.civic_ordinary == c.civic_ordinary - 1);
                assert!(c2.anchors == c.anchors);
                assert!(c2.civic_new_client == c.civic_new_client);
                assert!(c2.tactical_squads[0] == c.tactical_squads[0]);
                assert!(c2.tactical_squads[1] == c.tactical_squads[1]);
                assert!(c2.tactical_squads[2] == c.tactical_squads[2]);
                assert!(c2.tactical_squads[3] == c.tactical_squads[3]);
                assert!(c2.quiet_sensors == c.quiet_sensors);
            } else {
                assert!(counts_match(
                    Ok(c2),
                    c.anchors,
                    c.civic_ordinary,
                    c.civic_new_client,
                    c.spammer,
                    c.tactical_squads,
                    c.quiet_sensors
                ));
            }
        }
    }

    kani::cover!(res == Err(CohortAllocationError::EmptyPopulation));
    kani::cover!(
        inp.total_nodes > 0
            && inp.requested_anchors == inp.total_nodes
            && res == Err(CohortAllocationError::NoLeavesAvailable)
    );
    kani::cover!(
        inp.total_nodes == 200
            && inp.requested_anchors == 8
            && inp.inject_new_client
            && !inp.inject_spammer
    );
    kani::cover!(
        inp.total_nodes >= 2
            && inp.requested_anchors == inp.total_nodes - 1
            && inp.inject_new_client
            && inp.inject_spammer
    );
    kani::cover!(
        inp.inject_new_client
            && inp.inject_spammer
            && matches!(
                res,
                Ok(c) if c.civic_new_client == 1 && c.spammer == 0 && c.civic_ordinary == 1
            )
    );
    kani::cover!(
        inp.total_nodes == u16::MAX
            && inp.requested_anchors == 8
            && matches!(res, Ok(c) if c.total() == u16::MAX as u32)
    );
}

/// Proof 12: Exhaustive CLI generator flag conflict matrix and overflow-free
/// single-frame wire-fit preflight across all three simulator adapters (`MA-42`).
///
/// Uses independent pinned wire literals (`237`, `512`, `160`, `32`, `42`, `210`, `209`,
/// `208`, `207`) rather than referencing production constants.
#[kani::proof]
fn proof_generator_flag_conflicts_and_mtu_fit() {
    use crate::cohorts::{
        validate_benchmark_generator_flags, validate_encoded_record_fit, BenchmarkGeneratorFlags,
        GeneratorFlagError, GeneratorMode, RecordWireFitInput, WireFitError,
    };

    // Part A: All 16 combinations of the 4 generator flags.
    let flags = BenchmarkGeneratorFlags {
        cohorts: kani::any(),
        cohorts_uniform: kani::any(),
        realistic: kani::any(),
        has_trace: kani::any(),
    };
    let flag_res = validate_benchmark_generator_flags(flags);
    let enabled_count = u8::from(flags.cohorts)
        + u8::from(flags.cohorts_uniform)
        + u8::from(flags.realistic)
        + u8::from(flags.has_trace);
    assert!(flag_res.is_ok() == (enabled_count <= 1));

    if flags.cohorts && flags.cohorts_uniform {
        assert!(flag_res == Err(GeneratorFlagError::CohortsWithUniform));
    } else if (flags.cohorts || flags.cohorts_uniform) && flags.realistic {
        assert!(flag_res == Err(GeneratorFlagError::CohortsWithRealistic));
    } else if (flags.cohorts || flags.cohorts_uniform) && flags.has_trace {
        assert!(flag_res == Err(GeneratorFlagError::CohortsWithTrace));
    } else if flags.realistic && flags.has_trace {
        assert!(flag_res == Err(GeneratorFlagError::RealisticWithTrace));
    } else if flags.cohorts {
        assert!(flag_res == Ok(GeneratorMode::Cohorts));
    } else if flags.cohorts_uniform {
        assert!(flag_res == Ok(GeneratorMode::CohortsUniform));
    } else if flags.realistic {
        assert!(flag_res == Ok(GeneratorMode::Realistic));
    } else if flags.has_trace {
        assert!(flag_res == Ok(GeneratorMode::TraceReplay));
    } else {
        assert!(flag_res == Ok(GeneratorMode::Legacy));
    }

    kani::cover!(flag_res == Ok(GeneratorMode::Legacy));
    kani::cover!(flag_res == Ok(GeneratorMode::Cohorts));
    kani::cover!(flag_res == Ok(GeneratorMode::CohortsUniform));
    kani::cover!(flag_res == Ok(GeneratorMode::Realistic));
    kani::cover!(flag_res == Ok(GeneratorMode::TraceReplay));
    kani::cover!(flag_res == Err(GeneratorFlagError::CohortsWithUniform));
    kani::cover!(flag_res == Err(GeneratorFlagError::CohortsWithRealistic));
    kani::cover!(flag_res == Err(GeneratorFlagError::CohortsWithTrace));
    kani::cover!(flag_res == Err(GeneratorFlagError::RealisticWithTrace));

    // Part B: Single-frame wire-fit preflight against independent pinned literals.
    let fit_inp = RecordWireFitInput {
        outer_header_len: kani::any(),
        index_wire_len: kani::any(),
        body_len: kani::any(),
        is_record: kani::any(),
        require_inline_single_frame: kani::any(),
    };
    let fit_res = validate_encoded_record_fit(fit_inp);
    let encoded_u32 = if fit_inp.is_record {
        u32::from(fit_inp.index_wire_len) + u32::from(fit_inp.body_len)
    } else {
        u32::from(fit_inp.body_len)
    };
    let total_u32 = u32::from(fit_inp.outer_header_len) + encoded_u32;

    if fit_inp.body_len == 0 {
        assert!(fit_res == Err(WireFitError::EmptyBody));
    } else if fit_inp.is_record && (fit_inp.index_wire_len < 32 || fit_inp.index_wire_len > 42) {
        assert!(fit_res == Err(WireFitError::InvalidIndexWireLen));
    } else if fit_inp.is_record && fit_inp.body_len > 512 {
        assert!(fit_res == Err(WireFitError::BodyExceedsRecordLimit));
    } else if fit_inp.is_record && fit_inp.require_inline_single_frame && fit_inp.body_len > 160 {
        assert!(fit_res == Err(WireFitError::BodyExceedsInlineLimit));
    } else if total_u32 > 237 {
        assert!(fit_res == Err(WireFitError::FrameExceedsLoraMtu));
    } else if encoded_u32 > 210 {
        assert!(fit_res == Err(WireFitError::ExceedsFloodingAdapter));
    } else if encoded_u32 > 209 {
        assert!(fit_res == Err(WireFitError::ExceedsMeshCoreAdapter));
    } else if encoded_u32 + u32::from(fit_inp.is_record) > 208 {
        assert!(fit_res == Err(WireFitError::ExceedsAnchorUplinkAdapter));
    } else {
        assert!(fit_res == Ok(total_u32 as u16));
        assert!(total_u32 <= 237);
        assert!(encoded_u32 <= 208);
    }

    kani::cover!(fit_res == Err(WireFitError::EmptyBody));
    kani::cover!(fit_res == Err(WireFitError::InvalidIndexWireLen));
    kani::cover!(fit_res == Err(WireFitError::BodyExceedsRecordLimit));
    kani::cover!(fit_res == Err(WireFitError::BodyExceedsInlineLimit));
    kani::cover!(fit_res == Err(WireFitError::FrameExceedsLoraMtu));
    kani::cover!(fit_res == Err(WireFitError::ExceedsFloodingAdapter));
    kani::cover!(fit_res == Err(WireFitError::ExceedsMeshCoreAdapter));
    kani::cover!(fit_res == Err(WireFitError::ExceedsAnchorUplinkAdapter));
    kani::cover!(
        fit_inp.is_record
            && fit_inp.outer_header_len == 19
            && fit_inp.index_wire_len == 38
            && fit_inp.body_len == 160
            && fit_res == Ok(217)
    );
    kani::cover!(
        fit_inp.is_record
            && fit_inp.outer_header_len == 19
            && fit_inp.index_wire_len == 42
            && fit_inp.body_len == 160
            && fit_res == Ok(221)
    );
    kani::cover!(
        !fit_inp.is_record
            && fit_inp.outer_header_len == 19
            && fit_inp.body_len == 208
            && fit_res == Ok(227)
    );
}

/// Proof 14: Chat deadline window censoring, overflow-freedom, and `f64` ratio bounds (`MA-43`).
///
/// Uses widened `u128` arithmetic as an independent oracle for `tx + deadline <= horizon`,
/// verifies exact conservation `eligible_in_window + censored_pairs == in_horizon_pairs`,
/// checks `tx + deadline == horizon` and `rx == tx + deadline` boundaries, and checks
/// `is_chat_deadline_event` against the pinned wire literal `KIND_CHAT_MSG = 2`.
#[kani::proof]
#[kani::unwind(5)]
fn proof_chat_deadline_censoring_and_bounds() {
    use crate::metrics::{is_chat_deadline_event, ChatDeadlineCounts};

    let deadline_ms: u64 = kani::any();
    let horizon_ms: u64 = kani::any();
    let mut counts = ChatDeadlineCounts::new(deadline_ms);

    let mut expected_elig = 0u64;
    let mut expected_deliv = 0u64;
    let mut expected_censored = 0u64;
    let mut expected_in_horizon = 0u64;
    let mut saw_exact_window_edge = false;
    let mut saw_censored = false;
    let mut saw_exact_deadline_hit = false;
    let mut saw_late_miss = false;
    let mut saw_overflow = false;

    let mut i = 0usize;
    while i < 3 {
        let tx_ms: u64 = kani::any();
        let has_rx: bool = kani::any();
        let rx_ms: u64 = kani::any();
        let rx_opt = if has_rx { Some(rx_ms) } else { None };
        counts.observe_pair(tx_ms, horizon_ms, rx_opt);

        if tx_ms < horizon_ms {
            expected_in_horizon += 1;
            let end_u128 = u128::from(tx_ms) + u128::from(deadline_ms);
            if end_u128 > u128::from(u64::MAX) {
                saw_overflow = true;
            }
            if end_u128 <= u128::from(horizon_ms) {
                if end_u128 == u128::from(horizon_ms) {
                    saw_exact_window_edge = true;
                }
                expected_elig += 1;
                if let Some(rx) = rx_opt {
                    if rx >= tx_ms && rx < horizon_ms && u128::from(rx) <= end_u128 {
                        expected_deliv += 1;
                        if u128::from(rx) == end_u128 {
                            saw_exact_deadline_hit = true;
                        }
                    } else if rx >= tx_ms && rx < horizon_ms && u128::from(rx) > end_u128 {
                        saw_late_miss = true;
                    }
                }
            } else {
                expected_censored += 1;
                saw_censored = true;
            }
        }
        i += 1;
    }

    assert!(counts.eligible_in_window == expected_elig);
    assert!(counts.delivered_within == expected_deliv);
    assert!(counts.censored_pairs == expected_censored);
    assert!(counts.eligible_in_window + counts.censored_pairs == expected_in_horizon);
    assert!(counts.delivered_within <= counts.eligible_in_window);

    let pct = counts.pct();
    if expected_elig == 0 {
        assert!(pct.is_none());
    } else {
        let Some(v) = pct else {
            panic!("non-zero denominator must produce Some(pct)");
        };
        assert!(v.is_finite() && !v.is_nan() && v >= 0.0 && v <= 100.0);
        if expected_deliv == 0 {
            assert!(v == 0.0);
        }
        if expected_deliv == expected_elig {
            assert!(v == 100.0);
        }
    }

    // Event-level window accounting check.
    let ev_tx: u64 = kani::any();
    counts.observe_event(ev_tx, horizon_ms);
    let ev_complete = ev_tx < horizon_ms
        && (u128::from(ev_tx) + u128::from(deadline_ms) <= u128::from(horizon_ms));
    assert!(ChatDeadlineCounts::is_window_complete(ev_tx, deadline_ms, horizon_ms) == ev_complete);
    assert!(counts.eligible_events == u64::from(ev_complete));
    assert!(counts.censored_events == u64::from(ev_tx < horizon_ms && !ev_complete));

    // Chat classification uses wire KIND_CHAT_MSG (pinned literal 2) authoritatively.
    let rk: Option<u8> = kani::any();
    let cls = match kani::any::<u8>() & 3 {
        0 => EventScoreClass::Excluded,
        1 => EventScoreClass::ImmutableMessage,
        2 => EventScoreClass::LatestWinsNonPosition,
        _ => EventScoreClass::LatestWinsPosition,
    };
    let is_chat = is_chat_deadline_event(cls, rk, "POSITION_APP");
    assert!(is_chat == (cls == EventScoreClass::ImmutableMessage && rk == Some(2)));

    kani::cover!(expected_elig == 0 && pct.is_none());
    kani::cover!(saw_exact_window_edge);
    kani::cover!(saw_censored);
    kani::cover!(saw_exact_deadline_hit);
    kani::cover!(saw_late_miss);
    kani::cover!(saw_overflow);
    kani::cover!(is_chat);
}

/// Proof 15a: Full-width `u64` 5-bucket RX byte attribution conservation, fail-closed overflow
/// handling, merge conservation, and `forwarding_relays` orthogonality (`MA-43`).
#[kani::proof]
fn proof_rx_byte_attribution_conservation_and_wasted_pct() {
    use crate::metrics::{attribute_frame_bytes, RxByteAttribution};

    let f1: u64 = kani::any();
    let r1: u64 = kani::any();
    let i1: u64 = kani::any();
    let u1: u64 = kani::any();
    let c1: bool = kani::any();

    let a1 = attribute_frame_bytes(f1, r1, i1, u1, c1);
    assert!(a1.is_conserved(f1));
    assert!(a1.forwarding_relays == 0);

    let sum_items_u128 = u128::from(r1) + u128::from(i1) + u128::from(u1);
    if c1 {
        assert!(a1.control_bytes == f1);
        assert!(a1.total_rx_data_bytes() == 0);
    } else if sum_items_u128 == 0 || sum_items_u128 > u128::from(f1) {
        assert!(a1.unknown_bytes == f1);
        assert!(a1.relevant_app_bytes == 0);
        assert!(a1.irrelevant_app_bytes == 0);
        assert!(a1.mixed_frame_overhead_bytes == 0);
        assert!(a1.control_bytes == 0);
    } else {
        assert!(a1.relevant_app_bytes == r1);
        assert!(a1.irrelevant_app_bytes == i1);
        assert!(a1.unknown_bytes == u1);
        assert!(u128::from(a1.mixed_frame_overhead_bytes) == u128::from(f1) - sum_items_u128);
        assert!(a1.control_bytes == 0);
    }

    // Merging two conserved frames (`0..=255` covers full `237 B` LoRa MTU) preserves exact
    // component-wise linearity, 5-bucket conservation, and forwarding orthogonality.
    let f1m: u8 = kani::any();
    let r1m: u8 = kani::any();
    let i1m: u8 = kani::any();
    let u1m: u8 = kani::any();
    let c1m: bool = kani::any();
    let f2: u8 = kani::any();
    let r2: u8 = kani::any();
    let i2: u8 = kani::any();
    let u2: u8 = kani::any();
    let c2: bool = kani::any();
    let m1 = attribute_frame_bytes(
        u64::from(f1m),
        u64::from(r1m),
        u64::from(i1m),
        u64::from(u1m),
        c1m,
    );
    let a2 = attribute_frame_bytes(
        u64::from(f2),
        u64::from(r2),
        u64::from(i2),
        u64::from(u2),
        c2,
    );
    let merged = m1.merge(a2);
    assert!(m1.is_conserved(u64::from(f1m)));
    assert!(a2.is_conserved(u64::from(f2)));
    assert!(merged.relevant_app_bytes == m1.relevant_app_bytes + a2.relevant_app_bytes);
    assert!(merged.irrelevant_app_bytes == m1.irrelevant_app_bytes + a2.irrelevant_app_bytes);
    assert!(
        merged.mixed_frame_overhead_bytes
            == m1.mixed_frame_overhead_bytes + a2.mixed_frame_overhead_bytes
    );
    assert!(merged.control_bytes == m1.control_bytes + a2.control_bytes);
    assert!(merged.unknown_bytes == m1.unknown_bytes + a2.unknown_bytes);
    assert!(merged.is_conserved(u64::from(f1m) + u64::from(f2)));

    let mut with_relay = merged;
    with_relay.forwarding_relays = kani::any();
    assert!(with_relay.total_rx_data_bytes() == merged.total_rx_data_bytes());
    assert!(with_relay.total_all_rx_bytes() == merged.total_all_rx_bytes());
    assert!(with_relay.irrelevant_app_bytes == merged.irrelevant_app_bytes);
    assert!(with_relay.relevant_app_bytes == merged.relevant_app_bytes);

    // Concrete 237 B LoRa MTU mixed-frame conservation check.
    let mtu_mix = attribute_frame_bytes(237, 100, 100, 0, false);
    assert!(
        mtu_mix.is_conserved(237)
            && mtu_mix.relevant_app_bytes == 100
            && mtu_mix.irrelevant_app_bytes == 100
            && mtu_mix.mixed_frame_overhead_bytes == 37
            && mtu_mix.control_bytes == 0
            && mtu_mix.unknown_bytes == 0
    );

    let zero_attr = RxByteAttribution::default();
    assert!(zero_attr.is_conserved(0));
    assert!(zero_attr.total_rx_data_bytes() == 0);

    kani::cover!(c1 && f1 > 0);
    kani::cover!(!c1 && sum_items_u128 == 0 && f1 > 0);
    kani::cover!(!c1 && sum_items_u128 > u128::from(f1));
    kani::cover!(!c1 && r1 > 0 && i1 > 0 && a1.mixed_frame_overhead_bytes > 0);
    kani::cover!(!c1 && u1 > 0 && a1.relevant_app_bytes == 0 && a1.irrelevant_app_bytes == 0);
}

/// Proof 15b: `wasted_rx_pct` IEEE-754 bounds (`None` iff `total_rx_data_bytes == 0`,
/// finite `[0.0, 100.0]` otherwise, exact `0.0` / `100.0` endpoints, and relay orthogonality).
#[kani::proof]
fn proof_rx_byte_wasted_pct_bounds() {
    use crate::metrics::attribute_frame_bytes;

    let bf: u8 = kani::any();
    let br: u8 = kani::any();
    let bi: u8 = kani::any();
    let bu: u8 = kani::any();
    kani::assume(bf <= 4 && br <= 4 && bi <= 4 && bu <= 4);
    let bc: bool = kani::any();
    let ab = attribute_frame_bytes(
        u64::from(bf),
        u64::from(br),
        u64::from(bi),
        u64::from(bu),
        bc,
    );
    assert!(ab.is_conserved(u64::from(bf)));
    let w = ab.wasted_rx_pct();
    let d = ab.total_rx_data_bytes();
    if d == 0 {
        assert!(w.is_none());
    } else {
        let Some(v) = w else {
            panic!("non-zero data bytes must yield Some(wasted_rx_pct)");
        };
        assert!(v.is_finite() && !v.is_nan() && v >= 0.0 && v <= 100.0);
        if ab.irrelevant_app_bytes == 0 {
            assert!(v == 0.0);
        }
        if ab.irrelevant_app_bytes == d {
            assert!(v == 100.0);
        }
    }
    let mut with_relay = ab;
    with_relay.forwarding_relays = kani::any();
    assert!(with_relay.wasted_rx_pct() == w);

    kani::cover!(bf == 0 && w.is_none());
    kani::cover!(bc && bf > 0 && w.is_none());
    kani::cover!(!bc && bi > 0 && bi <= bf && br == 0 && bu == 0 && d == u64::from(bf));
    kani::cover!(!bc && br > 0 && bi == 0 && bu == 0 && w == Some(0.0));
}

/// Proof 16: Squad `TTC50` half threshold (`ceil(eligible / 2)`), overflow-free midpoint,
/// and right-censored median rank availability (`MA-43`).
#[kani::proof]
#[kani::unwind(6)]
fn proof_squad_ttc50_half_threshold_and_right_censoring() {
    use crate::metrics::{
        ceil_half, median_u64_pair, squad_ttc50_rank, summarize_squad_ttc50, ttc50_reached_rank,
    };

    // Part A: `ceil_half` and `ttc50_reached_rank` across all u64 incl. u64::MAX.
    let eligible: u64 = kani::any();
    let delivered: u64 = kani::any();
    let half = ceil_half(eligible);
    if eligible == 0 {
        assert!(half == 0);
        assert!(ttc50_reached_rank(eligible, delivered).is_none());
    } else {
        let two_h = u128::from(half) * 2;
        assert!(two_h >= u128::from(eligible) && two_h <= u128::from(eligible) + 1);
        let rank = ttc50_reached_rank(eligible, delivered);
        assert!(rank.is_some() == (delivered >= half));
        if let Some(r0) = rank {
            assert!(r0 == half - 1);
            assert!(r0 < eligible);
        }
    }

    // Part B: `squad_ttc50_rank` against exact independent censoring predicate (unresolved * 2 < total).
    let total_u16: u16 = kani::any();
    let resolved_u16: u16 = kani::any();
    kani::assume(resolved_u16 <= total_u16);
    let total = u64::from(total_u16);
    let resolved = usize::from(resolved_u16);
    let unresolved = total - u64::from(resolved_u16);
    let med_rank = squad_ttc50_rank(total, resolved);
    let expected_med_ok = total > 0 && u128::from(unresolved) * 2 < u128::from(total);
    assert!(med_rank.is_some() == expected_med_ok);
    if let Some(hi_idx) = med_rank {
        assert!(hi_idx < resolved);
        assert!((hi_idx as u64) == total / 2);
        if (total & 1) == 0 {
            assert!(hi_idx >= 1 && (hi_idx - 1) < resolved);
        }
    }

    // Part C: Overflow-free midpoint at top of `u64`.
    let a: u64 = kani::any();
    let b: u64 = kani::any();
    let mid = median_u64_pair(a, b);
    let expected_mid = ((u128::from(a) + u128::from(b)) / 2) as u64;
    assert!(mid == expected_mid);

    // Part D: Bounded 4-message summary conservation, median bounds, and narrow f64 bounds.
    let n_total: u64 = kani::any();
    kani::assume(n_total <= 4);
    let n_res: u8 = kani::any();
    kani::assume(u64::from(n_res) <= n_total);
    let mut vals = [0u64; 4];
    let mut k = 0usize;
    let mut vmin = u64::MAX;
    let mut vmax = 0u64;
    while k < (n_res as usize) {
        let v: u16 = kani::any();
        let v64 = u64::from(v);
        vals[k] = v64;
        if v64 < vmin {
            vmin = v64;
        }
        if v64 > vmax {
            vmax = v64;
        }
        k += 1;
    }
    let deliv_p: u8 = kani::any();
    let elig_p: u8 = kani::any();
    kani::assume(deliv_p <= 4 && elig_p <= 4);
    let summary = match n_res {
        0 => summarize_squad_ttc50(
            &mut vals[..0],
            n_total,
            u64::from(deliv_p),
            u64::from(elig_p),
        ),
        1 => summarize_squad_ttc50(
            &mut vals[..1],
            n_total,
            u64::from(deliv_p),
            u64::from(elig_p),
        ),
        2 => summarize_squad_ttc50(
            &mut vals[..2],
            n_total,
            u64::from(deliv_p),
            u64::from(elig_p),
        ),
        3 => summarize_squad_ttc50(
            &mut vals[..3],
            n_total,
            u64::from(deliv_p),
            u64::from(elig_p),
        ),
        _ => summarize_squad_ttc50(
            &mut vals[..4],
            n_total,
            u64::from(deliv_p),
            u64::from(elig_p),
        ),
    };
    assert!(summary.resolved_messages + summary.censored_messages == n_total);
    assert!(
        summary.median_ttc50_ms.is_some() == squad_ttc50_rank(n_total, n_res as usize).is_some()
    );
    if let Some(m) = summary.median_ttc50_ms {
        assert!(m >= vmin && m <= vmax);
    }
    if n_total == 0 {
        assert!(summary.never_half_fraction.is_none());
    } else if let Some(frac) = summary.never_half_fraction {
        assert!(frac.is_finite() && !frac.is_nan() && frac >= 0.0 && frac <= 1.0);
    } else {
        panic!("non-zero message count must yield never_half_fraction");
    }
    if elig_p == 0 {
        assert!(summary.delivery_pct.is_none());
    } else if let Some(pct) = summary.delivery_pct {
        assert!(pct.is_finite() && !pct.is_nan() && pct >= 0.0 && pct <= 100.0);
    } else {
        panic!("non-zero eligible pairs must yield delivery_pct");
    }

    kani::cover!(eligible == 0);
    kani::cover!(eligible == 3 && half == 2 && delivered == 2);
    kani::cover!(eligible == u64::MAX);
    kani::cover!(total == 4 && resolved == 2 && med_rank.is_none());
    kani::cover!(total == 4 && resolved == 3 && med_rank == Some(2));
    kani::cover!(total == 3 && resolved == 2 && med_rank == Some(1));
    kani::cover!(total == 0 && med_rank.is_none());
}

/// Proof 17: Awake-pair loss classifier partition, symmetry, accumulator conservation,
/// and `complementary_fraction_pct` IEEE-754 bounds (`MA-44`).
#[kani::proof]
#[kani::unwind(5)]
fn proof_pair_loss_classification_partition_and_symmetry() {
    use crate::loss_controls::{classify_pair_loss, PairLossCounts, PairLossOutcome};

    let awake_a: bool = kani::any();
    let awake_b: bool = kani::any();
    let rx_a: bool = kani::any();
    let rx_b: bool = kani::any();

    let out = classify_pair_loss(awake_a, awake_b, rx_a, rx_b);
    let swapped = classify_pair_loss(awake_b, awake_a, rx_b, rx_a);

    // Independent 4-way partition oracle.
    let expected = if !awake_a || !awake_b {
        None
    } else if rx_a && rx_b {
        Some(PairLossOutcome::BothReceived)
    } else if !rx_a && !rx_b {
        Some(PairLossOutcome::CommonMiss)
    } else if rx_a && !rx_b {
        Some(PairLossOutcome::ComplementaryAOnly)
    } else {
        Some(PairLossOutcome::ComplementaryBOnly)
    };
    assert!(out == expected);
    assert!(swapped == out.map(PairLossOutcome::swap));

    // Conservation, swap symmetry, and bounded f64 percentages over 3 symbolic observations.
    let mut counts = PairLossCounts::default();
    let mut counts_swapped = PairLossCounts::default();
    let mut exp_comp_pairs = 0u64;
    let mut exp_both = 0u64;
    let mut exp_common = 0u64;
    let mut exp_a = 0u64;
    let mut exp_b = 0u64;
    let mut exp_skip = 0u64;

    let mut i = 0usize;
    while i < 3 {
        let aa: bool = kani::any();
        let ab: bool = kani::any();
        let ra: bool = kani::any();
        let rb: bool = kani::any();
        let r1 = counts.observe(aa, ab, ra, rb);
        let r2 = counts_swapped.observe(ab, aa, rb, ra);
        assert!(r2 == r1.map(PairLossOutcome::swap));

        if !aa || !ab {
            exp_skip += 1;
        } else {
            exp_comp_pairs += 1;
            if ra && rb {
                exp_both += 1;
            } else if !ra && !rb {
                exp_common += 1;
            } else if ra {
                exp_a += 1;
            } else {
                exp_b += 1;
            }
        }
        i += 1;
    }

    assert!(counts.comparable_pairs == exp_comp_pairs);
    assert!(counts.both_received == exp_both);
    assert!(counts.common_miss == exp_common);
    assert!(counts.complementary_a_only == exp_a);
    assert!(counts.complementary_b_only == exp_b);
    assert!(counts.skipped_not_both_awake == exp_skip);
    assert!(counts.comparable_pairs + counts.skipped_not_both_awake == 3);
    assert!(counts.is_conserved());
    assert!(counts_swapped == counts.swap_endpoints());
    assert!(counts.complementary_total() == exp_a + exp_b);

    let pct = counts.complementary_fraction_pct();
    let pct_swapped = counts_swapped.complementary_fraction_pct();
    assert!(pct == pct_swapped);
    if exp_comp_pairs == 0 {
        assert!(pct.is_none());
    } else {
        let Some(v) = pct else {
            panic!("non-zero comparable_pairs must produce Some(pct)");
        };
        assert!(v.is_finite() && !v.is_nan() && v >= 0.0 && v <= 100.0);
        if exp_a + exp_b == 0 {
            assert!(v == 0.0);
        }
        if exp_a + exp_b == exp_comp_pairs {
            assert!(v == 100.0);
        }
    }

    // `observe_many` matches repeated `observe` for bounded counts.
    let mut bulk = PairLossCounts::default();
    let bulk_n: u64 = kani::any();
    kani::assume(bulk_n <= 4);
    bulk.observe_many(awake_a, awake_b, rx_a, rx_b, bulk_n);
    assert!(bulk.is_conserved());
    assert!(bulk.comparable_pairs + bulk.skipped_not_both_awake == bulk_n);

    kani::cover!(!awake_a && awake_b && out.is_none());
    kani::cover!(awake_a && !awake_b && out.is_none());
    kani::cover!(!awake_a && !awake_b && out.is_none());
    kani::cover!(out == Some(PairLossOutcome::BothReceived));
    kani::cover!(out == Some(PairLossOutcome::CommonMiss));
    kani::cover!(out == Some(PairLossOutcome::ComplementaryAOnly));
    kani::cover!(out == Some(PairLossOutcome::ComplementaryBOnly));
    kani::cover!(exp_comp_pairs == 0 && pct.is_none());
    kani::cover!(exp_comp_pairs > 0 && exp_a + exp_b == 0 && pct == Some(0.0));
    kani::cover!(exp_comp_pairs > 0 && exp_a + exp_b == exp_comp_pairs && pct == Some(100.0));
    kani::cover!(exp_comp_pairs == 3 && exp_a + exp_b == 1 && exp_common == 1 && exp_both == 1);
}

/// Proof 18: Burst thread spec bounds, turn/quiet gap checks, strict monotonicity,
/// overflow-freedom, and horizon truncation (`MA-44`).
#[kani::proof]
#[kani::unwind(8)]
fn proof_burst_gap_bounds_and_horizon_truncation() {
    use crate::loss_controls::{
        check_burst_quiet_gap_ms, check_burst_turn_gap_ms, schedule_burst_turn_ms,
        validate_burst_thread_spec, BurstGapError, BurstSpecError, BurstThreadSpec,
    };

    // Part A: Exact spec validation against independent pinned literals.
    let spec = BurstThreadSpec {
        participants: kani::any(),
        turns: kani::any(),
        turn_gap_ms: kani::any(),
        quiet_gap_ms: kani::any(),
        start_ms: kani::any(),
        duration_ms: kani::any(),
    };
    let spec_res = validate_burst_thread_spec(spec);
    if spec.participants < 3 || spec.participants > 5 {
        assert!(spec_res == Err(BurstSpecError::ParticipantsOutOfRange));
    } else if spec.turns < 3 || spec.turns > 6 {
        assert!(spec_res == Err(BurstSpecError::TurnsOutOfRange));
    } else if spec.turn_gap_ms < 4_000 || spec.turn_gap_ms > 12_000 {
        assert!(spec_res == Err(BurstSpecError::TurnGapOutOfRange));
    } else if spec.quiet_gap_ms < 45_000 || spec.quiet_gap_ms > 120_000 {
        assert!(spec_res == Err(BurstSpecError::QuietGapOutOfRange));
    } else if spec.duration_ms == 0 {
        assert!(spec_res == Err(BurstSpecError::ZeroDuration));
    } else if spec.start_ms >= spec.duration_ms {
        assert!(spec_res == Err(BurstSpecError::StartAtOrAfterHorizon));
    } else {
        assert!(spec_res == Ok(()));
    }

    // Part B: Inter-turn and inter-thread quiet gap validators against independent u128 oracle.
    let prev_ms: u64 = kani::any();
    let next_ms: u64 = kani::any();
    let dur_ms: u64 = kani::any();
    let turn_res = check_burst_turn_gap_ms(prev_ms, next_ms, dur_ms);
    if prev_ms >= dur_ms || next_ms >= dur_ms {
        assert!(turn_res == Err(BurstGapError::AtOrAfterHorizon));
    } else if next_ms <= prev_ms {
        assert!(turn_res == Err(BurstGapError::NotStrictlyMonotonic));
    } else {
        let gap = u128::from(next_ms) - u128::from(prev_ms);
        if gap < 4_000 || gap > 12_000 {
            assert!(turn_res == Err(BurstGapError::GapOutOfRange));
        } else {
            assert!(turn_res == Ok(gap as u64));
        }
    }

    let quiet_res = check_burst_quiet_gap_ms(prev_ms, next_ms, dur_ms);
    if prev_ms >= dur_ms || next_ms >= dur_ms {
        assert!(quiet_res == Err(BurstGapError::AtOrAfterHorizon));
    } else if next_ms <= prev_ms {
        assert!(quiet_res == Err(BurstGapError::NotStrictlyMonotonic));
    } else {
        let gap = u128::from(next_ms) - u128::from(prev_ms);
        if gap < 45_000 || gap > 120_000 {
            assert!(quiet_res == Err(BurstGapError::GapOutOfRange));
        } else {
            assert!(quiet_res == Ok(gap as u64));
        }
    }

    // Part C: Horizon-truncating turn scheduler loop (max 6 turns, incl. u64::MAX overflow edge).
    let start_ms: u64 = kani::any();
    let horizon_ms: u64 = kani::any();
    let planned_turns: u8 = kani::any();
    kani::assume(planned_turns >= 3 && planned_turns <= 6);
    let mut emitted = 0u8;
    let mut truncated = 0u8;
    let mut saw_exact_trunc = false;
    let mut saw_overflow = false;
    if horizon_ms > 0 && start_ms < horizon_ms {
        let mut cur = start_ms;
        emitted = 1;
        let mut t = 1u8;
        let mut stopped = false;
        while t < planned_turns {
            if stopped {
                truncated += 1;
            } else {
                let gap: u64 = kani::any();
                kani::assume(gap >= 4_000 && gap <= 12_000);
                let end_u128 = u128::from(cur) + u128::from(gap);
                if end_u128 > u128::from(u64::MAX) {
                    saw_overflow = true;
                }
                if end_u128 == u128::from(horizon_ms) {
                    saw_exact_trunc = true;
                }
                match schedule_burst_turn_ms(cur, gap, horizon_ms) {
                    Some(next) => {
                        assert!(end_u128 < u128::from(horizon_ms));
                        assert!(next == (end_u128 as u64));
                        assert!(next > cur && next < horizon_ms);
                        assert!(check_burst_turn_gap_ms(cur, next, horizon_ms) == Ok(gap));
                        cur = next;
                        emitted += 1;
                    }
                    None => {
                        assert!(end_u128 >= u128::from(horizon_ms));
                        stopped = true;
                        truncated += 1;
                    }
                }
            }
            t += 1;
        }
        assert!(emitted + truncated == planned_turns);
        assert!(emitted >= 1 && cur < horizon_ms);
    }

    kani::cover!(
        spec_res == Ok(())
            && spec.participants == 3
            && spec.turns == 3
            && spec.turn_gap_ms == 4_000
            && spec.quiet_gap_ms == 45_000
    );
    kani::cover!(
        spec_res == Ok(())
            && spec.participants == 5
            && spec.turns == 6
            && spec.turn_gap_ms == 12_000
            && spec.quiet_gap_ms == 120_000
    );
    kani::cover!(spec_res == Err(BurstSpecError::ParticipantsOutOfRange));
    kani::cover!(spec_res == Err(BurstSpecError::TurnsOutOfRange));
    kani::cover!(spec_res == Err(BurstSpecError::TurnGapOutOfRange));
    kani::cover!(spec_res == Err(BurstSpecError::QuietGapOutOfRange));
    kani::cover!(spec_res == Err(BurstSpecError::ZeroDuration));
    kani::cover!(spec_res == Err(BurstSpecError::StartAtOrAfterHorizon));
    kani::cover!(turn_res == Err(BurstGapError::NotStrictlyMonotonic));
    kani::cover!(turn_res == Err(BurstGapError::GapOutOfRange));
    kani::cover!(quiet_res == Ok(45_000));
    kani::cover!(quiet_res == Ok(120_000));
    kani::cover!(quiet_res == Err(BurstGapError::GapOutOfRange));
    kani::cover!(saw_exact_trunc && truncated >= 1);
    kani::cover!(saw_overflow && truncated >= 1);
    kani::cover!(planned_turns == 6 && emitted == 6 && truncated == 0);
}

/// Proof 19: Causal sleep gate hard causality invariant, stale generation fencing,
/// commit-after-acceptance rollback with retry, `AppOpenActive` non-downgrade, and atomic `Reset`
/// (`MA-46`).
#[kani::proof]
fn proof_causal_sleep_gate_blocks_remote_wakes_and_handles_reset() {
    use crate::catchup::{
        CausalSleepGate, CausalSleepState, SleepGateDecision, SleepTarget, WakeTrigger,
    };

    let sleep_target = if kani::any() {
        SleepTarget::PowerDown
    } else {
        SleepTarget::DeepSleep
    };
    let init_mode: u8 = kani::any();
    kani::assume(init_mode < 4);
    let init_gen: u32 = kani::any();
    let mut gate = if init_mode == 0 {
        CausalSleepGate::new(sleep_target)
    } else if init_mode == 1 {
        CausalSleepGate::new_initially_awake(sleep_target, init_gen)
    } else if init_mode == 2 {
        let mut g = CausalSleepGate::new(sleep_target);
        let first_gen: u32 = kani::any();
        kani::assume(first_gen >= 1);
        let _ = g.apply(WakeTrigger::ScheduledWake { gen: first_gen }, true);
        if kani::any() {
            let _ = g.apply(WakeTrigger::WindowExpired { gen: first_gen }, true);
        }
        g
    } else {
        let mut g = CausalSleepGate::new(sleep_target);
        let first_gen: u32 = kani::any();
        kani::assume(first_gen >= 1);
        let _ = g.apply(WakeTrigger::LocalAppOpen { gen: first_gen }, true);
        g
    };
    // Optional prior rejected transition to exercise pending_retry clearing on retry/reset.
    let prior_reject: bool = kani::any();
    if prior_reject {
        if let Some(ng) = gate.next_gen() {
            let d = gate.apply(WakeTrigger::LocalAppOpen { gen: ng }, false);
            assert!(d == SleepGateDecision::OutputRejectedRollback);
            assert!(gate.pending_retry() == Some((CausalSleepState::AppOpenActive, ng)));
        }
    }
    assert!(gate.is_invariant_valid());

    let before = gate;
    let trig_tag: u8 = kani::any();
    kani::assume(trig_tag < 6);
    let trig_gen: u32 = kani::any();
    let trigger = match trig_tag {
        0 => WakeTrigger::RemoteRfBurst,
        1 => WakeTrigger::RemoteCadActivity,
        2 => WakeTrigger::ScheduledWake { gen: trig_gen },
        3 => WakeTrigger::LocalAppOpen { gen: trig_gen },
        4 => WakeTrigger::WindowExpired { gen: trig_gen },
        _ => WakeTrigger::Reset,
    };
    let sink_accepted: bool = kani::any();
    let dec = gate.apply(trigger, sink_accepted);
    assert!(gate.is_invariant_valid());

    // Independent oracle per trigger.
    match trigger {
        WakeTrigger::Reset => {
            assert!(
                dec == SleepGateDecision::Accepted {
                    next_state: CausalSleepState::PowerDown,
                    active_gen: 0,
                }
            );
            assert!(gate.state() == CausalSleepState::PowerDown);
            assert!(gate.active_gen() == 0);
            assert!(gate.high_water_gen() == 0);
            assert!(gate.pending_retry().is_none());
        }
        WakeTrigger::RemoteRfBurst | WakeTrigger::RemoteCadActivity => {
            assert!(gate == before);
            if before.state() == CausalSleepState::PowerDown
                || before.state() == CausalSleepState::DeepSleep
            {
                assert!(dec == SleepGateDecision::IgnoredRemoteWhileSleeping);
                assert!(gate.is_sleeping());
            } else {
                assert!(dec == SleepGateDecision::ObservedWhileAwake);
            }
        }
        WakeTrigger::ScheduledWake { gen } => {
            if gen == 0 || gen <= before.high_water_gen() {
                assert!(dec == SleepGateDecision::FencedStaleGeneration);
                assert!(gate == before);
            } else if before.state() == CausalSleepState::AppOpenActive {
                assert!(dec == SleepGateDecision::AlreadyAwakeNoDowngrade);
                assert!(gate == before);
            } else if !sink_accepted {
                assert!(dec == SleepGateDecision::OutputRejectedRollback);
                assert!(gate.state() == before.state());
                assert!(gate.active_gen() == before.active_gen());
                assert!(gate.high_water_gen() == before.high_water_gen());
                assert!(gate.pending_retry() == Some((CausalSleepState::ScheduledAwake, gen)));
                // Retry with sink accepted must commit cleanly.
                let mut retried = gate;
                let retry_dec = retried.apply(trigger, true);
                assert!(
                    retry_dec
                        == SleepGateDecision::Accepted {
                            next_state: CausalSleepState::ScheduledAwake,
                            active_gen: gen,
                        }
                );
                assert!(retried.pending_retry().is_none());
                assert!(retried.is_invariant_valid());
            } else {
                assert!(
                    dec == SleepGateDecision::Accepted {
                        next_state: CausalSleepState::ScheduledAwake,
                        active_gen: gen,
                    }
                );
                assert!(gate.state() == CausalSleepState::ScheduledAwake);
                assert!(gate.active_gen() == gen && gate.high_water_gen() == gen);
                assert!(gate.pending_retry().is_none());
            }
        }
        WakeTrigger::LocalAppOpen { gen } => {
            if gen == 0 || gen <= before.high_water_gen() {
                assert!(dec == SleepGateDecision::FencedStaleGeneration);
                assert!(gate == before);
            } else if !sink_accepted {
                assert!(dec == SleepGateDecision::OutputRejectedRollback);
                assert!(gate.state() == before.state());
                assert!(gate.active_gen() == before.active_gen());
                assert!(gate.high_water_gen() == before.high_water_gen());
                assert!(gate.pending_retry() == Some((CausalSleepState::AppOpenActive, gen)));
                let mut retried = gate;
                let retry_dec = retried.apply(trigger, true);
                assert!(
                    retry_dec
                        == SleepGateDecision::Accepted {
                            next_state: CausalSleepState::AppOpenActive,
                            active_gen: gen,
                        }
                );
                assert!(retried.pending_retry().is_none());
                assert!(retried.is_invariant_valid());
            } else {
                assert!(
                    dec == SleepGateDecision::Accepted {
                        next_state: CausalSleepState::AppOpenActive,
                        active_gen: gen,
                    }
                );
                assert!(gate.state() == CausalSleepState::AppOpenActive);
                assert!(gate.active_gen() == gen && gate.high_water_gen() == gen);
                assert!(gate.pending_retry().is_none());
            }
        }
        WakeTrigger::WindowExpired { gen } => {
            if before.is_sleeping() || gen == 0 || gen != before.active_gen() {
                assert!(dec == SleepGateDecision::FencedStaleGeneration);
                assert!(gate == before);
            } else if !sink_accepted {
                assert!(dec == SleepGateDecision::OutputRejectedRollback);
                assert!(gate.state() == before.state());
                assert!(gate.active_gen() == before.active_gen());
                assert!(gate.high_water_gen() == before.high_water_gen());
                assert!(gate.pending_retry() == Some((sleep_target.to_state(), gen)));
                let mut retried = gate;
                let retry_dec = retried.apply(trigger, true);
                assert!(
                    retry_dec
                        == SleepGateDecision::Accepted {
                            next_state: sleep_target.to_state(),
                            active_gen: 0,
                        }
                );
                assert!(retried.pending_retry().is_none());
                assert!(retried.is_invariant_valid());
            } else {
                assert!(
                    dec == SleepGateDecision::Accepted {
                        next_state: sleep_target.to_state(),
                        active_gen: 0,
                    }
                );
                assert!(gate.state() == sleep_target.to_state());
                assert!(gate.active_gen() == 0);
                assert!(gate.high_water_gen() == before.high_water_gen());
                assert!(gate.pending_retry().is_none());
            }
        }
    }

    kani::cover!(
        before.state() == CausalSleepState::PowerDown
            && matches!(trigger, WakeTrigger::RemoteRfBurst)
            && dec == SleepGateDecision::IgnoredRemoteWhileSleeping
    );
    kani::cover!(
        before.state() == CausalSleepState::DeepSleep
            && matches!(trigger, WakeTrigger::RemoteCadActivity)
            && dec == SleepGateDecision::IgnoredRemoteWhileSleeping
    );
    kani::cover!(before.is_awake() && dec == SleepGateDecision::ObservedWhileAwake);
    kani::cover!(
        matches!(trigger, WakeTrigger::WindowExpired { .. })
            && dec == SleepGateDecision::FencedStaleGeneration
    );
    kani::cover!(
        matches!(trigger, WakeTrigger::ScheduledWake { .. })
            && dec == SleepGateDecision::FencedStaleGeneration
    );
    kani::cover!(
        matches!(trigger, WakeTrigger::LocalAppOpen { .. })
            && dec == SleepGateDecision::OutputRejectedRollback
    );
    kani::cover!(dec == SleepGateDecision::AlreadyAwakeNoDowngrade);
    kani::cover!(
        matches!(trigger, WakeTrigger::Reset) && before.pending_retry().is_some() && !sink_accepted
    );
    kani::cover!(
        matches!(trigger, WakeTrigger::WindowExpired { .. })
            && matches!(dec, SleepGateDecision::Accepted { active_gen: 0, .. })
    );
}

/// Proof 20: Catch-up target freeze, obsolete superseded bytes, separate state vs. unread
/// message completion, and right-censored `catchup_p95_ms` (`MA-46`).
#[kani::proof]
#[kani::solver(kissat)]
fn proof_catchup_target_freeze_obsolete_bytes_and_right_censoring() {
    use crate::catchup::{
        catchup_p95_ms, is_unread_unexpired_msg_target, CatchUpProgress, StateCatchUpEvent,
        StateCatchUpSlot,
    };

    // Part A: Unread unexpired immutable message freeze predicate vs. independent oracle.
    let tx_ms: u64 = kani::any();
    let exp_opt: Option<u64> = kani::any();
    let rx_before: bool = kani::any();
    let open_ms: u64 = kani::any();
    let horizon_ms: u64 = kani::any();
    let elig = is_unread_unexpired_msg_target(tx_ms, exp_opt, rx_before, open_ms, horizon_ms);
    let unexpired = match exp_opt {
        Some(e) => e > open_ms,
        None => true,
    };
    let expected_elig = tx_ms <= open_ms && tx_ms < horizon_ms && !rx_before && unexpired;
    assert!(elig == expected_elig);

    // Part B: StateCatchUpSlot target freeze, superseded obsolete bytes, & duplicate idempotence.
    let v_old: u16 = kani::any();
    let v_tgt: u16 = kani::any();
    let v_new: u16 = kani::any();
    kani::assume(v_old < v_tgt && v_tgt < v_new);
    let obs_bytes: u64 = kani::any();
    let target = VersionStamp {
        record_version: Some(v_tgt),
        tx_time_ms: 100,
        ev_order: 2,
    };
    let stale_upd = VersionStamp {
        record_version: Some(v_old),
        tx_time_ms: 50,
        ev_order: 1,
    };
    let newer_upd = VersionStamp {
        record_version: Some(v_new),
        tx_time_ms: 150,
        ev_order: 3,
    };

    let mut slot = StateCatchUpSlot::new_frozen(7, target, None);
    assert!(slot.needs_catchup && !slot.resolved);
    // Receiving stale version strictly below target is obsolete and never resolves target.
    let e1 = slot.observe(stale_upd, obs_bytes);
    assert!(e1 == StateCatchUpEvent::SupersededObsolete { bytes: obs_bytes });
    assert!(!slot.resolved);
    // Choose whether target or newer arrives first.
    let newer_first: bool = kani::any();
    if newer_first {
        assert!(slot.observe(newer_upd, obs_bytes) == StateCatchUpEvent::ResolvedTarget);
        assert!(slot.resolved);
        // Once `v_new` is held, even the original `target` is strictly superseded!
        assert!(
            slot.observe(target, obs_bytes)
                == StateCatchUpEvent::SupersededObsolete { bytes: obs_bytes }
        );
    } else {
        assert!(slot.observe(target, obs_bytes) == StateCatchUpEvent::ResolvedTarget);
        assert!(slot.resolved);
        // Exact duplicate does not re-resolve or add obsolete bytes.
        assert!(slot.observe(target, obs_bytes) == StateCatchUpEvent::DuplicateOrAlreadyResolved);
    }

    // Pre-open satisfied slot starts resolved.
    let pre_done = StateCatchUpSlot::new_frozen(8, target, Some(target));
    assert!(!pre_done.needs_catchup && pre_done.resolved);

    // Part C: Separate state vs. unread message completion & out-of-window rejection.
    let p_open: u64 = kani::any();
    let p_horizon: u64 = kani::any();
    kani::assume(p_open < p_horizon);
    let mut prog = CatchUpProgress::new(p_open, p_horizon);
    // Out-of-order call before freeze must fail closed.
    assert!(!prog.record_state_resolved(p_open));
    assert!(!prog.record_msg_resolved(p_open));
    assert!(!prog.add_obsolete_bytes(p_open, obs_bytes));
    assert!(prog.finalize_freeze(1, 1));
    // Re-freeze cannot mutate frozen target counts.
    assert!(!prog.finalize_freeze(5, 5));
    assert!(prog.state_target_count() == 1 && prog.msg_target_count() == 1);
    assert!(prog.is_invariant_valid());

    let rx_t: u64 = kani::any();
    let resolve_state: bool = kani::any();
    let resolve_msg: bool = kani::any();
    let in_win = rx_t >= p_open && rx_t < p_horizon;
    if resolve_state {
        let ok = prog.record_state_resolved(rx_t);
        assert!(ok == in_win);
        if in_win {
            assert!(prog.state_catchup_ms() == Some(rx_t - p_open));
            if !resolve_msg {
                assert!(prog.unread_msg_catchup_ms().is_none());
            }
        } else {
            assert!(prog.state_catchup_ms().is_none());
        }
    }
    if resolve_msg {
        let ok = prog.record_msg_resolved(rx_t);
        assert!(ok == in_win);
        if in_win {
            assert!(prog.unread_msg_catchup_ms() == Some(rx_t - p_open));
            if !resolve_state {
                assert!(prog.state_catchup_ms().is_none());
            }
        } else {
            assert!(prog.unread_msg_catchup_ms().is_none());
        }
    }
    assert!(prog.add_obsolete_bytes(rx_t, obs_bytes) == in_win);
    assert!(prog.obsolete_bytes() == if in_win { obs_bytes } else { 0 });
    assert!(prog.is_invariant_valid());

    // Part D: Right-censored catchup_p95_ms reuses aoi_p95_rank_index and never drops unfinished.
    let s0: u64 = kani::any();
    let s1: u64 = kani::any();
    let s2: u64 = kani::any();
    let s3: u64 = kani::any();
    kani::assume(s0 <= s1 && s1 <= s2 && s2 <= s3);
    let completed = [s0, s1, s2, s3];
    let unfinished: u64 = kani::any();
    let p95 = catchup_p95_ms(&completed, unfinished);
    // For len = 4, total = 4 + unfinished.
    // p95 is defined iff total * 95 <= 400 => total <= 4 => unfinished == 0!
    // (When unfinished >= 1, >= 20% of sessions are unfinished, so p95 MUST be None.)
    if unfinished == 0 {
        assert!(p95 == Some(s3));
    } else {
        assert!(p95.is_none());
    }
    // Check 19-completed + 1-unfinished boundary (5% unfinished => defined at index 18)
    // vs. 18-completed + 2-unfinished (10% unfinished => censored None).
    let arr19 = [42u64; 19];
    assert!(catchup_p95_ms(&arr19, 1) == Some(42));
    assert!(catchup_p95_ms(&arr19[..18], 2).is_none());
    assert!(catchup_p95_ms(&[], 0).is_none());
    assert!(catchup_p95_ms(&arr19, u64::MAX).is_none());

    kani::cover!(elig && exp_opt.is_some());
    kani::cover!(
        !elig && exp_opt == Some(open_ms) && tx_ms <= open_ms && tx_ms < horizon_ms && !rx_before
    );
    kani::cover!(!elig && tx_ms > open_ms && tx_ms < horizon_ms);
    kani::cover!(!elig && rx_before && tx_ms <= open_ms && tx_ms < horizon_ms);
    kani::cover!(newer_first && obs_bytes > 0);
    kani::cover!(!newer_first && obs_bytes > 0);
    kani::cover!(resolve_state && !resolve_msg && in_win);
    kani::cover!(!resolve_state && resolve_msg && in_win);
    kani::cover!(!in_win && rx_t == p_horizon);
    kani::cover!(unfinished == 0 && p95 == Some(s3));
    kani::cover!(unfinished == 1 && p95.is_none());
    kani::cover!(unfinished == u64::MAX && p95.is_none());
}

/// Proof 21: Two-record XOR opportunity feasibility kernel matches an independent flat oracle,
/// enforces `feedback_actionable => omniscient_feasible` even under arbitrary/stale feedback,
/// commutes under `(A, rx_1) <-> (B, rx_2)` swap, and rejects `> 237 B` or overflowing frame sizes (`MA-45`).
#[kani::proof]
fn proof_two_record_opportunity_feasibility_and_feedback_soundness() {
    use crate::repair_opportunity::{
        classify_two_record_opportunity, OpportunityClassification, OpportunityRejection,
        TwoRecordOpportunityInput,
    };

    let inp = TwoRecordOpportunityInput {
        rec_a: kani::any(),
        rec_b: kani::any(),
        rx_1: kani::any(),
        rx_2: kani::any(),
        sender_has_a: kani::any(),
        sender_has_b: kani::any(),
        rx1_has_a: kani::any(),
        rx1_has_b: kani::any(),
        rx2_has_a: kani::any(),
        rx2_has_b: kani::any(),
        feedback_confirms_rx1_has_a: kani::any(),
        feedback_rx1_has_b: kani::any(),
        feedback_confirms_rx1_lacks_b: kani::any(),
        feedback_confirms_rx2_has_b: kani::any(),
        feedback_rx2_has_a: kani::any(),
        feedback_confirms_rx2_lacks_a: kani::any(),
        rx1_authorized_a: kani::any(),
        rx1_authorized_b: kani::any(),
        rx2_authorized_a: kani::any(),
        rx2_authorized_b: kani::any(),
        scope_compatible: kani::any(),
        now_ms: kani::any(),
        expires_a_ms: kani::any(),
        expires_b_ms: kani::any(),
        deadline_a_ms: kani::any(),
        deadline_b_ms: kani::any(),
        common_tx_window: kani::any(),
        common_tx_ms: kani::any(),
        payload_len_a: kani::any(),
        payload_len_b: kani::any(),
        outer_header_bytes: kani::any(),
        xor_meta_bytes: kani::any(),
        padding_bytes: kani::any(),
        rec_a_already_claimed: kani::any(),
        rec_b_already_claimed: kani::any(),
    };

    let res = classify_two_record_opportunity(inp);
    let swapped = classify_two_record_opportunity(inp.swap_pair());
    assert!(res == swapped);

    // Independent widened-arithmetic feasibility oracle (pinned 237 B MTU literal).
    let max_body = if inp.payload_len_a >= inp.payload_len_b {
        inp.payload_len_a
    } else {
        inp.payload_len_b
    };
    let total_u128 = (inp.outer_header_bytes as u128)
        + (inp.xor_meta_bytes as u128)
        + (max_body as u128)
        + (inp.padding_bytes as u128);
    let frame_fits = total_u128 <= 237u128;

    let min_exp = if inp.expires_a_ms <= inp.expires_b_ms {
        inp.expires_a_ms
    } else {
        inp.expires_b_ms
    };
    let min_dl = if inp.deadline_a_ms <= inp.deadline_b_ms {
        inp.deadline_a_ms
    } else {
        inp.deadline_b_ms
    };

    let omniscient_ok = inp.rec_a != inp.rec_b
        && inp.rx_1 != inp.rx_2
        && !inp.rec_a_already_claimed
        && !inp.rec_b_already_claimed
        && inp.sender_has_a
        && inp.sender_has_b
        && inp.rx1_has_a
        && !inp.rx1_has_b
        && inp.rx2_has_b
        && !inp.rx2_has_a
        && inp.rx1_authorized_a
        && inp.rx1_authorized_b
        && inp.rx2_authorized_a
        && inp.rx2_authorized_b
        && inp.scope_compatible
        && inp.now_ms < min_exp
        && inp.common_tx_window
        && inp.common_tx_ms >= inp.now_ms
        && inp.common_tx_ms < min_exp
        && inp.common_tx_ms <= min_dl
        && frame_fits;

    let feedback_ok = inp.feedback_confirms_rx1_has_a
        && !inp.feedback_rx1_has_b
        && inp.feedback_confirms_rx1_lacks_b
        && inp.feedback_confirms_rx2_has_b
        && !inp.feedback_rx2_has_a
        && inp.feedback_confirms_rx2_lacks_a;

    // Soundness: feedback_actionable => omniscient_feasible unconditionally.
    if res.is_feedback_actionable() {
        assert!(res.is_omniscient_feasible());
        assert!(omniscient_ok && feedback_ok);
    }
    assert!(res.is_omniscient_feasible() == omniscient_ok);
    assert!(res.is_feedback_actionable() == (omniscient_ok && feedback_ok));

    // Exact rejection variant check against priority order.
    let expected = if inp.rec_a == inp.rec_b {
        OpportunityClassification::Rejected(OpportunityRejection::IdenticalRecords)
    } else if inp.rx_1 == inp.rx_2 {
        OpportunityClassification::Rejected(OpportunityRejection::SameReceiver)
    } else if inp.rec_a_already_claimed || inp.rec_b_already_claimed {
        OpportunityClassification::Rejected(OpportunityRejection::AlreadyClaimed)
    } else if !inp.sender_has_a || !inp.sender_has_b {
        OpportunityClassification::Rejected(OpportunityRejection::SenderLacksRecord)
    } else if !inp.rx1_has_a || inp.rx1_has_b || !inp.rx2_has_b || inp.rx2_has_a {
        OpportunityClassification::Rejected(OpportunityRejection::NotComplementary)
    } else if !inp.rx1_authorized_a
        || !inp.rx1_authorized_b
        || !inp.rx2_authorized_a
        || !inp.rx2_authorized_b
        || !inp.scope_compatible
    {
        OpportunityClassification::Rejected(OpportunityRejection::DisjointScopeOrUnauthorized)
    } else if inp.now_ms >= min_exp {
        OpportunityClassification::Rejected(OpportunityRejection::ExpiredOrPastDeadline)
    } else if !inp.common_tx_window || inp.common_tx_ms < inp.now_ms {
        OpportunityClassification::Rejected(OpportunityRejection::MissingCommonTxWindow)
    } else if inp.common_tx_ms >= min_exp || inp.common_tx_ms > min_dl {
        OpportunityClassification::Rejected(OpportunityRejection::ExpiredOrPastDeadline)
    } else if !frame_fits {
        OpportunityClassification::Rejected(OpportunityRejection::OversizedCodedFrame)
    } else if feedback_ok {
        OpportunityClassification::FeasibleFeedbackActionable
    } else {
        OpportunityClassification::FeasibleOmniscientOnly
    };
    assert!(res == expected);

    // Non-vacuity reachability witnesses covering every variant & critical boundary.
    kani::cover!(
        res == OpportunityClassification::Rejected(OpportunityRejection::IdenticalRecords)
    );
    kani::cover!(res == OpportunityClassification::Rejected(OpportunityRejection::SameReceiver));
    kani::cover!(res == OpportunityClassification::Rejected(OpportunityRejection::AlreadyClaimed));
    kani::cover!(
        res == OpportunityClassification::Rejected(OpportunityRejection::SenderLacksRecord)
    );
    kani::cover!(
        res == OpportunityClassification::Rejected(OpportunityRejection::NotComplementary)
    );
    kani::cover!(
        res == OpportunityClassification::Rejected(
            OpportunityRejection::DisjointScopeOrUnauthorized
        )
    );
    kani::cover!(
        inp.now_ms == min_exp
            && res
                == OpportunityClassification::Rejected(OpportunityRejection::ExpiredOrPastDeadline)
    );
    kani::cover!(
        inp.now_ms < min_exp
            && inp.common_tx_window
            && inp.common_tx_ms >= inp.now_ms
            && inp.common_tx_ms > min_dl
            && res
                == OpportunityClassification::Rejected(OpportunityRejection::ExpiredOrPastDeadline)
    );
    kani::cover!(
        res == OpportunityClassification::Rejected(OpportunityRejection::MissingCommonTxWindow)
    );
    kani::cover!(
        total_u128 == 238u128
            && res
                == OpportunityClassification::Rejected(OpportunityRejection::OversizedCodedFrame)
    );
    kani::cover!(
        total_u128 > (usize::MAX as u128)
            && res
                == OpportunityClassification::Rejected(OpportunityRejection::OversizedCodedFrame)
    );
    kani::cover!(
        total_u128 == 237u128 && res == OpportunityClassification::FeasibleFeedbackActionable
    );
    kani::cover!(
        inp.common_tx_ms == min_dl && res == OpportunityClassification::FeasibleFeedbackActionable
    );
    kani::cover!(res == OpportunityClassification::FeasibleOmniscientOnly && !feedback_ok);
    // Stale/contradictory feedback claiming complement when ground truth lacks complementarity.
    kani::cover!(
        feedback_ok
            && res == OpportunityClassification::Rejected(OpportunityRejection::NotComplementary)
    );
}

/// Proof 20: Integer microsecond XOR savings estimator matches widened arithmetic across LoRa CSS
/// and FSK profiles, is monotonically non-increasing in coded length / feedback / retry overhead,
/// enforces `<= 237 B` MTU bounds, and `DisjointMatchTracker<4>` prevents double-counting atomically (`MA-45`).
#[kani::proof]
#[kani::unwind(6)]
fn proof_xor_savings_no_double_counting_and_monotonic_overhead() {
    use crate::repair_opportunity::{
        can_claim_disjoint_pair, estimate_two_record_xor_savings_us, DisjointMatchTracker,
    };
    use meshanthrope_core::toa::{phy_toa_us, PhyModulation};

    // Part A: Independent integer oracle + monotonicity on concrete representative PHYs.
    // Check full `estimate_two_record_xor_savings_us` oracle & monotonicity on `SHORT_FAST`
    // (with symbolic lengths & overheads), and verify `EU_DEF_FAST` & `FSK_50K` monotonicity on
    // representative fixed-length frames (keeping symbolic divider count minimal for CBMC).
    let len_a: u8 = kani::any();
    let len_b: u8 = kani::any();
    let coded_lo: u8 = kani::any();
    let coded_hi: u8 = kani::any();
    let fb_lo: u32 = kani::any();
    let fb_hi: u32 = kani::any();
    let retry_lo: u32 = kani::any();
    let retry_hi: u32 = kani::any();
    kani::assume(coded_lo <= coded_hi && fb_lo <= fb_hi && retry_lo <= retry_hi);

    // Check SHORT_FAST oracle + win/loss/tie/oversize.
    let est_lo = estimate_two_record_xor_savings_us(
        PhyModulation::SHORT_FAST,
        usize::from(len_a),
        usize::from(len_b),
        usize::from(coded_lo),
        u64::from(fb_lo),
        u64::from(retry_lo),
    );
    let est_hi = estimate_two_record_xor_savings_us(
        PhyModulation::SHORT_FAST,
        usize::from(len_a),
        usize::from(len_b),
        usize::from(coded_hi),
        u64::from(fb_hi),
        u64::from(retry_hi),
    );
    let in_mtu_lo = len_a <= 237 && len_b <= 237 && coded_lo <= 237;
    let in_mtu_hi = len_a <= 237 && len_b <= 237 && coded_hi <= 237;
    assert!(est_lo.is_some() == in_mtu_lo);
    assert!(est_hi.is_some() == in_mtu_hi);

    let mut saw_win = false;
    let mut saw_loss = false;
    let mut saw_tie = false;
    let mut saw_flip = false;
    if let Some(el) = est_lo {
        let ua = phy_toa_us(PhyModulation::SHORT_FAST, usize::from(len_a));
        let ub = phy_toa_us(PhyModulation::SHORT_FAST, usize::from(len_b));
        let uc = phy_toa_us(PhyModulation::SHORT_FAST, usize::from(coded_lo));
        let exp_uncoded = ua + ub;
        let exp_coded = uc + u64::from(fb_lo) + u64::from(retry_lo);
        let exp_diff = (exp_uncoded as i128) - (exp_coded as i128);
        assert!(el.uncoded_a_us == ua && el.uncoded_b_us == ub);
        assert!(el.uncoded_total_us == exp_uncoded);
        assert!(el.coded_total_us == exp_coded);
        assert!((el.net_savings_us as i128) == exp_diff);
        assert!(el.coded_wins == (exp_diff > 0));
        if exp_diff > 0 {
            saw_win = true;
        } else if exp_diff < 0 {
            saw_loss = true;
        } else {
            saw_tie = true;
        }
        if let Some(eh) = est_hi {
            assert!(eh.coded_airtime_us >= el.coded_airtime_us);
            assert!(eh.coded_total_us >= el.coded_total_us);
            assert!(eh.net_savings_us <= el.net_savings_us);
            if eh.coded_wins {
                assert!(el.coded_wins);
            }
            if el.coded_wins && !eh.coded_wins {
                saw_flip = true;
            }
        }
    }

    // Check EU_DEF_FAST and FSK_50K monotonicity on concrete lengths with symbolic overhead.
    let eu_lo = estimate_two_record_xor_savings_us(
        PhyModulation::EU_DEF_FAST,
        120,
        120,
        149,
        u64::from(fb_lo),
        u64::from(retry_lo),
    );
    let eu_hi = estimate_two_record_xor_savings_us(
        PhyModulation::EU_DEF_FAST,
        120,
        120,
        170,
        u64::from(fb_hi),
        u64::from(retry_hi),
    );
    if let (Some(a), Some(b)) = (eu_lo, eu_hi) {
        assert!(b.net_savings_us <= a.net_savings_us);
        assert!(!b.coded_wins || a.coded_wins);
        // Stronger symbolic basis-points bounds & saturation check (`10_000 = 100%`, `-1_000_000` floor).
        let Some(bps) = a.net_savings_bps else {
            panic!("EU_DEF_FAST uncoded_total_us must be non-zero");
        };
        assert!(bps >= -1_000_000 && bps <= 10_000);
        let den = a.uncoded_total_us;
        let coded = a.coded_total_us;
        if coded == den {
            assert!(bps == 0);
        } else if coded > den {
            assert!(bps <= 0);
            if coded - den >= den * 100 {
                assert!(bps == -1_000_000);
            }
        } else {
            assert!(bps >= 0);
        }
    }

    let fsk_lo = estimate_two_record_xor_savings_us(
        PhyModulation::FSK_50K,
        40,
        40,
        65,
        u64::from(fb_lo),
        u64::from(retry_lo),
    );
    let fsk_hi = estimate_two_record_xor_savings_us(
        PhyModulation::FSK_50K,
        40,
        40,
        85,
        u64::from(fb_hi),
        u64::from(retry_hi),
    );
    if let (Some(a), Some(b)) = (fsk_lo, fsk_hi) {
        assert!(b.net_savings_us <= a.net_savings_us);
        assert!(!b.coded_wins || a.coded_wins);
    }

    // Part B: Disjoint-record greedy matching owner (`CAP = 4`, max 2 disjoint pairs).
    let mut tracker: DisjointMatchTracker<4> = DisjointMatchTracker::new();
    let mut saw_ident_reject = false;
    let mut saw_overlap_reject = false;
    let mut saw_cap_reject = false;
    let mut step = 0usize;
    while step < 3 {
        let ra: u64 = kani::any();
        let rb: u64 = kani::any();
        let before = tracker;
        let can = before.len() + 2 <= 4 && can_claim_disjoint_pair(before.claimed_slice(), ra, rb);
        let ok = tracker.try_claim_pair(ra, rb);
        assert!(ok == can);
        if ok {
            assert!(tracker.len() == before.len() + 2);
            assert!(tracker.pairs_claimed() == before.pairs_claimed() + 1);
            assert!(tracker.is_claimed(ra) && tracker.is_claimed(rb));
        } else {
            let ts = tracker.claimed_slice();
            let bs = before.claimed_slice();
            assert!(ts.len() == bs.len());
            assert!(tracker.pairs_claimed() == before.pairs_claimed());
            let mut k = 0usize;
            while k < bs.len() {
                assert!(ts[k] == bs[k]);
                k += 1;
            }
            if ra == rb {
                saw_ident_reject = true;
            } else if before.len() == 4 {
                saw_cap_reject = true;
            } else {
                saw_overlap_reject = true;
            }
        }
        assert!(tracker.len() == 2 * tracker.pairs_claimed());
        assert!(tracker.pairs_claimed() <= 2);
        step += 1;
    }

    // Universal pairwise uniqueness witness over all claimed slots.
    let w1: usize = kani::any();
    let w2: usize = kani::any();
    if w1 < w2 && w2 < tracker.len() {
        let s = tracker.claimed_slice();
        assert!(s[w1] != s[w2]);
    }

    tracker.reset();
    assert!(tracker.is_empty() && tracker.pairs_claimed() == 0);

    kani::cover!(saw_win);
    kani::cover!(saw_loss);
    kani::cover!(saw_tie);
    kani::cover!(saw_flip);
    kani::cover!(len_a <= 237 && len_b <= 237 && coded_lo == 238 && est_lo.is_none());
    kani::cover!(saw_ident_reject);
    kani::cover!(saw_overlap_reject);
    kani::cover!(saw_cap_reject);
}

/// Proof 24: Multi-chunk `DataBundle` byte-window attribution (`attribute_chunk_byte_window`)
/// guarantees strict 5-bucket conservation, fail-closed invalid/overlapping span handling,
/// preamble-only overhead classification, and exact byte-overlap agreement with an independent
/// widened `u64` oracle.
#[kani::proof]
#[kani::unwind(4)]
fn proof_chunk_byte_window_attribution_conservation_and_bounds() {
    use crate::metrics::{attribute_chunk_byte_window, ChunkItemDisposition, ChunkItemSpan};

    let frame_bytes: u8 = kani::any();
    let chunk_start: u16 = kani::any();
    let chunk_end: u16 = kani::any();
    let raw_total_len: u16 = kani::any();
    kani::assume(raw_total_len <= 512);
    kani::assume(chunk_start <= 512 && chunk_end <= 512);

    let d0 = match kani::any::<u8>() % 3 {
        0 => ChunkItemDisposition::Relevant,
        1 => ChunkItemDisposition::Irrelevant,
        _ => ChunkItemDisposition::Unknown,
    };
    let d1 = match kani::any::<u8>() % 3 {
        0 => ChunkItemDisposition::Relevant,
        1 => ChunkItemDisposition::Irrelevant,
        _ => ChunkItemDisposition::Unknown,
    };
    let s0_start: u16 = kani::any();
    let s0_end: u16 = kani::any();
    let s1_start: u16 = kani::any();
    let s1_end: u16 = kani::any();
    kani::assume(s0_start <= 512 && s0_end <= 512);
    kani::assume(s1_start <= 512 && s1_end <= 512);

    let spans = [
        ChunkItemSpan {
            start: s0_start,
            end: s0_end,
            disposition: d0,
        },
        ChunkItemSpan {
            start: s1_start,
            end: s1_end,
            disposition: d1,
        },
    ];

    let fb = u64::from(frame_bytes);
    let attr = attribute_chunk_byte_window(fb, chunk_start, chunk_end, raw_total_len, &spans);
    assert!(attr.is_conserved(fb));
    assert!(attr.forwarding_relays == 0);

    let bad_chunk = chunk_start >= chunk_end
        || chunk_end > raw_total_len
        || u64::from(chunk_end - chunk_start) > fb;
    let bad_spans = s0_start >= s0_end
        || s0_end > raw_total_len
        || s1_start >= s1_end
        || s1_end > raw_total_len
        || s1_start < s0_end;

    if bad_chunk || bad_spans {
        assert!(attr.unknown_bytes == fb);
        assert!(attr.relevant_app_bytes == 0);
        assert!(attr.irrelevant_app_bytes == 0);
        assert!(attr.mixed_frame_overhead_bytes == 0);
        assert!(attr.control_bytes == 0);
    } else {
        // Independent widened overlap calculation.
        let mut exp_rel = 0u64;
        let mut exp_irrel = 0u64;
        let mut exp_unk = 0u64;
        let c_lo = u64::from(chunk_start);
        let c_hi = u64::from(chunk_end);
        let mut idx = 0usize;
        while idx < 2 {
            let sp = spans[idx];
            let lo = if c_lo > u64::from(sp.start) {
                c_lo
            } else {
                u64::from(sp.start)
            };
            let hi = if c_hi < u64::from(sp.end) {
                c_hi
            } else {
                u64::from(sp.end)
            };
            if hi > lo {
                let ov = hi - lo;
                match sp.disposition {
                    ChunkItemDisposition::Relevant => exp_rel += ov,
                    ChunkItemDisposition::Irrelevant => exp_irrel += ov,
                    ChunkItemDisposition::Unknown => exp_unk += ov,
                }
            }
            idx += 1;
        }
        let exp_sum = exp_rel + exp_irrel + exp_unk;
        assert!(exp_sum <= fb);
        if exp_sum == 0 {
            assert!(attr.mixed_frame_overhead_bytes == fb);
            assert!(attr.unknown_bytes == 0);
            assert!(attr.relevant_app_bytes == 0);
            assert!(attr.irrelevant_app_bytes == 0);
        } else {
            assert!(attr.relevant_app_bytes == exp_rel);
            assert!(attr.irrelevant_app_bytes == exp_irrel);
            assert!(attr.unknown_bytes == exp_unk);
            assert!(attr.mixed_frame_overhead_bytes == fb - exp_sum);
        }
        assert!(attr.control_bytes == 0);
    }

    // Cover witnesses for every key branch and edge case.
    kani::cover!(bad_chunk && fb > 0);
    kani::cover!(!bad_chunk && s1_start < s0_end && s0_start < s0_end && s1_start < s1_end);
    kani::cover!(
        !bad_chunk
            && !bad_spans
            && s0_start < chunk_end
            && s0_end > chunk_end
            && attr.relevant_app_bytes > 0
    );
    kani::cover!(
        !bad_chunk
            && !bad_spans
            && attr.relevant_app_bytes > 0
            && attr.irrelevant_app_bytes > 0
            && attr.mixed_frame_overhead_bytes > 0
    );
    kani::cover!(
        !bad_chunk
            && !bad_spans
            && chunk_start == 0
            && chunk_end == 7
            && s0_start >= 7
            && attr.mixed_frame_overhead_bytes == fb
            && fb > 0
    );
}

/// Proof 25: Offline-window-scoped catch-up (`new_frozen_with_window`,
/// `merge_freeze_update_with_window`, `is_unread_unexpired_msg_target_since`) excludes
/// pre-absence unupdated keys/messages, requires catch-up iff an offline update is not
/// already satisfied, and matches the legacy `offline_since_ms == 0` path identically.
#[kani::proof]
fn proof_offline_window_catchup_excludes_pre_absence_unupdated_keys() {
    use crate::catchup::{
        is_unread_unexpired_msg_target, is_unread_unexpired_msg_target_since, StateCatchUpSlot,
    };
    use crate::{is_same_effective_version, is_version_newer_or_equal, VersionStamp};

    let offline_since_ms: u64 = kani::any();
    let open_ms: u64 = kani::any();
    let horizon_ms: u64 = kani::any();
    kani::assume(offline_since_ms <= open_ms && open_ms <= horizon_ms);

    let t1: u64 = kani::any();
    let t2: u64 = kani::any();
    kani::assume(t1 <= open_ms && t1 < horizon_ms);
    kani::assume(t2 <= open_ms && t2 < horizon_ms);

    let s1 = VersionStamp {
        record_version: if kani::any() {
            Some(u16::from(kani::any::<u8>()))
        } else {
            None
        },
        tx_time_ms: t1,
        ev_order: 1,
    };
    let s2 = VersionStamp {
        record_version: if kani::any() {
            Some(u16::from(kani::any::<u8>()))
        } else {
            None
        },
        tx_time_ms: t2,
        ev_order: 2,
    };
    let rx1: bool = kani::any();
    let rx2: bool = kani::any();

    let mut slot =
        StateCatchUpSlot::new_frozen_with_window(7, s1, rx1.then_some(s1), offline_since_ms);
    slot.merge_freeze_update_with_window(s2, rx2, offline_since_ms);

    let expected_updated = t1 >= offline_since_ms || t2 >= offline_since_ms;
    let expected_target = if is_version_newer_or_equal(s2, s1) {
        s2
    } else {
        s1
    };
    let expected_rx = match (rx1, rx2) {
        (false, false) => None,
        (true, false) => Some(s1),
        (false, true) => Some(s2),
        (true, true) => Some(if is_version_newer_or_equal(s2, s1) {
            s2
        } else {
            s1
        }),
    };
    let expected_sat = match expected_rx {
        Some(best) => {
            is_same_effective_version(best, expected_target)
                || is_version_newer_or_equal(best, expected_target)
        }
        None => false,
    };

    assert!(slot.updated_during_offline == expected_updated);
    assert!(slot.needs_catchup == (expected_updated && !expected_sat));
    assert!(slot.resolved == !slot.needs_catchup);
    if !expected_updated {
        assert!(!slot.needs_catchup && slot.resolved);
    }

    // Backwards compatibility when offline_since_ms == 0.
    let mut legacy = StateCatchUpSlot::new_frozen(7, s1, rx1.then_some(s1));
    legacy.merge_freeze_update(s2, rx2);
    let mut zero_win = StateCatchUpSlot::new_frozen_with_window(7, s1, rx1.then_some(s1), 0);
    zero_win.merge_freeze_update_with_window(s2, rx2, 0);
    assert!(legacy == zero_win);

    // Message target window predicate.
    let msg_tx: u64 = kani::any();
    let msg_exp: Option<u64> = if kani::any() { Some(kani::any()) } else { None };
    let msg_rx: bool = kani::any();
    let scoped = is_unread_unexpired_msg_target_since(
        msg_tx,
        msg_exp,
        msg_rx,
        offline_since_ms,
        open_ms,
        horizon_ms,
    );
    let base = is_unread_unexpired_msg_target(msg_tx, msg_exp, msg_rx, open_ms, horizon_ms);
    assert!(scoped == (msg_tx >= offline_since_ms && base));
    assert!(
        is_unread_unexpired_msg_target_since(msg_tx, msg_exp, msg_rx, 0, open_ms, horizon_ms)
            == base
    );

    kani::cover!(!expected_updated && !expected_sat && !slot.needs_catchup);
    kani::cover!(t1 < offline_since_ms && t2 >= offline_since_ms && slot.needs_catchup);
    kani::cover!(expected_updated && expected_sat && !slot.needs_catchup);
    kani::cover!(msg_tx < offline_since_ms && base && !scoped);
    kani::cover!(scoped);
}
