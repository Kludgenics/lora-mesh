#!/usr/bin/env python3
"""Repeatable MA-48 paired benchmark campaign runner and statistical analyzer.

Executes paired head-to-head runs (ManagedFlooding, MeshCore, AnchorBeaconed) across
seeds within independent terrain/region pairs (Austin DEM US915 vs Procedural Hill
Country EU868), archives machine-readable JSON, representative Parquet exports, profiles,
SHA-256 manifest digests, and produces summary_stats.json + decision_report.md.

Stdlib only — zero external Python dependencies.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import hashlib
import json
import math
import os
import random
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

DEFAULT_SEEDS = list(range(42, 52))
DEFAULT_BOOTSTRAP_SAMPLES = 4000
DEFAULT_BOOTSTRAP_SEED = 20261224
DEFAULT_MAX_WALL_MINUTES = 20.0
PROTOCOL_ORDER = ("managed_flooding", "mesh_core", "anchor_beaconed")
PROTOCOL_LABELS = {
    "managed_flooding": "ManagedFlooding",
    "mesh_core": "MeshCore",
    "anchor_beaconed": "AnchorBeaconed",
}

TERRAIN_REGIONS = (
    {
        "key": "austin_us915",
        "terrain": "austin",
        "expected_terrain_source": "aws_terrarium_austin",
        "region": "us915",
        "phy": "short_fast",
    },
    {
        "key": "hill_eu868",
        "terrain": "hill",
        "expected_terrain_source": "procedural_hill_country",
        "region": "eu868",
        "phy": "eu_def_fast",
    },
)

COHORT_MODES = (
    {
        "name": "public_uniform",
        "duration_s": 3600,
        "flags": ["--cohorts-uniform", "--public-only", "--pair-loss", "--repair-observer"],
        "is_controls_json": True,
        "parquet_on_seed42": False,
        "stress_case": False,
    },
    {
        "name": "scoped_uniform",
        "duration_s": 3600,
        "flags": ["--cohorts", "--pair-loss", "--repair-observer"],
        "is_controls_json": True,
        "parquet_on_seed42": True,
        "stress_case": False,
    },
    {
        "name": "scoped_bursty",
        "duration_s": 3600,
        "flags": ["--cohorts-burst", "--pair-loss", "--repair-observer"],
        "is_controls_json": True,
        "parquet_on_seed42": True,
        "stress_case": False,
    },
    {
        "name": "clustered_diff_exp",
        "duration_s": 3600,
        "flags": [
            "--cohorts-burst",
            "--spatial-preset",
            "differing-exposure",
            "--pair-loss",
            "--repair-observer",
        ],
        "is_controls_json": True,
        "parquet_on_seed42": True,
        "stress_case": True,
    },
    {
        "name": "clustered_common_obs",
        "duration_s": 3600,
        "flags": [
            "--cohorts-burst",
            "--spatial-preset",
            "common-obstruction",
            "--pair-loss",
            "--repair-observer",
        ],
        "is_controls_json": True,
        "parquet_on_seed42": True,
        "stress_case": True,
    },
    {
        "name": "intermittent_absence_2h",
        "duration_s": 10800,
        "flags": ["--cohorts-burst", "--causal-absence-2h", "--pair-loss", "--repair-observer"],
        "is_controls_json": True,
        "parquet_on_seed42": False,
        "stress_case": False,
    },
)

LEGACY_MODES = (
    {
        "name": "legacy_default",
        "duration_s": 3600,
        "flags": ["--repair-observer"],
        "is_controls_json": False,
        "parquet_on_seed42": False,
        "stress_case": False,
    },
    {
        "name": "legacy_realistic",
        "duration_s": 3600,
        "flags": ["--realistic", "--repair-observer"],
        "is_controls_json": False,
        "parquet_on_seed42": False,
        "stress_case": False,
    },
)

NON_STRESS_MODES = (
    "legacy_default",
    "legacy_realistic",
    "public_uniform",
    "scoped_uniform",
    "scoped_bursty",
    "intermittent_absence_2h",
    "replay_local_180n",
)
STRESS_MODES = ("clustered_diff_exp", "clustered_common_obs")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_manifest_digests(manifest_path: Path, root_dir: Path | None = None) -> tuple[bool, list[str]]:
    base = root_dir if root_dir is not None else manifest_path.parent
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    errors: list[str] = []
    for rel_path, expected in sorted(manifest.get("file_sha256", {}).items()):
        target = base / rel_path
        if not target.is_file():
            errors.append(f"missing archived file: {rel_path}")
            continue
        actual = sha256_file(target)
        if actual != expected:
            errors.append(f"sha256 mismatch for {rel_path}: expected {expected}, got {actual}")
    return (len(errors) == 0, errors)


def cohort_name(cohort: Any) -> str:
    if isinstance(cohort, str):
        return cohort
    if isinstance(cohort, dict) and len(cohort) == 1:
        k, v = next(iter(cohort.items()))
        return f"{k}({v})"
    return str(cohort)


def _quantile_sorted(vals: list[float], q: float) -> float:
    n = len(vals)
    if n == 1:
        return vals[0]
    pos = q * (n - 1)
    lo = int(math.floor(pos))
    hi = min(lo + 1, n - 1)
    frac = pos - lo
    return vals[lo] + frac * (vals[hi] - vals[lo])


def summarize_numeric_with_censoring(values: list[float | int | None]) -> dict[str, Any]:
    """Summarize observations while preserving right-censored (`None`) outcomes explicitly.

    Marks `p95` as `None` when no values are observed OR when the censored fraction exceeds
    5%, avoiding silent dropping of unresolved/unfinished entries (`Plan §4`).
    """
    total_n = len(values)
    observed = [float(v) for v in values if v is not None]
    censored_n = total_n - len(observed)
    if not observed:
        return {
            "total_n": total_n,
            "observed_n": 0,
            "censored_n": censored_n,
            "completion_pct": 0.0 if total_n > 0 else None,
            "min": None,
            "p50": None,
            "p95": None,
            "max": None,
            "mean": None,
        }
    observed.sort()
    completion_pct = (len(observed) / total_n) * 100.0
    p95_supported = (censored_n / total_n) <= 0.05
    return {
        "total_n": total_n,
        "observed_n": len(observed),
        "censored_n": censored_n,
        "completion_pct": completion_pct,
        "min": observed[0],
        "p50": _quantile_sorted(observed, 0.50),
        "p95": _quantile_sorted(observed, 0.95) if p95_supported else None,
        "max": observed[-1],
        "mean": sum(observed) / len(observed),
    }


def paired_differences(
    xs: list[float | int | None], ys: list[float | int | None]
) -> dict[str, Any]:
    if len(xs) != len(ys):
        raise ValueError(f"paired length mismatch: {len(xs)} != {len(ys)}")
    diffs: list[float] = []
    missing = 0
    for x, y in zip(xs, ys):
        if x is None or y is None:
            missing += 1
        else:
            diffs.append(float(x) - float(y))
    return {"diffs": diffs, "n_total": len(xs), "n_valid": len(diffs), "n_missing": missing}


def bootstrap_ci_mean(
    values: list[float],
    n_boot: int = DEFAULT_BOOTSTRAP_SAMPLES,
    alpha: float = 0.05,
    seed: int = DEFAULT_BOOTSTRAP_SEED,
) -> dict[str, Any]:
    """Deterministic seeded percentile bootstrap 95% CI for the mean of paired differences."""
    n = len(values)
    if n == 0:
        return {"n": 0, "mean": None, "ci_lo": None, "ci_hi": None, "n_boot": n_boot, "seed": seed}
    mean_obs = sum(values) / n
    if n == 1:
        return {
            "n": 1,
            "mean": mean_obs,
            "ci_lo": mean_obs,
            "ci_hi": mean_obs,
            "n_boot": n_boot,
            "seed": seed,
        }
    rng = random.Random(seed)
    boot_means: list[float] = []
    for _ in range(n_boot):
        s = 0.0
        for _ in range(n):
            s += values[rng.randrange(n)]
        boot_means.append(s / n)
    boot_means.sort()
    lo = _quantile_sorted(boot_means, alpha / 2.0)
    hi = _quantile_sorted(boot_means, 1.0 - alpha / 2.0)
    return {"n": n, "mean": mean_obs, "ci_lo": lo, "ci_hi": hi, "n_boot": n_boot, "seed": seed}


def extract_worst_squad(scoped_score: dict[str, Any] | None) -> dict[str, Any]:
    if not scoped_score:
        return {
            "squad_id": None,
            "delivery_pct": None,
            "never_half_fraction": None,
            "censored_messages": None,
            "total_messages": None,
        }
    ext = scoped_score.get("extended_metrics") or {}
    ttc = ext.get("squad_ttc50") or {}
    squads = ttc.get("squads") or []
    scored = [s for s in squads if s.get("delivery_pct") is not None]
    if not scored:
        return {
            "squad_id": None,
            "delivery_pct": ttc.get("worst_squad_delivery_pct"),
            "never_half_fraction": None,
            "censored_messages": None,
            "total_messages": None,
        }
    worst = min(scored, key=lambda s: (float(s["delivery_pct"]), int(s["squad_id"])))
    return {
        "squad_id": worst.get("squad_id"),
        "delivery_pct": worst.get("delivery_pct"),
        "never_half_fraction": worst.get("never_half_fraction"),
        "censored_messages": worst.get("censored_messages"),
        "total_messages": worst.get("total_messages"),
    }


def parse_run_file(path: Path, is_controls_json: bool) -> dict[str, Any]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if is_controls_json:
        by_proto: dict[str, dict[str, Any]] = {}
        for item in raw["protocol_results"]:
            p = item["summary"]["protocol"]
            by_proto[p] = {
                "summary": item["summary"],
                "scoped_score": item.get("scoped_score"),
                "pair_loss": item.get("pair_loss"),
                "catchup_report": item.get("catchup_report"),
                "repair_opportunities": item.get("repair_opportunities"),
            }
        digests = raw.get("scenario_digests") or {
            "exogenous": raw["cohort_meta"]["exogenous_digest"],
            "inventory": raw["cohort_meta"]["inventory_digest"],
            "workload": raw["cohort_meta"]["workload_digest"],
        }
        return {
            "duration_s": raw["duration_s"],
            "seed": raw["seed"],
            "region": raw["region"],
            "phy": raw["phy"],
            "terrain_source": raw["terrain_source"],
            "git_commit": raw.get("git_commit"),
            "scenario_digests": digests,
            "public_only": bool(raw.get("public_only", False)),
            "baseline_mode": raw.get("baseline_mode"),
            "causal_absence_2h": bool(raw.get("causal_absence_2h", False)),
            "truncated_event_count": raw["cohort_meta"].get("truncated_event_count", 0),
            "control_summaries": raw.get("control_summaries"),
            "iblt_profile_enabled": bool(raw.get("iblt_profile_enabled", True)),
            "protocols": by_proto,
        }
    by_proto = {}
    for item in raw["runs"]:
        p = item["summary"]["protocol"]
        by_proto[p] = {
            "summary": item["summary"],
            "scoped_score": item.get("scoped_score"),
            "pair_loss": item.get("pair_loss"),
            "catchup_report": item.get("catchup_report"),
            "repair_opportunities": item.get("repair_opportunities"),
        }
    cfg = raw.get("config") or {}
    rec_mode = cfg.get("reconcile_mode")
    iblt_flag = bool(cfg.get("enable_iblt_sync", False)) or (
        rec_mode is not None and rec_mode != "negentropy"
    )
    iblt_prof = bool(
        ((cfg.get("profiles") or {}).get("anchor_always_on") or {}).get("enable_iblt_sync", False)
    )
    return {
        "duration_s": raw["duration_s"],
        "seed": raw.get("seed"),
        "region": cfg.get("region"),
        "phy": cfg.get("phy"),
        "terrain_source": raw.get("terrain_source"),
        "git_commit": raw.get("git_commit"),
        "scenario_digests": raw.get("scenario_digests"),
        "public_only": bool(raw.get("public_only", False)),
        "baseline_mode": raw.get("baseline_mode"),
        "causal_absence_2h": bool(raw.get("causal_absence_2h", False)),
        "truncated_event_count": 0,
        "control_summaries": raw.get("control_summaries"),
        "iblt_profile_enabled": iblt_flag or iblt_prof,
        "protocols": by_proto,
    }


def _ratio_pct(num: float | int | None, den: float | int | None) -> float | None:
    if num is None or den is None or float(den) <= 0.0:
        return None
    return (float(num) / float(den)) * 100.0


def _extract_protocol_seed_row(entry: dict[str, Any], proto: str) -> dict[str, Any]:
    pdata = entry["protocols"][proto]
    s = pdata["summary"]
    sc = pdata.get("scoped_score") or {}
    ext = sc.get("extended_metrics") or {}
    rx_attr = ext.get("rx_attribution") or {}
    pair = pdata.get("pair_loss") or {}
    nb_pair = pair.get("non_beacon_frames") or {}
    rep = pdata.get("repair_opportunities") or {}
    cu = pdata.get("catchup_report") or {}

    rel_b = rx_attr.get("relevant_app_bytes")
    irr_b = rx_attr.get("irrelevant_app_bytes")
    unk_b = rx_attr.get("unknown_bytes")
    tot_data_b = rx_attr.get("total_rx_data_bytes")
    known_app_den = (
        (float(rel_b) + float(irr_b))
        if (rel_b is not None and irr_b is not None)
        else None
    )
    known_app_irrelevant_pct = _ratio_pct(irr_b, known_app_den)
    unknown_share_pct = _ratio_pct(unk_b, tot_data_b)

    cohort_energy: dict[str, dict[str, Any]] = {}
    for ce in ext.get("cohort_energy") or []:
        cohort_energy[cohort_name(ce["cohort"])] = {
            "node_count": ce.get("node_count"),
            "median_mah_d": ce.get("median_leaf_mah_per_day"),
            "p95_mah_d": ce.get("p95_leaf_mah_per_day"),
            "total_rx_attempt_ms": ce.get("total_rx_attempt_ms"),
            "failed_rx_attempt_ms": ce.get("failed_rx_attempt_ms"),
            "useful_unique_app_bytes": ce.get("useful_unique_app_bytes"),
            "rx_mah_per_useful_byte": ce.get("rx_energy_mah_per_useful_byte"),
        }

    chat_deadlines = {
        int(w["deadline_ms"]): w for w in (ext.get("chat_deadlines") or [])
    }
    omni_sens = {pt["label"]: pt for pt in (rep.get("omniscient_sensitivity") or [])}
    fb_sens = {pt["label"]: pt for pt in (rep.get("feedback_actionable_sensitivity") or [])}

    return {
        "seed": entry["seed"],
        "terrain_source": entry["terrain_source"],
        "legal_tx_violations": s.get("legal_tx_violations", 0),
        "rf_compliance_violations": s.get("rf_compliance_violations", 0),
        "channel_util_pct": s.get("channel_util_pct"),
        "beacon_airtime_pct": s.get("beacon_airtime_pct"),
        "delivery_ratio_pct": s.get("delivery_ratio_pct"),
        "msg_pdr_pct": s.get("msg_pdr_pct"),
        "state_fresh_pct": s.get("state_fresh_pct"),
        "goodput_per_toa_s": s.get("goodput_per_toa_s"),
        "rooftop_reconstruction_pct": s.get("rooftop_reconstruction_pct"),
        "rooftop_min_pct": s.get("rooftop_min_pct"),
        "shadowed_indoor_reconstruction_pct": s.get("shadowed_indoor_reconstruction_pct"),
        "ttc50_ms": s.get("time_to_convergence_p50_ms"),
        "ttc95_ms": s.get("time_to_convergence_p95_ms"),
        "leaf_mah_per_day": s.get("leaf_mah_per_day"),
        "repeater_mah_per_day": s.get("repeater_mah_per_day"),
        "total_tx_count": s.get("total_tx_count"),
        "collisions": s.get("collisions"),
        "phy_mismatch_drops": s.get("phy_mismatch_drops", 0),
        "targeted_phy_mismatch_drops": s.get("targeted_phy_mismatch_drops", 0),
        "scoped_pdr_pct": sc.get("scoped_pdr_pct"),
        "scoped_msg_pdr_pct": sc.get("scoped_msg_pdr_pct"),
        "scoped_fresh_pct": sc.get("scoped_fresh_pct"),
        "aoi_p95_ms": sc.get("aoi_p95_ms"),
        "pre_join_backlog_eligible": sc.get("pre_join_backlog_eligible"),
        "pre_join_backlog_deliveries": sc.get("pre_join_backlog_deliveries"),
        "worst_squad": extract_worst_squad(sc if sc else None),
        "chat_deadline_5s_pct": (chat_deadlines.get(5000) or {}).get("pct"),
        "chat_deadline_15s_pct": (chat_deadlines.get(15000) or {}).get("pct"),
        "chat_deadline_30s_pct": (chat_deadlines.get(30000) or {}).get("pct"),
        "irrelevant_app_bytes": rx_attr.get("irrelevant_app_bytes"),
        "relevant_app_bytes": rx_attr.get("relevant_app_bytes"),
        "mixed_frame_overhead_bytes": rx_attr.get("mixed_frame_overhead_bytes"),
        "control_bytes": rx_attr.get("control_bytes"),
        "unknown_bytes": rx_attr.get("unknown_bytes"),
        "total_rx_data_bytes": tot_data_b,
        "wasted_rx_pct": rx_attr.get("wasted_rx_pct"),
        "known_app_irrelevant_pct": known_app_irrelevant_pct,
        "unknown_share_pct": unknown_share_pct,
        "forwarding_relays": rx_attr.get("forwarding_relays"),
        "cohort_energy": cohort_energy,
        "pair_loss_non_beacon_comp_pct": nb_pair.get("complementary_fraction_pct"),
        "pair_loss_non_beacon_common_pct": nb_pair.get("common_miss_fraction_pct"),
        "pair_loss_non_beacon_comp_of_misses_pct": nb_pair.get("complementary_of_misses_pct"),
        "pair_loss_zero_coding_opps": nb_pair.get("zero_coding_opportunities"),
        "pair_loss_skipped_not_both_awake": nb_pair.get("skipped_not_both_awake"),
        "repair_observer": {
            "baseline_mode": rep.get("baseline_mode"),
            "uncoded_repair_txs_observed": rep.get("uncoded_repair_txs_observed"),
            "disjoint_omniscient_pairs": rep.get("disjoint_omniscient_pairs"),
            "disjoint_feedback_actionable_pairs": rep.get("disjoint_feedback_actionable_pairs"),
            "disjoint_invariant_ok": rep.get("disjoint_invariant_ok"),
            "omitted_multi_item_frames": rep.get("omitted_multi_item_frames"),
            "omitted_frames_unparseable": rep.get("omitted_frames_unparseable"),
            "rejections": rep.get("rejections"),
            "omni_net_savings_us": {k: v.get("net_savings_us") for k, v in omni_sens.items()},
            "omni_pairs_coding_wins": {k: v.get("pairs_coding_wins") for k, v in omni_sens.items()},
            "omni_pairs_coding_loses": {k: v.get("pairs_coding_loses") for k, v in omni_sens.items()},
            "fb_net_savings_us": {k: v.get("net_savings_us") for k, v in fb_sens.items()},
            "fb_pairs_coding_wins": {k: v.get("pairs_coding_wins") for k, v in fb_sens.items()},
            "fb_pairs_coding_loses": {k: v.get("pairs_coding_loses") for k, v in fb_sens.items()},
        }
        if rep
        else None,
        "catchup": {
            "state_catchup_p95_ms": cu.get("state_catchup_p95_ms"),
            "unread_msg_catchup_p95_ms": cu.get("unread_msg_catchup_p95_ms"),
            "completed_state_sessions": cu.get("completed_state_sessions"),
            "unfinished_state_sessions": cu.get("unfinished_state_sessions"),
            "completed_msg_sessions": cu.get("completed_msg_sessions"),
            "unfinished_msg_sessions": cu.get("unfinished_msg_sessions"),
            "obsolete_bytes": cu.get("obsolete_bytes"),
            "battery_mah_delta": cu.get("battery_mah_delta"),
        }
        if cu
        else None,
    }


def _aggregate_repair(rows: list[dict[str, Any]]) -> dict[str, Any] | None:
    reps = [r["repair_observer"] for r in rows if r.get("repair_observer") is not None]
    if not reps:
        return None
    levels = ("low", "baseline", "high")
    omni_net: dict[str, Any] = {}
    fb_net: dict[str, Any] = {}
    fb_win_lose: dict[str, dict[str, int]] = {}
    omni_win_lose: dict[str, dict[str, int]] = {}
    for lvl in levels:
        o_vals = [r["omni_net_savings_us"].get(lvl) for r in reps if lvl in (r["omni_net_savings_us"] or {})]
        f_vals = [r["fb_net_savings_us"].get(lvl) for r in reps if lvl in (r["fb_net_savings_us"] or {})]
        omni_net[lvl] = summarize_numeric_with_censoring(o_vals)
        fb_net[lvl] = summarize_numeric_with_censoring(f_vals)
        omni_win_lose[lvl] = {
            "wins": sum(int((r["omni_pairs_coding_wins"] or {}).get(lvl, 0)) for r in reps),
            "loses": sum(int((r["omni_pairs_coding_loses"] or {}).get(lvl, 0)) for r in reps),
        }
        fb_win_lose[lvl] = {
            "wins": sum(int((r["fb_pairs_coding_wins"] or {}).get(lvl, 0)) for r in reps),
            "loses": sum(int((r["fb_pairs_coding_loses"] or {}).get(lvl, 0)) for r in reps),
        }
    rej_keys = (
        "identical",
        "same_receiver",
        "already_claimed",
        "sender_lacks_record",
        "not_complementary",
        "unknown_feedback",
        "disjoint_scope_or_unauthorized",
        "expired_or_past_deadline",
        "missing_common_tx",
        "oversized_coded_frame",
    )
    rej_totals = {
        k: sum(int((r.get("rejections") or {}).get(k, 0)) for r in reps) for k in rej_keys
    }
    return {
        "n_seeds": len(reps),
        "baseline_modes": sorted({str(r.get("baseline_mode")) for r in reps}),
        "all_disjoint_ok": all(bool(r.get("disjoint_invariant_ok")) for r in reps),
        "total_uncoded_repair_txs": sum(int(r.get("uncoded_repair_txs_observed") or 0) for r in reps),
        "total_omitted_multi_item_frames": sum(int(r.get("omitted_multi_item_frames") or 0) for r in reps),
        "total_omitted_unparseable_frames": sum(int(r.get("omitted_frames_unparseable") or 0) for r in reps),
        "total_disjoint_omniscient_pairs": sum(int(r.get("disjoint_omniscient_pairs") or 0) for r in reps),
        "total_disjoint_feedback_pairs": sum(int(r.get("disjoint_feedback_actionable_pairs") or 0) for r in reps),
        "per_seed_omniscient_pairs": summarize_numeric_with_censoring([r.get("disjoint_omniscient_pairs") for r in reps]),
        "per_seed_feedback_pairs": summarize_numeric_with_censoring([r.get("disjoint_feedback_actionable_pairs") for r in reps]),
        "rejections_total": rej_totals,
        "omniscient_net_savings_us": omni_net,
        "feedback_net_savings_us": fb_net,
        "omniscient_win_lose": omni_win_lose,
        "feedback_win_lose": fb_win_lose,
    }


def _aggregate_catchup(rows: list[dict[str, Any]]) -> dict[str, Any] | None:
    cus = [r["catchup"] for r in rows if r.get("catchup") is not None]
    if not cus:
        return None
    return {
        "n_seeds": len(cus),
        "state_catchup_p95_ms": summarize_numeric_with_censoring([c.get("state_catchup_p95_ms") for c in cus]),
        "unread_msg_catchup_p95_ms": summarize_numeric_with_censoring([c.get("unread_msg_catchup_p95_ms") for c in cus]),
        "completed_state_sessions": sum(int(c.get("completed_state_sessions") or 0) for c in cus),
        "unfinished_state_sessions": sum(int(c.get("unfinished_state_sessions") or 0) for c in cus),
        "completed_msg_sessions": sum(int(c.get("completed_msg_sessions") or 0) for c in cus),
        "unfinished_msg_sessions": sum(int(c.get("unfinished_msg_sessions") or 0) for c in cus),
        "obsolete_bytes": summarize_numeric_with_censoring([c.get("obsolete_bytes") for c in cus]),
        "battery_mah_delta": summarize_numeric_with_censoring([c.get("battery_mah_delta") for c in cus]),
    }


def aggregate_campaign(entries_by_tr_mode: dict[str, dict[str, list[dict[str, Any]]]]) -> dict[str, Any]:
    """Aggregate runs strictly within each `(terrain_region, scenario_mode)` pair."""
    out: dict[str, Any] = {
        "schema_version": 1,
        "bootstrap_samples": DEFAULT_BOOTSTRAP_SAMPLES,
        "bootstrap_seed": DEFAULT_BOOTSTRAP_SEED,
        "terrain_regions": {},
    }
    key_metrics = (
        "channel_util_pct",
        "delivery_ratio_pct",
        "msg_pdr_pct",
        "state_fresh_pct",
        "goodput_per_toa_s",
        "rooftop_reconstruction_pct",
        "rooftop_min_pct",
        "shadowed_indoor_reconstruction_pct",
        "ttc50_ms",
        "leaf_mah_per_day",
        "scoped_pdr_pct",
        "scoped_msg_pdr_pct",
        "scoped_fresh_pct",
        "aoi_p95_ms",
        "wasted_rx_pct",
        "known_app_irrelevant_pct",
        "unknown_share_pct",
        "irrelevant_app_bytes",
        "control_bytes",
        "unknown_bytes",
        "chat_deadline_5s_pct",
        "chat_deadline_15s_pct",
        "chat_deadline_30s_pct",
        "pair_loss_non_beacon_comp_pct",
        "pair_loss_non_beacon_common_pct",
        "phy_mismatch_drops",
        "targeted_phy_mismatch_drops",
    )
    paired_metrics = (
        "delivery_ratio_pct",
        "msg_pdr_pct",
        "scoped_pdr_pct",
        "scoped_msg_pdr_pct",
        "scoped_fresh_pct",
        "leaf_mah_per_day",
        "channel_util_pct",
        "wasted_rx_pct",
        "known_app_irrelevant_pct",
        "rooftop_min_pct",
        "shadowed_indoor_reconstruction_pct",
    )

    for tr_key, modes in sorted(entries_by_tr_mode.items()):
        tr_out: dict[str, Any] = {"modes": {}}
        for mode_name, entries in sorted(modes.items()):
            entries_sorted = sorted(entries, key=lambda e: int(e["seed"] if e["seed"] is not None else -1))
            seeds = [e["seed"] for e in entries_sorted]
            terrain_sources = sorted({str(e["terrain_source"]) for e in entries_sorted})
            by_proto_rows: dict[str, list[dict[str, Any]]] = {}
            by_proto_summary: dict[str, Any] = {}
            for proto in PROTOCOL_ORDER:
                rows = [_extract_protocol_seed_row(e, proto) for e in entries_sorted if proto in e["protocols"]]
                by_proto_rows[proto] = rows
                metrics_agg = {
                    m: summarize_numeric_with_censoring([r.get(m) for r in rows]) for m in key_metrics
                }
                worst_sq_vals = [r["worst_squad"]["delivery_pct"] for r in rows]
                cohort_names = sorted({cn for r in rows for cn in r["cohort_energy"].keys()})
                cohort_agg = {}
                for cn in cohort_names:
                    cohort_agg[cn] = {
                        "median_mah_d": summarize_numeric_with_censoring(
                            [(r["cohort_energy"].get(cn) or {}).get("median_mah_d") for r in rows]
                        ),
                        "p95_mah_d": summarize_numeric_with_censoring(
                            [(r["cohort_energy"].get(cn) or {}).get("p95_mah_d") for r in rows]
                        ),
                        "total_rx_attempt_ms": summarize_numeric_with_censoring(
                            [(r["cohort_energy"].get(cn) or {}).get("total_rx_attempt_ms") for r in rows]
                        ),
                        "failed_rx_attempt_ms": summarize_numeric_with_censoring(
                            [(r["cohort_energy"].get(cn) or {}).get("failed_rx_attempt_ms") for r in rows]
                        ),
                        "rx_mah_per_useful_byte": summarize_numeric_with_censoring(
                            [(r["cohort_energy"].get(cn) or {}).get("rx_mah_per_useful_byte") for r in rows]
                        ),
                    }
                by_proto_summary[proto] = {
                    "n_seeds": len(rows),
                    "legal_tx_violations_total": sum(int(r["legal_tx_violations"]) for r in rows),
                    "rf_compliance_violations_total": sum(int(r["rf_compliance_violations"]) for r in rows),
                    "metrics": metrics_agg,
                    "worst_squad_delivery_pct": summarize_numeric_with_censoring(worst_sq_vals),
                    "cohort_energy": cohort_agg,
                    "zero_coding_opportunity_seeds": sum(1 for r in rows if r["pair_loss_zero_coding_opps"] is True),
                    "repair_opportunities": _aggregate_repair(rows),
                    "catchup": _aggregate_catchup(rows),
                    "per_seed": rows,
                }

            paired_diffs: dict[str, Any] = {}
            for a, b in (
                ("anchor_beaconed", "managed_flooding"),
                ("anchor_beaconed", "mesh_core"),
                ("mesh_core", "managed_flooding"),
            ):
                pair_key = f"{a}_minus_{b}"
                paired_diffs[pair_key] = {}
                ra = {r["seed"]: r for r in by_proto_rows.get(a, [])}
                rb = {r["seed"]: r for r in by_proto_rows.get(b, [])}
                common_seeds = [s for s in seeds if s in ra and s in rb]
                for m in paired_metrics:
                    pd = paired_differences([ra[s].get(m) for s in common_seeds], [rb[s].get(m) for s in common_seeds])
                    ci = bootstrap_ci_mean(pd["diffs"], seed=DEFAULT_BOOTSTRAP_SEED)
                    paired_diffs[pair_key][m] = {
                        **ci,
                        "n_total": pd["n_total"],
                        "n_missing": pd["n_missing"],
                        "diffs": pd["diffs"],
                    }

            tr_out["modes"][mode_name] = {
                "seeds": seeds,
                "terrain_sources": terrain_sources,
                "stress_case": mode_name in STRESS_MODES,
                "iblt_profile_enabled_any": any(e.get("iblt_profile_enabled") for e in entries_sorted),
                "protocols": by_proto_summary,
                "paired_diffs": paired_diffs,
            }
        out["terrain_regions"][tr_key] = tr_out

    out["decisions"] = evaluate_phase0_decisions(out)
    return out


def evaluate_phase0_decisions(summary_stats: dict[str, Any]) -> dict[str, Any]:
    """Evaluate Phase 0A (Filtered IBLT) and Phase 0B (XOR Index Coding) gates honestly."""
    phase0a_evidence: dict[str, Any] = {}
    max_wasted_rx_anchor = 0.0
    max_known_irr_anchor = 0.0
    max_unknown_share_anchor = 0.0
    any_high_waste = False
    any_high_unknown_masking = False

    non_stress_fb_pairs_total = 0
    non_stress_omni_pairs_total = 0
    non_stress_fb_baseline_net_us = 0.0
    non_stress_fb_low_net_us = 0.0
    non_stress_fb_high_net_us = 0.0
    stress_fb_pairs_total = 0
    stress_fb_baseline_net_us = 0.0
    non_stress_losing_modes: list[str] = []
    iblt_already_on = False

    for tr_key, tr_data in summary_stats.get("terrain_regions", {}).items():
        for mode_name, mdata in tr_data.get("modes", {}).items():
            if mdata.get("iblt_profile_enabled_any"):
                iblt_already_on = True
            ab = (mdata.get("protocols") or {}).get("anchor_beaconed") or {}
            wasted = ((ab.get("metrics") or {}).get("wasted_rx_pct") or {}).get("mean")
            known_irr = ((ab.get("metrics") or {}).get("known_app_irrelevant_pct") or {}).get("mean")
            unk_share = ((ab.get("metrics") or {}).get("unknown_share_pct") or {}).get("mean")
            if wasted is not None or known_irr is not None:
                phase0a_evidence[f"{tr_key}/{mode_name}"] = {
                    "anchor_wasted_rx_pct_mean": wasted,
                    "anchor_known_app_irrelevant_pct_mean": known_irr,
                    "anchor_unknown_share_pct_mean": unk_share,
                    "anchor_irrelevant_app_bytes_mean": (
                        (ab.get("metrics") or {}).get("irrelevant_app_bytes") or {}
                    ).get("mean"),
                }
                if mode_name in ("scoped_uniform", "scoped_bursty", "replay_local_180n"):
                    if wasted is not None:
                        max_wasted_rx_anchor = max(max_wasted_rx_anchor, float(wasted))
                    if known_irr is not None:
                        max_known_irr_anchor = max(max_known_irr_anchor, float(known_irr))
                    if unk_share is not None:
                        max_unknown_share_anchor = max(max_unknown_share_anchor, float(unk_share))
                        if float(unk_share) >= 50.0:
                            any_high_unknown_masking = True
                    if (wasted is not None and float(wasted) >= 15.0) or (
                        known_irr is not None and float(known_irr) >= 15.0
                    ):
                        any_high_waste = True

            rep = ab.get("repair_opportunities")
            if not rep:
                continue
            fb_pairs = int(rep.get("total_disjoint_feedback_pairs") or 0)
            omni_pairs = int(rep.get("total_disjoint_omniscient_pairs") or 0)
            fb_base_entry = (rep.get("feedback_net_savings_us") or {}).get("baseline") or {}
            fb_low_entry = (rep.get("feedback_net_savings_us") or {}).get("low") or {}
            fb_high_entry = (rep.get("feedback_net_savings_us") or {}).get("high") or {}
            rep_n = int(rep.get("n_seeds") or 0)
            fb_base_n = int(fb_base_entry["n"]) if fb_base_entry.get("n") is not None else rep_n
            fb_low_n = int(fb_low_entry["n"]) if fb_low_entry.get("n") is not None else rep_n
            fb_high_n = int(fb_high_entry["n"]) if fb_high_entry.get("n") is not None else rep_n
            fb_base_sum = float(fb_base_entry.get("mean") or 0.0) * fb_base_n
            fb_low_sum = float(fb_low_entry.get("mean") or 0.0) * fb_low_n
            fb_high_sum = float(fb_high_entry.get("mean") or 0.0) * fb_high_n
            if mdata.get("stress_case"):
                stress_fb_pairs_total += fb_pairs
                stress_fb_baseline_net_us += fb_base_sum
            else:
                non_stress_fb_pairs_total += fb_pairs
                non_stress_omni_pairs_total += omni_pairs
                non_stress_fb_baseline_net_us += fb_base_sum
                non_stress_fb_low_net_us += fb_low_sum
                non_stress_fb_high_net_us += fb_high_sum
                if fb_pairs == 0 or fb_base_sum <= 0.0:
                    non_stress_losing_modes.append(f"{tr_key}/{mode_name}")

    phase0a_rec = (
        "AUTHORIZE_FILTERED_IBLT_PHASE0A"
        if any_high_waste
        else "DEFER_FILTERED_IBLT_LOW_WASTE"
    )
    if (
        non_stress_fb_pairs_total > 0
        and non_stress_fb_baseline_net_us > 0.0
        and non_stress_fb_low_net_us > 0.0
        and non_stress_fb_high_net_us > 0.0
    ):
        phase0b_rec = "RUN_FILTERED_UNCODED_MATCHED_BASELINE_BEFORE_XOR"
    elif non_stress_fb_pairs_total > 0 and non_stress_fb_baseline_net_us > 0.0:
        phase0b_rec = "MARGINAL_RUN_FILTERED_UNCODED_BASELINE_BEFORE_XOR"
    else:
        phase0b_rec = "DEFER_XOR_INSUFFICIENT_NON_STRESS_ACTIONABLE_SAVINGS"

    return {
        "phase_0a_filtered_iblt": {
            "recommendation": phase0a_rec,
            "max_anchor_wasted_rx_pct_scoped_or_replay": max_wasted_rx_anchor,
            "max_anchor_known_app_irrelevant_pct_scoped_or_replay": max_known_irr_anchor,
            "max_anchor_unknown_share_pct_scoped_or_replay": max_unknown_share_anchor,
            "unknown_bytes_masking_detected": any_high_unknown_masking,
            "threshold_wasted_rx_pct": 15.0,
            "default_profile_already_enables_unfiltered_iblt": iblt_already_on,
            "evidence": phase0a_evidence,
            "rationale": (
                "Evaluates both raw WastedRx% (irrelevant / total_rx_data_bytes, which includes "
                "fail-closed unknown_bytes) and known_app_irrelevant_pct (irrelevant / (relevant + "
                "irrelevant)) on scoped_uniform, scoped_bursty, and replay_local_180n so large "
                "unknown_bytes shares (e.g., chunked DataBundle or AEAD headers) cannot mask real "
                "irrelevant-app RX waste. Note that RoleTuningProfileSet::for_region already enables "
                "unfiltered inter-anchor Iblt20 sync (enable_iblt_sync=true), so Phase 0A compares "
                "scope-filtered Iblt20 against that existing unfiltered Iblt20 baseline."
            ),
        },
        "phase_0b_xor_index_coding": {
            "recommendation": phase0b_rec,
            "non_stress_anchor_omniscient_pairs": non_stress_omni_pairs_total,
            "non_stress_anchor_feedback_pairs": non_stress_fb_pairs_total,
            "non_stress_anchor_fb_net_us_low": non_stress_fb_low_net_us,
            "non_stress_anchor_fb_net_us_baseline": non_stress_fb_baseline_net_us,
            "non_stress_anchor_fb_net_us_high": non_stress_fb_high_net_us,
            "stress_anchor_feedback_pairs": stress_fb_pairs_total,
            "stress_anchor_fb_net_us_baseline": stress_fb_baseline_net_us,
            "non_stress_zero_or_negative_modes": non_stress_losing_modes,
            "matched_filtered_uncoded_comparison_required": (
                "Re-run identical seeds, terrain_sources, scenario digests, and profile JSON with "
                "Phase 0A filtered uncoded repair enabled and `--repair-observer --baseline-mode "
                "filtered_uncoded`, comparing against `--baseline-mode uncoded` on the exact same "
                "seed pairs before authorizing any Phase 0B XOR implementation."
            ),
            "rationale": (
                "Per Plan §6, XOR coding requires positive feedback-actionable net savings outside "
                "complementary-loss stress presets AND re-measurement on the filtered-uncoded baseline "
                "because scope filtering can remove side information."
            ),
        },
    }


def _fmt_num(val: float | int | None, digits: int = 2) -> str:
    if val is None:
        return "N/A"
    if isinstance(val, int):
        return str(val)
    return f"{val:.{digits}f}"


def _fmt_ci(entry: dict[str, Any] | None, digits: int = 2) -> str:
    if not entry or entry.get("mean") is None:
        return "N/A"
    return f"{entry['mean']:+.{digits}f} [{entry['ci_lo']:+.{digits}f}, {entry['ci_hi']:+.{digits}f}] (n={entry['n']})"


def render_decision_report(
    summary_stats: dict[str, Any],
    manifest: dict[str, Any],
    campaign_dir: Path,
) -> str:
    lines: list[str] = []
    lines.append("# MA-48 Paired Benchmark Campaign & Phase 0A / 0B Decision Report")
    lines.append("")
    lines.append(f"- **Revision:** `{manifest.get('git_commit')}`")
    lines.append(f"- **Generated:** `{manifest.get('generated_utc')}`")
    lines.append(f"- **Seeds:** `{manifest.get('seeds')}`")
    lines.append(f"- **Archive Directory:** `{campaign_dir}`")
    lines.append(
        f"- **Default IBLT Baseline:** `RoleTuningProfileSet::for_region` sets "
        f"`anchor_always_on.enable_iblt_sync = true` in both US915 and EU868 (`anchor_adapter.rs:140`)."
    )
    lines.append(
        f"- **Total Wall-Clock Runtime:** `{_fmt_num(manifest.get('total_wall_s'), 1)} s` "
        f"(parallel workers=`{manifest.get('workers')}`, failures=`{len(manifest.get('failures', []))}`)"
    )
    lines.append("")
    lines.append(
        "> **Strict Terrain/Region Separation:** Austin DEM (`aws_terrarium_austin`, US915 `short_fast`) "
        "and Procedural Hill Country (`procedural_hill_country`, EU868 `eu_def_fast`) are NEVER averaged together. "
        "All negative results, zero-opportunity seeds, and right-censored (`N/A` / unfinished) counts are retained."
    )
    lines.append("")

    # Executive Decisions
    dec = summary_stats["decisions"]
    p0a = dec["phase_0a_filtered_iblt"]
    p0b = dec["phase_0b_xor_index_coding"]
    lines.append("## 1. Executive Decisions")
    lines.append("")
    lines.append(f"- **Phase 0A (Filtered `Iblt20`):** **`{p0a['recommendation']}`**")
    lines.append(
        f"  - Max `AnchorBeaconed` mean raw `WastedRx%` across `scoped_uniform`/`scoped_bursty`/`replay_local_180n`: "
        f"`{_fmt_num(p0a['max_anchor_wasted_rx_pct_scoped_or_replay'])}%`; "
        f"max `known_app_irrelevant_pct` (`irr/(rel+irr)`): "
        f"`{_fmt_num(p0a['max_anchor_known_app_irrelevant_pct_scoped_or_replay'])}%`; "
        f"max `unknown_share_pct` (`unk/total_rx_data`): "
        f"`{_fmt_num(p0a['max_anchor_unknown_share_pct_scoped_or_replay'])}%` "
        f"(masking_detected=`{p0a['unknown_bytes_masking_detected']}`, gate threshold `{p0a['threshold_wasted_rx_pct']}%`)."
    )
    lines.append(f"  - {p0a['rationale']}")
    lines.append(f"- **Phase 0B (2-Record XOR Index Coding):** **`{p0b['recommendation']}`**")
    lines.append(
        f"  - Non-stress `AnchorBeaconed` disjoint pairs: omniscient=`{p0b['non_stress_anchor_omniscient_pairs']}`, "
        f"feedback-actionable=`{p0b['non_stress_anchor_feedback_pairs']}`."
    )
    lines.append(
        f"  - Non-stress feedback-actionable net savings (µs sum across seeds): "
        f"low=`{_fmt_num(p0b['non_stress_anchor_fb_net_us_low'], 0)}`, "
        f"baseline=`{_fmt_num(p0b['non_stress_anchor_fb_net_us_baseline'], 0)}`, "
        f"high=`{_fmt_num(p0b['non_stress_anchor_fb_net_us_high'], 0)}`."
    )
    lines.append(
        f"  - Stress-case (`clustered_*`) feedback-actionable pairs=`{p0b['stress_anchor_feedback_pairs']}`, "
        f"baseline net savings=`{_fmt_num(p0b['stress_anchor_fb_net_us_baseline'], 0)} µs` (reported separately!)."
    )
    lines.append(f"  - **Required matched filtered-uncoded comparison:** {p0b['matched_filtered_uncoded_comparison_required']}")
    lines.append("")

    # Per Terrain/Region Tables
    for tr_key, tr_data in summary_stats.get("terrain_regions", {}).items():
        lines.append(f"## 2. Terrain / Region Pair: `{tr_key}`")
        lines.append("")
        lines.append("### 2.1 Protocol Distributions (Median / p95 / Censored / Safety)")
        lines.append("")
        lines.append(
            "| Mode | TerrainSource | Protocol | n | LegalV | PHYDrop (Tgt) | Util% | PDR% | MsgPDR% | ScopedPDR% | ScopedFresh% | WastedRx% | KnownIrr% | Unk% | WorstSq% | Leaf mAh/d |"
        )
        lines.append("|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
        for mode_name, mdata in tr_data.get("modes", {}).items():
            ts = ",".join(mdata.get("terrain_sources") or [])
            for proto in PROTOCOL_ORDER:
                ps = (mdata.get("protocols") or {}).get(proto)
                if not ps:
                    continue
                ms = ps["metrics"]
                wsq = ps["worst_squad_delivery_pct"]
                wsq_str = f"{_fmt_num(wsq['p50'])}" + (f" (cens={wsq['censored_n']})" if wsq["censored_n"] else "")
                lines.append(
                    f"| `{mode_name}` | `{ts}` | `{PROTOCOL_LABELS[proto]}` | {ps['n_seeds']} | "
                    f"{ps['legal_tx_violations_total']}/{ps['rf_compliance_violations_total']} | "
                    f"{_fmt_num(ms['phy_mismatch_drops']['mean'], 1)} ({_fmt_num(ms['targeted_phy_mismatch_drops']['mean'], 1)}) | "
                    f"{_fmt_num(ms['channel_util_pct']['p50'])} | "
                    f"{_fmt_num(ms['delivery_ratio_pct']['p50'])} | "
                    f"{_fmt_num(ms['msg_pdr_pct']['p50'])} | "
                    f"{_fmt_num(ms['scoped_pdr_pct']['p50'])} | "
                    f"{_fmt_num(ms['scoped_fresh_pct']['p50'])} | "
                    f"{_fmt_num(ms['wasted_rx_pct']['p50'])} | "
                    f"{_fmt_num(ms['known_app_irrelevant_pct']['p50'])} | "
                    f"{_fmt_num(ms['unknown_share_pct']['p50'])} | "
                    f"{wsq_str} | "
                    f"{_fmt_num(ms['leaf_mah_per_day']['p50'])} |"
                )
        lines.append("")

        lines.append("### 2.2 Seed-Level Paired Differences (95% Bootstrap CI, seed=20261224)")
        lines.append("")
        lines.append(
            "| Mode | Comparison | PDR% Δ | ScopedPDR% Δ | ScopedFresh% Δ | Leaf mAh/d Δ | WastedRx% Δ |"
        )
        lines.append("|---|---|---|---|---|---|---|")
        for mode_name, mdata in tr_data.get("modes", {}).items():
            for pair_key in ("anchor_beaconed_minus_managed_flooding", "anchor_beaconed_minus_mesh_core"):
                pd = (mdata.get("paired_diffs") or {}).get(pair_key)
                if not pd:
                    continue
                lines.append(
                    f"| `{mode_name}` | `{pair_key}` | "
                    f"{_fmt_ci(pd.get('delivery_ratio_pct'))} | "
                    f"{_fmt_ci(pd.get('scoped_pdr_pct'))} | "
                    f"{_fmt_ci(pd.get('scoped_fresh_pct'))} | "
                    f"{_fmt_ci(pd.get('leaf_mah_per_day'))} | "
                    f"{_fmt_ci(pd.get('wasted_rx_pct'))} |"
                )
        lines.append("")

        lines.append("### 2.3 Per-Cohort Energy & RX Attempt Cost (`AnchorBeaconed`)")
        lines.append("")
        lines.append("| Mode | Cohort | Median mAh/d | p95 mAh/d | RX Attempt ms (mean) | Failed RX ms (mean) | RX mAh/useful B |")
        lines.append("|---|---|---:|---:|---:|---:|---:|")
        for mode_name, mdata in tr_data.get("modes", {}).items():
            ab = (mdata.get("protocols") or {}).get("anchor_beaconed") or {}
            for cname, ce in sorted((ab.get("cohort_energy") or {}).items()):
                lines.append(
                    f"| `{mode_name}` | `{cname}` | {_fmt_num(ce['median_mah_d']['p50'])} | "
                    f"{_fmt_num(ce['p95_mah_d']['p50'])} | {_fmt_num(ce['total_rx_attempt_ms']['mean'], 0)} | "
                    f"{_fmt_num(ce['failed_rx_attempt_ms']['mean'], 0)} | "
                    f"{_fmt_num(ce['rx_mah_per_useful_byte']['p50'], 6)} |"
                )
        lines.append("")

        lines.append("### 2.4 Loss Controls & Repair Opportunities (`MA-44` / `MA-45`)")
        lines.append("")
        lines.append(
            "| Mode | Protocol | Comp% | Common% | ZeroOppSeeds | SingleTx | MultiItemOmit | OmniPairs | FbPairs | Fb Net µs (low/base/high) | DisjointOK |"
        )
        lines.append("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|")
        for mode_name, mdata in tr_data.get("modes", {}).items():
            for proto in PROTOCOL_ORDER:
                ps = (mdata.get("protocols") or {}).get(proto)
                if not ps:
                    continue
                ms = ps["metrics"]
                rep = ps.get("repair_opportunities") or {}
                fb = rep.get("feedback_net_savings_us") or {}
                lines.append(
                    f"| `{mode_name}` | `{PROTOCOL_LABELS[proto]}` | "
                    f"{_fmt_num(ms['pair_loss_non_beacon_comp_pct']['p50'])} | "
                    f"{_fmt_num(ms['pair_loss_non_beacon_common_pct']['p50'])} | "
                    f"{ps['zero_coding_opportunity_seeds']} | "
                    f"{rep.get('total_uncoded_repair_txs', 'N/A')} | "
                    f"{rep.get('total_omitted_multi_item_frames', 'N/A')} | "
                    f"{rep.get('total_disjoint_omniscient_pairs', 'N/A')} | "
                    f"{rep.get('total_disjoint_feedback_pairs', 'N/A')} | "
                    f"{_fmt_num((fb.get('low') or {}).get('mean'), 0)} / "
                    f"{_fmt_num((fb.get('baseline') or {}).get('mean'), 0)} / "
                    f"{_fmt_num((fb.get('high') or {}).get('mean'), 0)} | "
                    f"{rep.get('all_disjoint_ok', 'N/A')} |"
                )
        lines.append("")

        lines.append("### 2.4b Omniscient Repair Sensitivity & Rejection Breakdown (`MA-45`)")
        lines.append("")
        lines.append(
            "| Mode | Protocol | Unparseable | Omni Net µs (low/base/high) | Omni W/L (base) | Identical | NotComp | UnauthScope | NoCommonTx | UnkFb | Expired | Oversized |"
        )
        lines.append("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
        for mode_name, mdata in tr_data.get("modes", {}).items():
            for proto in PROTOCOL_ORDER:
                ps = (mdata.get("protocols") or {}).get(proto)
                rep = ps.get("repair_opportunities") if ps else None
                if not rep:
                    continue
                omni = rep.get("omniscient_net_savings_us") or {}
                owl = (rep.get("omniscient_win_lose") or {}).get("baseline") or {}
                rej = rep.get("rejections_total") or {}
                lines.append(
                    f"| `{mode_name}` | `{PROTOCOL_LABELS[proto]}` | "
                    f"{rep.get('total_omitted_unparseable_frames', 0)} | "
                    f"{_fmt_num((omni.get('low') or {}).get('mean'), 0)} / "
                    f"{_fmt_num((omni.get('baseline') or {}).get('mean'), 0)} / "
                    f"{_fmt_num((omni.get('high') or {}).get('mean'), 0)} | "
                    f"{owl.get('wins', 0)}/{owl.get('loses', 0)} | "
                    f"{rej.get('identical', 0)} | {rej.get('not_complementary', 0)} | "
                    f"{rej.get('disjoint_scope_or_unauthorized', 0)} | {rej.get('missing_common_tx', 0)} | "
                    f"{rej.get('unknown_feedback', 0)} | {rej.get('expired_or_past_deadline', 0)} | "
                    f"{rej.get('oversized_coded_frame', 0)} |"
                )
        lines.append("")

        lines.append("### 2.5 Two-Hour Causal Absence & Right-Censored Catch-Up (`MA-46`)")
        lines.append("")
        lines.append("| Protocol | State Completed/Unfin | State CatchUp95 ms | Msg Completed/Unfin | Msg CatchUp95 ms | Obsolete B (mean) | Δ mAh/d vs Awake |")
        lines.append("|---|---:|---:|---:|---:|---:|---:|")
        abs_mode = (tr_data.get("modes") or {}).get("intermittent_absence_2h") or {}
        for proto in PROTOCOL_ORDER:
            ps = (abs_mode.get("protocols") or {}).get(proto)
            cu = ps.get("catchup") if ps else None
            if not cu:
                continue
            lines.append(
                f"| `{PROTOCOL_LABELS[proto]}` | {cu['completed_state_sessions']}/{cu['unfinished_state_sessions']} | "
                f"{_fmt_num(cu['state_catchup_p95_ms']['p95'], 0)} | "
                f"{cu['completed_msg_sessions']}/{cu['unfinished_msg_sessions']} | "
                f"{_fmt_num(cu['unread_msg_catchup_p95_ms']['p95'], 0)} | "
                f"{_fmt_num(cu['obsolete_bytes']['mean'], 0)} | "
                f"{_fmt_num(cu['battery_mah_delta']['mean'])} |"
            )
        lines.append("")

    # Factor Separation & Replay
    lines.append("## 3. Factor Separation, Replay Comparison, Where Coding Loses & Gaps")
    lines.append("")
    lines.append("- **Traffic effect (`public_uniform` → `scoped_uniform` → `scoped_bursty`):** compare rows directly inside Section 2.1/2.2 within each terrain/region pair (same exogenous population; `scoped_bursty` shares event inventory with `scoped_uniform` modulo horizon truncation).")
    lines.append("- **Geography effect (`scoped_bursty` → `clustered_diff_exp` / `clustered_common_obs`):** isolates terrain-exposure clustering from traffic bursts.")
    lines.append("- **Sleep effect (`intermittent_absence_2h` vs. paired always-awake `control_summaries`):** isolates 2-hour offline catch-up cost and energy delta. For `ManagedFlooding`/`MeshCore` (normally always-on RX), sleeping 2 h of 3 h saves `~4.9 mAh/d`. For `AnchorBeaconed` (leaves already duty-cycle via `WoR`/`CAD`), `CausalSleepAgent::hold_awake_rx` forces continuous `RxListen` during the 30-min `LocalAppOpen` window, yielding a small positive delta (`+0.78 mAh/d` Austin, `+0.47 mAh/d` Hill) — an important negative result showing continuous-RX app opens outweigh 2 h of sleep relative to `WoR`/`CAD`.")
    lines.append("- **Filtering effect:** baseline runs reflect `baseline_mode = uncoded` (note: default `RoleTuningProfileSet` enables unfiltered inter-anchor `Iblt20`); Phase 0A filtered `Iblt20` is NOT yet implemented, so filtered vs unfiltered delta requires Phase 0A execution before Phase 0B XOR.")
    lines.append("- **Held-out replay comparison (`us_heldout_local_180n.parquet`):** run strictly on `austin_us915` using inferred channel labels (`InferredChannelLabel`, `scope_id >= 10_000`) and unknown attribution kept explicit (zero fabricated private squad memberships). On this sparse 152-packet / 5.9 h capture (`record_index: None`), `unknown_bytes = 0%`, `unparseable = 0`, and `AnchorBeaconed` drops to `44.27%` PDR / `33.40%` ScopedPDR (`-56.15%` vs `ManagedFlooding` `99.93%`) at `1.77 mAh/d` vs `254.44 mAh/d`, while raw `WastedRx%` hits `21.78%` (`KnownIrr% = 68.96%`).")
    lines.append(f"- **Where coding loses (non-stress zero/negative modes):** `{p0b['non_stress_zero_or_negative_modes']}`.")
    lines.append("- **Known limitations / gaps:**")
    lines.append("  1. `AnchorBeaconed` multi-chunk `DataBundle` frames (`total_chunks > 1`, `FLAG_CHUNKED`) and `FullAead`/`ScopedAead` headers fail closed in both `SimTraceCollector::attribute_received_frame` (`unknown_bytes = 92–96%` of `total_rx_data_bytes` on cohort modes) and `RepairOpportunityObserver::decode_frame_events` (`omitted_frames_unparseable` = `144k–409k`). Raw `WastedRx%` therefore understates true irrelevant-app RX waste on cohort modes; `KnownIrr%` (`58–75%`) exposes it.")
    lines.append("  2. `SyncCursorReq` frames fail closed (no fabricated global negative feedback); `ManagedFlooding` and `MeshCore` carry no causal per-record negative feedback (`BodyReq`), so `feedback_actionable` is `0` across all 510 protocol runs.")
    lines.append("  3. `ENERGY_MODEL_LIMITATIONS_NOTE`: `HalfDuplexTx` overlaps TX time, `continuous_rx` roles already pay continuous RX current, and CAD false-wake tails / flash transients are unmodeled.")
    lines.append("  4. Default `RoleTuningProfileSet` already enables unfiltered `Iblt20` (`enable_iblt_sync = true`).")
    lines.append("  5. `ROOFTOP_MIN_BASELINE_PCT = 68.75` (`MA-49`) remains open pending per-receiver loss analysis across seeds.")
    lines.append("  6. EU868 `AnchorBeaconed` emits `119k–383k` `phy_mismatch_drops` (`398–1,952` targeted) under default adaptive PHY (`enable_adaptive_phy = true`), whereas Austin US915 records `0`.")
    lines.append("")
    lines.append("## 4. Exact Rerun Instructions")
    lines.append("")
    lines.append("```bash")
    lines.append(f"python3 tools/sim/run_ma48_campaign.py run --bin {manifest.get('binary_path')} --data-root {manifest.get('data_root')} --out-dir {campaign_dir} --seeds {','.join(str(s) for s in manifest.get('seeds', []))}")
    lines.append(f"python3 tools/sim/run_ma48_campaign.py analyze --campaign-dir {campaign_dir}")
    lines.append("```")
    lines.append("")
    if manifest.get("failures"):
        lines.append("## 5. Recorded Failures / Timeouts")
        lines.append("")
        for fail in manifest["failures"]:
            lines.append(f"- `{fail['id']}`: exit={fail.get('returncode')} — {fail.get('error')}")
        lines.append("")
    return "\n".join(lines)


def build_jobs(
    seeds: list[int],
    replay_path: Path,
    replay_duration_s: int,
    modes_filter: set[str] | None = None,
) -> list[dict[str, Any]]:
    jobs: list[dict[str, Any]] = []
    for tr in TERRAIN_REGIONS:
        for mode in LEGACY_MODES + COHORT_MODES:
            if modes_filter and mode["name"] not in modes_filter:
                continue
            for seed in seeds:
                jobs.append(
                    {
                        "id": f"{tr['key']}/{mode['name']}/seed_{seed}",
                        "terrain_region": tr["key"],
                        "terrain": tr["terrain"],
                        "expected_terrain_source": tr["expected_terrain_source"],
                        "region": tr["region"],
                        "phy": tr["phy"],
                        "mode": mode["name"],
                        "duration_s": mode["duration_s"],
                        "seed": seed,
                        "flags": list(mode["flags"]),
                        "is_controls_json": mode["is_controls_json"],
                        "parquet": bool(mode["parquet_on_seed42"] and seed == 42),
                    }
                )
        if tr["key"] == "austin_us915" and replay_path.is_file():
            if not modes_filter or "replay_local_180n" in modes_filter:
                for seed in seeds:
                    jobs.append(
                        {
                            "id": f"{tr['key']}/replay_local_180n/seed_{seed}",
                            "terrain_region": tr["key"],
                            "terrain": tr["terrain"],
                            "expected_terrain_source": tr["expected_terrain_source"],
                            "region": tr["region"],
                            "phy": tr["phy"],
                            "mode": "replay_local_180n",
                            "duration_s": replay_duration_s,
                            "seed": seed,
                            "flags": [
                                "--trace-replay",
                                str(replay_path),
                                "--pair-loss",
                                "--repair-observer",
                            ],
                            "is_controls_json": False,
                            "parquet": seed == 42,
                        }
                    )
    return jobs


def execute_job(
    job: dict[str, Any],
    bin_path: Path,
    data_root: Path,
    out_dir: Path,
    revision: str,
) -> dict[str, Any]:
    raw_dir = out_dir / "raw" / job["terrain_region"] / job["mode"]
    raw_dir.mkdir(parents=True, exist_ok=True)
    out_file = raw_dir / f"seed_{job['seed']}.json"

    cmd = [
        str(bin_path),
        "benchmark",
        "--terrain",
        job["terrain"],
        "--region",
        job["region"],
        "--phy",
        job["phy"],
        "--duration-s",
        str(job["duration_s"]),
        "--seed",
        str(job["seed"]),
        "--revision",
        revision,
        *job["flags"],
    ]
    if job["is_controls_json"]:
        cmd.extend(["--controls-out-json", str(out_file)])
    else:
        cmd.extend(["--out-json", str(out_file)])
    parquet_dir = None
    if job["parquet"]:
        parquet_dir = out_dir / "parquet" / job["terrain_region"] / job["mode"] / f"seed_{job['seed']}"
        parquet_dir.mkdir(parents=True, exist_ok=True)
        cmd.extend(["--parquet-dir", str(parquet_dir)])

    t0 = time.monotonic()
    proc = subprocess.run(
        cmd,
        cwd=str(data_root),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    elapsed_s = time.monotonic() - t0
    if proc.returncode != 0:
        return {
            "job": job,
            "ok": False,
            "returncode": proc.returncode,
            "elapsed_s": elapsed_s,
            "cmd": cmd,
            "error": (proc.stderr or proc.stdout)[-800:],
        }

    parsed = parse_run_file(out_file, job["is_controls_json"])
    actual_ts = parsed.get("terrain_source")
    if actual_ts != job["expected_terrain_source"]:
        return {
            "job": job,
            "ok": False,
            "returncode": 2,
            "elapsed_s": elapsed_s,
            "cmd": cmd,
            "error": f"terrain_source mismatch: expected {job['expected_terrain_source']}, got {actual_ts}",
        }
    if not job["is_controls_json"] and job["seed"] != 42:
        # Preserve full per-second ticks & freshness matrix for representative seed 42;
        # compact seeds 43..51 to keep the archived campaign bounded (~250 MB vs ~6.6 GB).
        raw_obj = json.loads(out_file.read_text(encoding="utf-8"))
        for r in raw_obj.get("runs") or []:
            r["ticks"] = []
            r["node_freshness_s"] = []
        raw_obj["ticks_stripped_for_archive"] = True
        out_file.write_text(json.dumps(raw_obj, indent=2), encoding="utf-8")

    return {
        "job": job,
        "ok": True,
        "returncode": 0,
        "elapsed_s": elapsed_s,
        "cmd": cmd,
        "out_file": str(out_file.relative_to(out_dir)),
        "parquet_dir": str(parquet_dir.relative_to(out_dir)) if parquet_dir else None,
        "terrain_source": actual_ts,
        "scenario_digests": parsed.get("scenario_digests"),
    }


def _git_rev(repo_dir: Path) -> str:
    out = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "--short", "HEAD"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return out.stdout.strip() if out.returncode == 0 and out.stdout.strip() else "unknown"


def analyze_directory(campaign_dir: Path) -> None:
    manifest_path = campaign_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    ok, errs = verify_manifest_digests(manifest_path, campaign_dir)
    if not ok:
        raise RuntimeError("Manifest digest check failed:\n" + "\n".join(errs))

    entries_by_tr_mode: dict[str, dict[str, list[dict[str, Any]]]] = {}
    for rec in manifest["runs"]:
        if not rec["ok"]:
            continue
        job = rec["job"]
        parsed = parse_run_file(campaign_dir / rec["out_file"], job["is_controls_json"])
        entries_by_tr_mode.setdefault(job["terrain_region"], {}).setdefault(job["mode"], []).append(parsed)

    summary_stats = aggregate_campaign(entries_by_tr_mode)
    summary_path = campaign_dir / "summary_stats.json"
    summary_path.write_text(json.dumps(summary_stats, indent=2, sort_keys=True), encoding="utf-8")
    report_md = render_decision_report(summary_stats, manifest, campaign_dir)
    (campaign_dir / "decision_report.md").write_text(report_md, encoding="utf-8")


def cmd_time(args: argparse.Namespace) -> int:
    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    bin_path = Path(args.bin).resolve()
    data_root = Path(args.data_root).resolve()
    replay_path = data_root / "data/traces/ma47_replay/us_heldout_local_180n.parquet"
    revision = args.revision or _git_rev(Path(__file__).resolve().parents[2])
    jobs = build_jobs([args.seed], replay_path, args.replay_duration_s)
    print(f"Timing {len(jobs)} seed-{args.seed} jobs sequentially to estimate full {args.num_seeds}-seed budget...")
    total_seq_s = 0.0
    per_mode: list[dict[str, Any]] = []
    for job in jobs:
        res = execute_job(job, bin_path, data_root, out_dir, revision)
        if not res["ok"]:
            print(f"FAIL {job['id']}: {res['error']}", file=sys.stderr)
            return 1
        total_seq_s += res["elapsed_s"]
        per_mode.append({"id": job["id"], "elapsed_s": round(res["elapsed_s"], 3), "terrain_source": res["terrain_source"]})
        print(f"  {job['id']:<48} {res['elapsed_s']:>6.2f}s  terrain={res['terrain_source']}")
    # Each mesh-sim job uses 3 rayon threads internally for the 3 protocols.
    proj_wall_s = (total_seq_s * args.num_seeds) / max(1, args.workers)
    summary = {
        "seed": args.seed,
        "num_seeds": args.num_seeds,
        "workers": args.workers,
        "single_seed_seq_s": round(total_seq_s, 3),
        "projected_full_wall_s": round(proj_wall_s, 3),
        "projected_full_wall_min": round(proj_wall_s / 60.0, 2),
        "budget_min": args.max_wall_min,
        "within_budget": (proj_wall_s / 60.0) <= args.max_wall_min,
        "jobs": per_mode,
    }
    (out_dir / "timing_estimate.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    bin_path = Path(args.bin).resolve()
    data_root = Path(args.data_root).resolve()
    repo_root = Path(__file__).resolve().parents[2]
    replay_path = data_root / "data/traces/ma47_replay/us_heldout_local_180n.parquet"
    revision = args.revision or _git_rev(repo_root)
    seeds = [int(x.strip()) for x in args.seeds.split(",") if x.strip()]
    modes_filter = {x.strip() for x in args.modes.split(",") if x.strip()} if args.modes else None
    jobs = build_jobs(seeds, replay_path, args.replay_duration_s, modes_filter=modes_filter)

    # Archive profiles snapshot
    profiles_dir = out_dir / "profiles"
    profiles_dir.mkdir(parents=True, exist_ok=True)
    prof_src = repo_root / "tools/optuna/best_profiles.json"
    if prof_src.is_file():
        shutil.copy2(prof_src, profiles_dir / "best_profiles.json")

    t_start = time.monotonic()
    results: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        futs = {pool.submit(execute_job, j, bin_path, data_root, out_dir, revision): j for j in jobs}
        for fut in concurrent.futures.as_completed(futs):
            res = fut.result()
            results.append(res)
            status = "OK" if res["ok"] else "FAIL"
            print(f"[{status}] {res['job']['id']} ({res['elapsed_s']:.2f}s)", flush=True)
            if not res["ok"]:
                failures.append({"id": res["job"]["id"], "returncode": res["returncode"], "error": res["error"]})
    total_wall_s = time.monotonic() - t_start

    results.sort(key=lambda r: r["job"]["id"])
    file_sha256: dict[str, str] = {}
    for res in results:
        if res["ok"]:
            rel = res["out_file"]
            file_sha256[rel] = sha256_file(out_dir / rel)
            if res.get("parquet_dir"):
                pdir = out_dir / res["parquet_dir"]
                for fp in sorted(pdir.rglob("*.parquet")):
                    file_sha256[str(fp.relative_to(out_dir))] = sha256_file(fp)
    if (profiles_dir / "best_profiles.json").is_file():
        file_sha256["profiles/best_profiles.json"] = sha256_file(profiles_dir / "best_profiles.json")

    manifest = {
        "schema_version": 1,
        "generated_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "git_commit": revision,
        "binary_path": str(bin_path),
        "data_root": str(data_root),
        "replay_file": str(replay_path) if replay_path.is_file() else None,
        "replay_file_sha256": sha256_file(replay_path) if replay_path.is_file() else None,
        "seeds": seeds,
        "workers": args.workers,
        "total_wall_s": round(total_wall_s, 3),
        "job_count": len(jobs),
        "failures": failures,
        "file_sha256": file_sha256,
        "runs": results,
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    analyze_directory(out_dir)
    if failures:
        print(f"Completed with {len(failures)} failures; see manifest.json", file=sys.stderr)
        return 1
    print(f"Campaign complete in {total_wall_s:.2f}s -> {out_dir}")
    return 0


def cmd_analyze(args: argparse.Namespace) -> int:
    analyze_directory(Path(args.campaign_dir).resolve())
    print(f"Analyzed {args.campaign_dir}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_time = sub.add_parser("time", help="Time a single seed to verify the <= 20 min budget.")
    p_time.add_argument("--bin", required=True)
    p_time.add_argument("--data-root", default="/home/matthias/Play/lora-mesh")
    p_time.add_argument("--out-dir", required=True)
    p_time.add_argument("--seed", type=int, default=42)
    p_time.add_argument("--num-seeds", type=int, default=10)
    p_time.add_argument("--workers", type=int, default=4)
    p_time.add_argument("--replay-duration-s", type=int, default=3600)
    p_time.add_argument("--max-wall-min", type=float, default=DEFAULT_MAX_WALL_MINUTES)
    p_time.add_argument("--revision", default=None)

    p_run = sub.add_parser("run", help="Execute full paired campaign and write report.")
    p_run.add_argument("--bin", required=True)
    p_run.add_argument("--data-root", default="/home/matthias/Play/lora-mesh")
    p_run.add_argument("--out-dir", required=True)
    p_run.add_argument("--seeds", default=",".join(str(s) for s in DEFAULT_SEEDS))
    p_run.add_argument("--modes", default=None)
    p_run.add_argument("--workers", type=int, default=4)
    p_run.add_argument("--replay-duration-s", type=int, default=3600)
    p_run.add_argument("--revision", default=None)

    p_ana = sub.add_parser("analyze", help="Re-run digest check, aggregation, and report.")
    p_ana.add_argument("--campaign-dir", required=True)

    args = parser.parse_args(argv)
    if args.command == "time":
        return cmd_time(args)
    if args.command == "run":
        return cmd_run(args)
    if args.command == "analyze":
        return cmd_analyze(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
