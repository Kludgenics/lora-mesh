"""Optuna role-aware hyperparameter optimizer for Meshanthrope (`EU868` and `US915`).

Optimizes `RoleTuningProfileSet` (`anchor_always_on`, `micro_anchor_proxy`,
`leaf_handheld_battery`) across `sample_us_200n.jsonl` + synthetic `--inject-spammer`
scenarios by invoking `mesh-sim benchmark --profile-json <trial.json> --out-json <out.json>`.

Spec: `docs/10-prior-art-simulation-and-optuna.md` §1.4
Formal: `formal/quint/lora_reconcile.qnt` (`inv_beacon_airtime_under_half_pct`, `inv_regulatory_airtime_safe`)
"""

from __future__ import annotations

import argparse
import importlib
import json
import os
import subprocess
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

optuna: Any = importlib.import_module("optuna")

ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_BIN = ROOT / "target" / "release" / "mesh-sim"
DEFAULT_TRACE = ROOT / "data" / "traces" / "sample_us_200n.jsonl"
DEFAULT_OUT = Path(__file__).resolve().parent / "candidate_profiles.json"


def build_profile_from_trial(trial: Any, region: str) -> dict[str, Any]:
    """Sample bounded role-aware tuning knobs for `AnchorAlwaysOn`, `MicroAnchorProxy`, and `LeafHandheldBattery`."""
    # Ensure 8 cells * 31 ms / beacon_interval_s < 0.5% -> beacon_interval_s >= 50 s
    beacon_interval_s = trial.suggest_int("beacon_interval_s", 50, 90, step=5)
    if region == "eu868":
        inter_anchor_sync_interval_s = trial.suggest_int("inter_anchor_sync_interval_s", 14, 36, step=2)
    else:
        inter_anchor_sync_interval_s = trial.suggest_int("inter_anchor_sync_interval_s", 6, 28, step=2)

    bundle_max_items_per_frame = trial.suggest_int("bundle_max_items_per_frame", 10, 18, step=2)
    bundle_burst_cap = trial.suggest_int("bundle_burst_cap", 32, 128, step=8)
    disc_dwell_ms = trial.suggest_int("disc_dwell_ms", 600, 1200, step=100)
    p2_suppress_util_pct = trial.suggest_int("p2_suppress_util_pct", 36, 40)
    neg_mode1_split_k = trial.suggest_int("neg_mode1_split_k", 2, 8)

    upstream_sync_interval_s = trial.suggest_int("upstream_sync_interval_s", 8, 28, step=2)
    pull_backoff_ms = trial.suggest_int("pull_backoff_ms", 100, 400, step=20)
    max_bundle_burst = trial.suggest_int("max_bundle_burst", 24, 56, step=8)

    wor_cad_interval_ms = trial.suggest_int("wor_cad_interval_ms", 1500, 4000, step=500)
    cursor_backoff_base_ms = trial.suggest_int("cursor_backoff_base_ms", 40, 140, step=20)
    cursor_backoff_snr_scale_ms = trial.suggest_int("cursor_backoff_snr_scale_ms", 15, 50, step=5)
    anchor_hyst_db = round(trial.suggest_float("anchor_hyst_db", 1.5, 5.0, step=0.5), 2)
    uplink_retry_limit = trial.suggest_int("uplink_retry_limit", 2, 4)
    p2_defer_backoff_ms = trial.suggest_int("p2_defer_backoff_ms", 1000, 4000, step=500)
    direct_p2p_snr_margin_db = round(trial.suggest_float("direct_p2p_snr_margin_db", 3.5, 8.0, step=0.5), 2)

    return {
        "anchor_always_on": {
            "beacon_interval_s": beacon_interval_s,
            "inter_anchor_sync_interval_s": inter_anchor_sync_interval_s,
            "bundle_max_items_per_frame": bundle_max_items_per_frame,
            "bundle_burst_cap": bundle_burst_cap,
            "disc_dwell_ms": disc_dwell_ms,
            "p2_suppress_util_pct": p2_suppress_util_pct,
            "neg_mode1_split_k": neg_mode1_split_k,
        },
        "micro_anchor_proxy": {
            "upstream_sync_interval_s": upstream_sync_interval_s,
            "pull_backoff_ms": pull_backoff_ms,
            "max_cached_items": 256,
            "max_bundle_burst": max_bundle_burst,
        },
        "leaf_handheld_battery": {
            "wor_cad_interval_ms": wor_cad_interval_ms,
            "slotted_rx_stride": 1,
            "cursor_backoff_base_ms": cursor_backoff_base_ms,
            "cursor_backoff_snr_scale_ms": cursor_backoff_snr_scale_ms,
            "anchor_hyst_db": anchor_hyst_db,
            "uplink_retry_limit": uplink_retry_limit,
            "p2_defer_backoff_ms": p2_defer_backoff_ms,
            "direct_p2p_snr_margin_db": direct_p2p_snr_margin_db,
        },
    }


def run_mesh_sim(
    bin_path: Path,
    region: str,
    phy: str,
    duration_s: int,
    seed: int,
    profile: dict[str, Any],
    trace_path: Path | None,
    inject_spammer: bool = True,
    terrain: str = "austin",
    rayon_threads: int | None = None,
) -> dict[str, Any]:
    """Execute `mesh-sim benchmark` with a candidate profile and return AnchorBeaconed summary."""
    with tempfile.TemporaryDirectory() as td:
        prof_path = Path(td) / "profile.json"
        out_path = Path(td) / "out.json"
        prof_path.write_text(json.dumps(profile, indent=2), encoding="utf-8")

        cmd = [
            str(bin_path),
            "benchmark",
            "--region",
            region,
            "--phy",
            phy,
            "--duration-s",
            str(duration_s),
            "--seed",
            str(seed),
            "--terrain",
            terrain,
            "--profile-json",
            str(prof_path),
            "--out-json",
            str(out_path),
        ]
        if inject_spammer:
            cmd.append("--inject-spammer")
        if trace_path is not None and trace_path.exists():
            cmd.extend(["--trace", str(trace_path)])

        env = None
        if rayon_threads is not None:
            env = dict(os.environ)
            env["RAYON_NUM_THREADS"] = str(max(1, rayon_threads))
        proc = subprocess.run(cmd, capture_output=True, text=True, check=True, env=env)
        _ = proc.stdout
        data = json.loads(out_path.read_text(encoding="utf-8"))
        for run in data["runs"]:
            if run["summary"]["protocol"] == "anchor_beaconed":
                return dict(run["summary"])
        raise RuntimeError("anchor_beaconed summary missing from mesh-sim output")


def baseline_params_for_region(region: str) -> dict[str, Any]:
    """Known-good baseline hyperparameters to warm-start TPE instead of blind random search."""
    if region == "eu868":
        return {
            "beacon_interval_s": 65,
            "inter_anchor_sync_interval_s": 30,
            "bundle_max_items_per_frame": 12,
            "bundle_burst_cap": 40,
            "disc_dwell_ms": 1100,
            "p2_suppress_util_pct": 40,
            "neg_mode1_split_k": 6,
            "upstream_sync_interval_s": 20,
            "pull_backoff_ms": 140,
            "max_bundle_burst": 56,
            "wor_cad_interval_ms": 3500,
            "cursor_backoff_base_ms": 40,
            "cursor_backoff_snr_scale_ms": 50,
            "anchor_hyst_db": 2.5,
            "uplink_retry_limit": 2,
            "p2_defer_backoff_ms": 1500,
            "direct_p2p_snr_margin_db": 6.0,
        }
    return {
        "beacon_interval_s": 70,
        "inter_anchor_sync_interval_s": 20,
        "bundle_max_items_per_frame": 10,
        "bundle_burst_cap": 40,
        "disc_dwell_ms": 1100,
        "p2_suppress_util_pct": 40,
        "neg_mode1_split_k": 6,
        "upstream_sync_interval_s": 26,
        "pull_backoff_ms": 180,
        "max_bundle_burst": 32,
        "wor_cad_interval_ms": 3500,
        "cursor_backoff_base_ms": 120,
        "cursor_backoff_snr_scale_ms": 15,
        "anchor_hyst_db": 5.0,
        "uplink_retry_limit": 2,
        "p2_defer_backoff_ms": 2500,
        "direct_p2p_snr_margin_db": 4.0,
    }


def score_summary(
    summary: dict[str, Any], region: str, inject_spammer: bool = True
) -> float:
    """Scalarized multi-criteria objective honoring regulatory, airtime, fairness, util, and catchup gates."""
    legal_v = int(summary["legal_tx_violations"]) + int(summary["rf_compliance_violations"])
    beacon_pct = float(summary["beacon_airtime_pct"])
    if legal_v > 0 or beacon_pct >= 0.5:
        return -1_000_000.0 - 10_000.0 * legal_v - 1_000.0 * beacon_pct

    roof = float(summary["rooftop_reconstruction_pct"])
    roof_min = float(summary["rooftop_min_pct"])
    sh_ind = float(summary["shadowed_indoor_reconstruction_pct"])
    pdr = float(summary["delivery_ratio_pct"])
    p0_pdr = float(summary["p0_pdr_pct"])
    util_pct = float(summary["channel_util_pct"])
    ttc95_s = float(summary["time_to_convergence_p95_ms"]) / 1000.0
    leaf_mah = float(summary["leaf_mah_per_day"])
    phy_drops_k = float(summary.get("targeted_phy_mismatch_drops", 0)) / 100.0
    catchup_ms = summary.get("new_client_catchup_ms")

    # Enforce hard clean US915 acceptance floor; use smooth hinges elsewhere so TPE keeps gradient.
    if region == "us915" and not inject_spammer:
        if roof_min < 70.0:
            return -10_000.0 - 200.0 * (70.0 - roof_min)
        if pdr < 88.0:
            return -10_000.0 - 200.0 * (88.0 - pdr)

    roof_min_target = 60.0 if region == "us915" else 50.0
    roof_min_hinge = 8.0 * max(0.0, roof_min_target - roof_min)
    util_excess_penalty = 0.4 * max(0.0, util_pct - 150.0)
    catchup_penalty = (
        0.2 * (float(catchup_ms) / 1000.0) if catchup_ms is not None else 500.0
    )

    return (
        2.0 * roof
        + 1.5 * pdr
        + 1.2 * sh_ind
        + 1.2 * roof_min
        + 1.0 * p0_pdr
        - roof_min_hinge
        - util_excess_penalty
        - 0.08 * ttc95_s
        - 1.5 * leaf_mah
        - 0.5 * phy_drops_k
        - catchup_penalty
    )


def tune_region(
    bin_path: Path,
    region: str,
    phy: str,
    trials: int,
    duration_s: int,
    seed: int,
    trace_path: Path | None,
    jobs: int = 1,
) -> tuple[dict[str, Any], dict[str, Any], float]:
    """Run an Optuna TPE study for one regulatory region and return best profile + summary."""
    sampler = optuna.samplers.TPESampler(seed=seed, constant_liar=jobs > 1)
    study = optuna.create_study(direction="maximize", sampler=sampler)
    study.enqueue_trial(baseline_params_for_region(region))

    best_cache: dict[str, Any] = {}
    cache_lock = threading.Lock()
    n_cpus = os.cpu_count() or 4
    # Each trial fans out 3-4 scenario subprocesses; cap Rayon threads per process to avoid oversubscription.
    rayon_threads = max(1, n_cpus // max(1, jobs * 3)) if (jobs > 1 or n_cpus >= 6) else None

    def objective(trial: Any) -> float:
        profile = build_profile_from_trial(trial, region)
        tasks: list[tuple[Path | None, bool, str]] = [
            (None, False, "austin"),
            (None, True, "austin"),
            (None, False, "hill"),
        ]
        if trace_path is not None and trace_path.exists():
            tasks.append((trace_path, True, "austin"))

        with ThreadPoolExecutor(max_workers=len(tasks)) as pool:
            futs = [
                pool.submit(
                    run_mesh_sim,
                    bin_path,
                    region,
                    phy,
                    duration_s,
                    seed,
                    profile,
                    tr,
                    spam,
                    terr,
                    rayon_threads,
                )
                for (tr, spam, terr) in tasks
            ]
            summaries = [f.result() for f in futs]

        scores = [
            score_summary(s, region, inject_spammer=spam)
            for s, (_, spam, _) in zip(summaries, tasks)
        ]
        s_spam = summaries[1]

        # Weight worst-case scenario heavily so a profile cannot pass one mode while collapsing in another.
        score = 0.4 * min(scores) + 0.6 * (sum(scores) / len(scores))
        eval_summary = s_spam

        with cache_lock:
            if not best_cache or score > float(best_cache["score"]):
                best_cache["score"] = score
                best_cache["profile"] = profile
                best_cache["summary"] = eval_summary
        return score

    study.optimize(objective, n_trials=trials, n_jobs=jobs)
    return (
        dict(best_cache["profile"]),
        dict(best_cache["summary"]),
        float(best_cache["score"]),
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Optuna role-aware tuner for Meshanthrope")
    parser.add_argument("--bin", type=Path, default=DEFAULT_BIN)
    parser.add_argument("--trials", type=int, default=16)
    parser.add_argument("--duration-s", type=int, default=300)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--trace", type=Path, default=DEFAULT_TRACE)
    default_jobs = max(1, min(6, (os.cpu_count() or 4) // 4))
    parser.add_argument("--jobs", type=int, default=default_jobs)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args()

    if not args.bin.exists():
        raise FileNotFoundError(
            f"Missing release binary {args.bin}. Build with `cargo build --release -p mesh-sim`."
        )

    optuna.logging.set_verbosity(optuna.logging.WARNING)

    us_prof, us_sum, us_score = tune_region(
        args.bin,
        "us915",
        "short_fast",
        args.trials,
        args.duration_s,
        args.seed,
        args.trace,
        jobs=args.jobs,
    )
    eu_prof, eu_sum, eu_score = tune_region(
        args.bin,
        "eu868",
        "short_fast",
        args.trials,
        args.duration_s,
        args.seed,
        None,
        jobs=args.jobs,
    )

    payload = {
        "us915": us_prof,
        "eu868": eu_prof,
        "measured_summaries": {
            "us915_short_fast": {"score": round(us_score, 3), "summary": us_sum},
            "eu868_short_fast": {"score": round(eu_score, 3), "summary": eu_sum},
        },
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"Saved tuned US915 & EU868 profiles to {args.out}")
    print(
        f"US915: roof={us_sum['rooftop_reconstruction_pct']:.1f}% "
        f"(min={us_sum['rooftop_min_pct']:.1f}% max={us_sum['rooftop_max_pct']:.1f}%) "
        f"sh_ind={us_sum['shadowed_indoor_reconstruction_pct']:.1f}% "
        f"pdr={us_sum['delivery_ratio_pct']:.1f}% "
        f"leaf_mah={us_sum['leaf_mah_per_day']:.2f} legal_v={us_sum['legal_tx_violations']}"
    )
    print(
        f"EU868: roof={eu_sum['rooftop_reconstruction_pct']:.1f}% "
        f"(min={eu_sum['rooftop_min_pct']:.1f}% max={eu_sum['rooftop_max_pct']:.1f}%) "
        f"sh_ind={eu_sum['shadowed_indoor_reconstruction_pct']:.1f}% "
        f"pdr={eu_sum['delivery_ratio_pct']:.1f}% "
        f"leaf_mah={eu_sum['leaf_mah_per_day']:.2f} legal_v={eu_sum['legal_tx_violations']}"
    )


if __name__ == "__main__":
    main()
