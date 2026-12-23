"""Combinatorial ablation & Optuna Pareto sweep for the 3 orthogonal Meshanthrope sync features:

  A: enable_inter_anchor_state_sync (16-bucket LatestStateTable sync across hilltop anchors)
  B: enable_fast_backbone (time-sliced ShortTurbo / FSK-50k broadcast backbone windows)
  C: enable_sync_circuit (interest-bloom sync circuit pruning + "I care about this" elevation)

All 3 flags are runtime-toggleable via `--profile-json` on one binary (`target/release/mesh-sim`),
so we can run both an exact 2^3 full-factorial ablation matrix (`--mode ablation`) and a full
combinatorial + continuous Optuna Pareto sweep (`--mode optuna`).
"""

from __future__ import annotations

import argparse
import importlib
import json
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_BIN = ROOT / "target" / "release" / "mesh-sim"


def base_us915_profile() -> dict[str, Any]:
    return {
        "anchor_always_on": {
            "beacon_interval_s": 70,
            "inter_anchor_sync_interval_s": 20,
            "bundle_max_items_per_frame": 10,
            "bundle_burst_cap": 40,
            "disc_dwell_ms": 1100,
            "p2_suppress_util_pct": 40,
            "neg_mode1_split_k": 6,
            "enable_inter_anchor_state_sync": False,
            "state_sync_max_items": 15,
            "enable_fast_backbone": False,
            "backbone_phy_mode": 0,
            "backbone_period_ms": 15000,
            "backbone_window_ms": 1500,
            "enable_sync_circuit": False,
            "circuit_p2_suppress_util_pct": 30,
        },
        "micro_anchor_proxy": {
            "upstream_sync_interval_s": 26,
            "pull_backoff_ms": 180,
            "max_cached_items": 256,
            "max_bundle_burst": 32,
        },
        "leaf_handheld_battery": {
            "wor_cad_interval_ms": 3500,
            "slotted_rx_stride": 1,
            "cursor_backoff_base_ms": 120,
            "cursor_backoff_snr_scale_ms": 15,
            "anchor_hyst_db": 5.0,
            "uplink_retry_limit": 2,
            "p2_defer_backoff_ms": 2500,
            "direct_p2p_snr_margin_db": 4.0,
            "cad_wake_window_ms": 200,
            "cad_wake_cooldown_ms": 4250,
        },
    }


def run_benchmark(
    bin_path: Path,
    profile: dict[str, Any],
    duration_s: int,
    trace_path: Path | None,
    realistic: bool,
    region: str = "us915",
    phy: str = "short_fast",
    terrain: str = "austin",
) -> dict[str, Any]:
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
            "--terrain",
            terrain,
            "--profile-json",
            str(prof_path),
            "--out-json",
            str(out_path),
        ]
        if trace_path is not None:
            cmd.extend(["--trace", str(trace_path)])
        elif realistic:
            cmd.append("--realistic")
        subprocess.run(cmd, check=True, capture_output=True, text=True)
        report = json.loads(out_path.read_text(encoding="utf-8"))
        for run in report["runs"]:
            if run["summary"]["protocol"] == "anchor_beaconed":
                return dict(run["summary"])
        raise RuntimeError("anchor_beaconed missing from benchmark output")


def run_ablation(
    bin_path: Path,
    duration_s: int,
    trace_path: Path | None,
    realistic: bool,
    workers: int,
) -> list[tuple[str, dict[str, Any]]]:
    configs: list[tuple[str, dict[str, Any]]] = []
    for a in (False, True):
        for b_mode in (None, 0, 1):
            for c in (False, True):
                prof = base_us915_profile()
                ao = prof["anchor_always_on"]
                ao["enable_inter_anchor_state_sync"] = a
                ao["enable_fast_backbone"] = b_mode is not None
                ao["backbone_phy_mode"] = 0 if b_mode is None else b_mode
                ao["enable_sync_circuit"] = c
                label = (
                    f"{'A' if a else '-'}"
                    f"{'B0(Turbo)' if b_mode == 0 else ('B1(FSK)' if b_mode == 1 else '-'):>9}"
                    f"{'C' if c else '-'}"
                )
                configs.append((label, prof))

    results: dict[str, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {
            ex.submit(run_benchmark, bin_path, prof, duration_s, trace_path, realistic): label
            for label, prof in configs
        }
        for fut in as_completed(futs):
            label = futs[fut]
            results[label] = fut.result()

    ordered = [(label, results[label]) for label, _ in configs]
    print(
        f"\n=== Combinatorial Ablation (W=1024, duration={duration_s}s, "
        f"{'trace=' + trace_path.name if trace_path else 'realistic'}) ==="
    )
    print(
        f"{'Combo':<13} | {'Util%':>7} | {'PDR%':>6} | {'MsgPDR%':>7} | {'Fresh%':>6} | "
        f"{'Good/s':>6} | {'Roof%(min-max)':>14} | {'ShInd%':>6} | {'TTC50ms':>8} | {'mAh/d':>6} | {'LegV':>4}"
    )
    print("-" * 116)
    for label, r in ordered:
        roof = f"{r['rooftop_reconstruction_pct']:.1f}%({r['rooftop_min_pct']:.0f}-{r['rooftop_max_pct']:.0f})"
        print(
            f"{label:<13} | {r['channel_util_pct']:>6.2f}% | {r['delivery_ratio_pct']:>5.1f}% | "
            f"{r['msg_pdr_pct']:>6.1f}% | {r['state_fresh_pct']:>5.1f}% | "
            f"{r['goodput_per_toa_s']:>6.1f} | {roof:>14} | {r['shadowed_indoor_reconstruction_pct']:>5.1f}% | "
            f"{r['time_to_convergence_p50_ms']:>8.0f} | {r['leaf_mah_per_day']:>6.2f} | {r['legal_tx_violations']:>4}"
        )
    return ordered


def run_optuna(
    bin_path: Path,
    duration_s: int,
    trace_path: Path | None,
    realistic: bool,
    trials: int,
    workers: int,
    out_json: Path,
) -> None:
    optuna: Any = importlib.import_module("optuna")
    optuna.logging.set_verbosity(optuna.logging.WARNING)

    study = optuna.create_study(
        study_name="meshanthrope_combinatorial_pareto",
        directions=["maximize", "maximize", "minimize", "minimize"],
    )

    def objective(trial: Any) -> tuple[float, float, float, float]:
        prof = base_us915_profile()
        ao = prof["anchor_always_on"]
        ao["beacon_interval_s"] = trial.suggest_int("beacon_interval_s", 45, 90, step=5)
        ao["inter_anchor_sync_interval_s"] = trial.suggest_int(
            "inter_anchor_sync_interval_s", 6, 26, step=2
        )
        ao["bundle_max_items_per_frame"] = trial.suggest_int(
            "bundle_max_items_per_frame", 10, 20, step=2
        )
        ao["bundle_burst_cap"] = trial.suggest_int("bundle_burst_cap", 24, 96, step=8)
        ao["enable_inter_anchor_state_sync"] = trial.suggest_categorical(
            "enable_inter_anchor_state_sync", [False, True]
        )
        ao["state_sync_max_items"] = trial.suggest_int("state_sync_max_items", 8, 24, step=4)
        ao["enable_fast_backbone"] = trial.suggest_categorical(
            "enable_fast_backbone", [False, True]
        )
        ao["backbone_phy_mode"] = trial.suggest_categorical("backbone_phy_mode", [0, 1])
        ao["backbone_period_ms"] = trial.suggest_int("backbone_period_ms", 8000, 24000, step=4000)
        ao["backbone_window_ms"] = trial.suggest_int("backbone_window_ms", 800, 2400, step=400)
        ao["enable_sync_circuit"] = trial.suggest_categorical("enable_sync_circuit", [False, True])
        ao["circuit_p2_suppress_util_pct"] = trial.suggest_int(
            "circuit_p2_suppress_util_pct", 15, 50, step=5
        )

        r = run_benchmark(bin_path, prof, duration_s, trace_path, realistic)
        if r["legal_tx_violations"] > 0:
            return (0.0, 0.0, 9999.0, 9999.0)
        trial.set_user_attr("metrics", r)
        # Multi-objective Pareto: (maximize MsgPDR%, maximize Fresh%, minimize Util%, minimize LeafmAh/d)
        return (
            float(r["msg_pdr_pct"]),
            float(r["state_fresh_pct"]),
            float(r["channel_util_pct"]),
            float(r["leaf_mah_per_day"]),
        )

    study.optimize(objective, n_trials=trials, n_jobs=workers)
    pareto = []
    for t in study.best_trials:
        pareto.append(
            {
                "trial": t.number,
                "values": {
                    "msg_pdr_pct": t.values[0],
                    "state_fresh_pct": t.values[1],
                    "channel_util_pct": t.values[2],
                    "leaf_battery_mah_per_day": t.values[3],
                },
                "params": t.params,
                "metrics": t.user_attrs.get("metrics", {}),
            }
        )
    pareto.sort(key=lambda x: -(x["values"]["msg_pdr_pct"] + x["values"]["state_fresh_pct"]))
    out_json.write_text(json.dumps(pareto, indent=2), encoding="utf-8")
    print(f"\n=== Optuna Pareto Frontier ({len(pareto)} non-dominated of {trials} trials) ===")
    print(
        f"{'Tr':>3} | {'A':>1} {'B':>2} {'C':>1} | {'Util%':>7} | {'MsgPDR%':>7} | {'Fresh%':>6} | "
        f"{'Good/s':>6} | {'Roof%':>5} | {'ShInd%':>6} | {'mAh/d':>6}"
    )
    print("-" * 80)
    for p in pareto[:12]:
        pr = p["params"]
        m = p["metrics"]
        a = "A" if pr["enable_inter_anchor_state_sync"] else "-"
        b = (
            ("B0" if pr["backbone_phy_mode"] == 0 else "B1")
            if pr["enable_fast_backbone"]
            else "--"
        )
        c = "C" if pr["enable_sync_circuit"] else "-"
        print(
            f"{p['trial']:>3} | {a:>1} {b:>2} {c:>1} | {m['channel_util_pct']:>6.2f}% | "
            f"{m['msg_pdr_pct']:>6.1f}% | {m['state_fresh_pct']:>5.1f}% | "
            f"{m['goodput_per_toa_s']:>6.1f} | {m['rooftop_reconstruction_pct']:>4.1f}% | "
            f"{m['shadowed_indoor_reconstruction_pct']:>5.1f}% | {m['leaf_mah_per_day']:>6.2f}"
        )


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["ablation", "optuna"], default="ablation")
    ap.add_argument("--bin", type=Path, default=DEFAULT_BIN)
    ap.add_argument("--trace", type=Path, default=None)
    ap.add_argument("--realistic", action="store_true")
    ap.add_argument("--duration-s", type=int, default=1800)
    ap.add_argument("--trials", type=int, default=48)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument(
        "--out-json",
        type=Path,
        default=Path(__file__).resolve().parent / "combinatorial_pareto.json",
    )
    args = ap.parse_args()
    if args.mode == "ablation":
        run_ablation(args.bin, args.duration_s, args.trace, args.realistic, args.workers)
    else:
        run_optuna(
            args.bin,
            args.duration_s,
            args.trace,
            args.realistic,
            args.trials,
            args.workers,
            args.out_json,
        )


if __name__ == "__main__":
    main()
