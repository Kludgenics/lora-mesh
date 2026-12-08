"""Optuna tuner for CAD wake-on-activity (`cad_wake_window_ms`, `cad_wake_cooldown_ms`).

Optimizes `LeafHandheldBatteryProfile` CAD wake parameters across `US915` and `EU868`
with `--cad-wake` enabled in `mesh-sim benchmark`.
"""

from __future__ import annotations

import argparse
import importlib
import json
import subprocess
import tempfile
from pathlib import Path
from typing import Any

optuna: Any = importlib.import_module("optuna")

ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_BIN = ROOT / "target" / "release" / "mesh-sim"
DEFAULT_PROFILES = Path(__file__).resolve().parent / "best_profiles.json"


def load_base_profile(profiles_path: Path, region: str) -> dict[str, Any]:
    raw = json.loads(profiles_path.read_text(encoding="utf-8"))
    if region in raw:
        return raw[region]
    return raw.get("us915", raw)


def run_region_study(
    bin_path: Path,
    profiles_path: Path,
    region: str,
    n_trials: int,
    seed: int,
    fsk_local: bool,
) -> None:
    base = load_base_profile(profiles_path, region)
    records: list[tuple[float, int, int, float, float, float, float, float]] = []

    def objective(trial: Any) -> float:
        win = trial.suggest_int("cad_wake_window_ms", 20, 220, step=20)
        cd = trial.suggest_int("cad_wake_cooldown_ms", 0, 5000, step=250)
        prof = json.loads(json.dumps(base))
        prof["leaf_handheld_battery"]["cad_wake_window_ms"] = win
        prof["leaf_handheld_battery"]["cad_wake_cooldown_ms"] = cd

        with tempfile.TemporaryDirectory() as td:
            pfile = Path(td) / "prof.json"
            ofile = Path(td) / "out.json"
            pfile.write_text(json.dumps(prof), encoding="utf-8")
            cmd = [
                str(bin_path),
                "benchmark",
                "--seed",
                str(seed),
                "--duration-s",
                "300",
                "--region",
                region,
                "--phy",
                "short_fast",
                "--cad-wake",
                "--profile-json",
                str(pfile),
                "--out-json",
                str(ofile),
            ]
            if fsk_local:
                cmd.append("--fsk-local")
            subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            summary = json.loads(ofile.read_text(encoding="utf-8"))["runs"][2]["summary"]

        if summary["legal_tx_violations"] > 0:
            return -1e6
        pdr = float(summary["delivery_ratio_pct"])
        shind = float(summary["shadowed_indoor_reconstruction_pct"])
        mah = float(summary["leaf_mah_per_day"])
        util = float(summary["channel_util_pct"])
        ttc50 = float(summary["time_to_convergence_p50_ms"])
        score = pdr + 0.5 * shind - 0.25 * mah
        records.append((score, win, cd, pdr, shind, util, ttc50, mah))
        return score

    optuna.logging.set_verbosity(optuna.logging.WARNING)
    study = optuna.create_study(direction="maximize", sampler=optuna.samplers.TPESampler(seed=seed))
    study.optimize(objective, n_trials=n_trials)
    records.sort(reverse=True)
    mode = f"{region.upper()} --fsk-local" if fsk_local else region.upper()
    print(f"=== {mode} TOP 5 (score = PDR + 0.5*ShInd - 0.25*mAh) ===")
    for _, win, cd, pdr, shind, util, ttc50, mah in records[:5]:
        print(
            f"  win={win:3d}ms  cd={cd:4d}ms | PDR={pdr:5.1f}%  ShInd={shind:5.1f}%"
            f"  Util={util:5.1f}%  TTC50={ttc50 / 1000:5.1f}s  Leaf={mah:5.2f} mAh/d"
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="Optuna tuner for CAD wake-on-activity")
    parser.add_argument("--bin", type=Path, default=DEFAULT_BIN)
    parser.add_argument("--profiles", type=Path, default=DEFAULT_PROFILES)
    parser.add_argument("--region", choices=["eu868", "us915", "all"], default="all")
    parser.add_argument("--trials", type=int, default=24)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--fsk-local", action="store_true")
    args = parser.parse_args()

    regions = ["eu868", "us915"] if args.region == "all" else [args.region]
    for region in regions:
        run_region_study(args.bin, args.profiles, region, args.trials, args.seed, args.fsk_local)


if __name__ == "__main__":
    main()
