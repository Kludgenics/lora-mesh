"""Unified 26-knob, multi-scenario, multi-objective Optuna Pareto optimizer using persistent
`mesh-sim batch-eval` daemons (precomputed DEM/RF matrices shared across all trials).

Evaluates every Optuna ask-tell batch across multiple scenarios simultaneously (e.g., Real
Texas 30-min peak trace + Austin `--realistic` + Hill-Country) so the optimizer cannot
overfit to a single trace or hilltop geometry.

Objectives (4-way Pareto):
  1. Maximize mean `MsgPDR%` across scenarios
  2. Maximize mean `Fresh%` (latest-wins state liveness) across scenarios
  3. Minimize mean `Util%` (channel airtime) across scenarios
  4. Minimize mean `LeafmAh/d` (battery drain) across scenarios
Hard constraints: `legal_tx_violations == 0` and `targeted_phy_mismatch_drops <= 100`.
"""

from __future__ import annotations

import argparse
import importlib
import json
import subprocess
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_BIN = ROOT / "target" / "release" / "mesh-sim"


class BatchEvalDaemon:
    """Persistent `mesh-sim batch-eval` process with precomputed DEM/RF matrices in RAM."""

    def __init__(
        self,
        name: str,
        bin_path: Path,
        duration_s: int,
        terrain: str,
        trace: Path | None = None,
        realistic: bool = False,
        region: str = "us915",
        phy: str = "short_fast",
        seed: int = 42,
    ) -> None:
        self.name = name
        cmd = [
            str(bin_path),
            "batch-eval",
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
        ]
        if trace is not None:
            cmd.extend(["--trace", str(trace)])
        elif realistic:
            cmd.append("--realistic")
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )

    def eval_batch(self, candidates: list[dict[str, Any]]) -> list[dict[str, Any]]:
        assert self.proc.stdin is not None and self.proc.stdout is not None
        self.proc.stdin.write(json.dumps(candidates) + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        if not line:
            err = self.proc.stderr.read() if self.proc.stderr else ""
            raise RuntimeError(f"BatchEvalDaemon({self.name}) died: {err}")
        rows = json.loads(line)
        return [row["summary"] for row in rows]

    def close(self) -> None:
        if self.proc.stdin:
            self.proc.stdin.close()
        self.proc.wait(timeout=10)


def sample_candidate(trial: Any, cid: int) -> dict[str, Any]:
    """Sample all ~26 conditional protocol/PHY/sync knobs."""
    # Radio / PHY toggles
    enable_cell_tdma = trial.suggest_categorical("enable_cell_tdma", [True, False])
    tdma_overlap = (
        trial.suggest_int("tdma_overlap_beacons", 1, 3) if enable_cell_tdma else 1
    )
    enable_uplink_ack = trial.suggest_categorical("enable_uplink_ack", [True, False])
    enable_adaptive_phy = trial.suggest_categorical("enable_adaptive_phy", [False, True])
    enable_fsk_local = trial.suggest_categorical("enable_fsk_local", [False, True])
    enable_cad_wake = trial.suggest_categorical("enable_cad_wake", [False, True])
    cad_wake_window_ms = (
        trial.suggest_int("cad_wake_window_ms", 120, 320, step=40) if enable_cad_wake else 200
    )
    cad_wake_cooldown_ms = (
        trial.suggest_int("cad_wake_cooldown_ms", 1500, 5000, step=500)
        if enable_cad_wake
        else 4250
    )

    # New sync architecture toggles (A, B, C)
    enable_a = trial.suggest_categorical("enable_inter_anchor_state_sync", [False, True])
    state_sync_max_items = trial.suggest_int("state_sync_max_items", 12, 24, step=4)
    enable_b = trial.suggest_categorical("enable_fast_backbone", [False, True])
    backbone_phy_mode = trial.suggest_categorical("backbone_phy_mode", [0, 1]) if enable_b else 0
    backbone_period_ms = (
        trial.suggest_int("backbone_period_ms", 8000, 24000, step=4000) if enable_b else 15000
    )
    backbone_window_ms = (
        trial.suggest_int("backbone_window_ms", 800, 2400, step=400) if enable_b else 1500
    )
    enable_c = trial.suggest_categorical("enable_sync_circuit", [False, True])
    circuit_p2_suppress = (
        trial.suggest_int("circuit_p2_suppress_util_pct", 15, 50, step=5) if enable_c else 30
    )
    enable_d = trial.suggest_categorical("enable_compact_bundle", [False, True])
    enable_e = trial.suggest_categorical("enable_xor_fec", [False, True])
    enable_f = trial.suggest_categorical("enable_iblt_sync", [False, True])
    enable_g = trial.suggest_categorical("enable_rlnc_broadcast", [False, True])
    enable_h = trial.suggest_categorical("enable_graph_color_beacons", [False, True])

    # Core scheduling & leaf knobs
    beacon_interval_s = trial.suggest_int("beacon_interval_s", 45, 90, step=5)
    inter_anchor_sync_s = trial.suggest_int("inter_anchor_sync_interval_s", 8, 30, step=2)
    bundle_max_items = trial.suggest_int("bundle_max_items_per_frame", 10, 22, step=2)
    bundle_burst_cap = trial.suggest_int("bundle_burst_cap", 24, 96, step=8)
    neg_split_k = trial.suggest_int("neg_mode1_split_k", 3, 8)
    p2_suppress = trial.suggest_int("p2_suppress_util_pct", 30, 45, step=5)
    upstream_sync_s = trial.suggest_int("upstream_sync_interval_s", 12, 32, step=4)
    max_bundle_burst = trial.suggest_int("max_bundle_burst", 24, 56, step=8)
    cursor_backoff_base_ms = trial.suggest_int("cursor_backoff_base_ms", 40, 140, step=20)
    anchor_hyst_db = round(trial.suggest_float("anchor_hyst_db", 2.0, 6.0, step=0.5), 2)
    uplink_retry_limit = trial.suggest_int("uplink_retry_limit", 1, 3)
    active_chat_hold_ms = trial.suggest_categorical("active_chat_hold_ms", [0, 5000, 15000])

    return {
        "id": cid,
        "enable_cell_tdma": enable_cell_tdma,
        "tdma_overlap_beacons": tdma_overlap,
        "enable_uplink_ack": enable_uplink_ack,
        "enable_adaptive_phy": enable_adaptive_phy,
        "enable_fsk_local": enable_fsk_local,
        "enable_cad_wake": enable_cad_wake,
        "enable_iblt_sync": enable_f,
        "enable_rlnc_broadcast": enable_g,
        "enable_graph_color_beacons": enable_h,
        "profiles": {
            "anchor_always_on": {
                "beacon_interval_s": beacon_interval_s,
                "inter_anchor_sync_interval_s": inter_anchor_sync_s,
                "bundle_max_items_per_frame": bundle_max_items,
                "bundle_burst_cap": bundle_burst_cap,
                "disc_dwell_ms": 1100,
                "p2_suppress_util_pct": p2_suppress,
                "neg_mode1_split_k": neg_split_k,
                "enable_inter_anchor_state_sync": enable_a,
                "state_sync_max_items": state_sync_max_items,
                "enable_fast_backbone": enable_b,
                "backbone_phy_mode": backbone_phy_mode,
                "backbone_period_ms": backbone_period_ms,
                "backbone_window_ms": backbone_window_ms,
                "enable_sync_circuit": enable_c,
                "circuit_p2_suppress_util_pct": circuit_p2_suppress,
                "enable_compact_bundle": enable_d,
                "enable_xor_fec": enable_e,
            },
            "micro_anchor_proxy": {
                "upstream_sync_interval_s": upstream_sync_s,
                "pull_backoff_ms": 180,
                "max_cached_items": 256,
                "max_bundle_burst": max_bundle_burst,
            },
            "leaf_handheld_battery": {
                "wor_cad_interval_ms": 3500,
                "slotted_rx_stride": 1,
                "cursor_backoff_base_ms": cursor_backoff_base_ms,
                "cursor_backoff_snr_scale_ms": 15,
                "anchor_hyst_db": anchor_hyst_db,
                "uplink_retry_limit": uplink_retry_limit,
                "p2_defer_backoff_ms": 2500,
                "direct_p2p_snr_margin_db": 4.0,
                "cad_wake_window_ms": cad_wake_window_ms,
                "cad_wake_cooldown_ms": cad_wake_cooldown_ms,
                "active_chat_hold_ms": active_chat_hold_ms,
            },
        },
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", type=Path, default=DEFAULT_BIN)
    ap.add_argument("--region", type=str, default="us915", choices=["us915", "eu868"])
    ap.add_argument("--phy", type=str, default="short_fast")
    ap.add_argument("--texas-trace", type=Path, default=None)
    ap.add_argument("--duration-s", type=int, default=1800)
    ap.add_argument("--trials", type=int, default=200)
    ap.add_argument("--batch-size", type=int, default=10)
    ap.add_argument(
        "--out-json",
        type=Path,
        default=Path(__file__).resolve().parent / "mega_pareto.json",
    )
    args = ap.parse_args()

    optuna: Any = importlib.import_module("optuna")
    optuna.logging.set_verbosity(optuna.logging.WARNING)

    t0 = time.time()
    if args.region == "eu868":
        daemons = [
            BatchEvalDaemon(
                "eu_hill",
                args.bin,
                args.duration_s,
                "hill",
                realistic=True,
                region="eu868",
                phy=args.phy,
            ),
            BatchEvalDaemon(
                "eu_austin",
                args.bin,
                args.duration_s,
                "austin",
                realistic=True,
                region="eu868",
                phy=args.phy,
            ),
        ]
    else:
        assert args.texas_trace is not None, "--texas-trace is required for us915"
        daemons = [
            BatchEvalDaemon(
                "texas",
                args.bin,
                args.duration_s,
                "austin",
                trace=args.texas_trace,
                region="us915",
                phy=args.phy,
            ),
            BatchEvalDaemon(
                "austin_real",
                args.bin,
                args.duration_s,
                "austin",
                realistic=True,
                region="us915",
                phy=args.phy,
            ),
        ]
    s0_name, s1_name = daemons[0].name, daemons[1].name
    print(f"Precomputed RF matrices for {[d.name for d in daemons]} in {time.time() - t0:.1f}s")

    sampler = optuna.samplers.TPESampler(seed=42, multivariate=True, group=True)
    study = optuna.create_study(
        study_name=f"meshanthrope_mega_pareto_{args.region}_{args.phy}",
        directions=["maximize", "maximize", "minimize", "minimize"],
        sampler=sampler,
    )

    # Warm-start with Trial-58 known-good seed + A/C variants
    for seed_params in [
        {
            "enable_cell_tdma": True,
            "tdma_overlap_beacons": 2,
            "enable_uplink_ack": True,
            "enable_adaptive_phy": False,
            "enable_fsk_local": False,
            "enable_cad_wake": False,
            "enable_inter_anchor_state_sync": False,
            "state_sync_max_items": 24,
            "enable_fast_backbone": False,
            "enable_sync_circuit": False,
            "beacon_interval_s": 60,
            "inter_anchor_sync_interval_s": 24,
            "bundle_max_items_per_frame": 20,
            "bundle_burst_cap": 40,
            "neg_mode1_split_k": 6,
            "p2_suppress_util_pct": 40,
            "upstream_sync_interval_s": 24,
            "max_bundle_burst": 32,
            "cursor_backoff_base_ms": 120,
            "anchor_hyst_db": 5.0,
            "uplink_retry_limit": 2,
            "active_chat_hold_ms": 0,
        },
        {
            "enable_cell_tdma": True,
            "tdma_overlap_beacons": 2,
            "enable_uplink_ack": True,
            "enable_adaptive_phy": False,
            "enable_fsk_local": False,
            "enable_cad_wake": False,
            "enable_inter_anchor_state_sync": True,
            "state_sync_max_items": 24,
            "enable_fast_backbone": False,
            "enable_sync_circuit": False,
            "beacon_interval_s": 60,
            "inter_anchor_sync_interval_s": 24,
            "bundle_max_items_per_frame": 20,
            "bundle_burst_cap": 40,
            "neg_mode1_split_k": 6,
            "p2_suppress_util_pct": 40,
            "upstream_sync_interval_s": 24,
            "max_bundle_burst": 32,
            "cursor_backoff_base_ms": 120,
            "anchor_hyst_db": 5.0,
            "uplink_retry_limit": 2,
            "active_chat_hold_ms": 0,
        },
    ]:
        study.enqueue_trial(seed_params)

    done = 0
    try:
        while done < args.trials:
            bs = min(args.batch_size, args.trials - done)
            trials = [study.ask() for _ in range(bs)]
            cands = [sample_candidate(tr, i) for i, tr in enumerate(trials)]

            per_scen = {d.name: d.eval_batch(cands) for d in daemons}
            for i, tr in enumerate(trials):
                r0 = per_scen[s0_name][i]
                r1 = per_scen[s1_name][i]
                if (
                    r0["legal_tx_violations"] > 0
                    or r1["legal_tx_violations"] > 0
                    or r0["targeted_phy_mismatch_drops"] > 100
                    or r1["targeted_phy_mismatch_drops"] > 100
                ):
                    study.tell(tr, (0.0, 0.0, 9999.0, 9999.0))
                    continue
                mean_msg = 0.5 * (r0["msg_pdr_pct"] + r1["msg_pdr_pct"])
                mean_fresh = 0.5 * (r0["state_fresh_pct"] + r1["state_fresh_pct"])
                mean_util = 0.5 * (r0["channel_util_pct"] + r1["channel_util_pct"])
                mean_mah = 0.5 * (r0["leaf_mah_per_day"] + r1["leaf_mah_per_day"])
                tr.set_user_attr(s0_name, r0)
                tr.set_user_attr(s1_name, r1)
                study.tell(tr, (mean_msg, mean_fresh, mean_util, mean_mah))
            done += bs
            elapsed = time.time() - t0
            print(f"  progress: {done}/{args.trials} trials ({elapsed:.1f}s, {done/elapsed:.1f} tr/s)", flush=True)
    finally:
        for d in daemons:
            d.close()

    pareto = []
    for t in study.best_trials:
        pareto.append(
            {
                "trial": t.number,
                "values": {
                    "mean_msg_pdr_pct": t.values[0],
                    "mean_state_fresh_pct": t.values[1],
                    "mean_channel_util_pct": t.values[2],
                    "mean_leaf_mah_per_day": t.values[3],
                },
                "params": t.params,
                s0_name: t.user_attrs.get(s0_name, {}),
                s1_name: t.user_attrs.get(s1_name, {}),
            }
        )
    pareto.sort(key=lambda x: -(x["values"]["mean_msg_pdr_pct"] + x["values"]["mean_state_fresh_pct"]))
    args.out_json.write_text(json.dumps(pareto, indent=2), encoding="utf-8")

    print(f"\n=== Multi-Scenario Optuna Mega-Pareto [{args.region}/{args.phy}] ({len(pareto)} non-dominated / {args.trials} trials, {time.time()-t0:.1f}s) ===")
    print(
        f"{'Tr':>3} | {'Flags(ABCDEIRG/TKPFW)':<21} | {s0_name[:6]+' Msg':>10} {'Fr':>5} {'Ut':>6} {'mAh':>6} | "
        f"{s1_name[:6]+' Msg':>10} {'Fr':>5} {'Ut':>6} {'mAh':>6}"
    )
    print("-" * 105)
    for p in pareto[:18]:
        pr = p["params"]
        r0 = p[s0_name]
        r1 = p[s1_name]
        flags = (
            ("A" if pr.get("enable_inter_anchor_state_sync") else "-")
            + ("B" if pr.get("enable_fast_backbone") else "-")
            + ("C" if pr.get("enable_sync_circuit") else "-")
            + ("D" if pr.get("enable_compact_bundle") else "-")
            + ("E" if pr.get("enable_xor_fec") else "-")
            + ("I" if pr.get("enable_iblt_sync") else "-")
            + ("R" if pr.get("enable_rlnc_broadcast") else "-")
            + ("G" if pr.get("enable_graph_color_beacons") else "-")
            + "/"
            + ("T" if pr.get("enable_cell_tdma") else "-")
            + ("K" if pr.get("enable_uplink_ack") else "-")
            + ("P" if pr.get("enable_adaptive_phy") else "-")
            + ("F" if pr.get("enable_fsk_local") else "-")
            + ("W" if pr.get("enable_cad_wake") else "-")
        )
        print(
            f"{p['trial']:>3} | {flags:<21} | "
            f"{r0['msg_pdr_pct']:>9.1f}% {r0['state_fresh_pct']:>4.1f}% {r0['channel_util_pct']:>5.1f}% {r0['leaf_mah_per_day']:>6.1f} | "
            f"{r1['msg_pdr_pct']:>9.1f}% {r1['state_fresh_pct']:>4.1f}% {r1['channel_util_pct']:>5.1f}% {r1['leaf_mah_per_day']:>6.1f}"
        )


if __name__ == "__main__":
    main()
