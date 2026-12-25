#!/usr/bin/env python3
"""Fast NSGA-II Optuna Pareto sweep over `mesh-sim batch-eval --cohorts-burst`.

Uses a persistent JSONL `batch-eval` daemon (precomputes terrain & mobile RF buckets ONCE
per region) with bounded batch parallelism (`RAYON_NUM_THREADS=10`, < 600 MB RAM).
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any

import optuna

optuna.logging.set_verbosity(optuna.logging.WARNING)

ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_BIN = ROOT / "target" / "release" / "mesh-sim"


def base_profile(region: str) -> dict[str, Any]:
    if region == "eu868":
        return {
            "anchor_always_on": {
                "beacon_interval_s": 75,
                "inter_anchor_sync_interval_s": 22,
                "bundle_max_items_per_frame": 12,
                "bundle_burst_cap": 72,
                "disc_dwell_ms": 1100,
                "p2_suppress_util_pct": 45,
                "neg_mode1_split_k": 8,
                "enable_inter_anchor_state_sync": False,
                "state_sync_max_items": 16,
                "enable_fast_backbone": False,
                "backbone_phy_mode": 0,
                "backbone_period_ms": 15000,
                "backbone_window_ms": 1500,
                "enable_sync_circuit": False,
                "circuit_p2_suppress_util_pct": 30,
                "enable_compact_bundle": True,
                "enable_xor_fec": False,
                "enable_iblt_sync": True,
                "immediate_flush_delay_ms": 350,
            },
            "micro_anchor_proxy": {
                "upstream_sync_interval_s": 12,
                "pull_backoff_ms": 140,
                "max_cached_items": 256,
                "max_bundle_burst": 24,
                "micro_anchor_coalesce_delay_ms": 250,
                "micro_pull_min_interval_ms": 0,
                "ma_reply_cooldown_ms": 0,
                "ma_suppress_when_hilltop_heard": False,
            },
            "leaf_handheld_battery": {
                "wor_cad_interval_ms": 3500,
                "slotted_rx_stride": 1,
                "cursor_backoff_base_ms": 80,
                "cursor_backoff_snr_scale_ms": 50,
                "anchor_hyst_db": 3.5,
                "uplink_retry_limit": 1,
                "p2_defer_backoff_ms": 1500,
                "direct_p2p_snr_margin_db": 6.0,
                "cad_wake_window_ms": 200,
                "cad_wake_cooldown_ms": 4000,
                "active_chat_hold_ms": 0,
                "leaf_slot_rx_window_ms": 1500,
                "adaptive_phy_snr_margin_qdb": 0,
            },
        }
    return {
        "anchor_always_on": {
            "beacon_interval_s": 70,
            "inter_anchor_sync_interval_s": 22,
            "bundle_max_items_per_frame": 18,
            "bundle_burst_cap": 64,
            "disc_dwell_ms": 1100,
            "p2_suppress_util_pct": 45,
            "neg_mode1_split_k": 6,
            "enable_inter_anchor_state_sync": False,
            "state_sync_max_items": 12,
            "enable_fast_backbone": False,
            "backbone_phy_mode": 0,
            "backbone_period_ms": 15000,
            "backbone_window_ms": 1500,
            "enable_sync_circuit": False,
            "circuit_p2_suppress_util_pct": 30,
            "enable_compact_bundle": True,
            "enable_xor_fec": False,
            "enable_iblt_sync": True,
            "immediate_flush_delay_ms": 350,
        },
        "micro_anchor_proxy": {
            "upstream_sync_interval_s": 16,
            "pull_backoff_ms": 180,
            "max_cached_items": 256,
            "max_bundle_burst": 24,
            "micro_anchor_coalesce_delay_ms": 250,
            "micro_pull_min_interval_ms": 0,
            "ma_reply_cooldown_ms": 0,
            "ma_suppress_when_hilltop_heard": False,
        },
        "leaf_handheld_battery": {
            "wor_cad_interval_ms": 3500,
            "slotted_rx_stride": 1,
            "cursor_backoff_base_ms": 120,
            "cursor_backoff_snr_scale_ms": 15,
            "anchor_hyst_db": 6.0,
            "uplink_retry_limit": 2,
            "p2_defer_backoff_ms": 2500,
            "direct_p2p_snr_margin_db": 4.0,
            "cad_wake_window_ms": 120,
            "cad_wake_cooldown_ms": 1500,
            "active_chat_hold_ms": 5000,
            "leaf_slot_rx_window_ms": 1500,
            "adaptive_phy_snr_margin_qdb": 0,
        },
    }


def sample_candidate(trial: optuna.Trial, region: str) -> dict[str, Any]:
    prof = base_profile(region)
    a = prof["anchor_always_on"]
    m = prof["micro_anchor_proxy"]
    l = prof["leaf_handheld_battery"]

    a["beacon_interval_s"] = trial.suggest_int("beacon_interval_s", 35, 110, step=5)
    a["inter_anchor_sync_interval_s"] = trial.suggest_int("inter_anchor_sync_interval_s", 12, 48, step=4)
    a["bundle_max_items_per_frame"] = trial.suggest_int("bundle_max_items_per_frame", 8, 22, step=2)
    a["bundle_burst_cap"] = trial.suggest_int("bundle_burst_cap", 24, 80, step=8)
    a["immediate_flush_delay_ms"] = trial.suggest_int("immediate_flush_delay_ms", 100, 1200, step=50)

    m["max_bundle_burst"] = trial.suggest_int("ma_max_bundle_burst", 12, 48, step=4)
    m["micro_anchor_coalesce_delay_ms"] = trial.suggest_int("ma_coalesce_delay_ms", 100, 900, step=50)
    m["micro_pull_min_interval_ms"] = trial.suggest_int("ma_pull_min_interval_ms", 15000, 110000, step=5000)
    m["ma_reply_cooldown_ms"] = trial.suggest_int("ma_reply_cooldown_ms", 0, 20000, step=1000)
    m["ma_suppress_when_hilltop_heard"] = trial.suggest_categorical("ma_suppress_when_hilltop_heard", [False, True])

    l["cursor_backoff_base_ms"] = trial.suggest_int("cursor_backoff_base_ms", 40, 280, step=20)
    l["uplink_retry_limit"] = trial.suggest_int("uplink_retry_limit", 1, 3)
    l["active_chat_hold_ms"] = trial.suggest_int("active_chat_hold_ms", 0, 6000, step=1000)
    l["leaf_slot_rx_window_ms"] = trial.suggest_int("leaf_slot_rx_window_ms", 500, 2200, step=100)
    l["adaptive_phy_snr_margin_qdb"] = trial.suggest_int("adaptive_phy_snr_margin_qdb", -8, 24, step=4)

    coalesce_mode = trial.suggest_categorical("coalesce_mode", ["immediate", "post-beacon", "next-beacon"])
    enable_ma_coalesce = trial.suggest_categorical("enable_ma_coalesce", [False, True])
    enable_adaptive_phy = trial.suggest_categorical("enable_adaptive_phy", [False, True])
    enable_fsk_local = trial.suggest_categorical("enable_fsk_local", [False, True])
    enable_sack_rlnc = trial.suggest_categorical("enable_sack_rlnc", [False, True])
    enable_graph_color_beacons = trial.suggest_categorical("enable_graph_color_beacons", [False, True])
    enable_lbt_cad = trial.suggest_categorical("enable_lbt_cad", [False, True])
    lbt_max_retries = trial.suggest_int("lbt_max_retries", 2, 8, step=2)
    lbt_backoff_max_ms = trial.suggest_int("lbt_backoff_max_ms", 150, 1200, step=150)

    if region == "eu868":
        enable_eu_sf7_upshift = trial.suggest_categorical("enable_eu_sf7_upshift", [False, True])
        enable_eu_ma_split_ch = trial.suggest_categorical("enable_eu_ma_split_ch", [False, True])
        enable_eu_h17_dual_cell = trial.suggest_categorical("enable_eu_h17_dual_cell", [False, True])
    else:
        enable_eu_sf7_upshift = False
        enable_eu_ma_split_ch = False
        enable_eu_h17_dual_cell = False

    return {
        "id": trial.number,
        "enable_cell_tdma": True,
        "tdma_overlap_beacons": 2,
        "enable_uplink_ack": True,
        "enable_adaptive_phy": enable_adaptive_phy,
        "enable_fsk_local": enable_fsk_local,
        "enable_cad_wake": False,
        "enable_iblt_sync": True,
        "enable_rlnc_broadcast": False,
        "enable_scoped_sync": True,
        "enable_rateless_iblt": True,
        "enable_sack_rlnc": enable_sack_rlnc,
        "coalesce_mode": coalesce_mode,
        "enable_ma_coalesce": enable_ma_coalesce,
        "enable_eu_sf7_upshift": enable_eu_sf7_upshift,
        "enable_eu_ma_split_ch": enable_eu_ma_split_ch,
        "enable_eu_h17_dual_cell": enable_eu_h17_dual_cell,
        "enable_lbt_cad": enable_lbt_cad,
        "lbt_max_retries": lbt_max_retries,
        "lbt_backoff_max_ms": lbt_backoff_max_ms,
        "enable_graph_color_beacons": enable_graph_color_beacons,
        "profiles": prof,
    }


def run_region_sweep(
    bin_path: Path,
    region: str,
    phy: str,
    terrain: str,
    duration_s: int,
    trials: int,
    batch_size: int,
    threads: int,
    sampler_name: str,
    seed: int,
    out_json: Path,
) -> list[dict[str, Any]]:
    t0 = time.time()
    env = dict(os.environ)
    env["RAYON_NUM_THREADS"] = str(threads)
    cmd = [
        str(bin_path),
        "batch-eval",
        "--region",
        region,
        "--phy",
        phy,
        "--terrain",
        terrain,
        "--duration-s",
        str(duration_s),
        "--seed",
        str(seed),
        "--cohorts-burst",
    ]
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    assert proc.stdin is not None and proc.stdout is not None

    if sampler_name == "nsga2":
        sampler: optuna.samplers.BaseSampler = optuna.samplers.NSGAIISampler(
            seed=seed, population_size=24
        )
    else:
        sampler = optuna.samplers.TPESampler(
            seed=seed, multivariate=True, n_startup_trials=20
        )
    study = optuna.create_study(
        directions=["maximize", "maximize", "minimize"],
        sampler=sampler,
    )

    all_records: list[dict[str, Any]] = []
    done = 0
    try:
        # Evaluate baseline first as trial -1 reference
        base_cand = {
            "id": 999999,
            "enable_adaptive_phy": region == "eu868",
            "enable_scoped_sync": True,
            "enable_rateless_iblt": True,
            "enable_sack_rlnc": True,
            "coalesce_mode": "immediate",
            "enable_ma_coalesce": False,
            "enable_eu_sf7_upshift": False,
            "enable_eu_ma_split_ch": False,
            "profiles": base_profile(region),
        }
        proc.stdin.write(json.dumps([base_cand]) + "\n")
        proc.stdin.flush()
        base_resp = json.loads(proc.stdout.readline())[0]
        bs = base_resp["summary"]
        bsc = base_resp["scoped_score"]
        print(
            f"[{region}] BASELINE ({duration_s}s): sPDR={bsc['scoped_pdr_pct']:.2f}% "
            f"sMsg={bsc['scoped_msg_pdr_pct']:.2f}% Util={bs['channel_util_pct']:.1f}% "
            f"Coll={bs['collisions']} Leaf={bs['leaf_mah_per_day']:.2f}mAh/d "
            f"TgtDrop={bs['targeted_phy_mismatch_drops']} LegalV={bs['legal_tx_violations']}",
            flush=True,
        )

        while done < trials:
            n = min(batch_size, trials - done)
            batch_trials = [study.ask() for _ in range(n)]
            batch_cands = [sample_candidate(tr, region) for tr in batch_trials]
            proc.stdin.write(json.dumps(batch_cands) + "\n")
            proc.stdin.flush()
            line = proc.stdout.readline()
            if not line:
                err = proc.stderr.read() if proc.stderr else ""
                raise RuntimeError(f"batch-eval exited early: {err}")
            rows = json.loads(line)
            for tr, cand, row in zip(batch_trials, batch_cands, rows):
                s = row["summary"]
                sc = row["scoped_score"]
                legal_v = int(s["legal_tx_violations"])
                spdr = float(sc["scoped_pdr_pct"])
                smsg = float(sc["scoped_msg_pdr_pct"])
                leaf = float(s["leaf_mah_per_day"])
                if legal_v > 0:
                    study.tell(tr, [0.0, 0.0, 9999.0])
                else:
                    study.tell(tr, [spdr, smsg, leaf])
                rec = {
                    "trial": tr.number,
                    "params": tr.params,
                    "candidate": cand,
                    "scoped_pdr_pct": spdr,
                    "scoped_msg_pdr_pct": smsg,
                    "util_pct": float(s["channel_util_pct"]),
                    "collisions": int(s["collisions"]),
                    "leaf_mah_per_day": leaf,
                    "targeted_phy_mismatch_drops": int(s["targeted_phy_mismatch_drops"]),
                    "legal_tx_violations": legal_v,
                }
                all_records.append(rec)
            done += n
            best_pdr = max(all_records, key=lambda r: r["scoped_pdr_pct"])
            best_msg = max(all_records, key=lambda r: r["scoped_msg_pdr_pct"])
            print(
                f"[{region}] {done}/{trials} ({time.time()-t0:.1f}s) | "
                f"best sPDR={best_pdr['scoped_pdr_pct']:.2f}% (sMsg={best_pdr['scoped_msg_pdr_pct']:.2f}%, Leaf={best_pdr['leaf_mah_per_day']:.1f}, Util={best_pdr['util_pct']:.0f}%) | "
                f"best sMsg={best_msg['scoped_msg_pdr_pct']:.2f}% (sPDR={best_msg['scoped_pdr_pct']:.2f}%, Leaf={best_msg['leaf_mah_per_day']:.1f})",
                flush=True,
            )
    finally:
        proc.stdin.close()
        proc.wait(timeout=10)

    pareto_nums = {t.number for t in study.best_trials}
    pareto = sorted(
        [r for r in all_records if r["trial"] in pareto_nums and r["legal_tx_violations"] == 0],
        key=lambda r: (-r["scoped_pdr_pct"], r["leaf_mah_per_day"]),
    )
    out_json.write_text(
        json.dumps(
            {
                "region": region,
                "phy": phy,
                "terrain": terrain,
                "duration_s": duration_s,
                "seed": seed,
                "baseline": {"summary": bs, "scoped_score": bsc},
                "pareto": pareto,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return pareto


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", type=Path, default=DEFAULT_BIN)
    ap.add_argument("--duration-s", type=int, default=900)
    ap.add_argument("--trials", type=int, default=120)
    ap.add_argument("--batch-size", type=int, default=10)
    ap.add_argument("--threads", type=int, default=10)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--sampler", choices=["tpe", "nsga2"], default="tpe")
    ap.add_argument("--eu-phy", type=str, default="eu_def_fast")
    ap.add_argument("--region", choices=["both", "eu868", "us915"], default="both")
    ap.add_argument("--out-tag", type=str, default=None)
    args = ap.parse_args()

    tag = args.out_tag or f"{args.duration_s}s"
    out_dir = ROOT / "tools" / "optuna"
    eu_pareto = []
    us_pareto = []
    if args.region in ("both", "eu868"):
        eu_pareto = run_region_sweep(
            args.bin,
            "eu868",
            args.eu_phy,
            "hill_country",
            args.duration_s,
            args.trials,
            args.batch_size,
            args.threads,
            args.sampler,
            args.seed,
            out_dir / f"scoped_cohorts_eu868_{tag}_pareto.json",
        )
    if args.region in ("both", "us915"):
        us_pareto = run_region_sweep(
            args.bin,
            "us915",
            "short_fast",
            "austin",
            args.duration_s,
            args.trials,
            args.batch_size,
            args.threads,
            args.sampler,
            args.seed,
            out_dir / f"scoped_cohorts_us915_{tag}_pareto.json",
        )
    print(f"\nSaved EU868 ({len(eu_pareto)} Pareto) & US915 ({len(us_pareto)} Pareto) results.")


if __name__ == "__main__":
    main()
