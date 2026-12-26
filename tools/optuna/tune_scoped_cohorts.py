#!/usr/bin/env python3
"""Fast NSGA-II Optuna Pareto sweep over `mesh-sim batch-eval --cohorts-burst`.

Uses a persistent JSONL `batch-eval` daemon (precomputes terrain & mobile RF buckets ONCE
per region) with bounded batch parallelism (`RAYON_NUM_THREADS=10`, < 600 MB RAM).
"""

from __future__ import annotations

import argparse
import copy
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
BEST_PROFILES_PATH = ROOT / "tools" / "optuna" / "best_profiles.json"
KNOB_INVENTORY_PATH = ROOT / "tools" / "optuna" / "knob_inventory.json"

_BEST_PROFILES_CACHE: dict[str, Any] | None = None
_PHY_BW_KHZ_CACHE: dict[str, int] | None = None


def phy_bw_khz(phy: str) -> int:
    """Look up PHY bandwidth (kHz) from the Rust-verified `knob_inventory.json` PHY catalog."""
    global _PHY_BW_KHZ_CACHE
    if _PHY_BW_KHZ_CACHE is None:
        with KNOB_INVENTORY_PATH.open("r", encoding="utf-8") as f:
            inv = json.load(f)
        _PHY_BW_KHZ_CACHE = {
            entry["cli_name"].lower(): int(entry["bw_khz"]) for entry in inv["phy_catalog"]
        }
    key = phy.lower()
    if key not in _PHY_BW_KHZ_CACHE:
        raise ValueError(
            f"unknown PHY '{phy}'; expected one of {sorted(_PHY_BW_KHZ_CACHE.keys())}"
        )
    return _PHY_BW_KHZ_CACHE[key]


def legal_channel_plans(region: str, phy: str) -> list[str]:
    """Derive legal `channel_plan` values strictly from Rust's PHY bandwidth catalog."""
    if region != "eu868":
        return ["us915_fhss"]
    if phy_bw_khz(phy) > 125:
        return ["eu868_h17_single"]
    return ["eu868_h17_single", "eu868_h17_ma_split125k", "eu868_h17_dual_cell125k"]


def base_profile(region: str) -> dict[str, Any]:
    """Load regional baseline profile read-only from `tools/optuna/best_profiles.json`."""
    global _BEST_PROFILES_CACHE
    if _BEST_PROFILES_CACHE is None:
        with BEST_PROFILES_PATH.open("r", encoding="utf-8") as f:
            _BEST_PROFILES_CACHE = json.load(f)
    key = "eu868" if region == "eu868" else "us915"
    return copy.deepcopy(_BEST_PROFILES_CACHE[key])


def sample_candidate(trial: optuna.Trial, region: str, phy: str) -> dict[str, Any]:
    """Sample the full conditional search space documented in `tools/optuna/knob_inventory.json`."""
    prof = base_profile(region)
    a = prof["anchor_always_on"]
    m = prof["micro_anchor_proxy"]
    l = prof["leaf_handheld_battery"]

    # 1. Core protocol mode switches (all categoricals exposed, conditional dependencies enforced)
    enable_scoped_sync = trial.suggest_categorical("enable_scoped_sync", [False, True])
    if enable_scoped_sync:
        reconcile_mode = trial.suggest_categorical(
            "reconcile_mode_scoped",
            ["negentropy", "unfiltered_iblt20", "scoped_iblt20", "rateless_iblt"],
        )
    else:
        reconcile_mode = trial.suggest_categorical(
            "reconcile_mode_unscoped", ["negentropy", "unfiltered_iblt20"]
        )
    chunk_parity_mode = trial.suggest_categorical(
        "chunk_parity_mode", ["none", "xor_fec", "rlnc_broadcast"]
    )
    enable_cell_tdma = trial.suggest_categorical("enable_cell_tdma", [False, True])
    tdma_overlap_beacons = (
        trial.suggest_int("tdma_overlap_beacons", 1, 3) if enable_cell_tdma else 2
    )
    enable_uplink_ack = trial.suggest_categorical("enable_uplink_ack", [False, True])
    enable_cad_wake = trial.suggest_categorical("enable_cad_wake", [False, True])
    coalesce_mode = trial.suggest_categorical(
        "coalesce_mode", ["immediate", "post-beacon", "next-beacon"]
    )
    enable_ma_coalesce = trial.suggest_categorical("enable_ma_coalesce", [False, True])
    enable_adaptive_phy = trial.suggest_categorical("enable_adaptive_phy", [False, True])
    enable_fsk_local = trial.suggest_categorical("enable_fsk_local", [False, True])
    enable_sack_rlnc = trial.suggest_categorical("enable_sack_rlnc", [False, True])
    enable_graph_color_beacons = trial.suggest_categorical(
        "enable_graph_color_beacons", [False, True]
    )
    enable_lbt_cad = trial.suggest_categorical("enable_lbt_cad", [False, True])
    if enable_lbt_cad:
        lbt_max_retries = trial.suggest_int("lbt_max_retries", 1, 8)
        lbt_backoff_max_ms = trial.suggest_int("lbt_backoff_max_ms", 150, 1200, step=150)
    else:
        lbt_max_retries = 4
        lbt_backoff_max_ms = 400

    # 2. Anchor always-on numeric & combinatorial knobs (conditional where mode-gated)
    a["beacon_interval_s"] = trial.suggest_int("beacon_interval_s", 35, 110, step=5)
    a["inter_anchor_sync_interval_s"] = trial.suggest_int(
        "inter_anchor_sync_interval_s", 12, 48, step=4
    )
    a["bundle_max_items_per_frame"] = trial.suggest_int("bundle_max_items_per_frame", 8, 22, step=2)
    a["bundle_burst_cap"] = trial.suggest_int("bundle_burst_cap", 24, 80, step=8)
    a["disc_dwell_ms"] = trial.suggest_int("disc_dwell_ms", 800, 1800, step=100)
    a["p2_suppress_util_pct"] = trial.suggest_int("p2_suppress_util_pct", 30, 60, step=5)
    if reconcile_mode == "negentropy":
        a["neg_mode1_split_k"] = trial.suggest_int("neg_mode1_split_k", 4, 10, step=2)
    a["enable_inter_anchor_state_sync"] = trial.suggest_categorical(
        "enable_inter_anchor_state_sync", [False, True]
    )
    if a["enable_inter_anchor_state_sync"]:
        a["state_sync_max_items"] = trial.suggest_int("state_sync_max_items", 4, 24, step=4)
    a["enable_fast_backbone"] = trial.suggest_categorical("enable_fast_backbone", [False, True])
    if a["enable_fast_backbone"]:
        a["backbone_phy_mode"] = trial.suggest_categorical("backbone_phy_mode", [0, 1])
        a["backbone_period_ms"] = trial.suggest_int("backbone_period_ms", 6000, 30000, step=3000)
        a["backbone_window_ms"] = trial.suggest_int("backbone_window_ms", 400, 3000, step=200)
    a["enable_sync_circuit"] = trial.suggest_categorical("enable_sync_circuit", [False, True])
    if a["enable_sync_circuit"]:
        a["circuit_p2_suppress_util_pct"] = trial.suggest_int(
            "circuit_p2_suppress_util_pct", 15, 50, step=5
        )
    a["enable_compact_bundle"] = trial.suggest_categorical("enable_compact_bundle", [False, True])
    if coalesce_mode == "immediate":
        a["immediate_flush_delay_ms"] = trial.suggest_int(
            "immediate_flush_delay_ms", 100, 1200, step=50
        )

    # 3. Leaf handheld battery knobs (sampled before MicroAnchor cooldown so leaf_slot_rx_window_ms is known)
    l["cursor_backoff_base_ms"] = trial.suggest_int("cursor_backoff_base_ms", 40, 280, step=20)
    l["cursor_backoff_snr_scale_ms"] = trial.suggest_int(
        "cursor_backoff_snr_scale_ms", 10, 60, step=5
    )
    l["anchor_hyst_db"] = round(trial.suggest_float("anchor_hyst_db", 2.0, 8.0, step=0.5), 2)
    if enable_uplink_ack:
        l["uplink_retry_limit"] = trial.suggest_int("uplink_retry_limit", 1, 3)
    l["p2_defer_backoff_ms"] = trial.suggest_int("p2_defer_backoff_ms", 1000, 4000, step=500)
    l["direct_p2p_snr_margin_db"] = round(
        trial.suggest_float("direct_p2p_snr_margin_db", 2.0, 8.0, step=0.5), 2
    )
    if enable_cad_wake:
        l["wor_cad_interval_ms"] = trial.suggest_int("wor_cad_interval_ms", 1500, 6000, step=500)
        l["cad_wake_window_ms"] = trial.suggest_int("cad_wake_window_ms", 80, 300, step=20)
        l["cad_wake_cooldown_ms"] = trial.suggest_int("cad_wake_cooldown_ms", 1000, 6000, step=500)
    l["active_chat_hold_ms"] = trial.suggest_int("active_chat_hold_ms", 0, 6000, step=1000)
    if coalesce_mode == "post-beacon":
        l["leaf_slot_rx_window_ms"] = trial.suggest_int(
            "leaf_slot_rx_window_ms", 500, 2200, step=100
        )
    if enable_adaptive_phy:
        l["adaptive_phy_snr_margin_qdb"] = trial.suggest_int(
            "adaptive_phy_snr_margin_qdb", -8, 24, step=4
        )
    l["alligator_cooldown_ms"] = trial.suggest_int(
        "alligator_cooldown_ms", 15000, 60000, step=5000
    )
    enable_tpc = trial.suggest_categorical("enable_tpc", [False, True])
    l["enable_tpc"] = enable_tpc
    if enable_tpc:
        l["tpc_target_snr_margin_qdb"] = trial.suggest_int(
            "tpc_target_snr_margin_qdb", 12, 48, step=4
        )
        l["tpc_min_power_dbm"] = trial.suggest_int("tpc_min_power_dbm", 2, 14, step=2)
        l["tpc_step_db"] = trial.suggest_int("tpc_step_db", 1, 4)
        l["tpc_hysteresis_frames"] = trial.suggest_int("tpc_hysteresis_frames", 2, 8)
        l["tpc_fail_restore_misses"] = trial.suggest_int("tpc_fail_restore_misses", 1, 4)

    # 4. MicroAnchor & ferry numeric knobs (conditional cooldown <= leaf_slot_rx_window_ms when ma_coalesce is on)
    m["upstream_sync_interval_s"] = trial.suggest_int("upstream_sync_interval_s", 8, 28, step=2)
    m["max_bundle_burst"] = trial.suggest_int("ma_max_bundle_burst", 12, 48, step=4)
    if enable_ma_coalesce:
        m["micro_anchor_coalesce_delay_ms"] = trial.suggest_int(
            "ma_coalesce_delay_ms", 100, 900, step=50
        )
    m["micro_pull_min_interval_ms"] = trial.suggest_int(
        "ma_pull_min_interval_ms", 15000, 110000, step=5000
    )
    m["ma_suppress_when_hilltop_heard"] = trial.suggest_categorical(
        "ma_suppress_when_hilltop_heard", [False, True]
    )
    if m["ma_suppress_when_hilltop_heard"]:
        m["ma_reply_cooldown_ms"] = 0
    elif enable_ma_coalesce:
        # Bounded <= min(leaf_slot_rx_window_ms) = 500 ms so coalesced replies never exceed leaf RX window
        m["ma_reply_cooldown_ms"] = trial.suggest_int(
            "ma_reply_cooldown_ms_coalesced", 0, 500, step=50
        )
    else:
        m["ma_reply_cooldown_ms"] = trial.suggest_int("ma_reply_cooldown_ms", 0, 20000, step=1000)
    m["ferry_sync_interval_ms"] = trial.suggest_int(
        "ferry_sync_interval_ms", 10000, 40000, step=2000
    )

    # 5. Regional PHY-validated channel plan (derived from Rust-verified phy_catalog)
    plans = legal_channel_plans(region, phy)
    if len(plans) == 1:
        channel_plan = plans[0]
    else:
        channel_plan = trial.suggest_categorical("channel_plan", plans)
    enable_eu_sf7_upshift = (
        trial.suggest_categorical("enable_eu_sf7_upshift", [False, True])
        if region == "eu868"
        else False
    )

    return {
        "id": trial.number,
        "enable_cell_tdma": enable_cell_tdma,
        "tdma_overlap_beacons": tdma_overlap_beacons,
        "enable_uplink_ack": enable_uplink_ack,
        "enable_adaptive_phy": enable_adaptive_phy,
        "enable_fsk_local": enable_fsk_local,
        "enable_cad_wake": enable_cad_wake,
        "reconcile_mode": reconcile_mode,
        "chunk_parity_mode": chunk_parity_mode,
        "enable_scoped_sync": enable_scoped_sync,
        "enable_sack_rlnc": enable_sack_rlnc,
        "coalesce_mode": coalesce_mode,
        "enable_ma_coalesce": enable_ma_coalesce,
        "enable_eu_sf7_upshift": enable_eu_sf7_upshift,
        "channel_plan": channel_plan,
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
            "reconcile_mode": "rateless_iblt",
            "chunk_parity_mode": "none",
            "enable_scoped_sync": True,
            "enable_sack_rlnc": True,
            "coalesce_mode": "immediate",
            "enable_ma_coalesce": False,
            "enable_eu_sf7_upshift": False,
            "channel_plan": "eu868_h17_single" if region == "eu868" else "us915_fhss",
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
            batch_cands = [sample_candidate(tr, region, phy) for tr in batch_trials]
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
