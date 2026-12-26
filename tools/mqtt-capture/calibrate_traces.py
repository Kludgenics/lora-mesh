#!/usr/bin/env python3
"""Repeatable aggregate calibration query & anonymized replay-slice exporter (MA-47).

Reads raw/deduped ZSTD Parquet captures (`live_us_24h_raw.parquet`, `live_eu868_10m.parquet`,
`live_aprs_eu_5m.parquet`) via PyArrow, writes aggregate statistics (zero raw PII or GPS)
to `calibration_summary.json`, and exports anonymized held-out validation slices as both
canonical JSONL (`schema_ver = 2`) and Snappy-compressed Parquet directly loadable by
`crates/mesh-sim/src/trace_replay.rs` (without adding C `zstd-sys` dependencies to Rust).

Run with:
    uv run --with pyarrow python3 tools/mqtt-capture/calibrate_traces.py \\
        --trace-dir /home/matthias/Play/lora-mesh/data/traces \\
        --out-dir /home/matthias/Play/lora-mesh/data/traces/ma47_replay
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import math
import struct
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

BROADCAST_NODE_ID = 0xFFFF_FFFF
EXCLUDED_CONTROL_PORTNUMS = frozenset({"ROUTING_APP", "TRACEROUTE_APP"})

# Non-PII Meshtastic modem preset labels retained verbatim; all other channel names are HMAC-hashed.
PUBLIC_PRESET_CHANNELS = frozenset({
    "LongFast",
    "LongSlow",
    "LongMod",
    "LongModerate",
    "MediumFast",
    "MediumSlow",
    "ShortFast",
    "ShortSlow",
    "ShortTurbo",
    "VeryLongSlow",
})

PORTNUM_TO_PRIORITY = {
    "SOS_ALERT": "P0",
    "TEXT_MESSAGE_APP": "P1",
    "ATAK_PLUGIN": "P1",
    "ATAK_FORWARDER": "P1",
    "POSITION_APP": "P1",
    "NODEINFO_APP": "P2",
    "TELEMETRY_APP": "P2",
    "ENCRYPTED_OPAQUE": "P1",
}

DEDUP_WINDOWS_MS: tuple[tuple[str, int | None], ...] = (
    ("full_file", None),
    ("300s", 300_000),
    ("60s", 60_000),
    ("15s", 15_000),
)


class InjectiveAnonymizer:
    """Deterministic HMAC-SHA256 anonymizer guaranteed collision-free on node IDs."""

    def __init__(self, seed: int = 42) -> None:
        self._salt = hashlib.sha256(f"ma47-replay-anonymizer-seed-{seed}".encode("utf-8")).digest()
        self._raw_to_pseudo: dict[int, int] = {BROADCAST_NODE_ID: BROADCAST_NODE_ID}
        self._used_pseudo: set[int] = {BROADCAST_NODE_ID}
        self._channel_map: dict[str, str] = {}
        self._gw_map: dict[str, str] = {}

    def node_id(self, raw_id: int) -> int:
        raw_u32 = int(raw_id) & 0xFFFF_FFFF
        existing = self._raw_to_pseudo.get(raw_u32)
        if existing is not None:
            return existing
        counter = 0
        while True:
            msg = struct.pack("<II", raw_u32, counter)
            digest = hmac.new(self._salt, msg, hashlib.sha256).digest()
            cand = struct.unpack("<I", digest[:4])[0]
            if cand != BROADCAST_NODE_ID and cand not in self._used_pseudo:
                self._raw_to_pseudo[raw_u32] = cand
                self._used_pseudo.add(cand)
                return cand
            counter += 1

    def channel_label(self, raw_channel: str | None) -> str:
        if not raw_channel:
            return ""
        if raw_channel in PUBLIC_PRESET_CHANNELS:
            return raw_channel
        existing = self._channel_map.get(raw_channel)
        if existing is not None:
            return existing
        digest = hmac.new(self._salt, f"ch:{raw_channel}".encode("utf-8"), hashlib.sha256).hexdigest()
        label = f"ch_{digest[:12]}"
        self._channel_map[raw_channel] = label
        return label

    def gateway_tag(self, raw_gw: str) -> str:
        existing = self._gw_map.get(raw_gw)
        if existing is not None:
            return existing
        digest = hmac.new(self._salt, f"gw:{raw_gw}".encode("utf-8"), hashlib.sha256).hexdigest()
        tag = f"gw_{digest[:10]}"
        self._gw_map[raw_gw] = tag
        return tag


def percentiles(values: list[float] | list[int]) -> dict[str, float | int | None]:
    if not values:
        return {"count": 0, "p05": None, "p25": None, "p50": None, "p75": None, "p90": None, "p95": None, "max": None}
    s = sorted(values)
    n = len(s)

    def _pct(q: float) -> float:
        pos = (n - 1) * q
        lo = math.floor(pos)
        hi = math.ceil(pos)
        if lo == hi:
            return round(float(s[lo]), 3)
        frac = pos - lo
        return round(float(s[lo]) * (1.0 - frac) + float(s[hi]) * frac, 3)

    return {
        "count": n,
        "p05": _pct(0.05),
        "p25": _pct(0.25),
        "p50": _pct(0.50),
        "p75": _pct(0.75),
        "p90": _pct(0.90),
        "p95": _pct(0.95),
        "max": round(float(s[-1]), 3),
    }


def payload_bucket(length: int) -> str:
    if length <= 0:
        return "0"
    if length <= 16:
        return "1-16"
    if length <= 32:
        return "17-32"
    if length <= 64:
        return "33-64"
    if length <= 128:
        return "65-128"
    if length <= 196:
        return "129-196"
    if length <= 237:
        return "197-237"
    return ">237"


def joint_matrix(rows: list[dict[str, Any]], *, port_key: str = "portnum", to_key: str = "to_node") -> dict[str, int]:
    counts = {
        "decoded_broadcast": 0,
        "decoded_directed": 0,
        "opaque_broadcast": 0,
        "opaque_directed": 0,
    }
    for r in rows:
        is_opaque = r[port_key] == "ENCRYPTED_OPAQUE"
        is_directed = int(r[to_key]) != BROADCAST_NODE_ID
        if is_opaque and is_directed:
            counts["opaque_directed"] += 1
        elif is_opaque:
            counts["opaque_broadcast"] += 1
        elif is_directed:
            counts["decoded_directed"] += 1
        else:
            counts["decoded_broadcast"] += 1
    counts["total"] = sum(counts.values())
    return counts


def deduplicate_raw_rows(
    rows: list[dict[str, Any]],
    window_ms: int | None,
    *,
    exclude_control: bool,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Deduplicate by `(from_node, packet_id)` keeping earliest `rx_time_ms` per window.

    When `window_ms` is `None`, keeps a single earliest row across the entire slice.
    When `window_ms` is an integer, a repeated `(from_node, packet_id)` arriving strictly
    more than `window_ms` after the group's first reception starts a new group (exposing
    `packet_id` reuse sensitivity).
    """
    ordered = sorted(rows, key=lambda r: (r["rx_time_ms"], r["from_node"], r["packet_id"]))
    active: dict[tuple[int, int], list[dict[str, Any]]] = {}
    groups: list[dict[str, Any]] = []
    control_excluded = 0
    raw_considered = 0
    duplicate_rows = 0
    reused_keys: set[tuple[int, int]] = set()
    key_counts: Counter[tuple[int, int]] = Counter()

    for r in ordered:
        if exclude_control and r["portnum"] in EXCLUDED_CONTROL_PORTNUMS:
            control_excluded += 1
            continue
        raw_considered += 1
        key = (int(r["from_node"]), int(r["packet_id"]))
        grp_list = active.get(key)
        if grp_list is not None:
            last = grp_list[-1]
            if window_ms is None or (int(r["rx_time_ms"]) - int(last["first_rx_ms"])) <= window_ms:
                last["gw_set"].add(r["gateway_id"])
                last["obs_count"] += 1
                last["min_hops"] = min(last["min_hops"], max(0, int(r["hops"])))
                duplicate_rows += 1
                continue
            reused_keys.add(key)
        entry = {
            "first_rx_ms": int(r["rx_time_ms"]),
            "from_node": int(r["from_node"]),
            "to_node": int(r["to_node"]),
            "packet_id": int(r["packet_id"]),
            "channel_id": r["channel_id"],
            "gateway_id": r["gateway_id"],
            "portnum": r["portnum"],
            "payload_bytes": int(r["payload_bytes"]),
            "wire_envelope_bytes": int(r["wire_envelope_bytes"]),
            "hop_start": int(r["hop_start"]),
            "min_hops": max(0, int(r["hops"])),
            "via_mqtt": bool(r["via_mqtt"]),
            "gw_set": {r["gateway_id"]},
            "obs_count": 1,
        }
        active.setdefault(key, []).append(entry)
        key_counts[key] += 1
        groups.append(entry)

    stats = {
        "raw_considered": raw_considered,
        "control_excluded": control_excluded,
        "dedup_packets": len(groups),
        "duplicate_rows_merged": duplicate_rows,
        "unique_origins": len({g["from_node"] for g in groups}),
        "reused_packet_id_keys": len(reused_keys),
        "extra_groups_from_reuse": sum(c - 1 for c in key_counts.values() if c > 1),
    }
    return groups, stats


def compute_local_gaps(
    rows: list[dict[str, Any]],
    *,
    portnum_filter: str | None = None,
    direct_only: bool = False,
) -> dict[str, Any]:
    """Compute same-channel inter-arrival gaps grouped locally by `(gateway_id, channel_id)`."""
    grouped: dict[tuple[str, str], dict[tuple[int, int], int]] = defaultdict(dict)
    for r in rows:
        if r["portnum"] in EXCLUDED_CONTROL_PORTNUMS:
            continue
        if portnum_filter is not None and r["portnum"] != portnum_filter:
            continue
        if direct_only and (int(r["hops"]) != 0 or bool(r["via_mqtt"])):
            continue
        gkey = (str(r["gateway_id"]), str(r["channel_id"]))
        pkey = (int(r["from_node"]), int(r["packet_id"]))
        ts = int(r["rx_time_ms"])
        prev = grouped[gkey].get(pkey)
        if prev is None or ts < prev:
            grouped[gkey][pkey] = ts

    gaps_s: list[float] = []
    group_sizes: list[int] = []
    for pkt_map in grouped.values():
        if len(pkt_map) < 2:
            continue
        group_sizes.append(len(pkt_map))
        times = sorted(pkt_map.values())
        for t0, t1 in zip(times, times[1:]):
            gaps_s.append((t1 - t0) / 1000.0)

    n = len(gaps_s)
    return {
        "grouping": "(gateway_id, channel_id)",
        "active_groups": len(group_sizes),
        "group_size_stats": percentiles(group_sizes),
        "gap_seconds": percentiles(gaps_s),
        "frac_le_15s": round(sum(1 for g in gaps_s if g <= 15.0) / n, 4) if n else None,
        "frac_le_60s": round(sum(1 for g in gaps_s if g <= 60.0) / n, 4) if n else None,
        "frac_le_300s": round(sum(1 for g in gaps_s if g <= 300.0) / n, 4) if n else None,
    }


def summarize_payload_semantics(rows: list[dict[str, Any]], *, payload_key: str, wire_key: str | None) -> dict[str, Any]:
    decoded_lens = [int(r[payload_key]) for r in rows if r["portnum"] != "ENCRYPTED_OPAQUE"]
    opaque_lens = [int(r[payload_key]) for r in rows if r["portnum"] == "ENCRYPTED_OPAQUE"]
    opaque_wire = [int(r[wire_key]) for r in rows if wire_key and r["portnum"] == "ENCRYPTED_OPAQUE"]
    by_port: dict[str, list[int]] = defaultdict(list)
    for r in rows:
        by_port[str(r["portnum"])].append(int(r[payload_key]))
    port_stats = {
        port: {
            "count": len(vals),
            "share_pct": round(100.0 * len(vals) / len(rows), 2) if rows else 0.0,
            "zero_count": sum(1 for v in vals if v == 0),
            "over_237_count": sum(1 for v in vals if v > 237),
            "bytes": percentiles(vals),
        }
        for port, vals in sorted(by_port.items(), key=lambda kv: -len(kv[1]))
    }
    return {
        "semantics_note": (
            "Decoded rows report application payload bytes (`payload_bytes`); ENCRYPTED_OPAQUE rows "
            "report encrypted ciphertext length (or 0 when absent in raw capture; pre-deduped EU868 "
            "traces clamped 0->1 in historical mqtt_capture.py). `wire_envelope_bytes` measures the "
            "full MQTT protobuf ServiceEnvelope including headers/metadata."
        ),
        "decoded_app_payload_bytes": percentiles(decoded_lens),
        "decoded_zero_count": sum(1 for v in decoded_lens if v == 0),
        "decoded_over_237_count": sum(1 for v in decoded_lens if v > 237),
        "opaque_payload_bytes": percentiles(opaque_lens),
        "opaque_zero_count": sum(1 for v in opaque_lens if v == 0),
        "opaque_over_237_count": sum(1 for v in opaque_lens if v > 237),
        "opaque_wire_envelope_bytes": percentiles(opaque_wire) if wire_key else None,
        "by_portnum": port_stats,
    }


def load_raw_us_rows(parquet_path: Path) -> list[dict[str, Any]]:
    import pyarrow.parquet as pq

    cols = [
        "rx_time_ms",
        "rx_time_pkt",
        "channel_id",
        "gateway_id",
        "from_node",
        "to_node",
        "packet_id",
        "portnum",
        "payload_bytes",
        "wire_envelope_bytes",
        "hop_start",
        "hops",
        "via_mqtt",
    ]
    table = pq.read_table(parquet_path, columns=cols)
    # Materialize into Python dict list via columnar arrays (fast, low overhead).
    col_data = {name: table[name].to_pylist() for name in cols}
    n = table.num_rows
    return [{name: col_data[name][i] for name in cols} for i in range(n)]


def analyze_time_sources(rows: list[dict[str, Any]]) -> dict[str, Any]:
    rx_ms = [int(r["rx_time_ms"]) for r in rows]
    rx_pkt = [int(r["rx_time_pkt"]) for r in rows]
    zero_pkt = sum(1 for v in rx_pkt if v <= 0)
    diffs_s = [(m - p * 1000) / 1000.0 for m, p in zip(rx_ms, rx_pkt) if p > 0]
    within_60 = sum(1 for d in diffs_s if abs(d) <= 60.0)
    within_3600 = sum(1 for d in diffs_s if abs(d) <= 3600.0)
    min_ms = min(rx_ms) if rx_ms else 0
    max_ms = max(rx_ms) if rx_ms else 0
    return {
        "primary_time_source": "rx_time_ms (collector wall-clock epoch ms, monotonic capture span)",
        "secondary_time_source": "rx_time_pkt (node/gateway RTC epoch seconds; unreliable across fleet)",
        "rx_time_ms_span_s": round((max_ms - min_ms) / 1000.0, 3),
        "rx_time_pkt_zero_count": zero_pkt,
        "rx_time_pkt_nonzero_count": len(diffs_s),
        "rx_time_pkt_max_raw": max(rx_pkt) if rx_pkt else None,
        "diff_ms_minus_pkt_s": percentiles(diffs_s),
        "frac_within_60s": round(within_60 / len(diffs_s), 4) if diffs_s else None,
        "frac_within_3600s": round(within_3600 / len(diffs_s), 4) if diffs_s else None,
    }


def analyze_deduped_parquet(parquet_path: Path) -> dict[str, Any]:
    import pyarrow.parquet as pq

    cols = ["tx_time_ms", "origin_node", "dest_node", "portnum", "app_payload_bytes", "mqtt_gateway_count"]
    table = pq.read_table(parquet_path, columns=cols)
    col_data = {name: table[name].to_pylist() for name in cols}
    n = table.num_rows
    rows = [{name: col_data[name][i] for name in cols} for i in range(n)]
    times = [int(r["tx_time_ms"]) for r in rows]
    span_s = round((max(times) - min(times)) / 1000.0, 3) if times else 0.0
    return {
        "file": parquet_path.name,
        "rows": n,
        "dedup_key_note": "Already deduplicated upstream in mqtt_capture.py by (from_node, packet_id) with 15 s nominal window.",
        "time_source": "tx_time_ms (estimated from collector rx_time_ms - hops * mean_hop_ms)",
        "span_s": span_s,
        "unique_origins": len({int(r["origin_node"]) for r in rows}),
        "joint_decoded_opaque_x_dir": joint_matrix(rows, port_key="portnum", to_key="dest_node"),
        "payload_semantics": summarize_payload_semantics(rows, payload_key="app_payload_bytes", wire_key=None),
        "app_payload_bytes_eq_1_count": sum(1 for r in rows if int(r["app_payload_bytes"]) == 1),
    }


def to_canonical_records(
    groups: list[dict[str, Any]],
    trace_id: str,
    anon: InjectiveAnonymizer,
    *,
    attribution: str = "inferred_channel_label",
) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for g in groups:
        is_opaque = g["portnum"] == "ENCRYPTED_OPAQUE"
        ch_label = anon.channel_label(g["channel_id"])
        rec: dict[str, Any] = {
            "schema_ver": 2,
            "trace_id": trace_id,
            "event_type": "APP_ORIGIN",
            "tx_time_ms": int(g["first_rx_ms"]),
            "origin_node": anon.node_id(g["from_node"]),
            "dest_node": anon.node_id(g["to_node"]),
            "channel_id": ch_label,
            "scope_id": None,
            "audience_attribution": attribution,
            "scope": "INFERRED_CHANNEL_LABEL" if attribution == "inferred_channel_label" else "UNKNOWN",
            "priority": PORTNUM_TO_PRIORITY.get(g["portnum"], "P2"),
            "portnum": str(g["portnum"]),
            "app_payload_bytes": int(g["payload_bytes"]),
            "wire_envelope_bytes": int(g["wire_envelope_bytes"]),
            "is_opaque": is_opaque,
            "payload_len_kind": "encrypted_payload" if is_opaque else "app_payload",
            "orig_hop_limit": int(g["hop_start"]),
            "mqtt_gateway_count": len(g["gw_set"]),
            "min_observed_hops": int(g["min_hops"]),
        }
        records.append(rec)
    records.sort(
        key=lambda r: (
            r["tx_time_ms"],
            r["origin_node"],
            r["dest_node"],
            r["portnum"],
            r["app_payload_bytes"],
            r["channel_id"],
        )
    )
    return records


def build_histogram(records: list[dict[str, Any]]) -> dict[str, Any]:
    ports = Counter(r["portnum"] for r in records)
    buckets = Counter(payload_bucket(int(r["app_payload_bytes"])) for r in records)
    directed = sum(1 for r in records if int(r["dest_node"]) != BROADCAST_NODE_ID)
    opaque = sum(1 for r in records if r["portnum"] == "ENCRYPTED_OPAQUE")
    return {
        "total_records": len(records),
        "directed_count": directed,
        "broadcast_count": len(records) - directed,
        "opaque_count": opaque,
        "decoded_count": len(records) - opaque,
        "portnums": dict(sorted(ports.items())),
        "payload_len_buckets": dict(sorted(buckets.items())),
    }


def select_local_heldout_slice(
    heldout_rows: list[dict[str, Any]],
    max_leaves: int,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Select the richest single-gateway local slice with `<= max_leaves` unique origins."""
    by_gw: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in heldout_rows:
        if r["portnum"] in EXCLUDED_CONTROL_PORTNUMS:
            continue
        by_gw[str(r["gateway_id"])].append(r)

    best_gw = None
    best_score: tuple[int, int, int, int, int, int] = (-1, -1, -1, -1, -1, -1)
    best_groups: list[dict[str, Any]] = []
    best_stats: dict[str, int] = {}

    for gw, gw_rows in by_gw.items():
        origins = {int(r["from_node"]) for r in gw_rows}
        if not origins or len(origins) > max_leaves:
            continue
        channels = {str(r["channel_id"]) for r in gw_rows if r["channel_id"]}
        ports = {str(r["portnum"]) for r in gw_rows}
        has_text = 1 if "TEXT_MESSAGE_APP" in ports else 0
        min_diverse_origins = 1 if len(origins) >= min(20, max_leaves) else 0
        groups, stats = deduplicate_raw_rows(gw_rows, None, exclude_control=True)
        score = (min_diverse_origins, has_text, len(channels), len(ports), len(groups), len(origins))
        if score > best_score:
            best_score = score
            best_gw = gw
            best_groups = groups
            best_stats = stats

    if best_gw is None:
        # Fallback if synthetic test has > max_leaves on every gateway: pick largest gateway and cap origins.
        gw, gw_rows = max(by_gw.items(), key=lambda kv: len(kv[1]))
        groups, stats = deduplicate_raw_rows(gw_rows, None, exclude_control=True)
        allowed: set[int] = set()
        capped_groups: list[dict[str, Any]] = []
        for g in groups:
            if g["from_node"] not in allowed:
                if len(allowed) >= max_leaves:
                    continue
                allowed.add(g["from_node"])
            capped_groups.append(g)
        best_gw = gw
        best_groups = capped_groups
        best_stats = stats

    times = [g["first_rx_ms"] for g in best_groups]
    meta = {
        "selection_policy": f"single_gateway_max_leaves_{max_leaves}_full_window_dedup_prefer_diverse_channels_and_ports",
        "unique_origins": len({g["from_node"] for g in best_groups}),
        "unique_channels": len({g["channel_id"] for g in best_groups}),
        "unique_portnums": len({g["portnum"] for g in best_groups}),
        "dedup_packets": len(best_groups),
        "span_s": round((max(times) - min(times)) / 1000.0, 3) if times else 0.0,
        "direct_h0_packets": sum(1 for g in best_groups if g["min_hops"] == 0 and not g["via_mqtt"]),
        "dedup_stats": best_stats,
    }
    return best_groups, meta


def write_canonical_outputs(records: list[dict[str, Any]], stem_path: Path) -> tuple[Path, Path]:
    """Write identical canonical `schema_ver = 2` records to `.jsonl` and Snappy `.parquet`."""
    import pyarrow as pa
    import pyarrow.parquet as pq

    stem_path.parent.mkdir(parents=True, exist_ok=True)
    jsonl_path = stem_path.with_suffix(".jsonl")
    parquet_path = stem_path.with_suffix(".parquet")

    with jsonl_path.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec, separators=(",", ":")) + "\n")

    schema = pa.schema([
        ("schema_ver", pa.int64()),
        ("trace_id", pa.string()),
        ("event_type", pa.string()),
        ("tx_time_ms", pa.int64()),
        ("origin_node", pa.int64()),
        ("dest_node", pa.int64()),
        ("channel_id", pa.string()),
        ("scope_id", pa.int64()),
        ("audience_attribution", pa.string()),
        ("scope", pa.string()),
        ("priority", pa.string()),
        ("portnum", pa.string()),
        ("app_payload_bytes", pa.int64()),
        ("wire_envelope_bytes", pa.int64()),
        ("is_opaque", pa.bool_()),
        ("payload_len_kind", pa.string()),
        ("orig_hop_limit", pa.int64()),
        ("mqtt_gateway_count", pa.int64()),
        ("min_observed_hops", pa.int64()),
    ])
    table = pa.Table.from_pylist(records, schema=schema)
    pq.write_table(table, parquet_path, compression="snappy")
    return jsonl_path, parquet_path


def run_calibration(
    trace_dir: Path,
    out_dir: Path,
    *,
    window_hours: int = 6,
    max_leaves: int = 180,
    seed: int = 42,
) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    us_path = trace_dir / "live_us_24h_raw.parquet"
    eu_path = trace_dir / "live_eu868_10m.parquet"
    aprs_path = trace_dir / "live_aprs_eu_5m.parquet"

    rows = load_raw_us_rows(us_path)
    min_ts = min(int(r["rx_time_ms"]) for r in rows)
    max_ts = max(int(r["rx_time_ms"]) for r in rows)
    cutoff_ts = max_ts - window_hours * 3_600_000
    train_rows = [r for r in rows if int(r["rx_time_ms"]) < cutoff_ts]
    heldout_rows = [r for r in rows if int(r["rx_time_ms"]) >= cutoff_ts]

    dedup_sensitivity: dict[str, Any] = {}
    full_dedup_groups: list[dict[str, Any]] = []
    for label, win_ms in DEDUP_WINDOWS_MS:
        groups, stats = deduplicate_raw_rows(rows, win_ms, exclude_control=True)
        if label == "full_file":
            full_dedup_groups = groups
        dedup_sensitivity[label] = {
            "window_ms": win_ms,
            **stats,
            "joint_decoded_opaque_x_dir": joint_matrix(groups, port_key="portnum", to_key="to_node"),
        }

    # Include control-plane rows in raw matrix report for full transparency.
    raw_app_rows = [r for r in rows if r["portnum"] not in EXCLUDED_CONTROL_PORTNUMS]
    raw_control_rows = [r for r in rows if r["portnum"] in EXCLUDED_CONTROL_PORTNUMS]

    anon = InjectiveAnonymizer(seed=seed)
    heldout_groups, heldout_dedup_stats = deduplicate_raw_rows(heldout_rows, None, exclude_control=True)
    heldout_records = to_canonical_records(heldout_groups, f"us_heldout_{window_hours}h_seed{seed}", anon)
    heldout_jsonl, heldout_parquet = write_canonical_outputs(heldout_records, out_dir / f"us_heldout_{window_hours}h")

    local_groups, local_meta = select_local_heldout_slice(heldout_rows, max_leaves=max_leaves)
    local_records = to_canonical_records(local_groups, f"us_heldout_local_{max_leaves}n_seed{seed}", anon)
    local_jsonl, local_parquet = write_canonical_outputs(
        local_records, out_dir / f"us_heldout_local_{max_leaves}n"
    )

    summary: dict[str, Any] = {
        "schema_ver": 2,
        "privacy_note": "Zero raw node IDs, raw gateway IDs, custom channel names, callsigns, or GPS coordinates exported. Node IDs mapped injectively via HMAC-SHA256; non-preset channel labels hashed to ch_<12hex>.",
        "dedup_key": "(from_node, packet_id)",
        "dedup_window_note": (
            "Held-out exports use full-window deduplication by (from_node, packet_id) because "
            "live_us_24h_raw.parquet exhibits single-gateway replay loops repeating identical "
            "(from_node, packet_id) keys across 24 h (e.g., ~10,766 repeats at ~8 s spacing), "
            "which inflates 15 s window counts from 150,896 to 344,938."
        ),
        "control_plane_excluded_portnums": sorted(EXCLUDED_CONTROL_PORTNUMS),
        "live_us_24h_raw": {
            "raw_rows": len(rows),
            "raw_control_plane_rows": len(raw_control_rows),
            "raw_app_rows": len(raw_app_rows),
            "unique_from_nodes_raw": len({int(r["from_node"]) for r in rows}),
            "unique_channels_raw": len({str(r["channel_id"]) for r in rows}),
            "unique_gateways_raw": len({str(r["gateway_id"]) for r in rows}),
            "from_node_zero_count": sum(1 for r in rows if int(r["from_node"]) == 0),
            "to_node_zero_count": sum(1 for r in rows if int(r["to_node"]) == 0),
            "time_sources": analyze_time_sources(rows),
            "joint_raw_all_rows": joint_matrix(rows),
            "joint_raw_app_only": joint_matrix(raw_app_rows),
            "dedup_sensitivity": dedup_sensitivity,
            "dedup_full_file_payload_semantics": summarize_payload_semantics(
                full_dedup_groups, payload_key="payload_bytes", wire_key="wire_envelope_bytes"
            ),
            "local_gaps_full_24h": {
                "all_app": compute_local_gaps(rows),
                "text_message_app": compute_local_gaps(rows, portnum_filter="TEXT_MESSAGE_APP"),
                "text_message_direct_h0": compute_local_gaps(rows, portnum_filter="TEXT_MESSAGE_APP", direct_only=True),
            },
            "local_gaps_train_18h": {
                "all_app": compute_local_gaps(train_rows),
                "text_message_app": compute_local_gaps(train_rows, portnum_filter="TEXT_MESSAGE_APP"),
            },
            "local_gaps_heldout_6h": {
                "all_app": compute_local_gaps(heldout_rows),
                "text_message_app": compute_local_gaps(heldout_rows, portnum_filter="TEXT_MESSAGE_APP"),
            },
        },
        "live_eu868_10m": analyze_deduped_parquet(eu_path) if eu_path.exists() else None,
        "live_aprs_eu_5m": analyze_deduped_parquet(aprs_path) if aprs_path.exists() else None,
        "exports": {
            "split_window_hours": window_hours,
            "split_train_span_s": round((cutoff_ts - min_ts) / 1000.0, 3),
            "split_heldout_span_s": round((max_ts - cutoff_ts) / 1000.0, 3),
            "heldout_full": {
                "jsonl": str(heldout_jsonl),
                "parquet": str(heldout_parquet),
                "dedup_stats": heldout_dedup_stats,
                "histogram": build_histogram(heldout_records),
            },
            "heldout_local": {
                "jsonl": str(local_jsonl),
                "parquet": str(local_parquet),
                "metadata": local_meta,
                "histogram": build_histogram(local_records),
            },
        },
    }

    summary_path = out_dir / "calibration_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Calibrate Meshtastic traces & export canonical Snappy/JSONL replay slices (MA-47)")
    parser.add_argument("--trace-dir", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--window-hours", type=int, default=6)
    parser.add_argument("--max-leaves", type=int, default=180)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    summary = run_calibration(
        args.trace_dir,
        args.out_dir,
        window_hours=args.window_hours,
        max_leaves=args.max_leaves,
        seed=args.seed,
    )
    us = summary["live_us_24h_raw"]
    print(f"US raw rows={us['raw_rows']} (app={us['raw_app_rows']}, ctrl={us['raw_control_plane_rows']})")
    for win, st in us["dedup_sensitivity"].items():
        print(
            f"  dedup[{win}]: packets={st['dedup_packets']} dup_merged={st['duplicate_rows_merged']} "
            f"reused_keys={st['reused_packet_id_keys']} joint={st['joint_decoded_opaque_x_dir']}"
        )
    exp = summary["exports"]
    print(
        f"Exported held-out {exp['split_window_hours']}h: {exp['heldout_full']['histogram']['total_records']} pkts -> {exp['heldout_full']['parquet']}"
    )
    print(
        f"Exported local <= {args.max_leaves} leaves: {exp['heldout_local']['histogram']['total_records']} pkts "
        f"({exp['heldout_local']['metadata']['unique_origins']} origins, "
        f"{exp['heldout_local']['metadata']['unique_channels']} channels) -> {exp['heldout_local']['parquet']}"
    )


if __name__ == "__main__":
    main()
