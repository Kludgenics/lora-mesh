#!/usr/bin/env python3
"""Read-only APRS-IS live packet capture -> Meshanthrope canonical JSONL trace.

Connects anonymously (`user N0CALL pass -1`) to `rotate.aprs2.net:14580` with an optional
server-side filter (e.g. `r/30.27/-97.74/200` for Central TX, `r/48.85/2.35/300` for EU,
or `t/pmw` for global positions/messages/weather), anonymizes callsigns via ephemeral
HMAC-SHA256, classifies packets into `POSITION_APP`, `TEXT_MESSAGE_APP`, `TELEMETRY_APP`,
or `NODEINFO_APP`, and writes canonical `MqttTraceRecord` JSONL directly loadable by
`mesh-sim benchmark --trace <file.jsonl>`.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import socket
import time
from pathlib import Path


def classify_aprs_payload(info: str) -> tuple[str, str]:
    """Return `(portnum, priority)` from an APRS information field."""
    if not info:
        return ("UNKNOWN_APP", "P2")
    ch = info[0]
    if ch in ("!", "=", "/", "@", "`", "'"):
        return ("POSITION_APP", "P2")
    if ch == ":":
        return ("TEXT_MESSAGE_APP", "P1")
    if ch in ("T", "_"):
        return ("TELEMETRY_APP", "P2")
    if ch in (">", ";", ")"):
        return ("NODEINFO_APP", "P2")
    return ("UNKNOWN_APP", "P2")


def anon_uid(salt: bytes, callsign: str) -> int:
    digest = hmac.new(salt, callsign.encode("utf-8"), hashlib.sha256).digest()
    val = int.from_bytes(digest[:4], "little")
    return val if val not in (0, 0xFFFF_FFFF) else 1


def write_zstd_parquet(records: list[dict], out_parquet: Path) -> None:
    import pyarrow as pa
    import pyarrow.parquet as pq

    out_parquet.parent.mkdir(parents=True, exist_ok=True)
    if not records:
        return
    table = pa.Table.from_pylist(records)
    pq.write_table(table, out_parquet, compression="zstd")


def capture_aprs(
    host: str,
    port: int,
    callsign: str,
    aprs_filter: str,
    duration_s: int,
    max_senders: int,
    out_jsonl: Path | None,
    out_parquet: Path | None,
) -> int:
    salt = os.urandom(16)
    trace_id = f"aprs_{int(time.time())}"
    if out_jsonl is not None:
        out_jsonl.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.time() + duration_s
    seen_senders: dict[str, int] = {}
    records: list[dict] = []
    written = 0

    with socket.create_connection((host, port), timeout=15) as sock:
        sock.settimeout(5.0)
        login = f"user {callsign} pass -1 vers meshanthrope-sim 0.1 filter {aprs_filter}\r\n"
        sock.sendall(login.encode("ascii"))
        buf = b""
        fh = out_jsonl.open("w", encoding="utf-8") if out_jsonl is not None else None
        try:
            while time.time() < deadline:
                try:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                except TimeoutError:
                    continue
                while b"\n" in buf:
                    raw_line, buf = buf.split(b"\n", 1)
                    line = raw_line.decode("latin-1", errors="ignore").strip()
                    if not line or line.startswith("#") or ">" not in line or ":" not in line:
                        continue
                    header, info = line.split(":", 1)
                    src_call = header.split(">", 1)[0].strip()
                    if not src_call:
                        continue
                    if src_call not in seen_senders:
                        if max_senders > 0 and len(seen_senders) >= max_senders:
                            continue
                        seen_senders[src_call] = anon_uid(salt, src_call)
                    uid = seen_senders[src_call]
                    portnum, priority = classify_aprs_payload(info)
                    dest_node = 0xFFFF_FFFF
                    if portnum == "TEXT_MESSAGE_APP" and len(info) >= 10:
                        addressee = info[1:10].strip()
                        if addressee:
                            dest_node = anon_uid(salt, addressee)
                    rec = {
                        "schema_ver": 1,
                        "trace_id": trace_id,
                        "event_type": "APP_ORIGIN",
                        "tx_time_ms": int(time.time() * 1000),
                        "origin_node": uid,
                        "dest_node": dest_node,
                        "scope": "LOCAL_ONLY",
                        "priority": priority,
                        "portnum": portnum,
                        "app_payload_bytes": max(12, min(180, len(info.encode("utf-8")))),
                        "orig_hop_limit": 3,
                        "mqtt_gateway_count": 1,
                        "min_observed_hops": 0,
                    }
                    if fh is not None:
                        rec_jsonl = dict(rec, gateway_observations=[], local_pos_m=None)
                        fh.write(json.dumps(rec_jsonl) + "\n")
                    if out_parquet is not None:
                        records.append(rec)
                    written += 1
        finally:
            if fh is not None:
                fh.close()
    if out_parquet is not None:
        write_zstd_parquet(records, out_parquet)
    return written


def main() -> None:
    ap = argparse.ArgumentParser(description="Capture live APRS-IS packets into Meshanthrope Parquet/JSONL")
    ap.add_argument("--host", default="rotate.aprs2.net")
    ap.add_argument("--port", type=int, default=14580)
    ap.add_argument("--callsign", default="N0CALL")
    ap.add_argument("--filter", dest="aprs_filter", default="r/48.13/11.58/350")
    ap.add_argument("--duration-s", type=int, default=600)
    ap.add_argument("--max-senders", type=int, default=0, help="0 = unlimited senders")
    ap.add_argument("--out-jsonl", type=Path, default=None)
    ap.add_argument("--out-parquet", type=Path, default=None)
    args = ap.parse_args()
    n = capture_aprs(
        args.host,
        args.port,
        args.callsign,
        args.aprs_filter,
        args.duration_s,
        args.max_senders,
        args.out_jsonl,
        args.out_parquet,
    )
    print(f"Captured {n} APRS packets (parquet={args.out_parquet}, jsonl={args.out_jsonl})")


if __name__ == "__main__":
    main()
