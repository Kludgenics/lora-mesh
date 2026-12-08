#!/usr/bin/env python3
"""Meshtastic MQTT Trace Capture, Multi-Gateway Deduplicator & PII Anonymizer (Note 12).

Subscribes to `mqtt.meshtastic.org` (`msh/US/2/e/#`), decodes `ServiceEnvelope` protobufs,
optionally decrypts default `AQ==` PSK packets (retaining custom-key packets as
`ENCRYPTED_OPAQUE`), deduplicates multi-gateway receptions over a 15 s window, strips PII/GPS
via ephemeral HMAC-SHA256 + rotated local meters, excludes Meshtastic control-plane packets
(`ROUTING_APP`, `TRACEROUTE_APP`), and writes canonical JSONL (and optional ZSTD Parquet)
directly loadable by `mesh-sim benchmark --trace <file.jsonl>`.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import logging
import math
import os
import random
import struct
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# Standard Meshtastic default `AQ==` (0x01) AES-128-CTR key (Note 12 §2.1)
DEFAULT_MESHTASTIC_KEY = bytes.fromhex("d4f1bb3a20290759f0bcffabcf4e6901")

# Control-plane portnums excluded from canonical application demand (Note 12 §2.2)
EXCLUDED_CONTROL_PORTNUMS = {"ROUTING_APP", "TRACEROUTE_APP"}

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


@dataclass
class GatewayObservation:
    gw_node_raw: int
    rx_time_ms: int
    hops: int
    rx_snr_db: float
    rx_rssi_dbm: int
    via_mqtt: bool = False


@dataclass
class RawPacketGroup:
    from_raw: int
    to_raw: int
    packet_id: int
    portnum: str
    app_payload_bytes: int
    orig_hop_limit: int
    lat_deg: float | None = None
    lon_deg: float | None = None
    alt_m: float = 0.0
    scope: str = "LOCAL_ONLY"
    observations: list[GatewayObservation] = field(default_factory=list)


class TraceAnonymizer:
    """Strips node IDs, callsigns, text payloads, and real-world GPS coordinates."""

    def __init__(self, salt: bytes | None = None, seed: int = 42) -> None:
        self.salt = salt if salt is not None else os.urandom(32)
        rng = random.Random(seed)
        self.rotation_rad = rng.uniform(0.0, 2.0 * math.pi)
        self.rng = rng

    def pseudo_id(self, raw_node_id: int) -> int:
        if raw_node_id == 0xFFFF_FFFF:
            return 0xFFFF_FFFF
        digest = hmac.new(self.salt, struct.pack("<I", raw_node_id & 0xFFFF_FFFF), hashlib.sha256).digest()
        return struct.unpack("<I", digest[:4])[0]

    def project_local_m(
        self,
        lat_deg: float,
        lon_deg: float,
        alt_m: float,
        centroid_lat: float,
        centroid_lon: float,
    ) -> dict[str, float]:
        # Local tangent plane approximation + random rotation + 50 m Gaussian jitter
        dy = (lat_deg - centroid_lat) * 111_320.0
        dx = (lon_deg - centroid_lon) * 111_320.0 * math.cos(math.radians(centroid_lat))
        c = math.cos(self.rotation_rad)
        s = math.sin(self.rotation_rad)
        rx = dx * c - dy * s + self.rng.gauss(0.0, 50.0)
        ry = dx * s + dy * c + self.rng.gauss(0.0, 50.0)
        return {"x": round(rx, 1), "y": round(ry, 1), "z": round(alt_m, 1)}


class MultiGatewayDeduplicator:
    """15-second sliding-window deduplicator keyed by (from_raw, packet_id)."""

    def __init__(self, window_ms: int = 15_000, mean_hop_ms: int = 1_300) -> None:
        self.window_ms = window_ms
        self.mean_hop_ms = mean_hop_ms
        self._groups: dict[tuple[int, int], RawPacketGroup] = {}

    def ingest(
        self,
        from_raw: int,
        to_raw: int,
        packet_id: int,
        portnum: str,
        app_payload_bytes: int,
        orig_hop_limit: int,
        obs: GatewayObservation,
        lat_deg: float | None = None,
        lon_deg: float | None = None,
        alt_m: float = 0.0,
    ) -> None:
        if portnum in EXCLUDED_CONTROL_PORTNUMS:
            return
        key = (from_raw, packet_id)
        grp = self._groups.get(key)
        if grp is None:
            grp = RawPacketGroup(
                from_raw=from_raw,
                to_raw=to_raw,
                packet_id=packet_id,
                portnum=portnum,
                app_payload_bytes=max(1, min(237, app_payload_bytes)),
                orig_hop_limit=orig_hop_limit,
                lat_deg=lat_deg,
                lon_deg=lon_deg,
                alt_m=alt_m,
            )
            self._groups[key] = grp
        grp.observations.append(obs)

    def finalize_records(
        self,
        trace_id: str,
        anonymizer: TraceAnonymizer,
    ) -> list[dict[str, Any]]:
        lats = [g.lat_deg for g in self._groups.values() if g.lat_deg is not None]
        lons = [g.lon_deg for g in self._groups.values() if g.lon_deg is not None]
        c_lat = sum(lats) / len(lats) if lats else 30.315
        c_lon = sum(lons) / len(lons) if lons else -97.785

        records: list[dict[str, Any]] = []
        for grp in self._groups.values():
            if not grp.observations:
                continue
            est_tx_ms = min(
                o.rx_time_ms - max(0, o.hops) * self.mean_hop_ms for o in grp.observations
            )
            min_hops = min(max(0, o.hops) for o in grp.observations)
            gw_obs_out = [
                {
                    "gw_node": anonymizer.pseudo_id(o.gw_node_raw),
                    "hops": o.hops,
                    "rx_snr_db": round(o.rx_snr_db, 2),
                    "rx_rssi_dbm": o.rx_rssi_dbm,
                    "direct_rf_edge": (o.hops == 0 and not o.via_mqtt),
                }
                for o in grp.observations
            ]
            local_pos = (
                anonymizer.project_local_m(grp.lat_deg, grp.lon_deg, grp.alt_m, c_lat, c_lon)
                if grp.lat_deg is not None and grp.lon_deg is not None
                else None
            )
            rec: dict[str, Any] = {
                "schema_ver": 1,
                "trace_id": trace_id,
                "event_type": "APP_ORIGIN",
                "tx_time_ms": max(0, est_tx_ms),
                "origin_node": anonymizer.pseudo_id(grp.from_raw),
                "dest_node": anonymizer.pseudo_id(grp.to_raw),
                "scope": grp.scope,
                "priority": PORTNUM_TO_PRIORITY.get(grp.portnum, "P2"),
                "portnum": grp.portnum,
                "app_payload_bytes": grp.app_payload_bytes,
                "orig_hop_limit": grp.orig_hop_limit,
                "mqtt_gateway_count": len(grp.observations),
                "min_observed_hops": min_hops,
                "gateway_observations": gw_obs_out,
            }
            if local_pos is not None:
                rec["local_pos_m"] = local_pos
            records.append(rec)

        records.sort(key=lambda r: (r["tx_time_ms"], r["origin_node"], r["app_payload_bytes"]))
        return records


def decrypt_default_meshtastic(ciphertext: bytes, packet_id: int, from_node: int) -> bytes | None:
    """Decrypt Meshtastic default `AQ==` AES-128-CTR payload if `cryptography` is available."""
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError:
        return None
    nonce = struct.pack("<QII", packet_id & 0xFFFF_FFFF_FFFF_FFFF, from_node & 0xFFFF_FFFF, 0)
    cipher = Cipher(algorithms.AES(DEFAULT_MESHTASTIC_KEY), modes.CTR(nonce))
    dec = cipher.decryptor()
    return dec.update(ciphertext) + dec.finalize()


def write_outputs(records: list[dict[str, Any]], out_jsonl: Path, out_parquet: Path | None) -> None:
    out_jsonl.parent.mkdir(parents=True, exist_ok=True)
    with out_jsonl.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec, separators=(",", ":")) + "\n")
    if out_parquet is not None:
        try:
            import pyarrow as pa
            import pyarrow.parquet as pq

            table = pa.Table.from_pylist(records)
            pq.write_table(table, out_parquet, compression="zstd")
        except ImportError as exc:
            raise RuntimeError(
                "pyarrow is required for --out-parquet (install tools/mqtt-capture[parquet])"
            ) from exc


def run_live_capture(
    broker: str,
    port: int,
    topic: str,
    duration_s: int,
    out_jsonl: Path | None,
    out_parquet: Path | None,
    out_raw_jsonl: Path | None = None,
    flush_every_s: int = 30,
) -> None:
    """Subscribe to live `mqtt.meshtastic.org` and log raw or deduplicated traces."""
    import signal

    try:
        import paho.mqtt.client as mqtt
        from google.protobuf.message import DecodeError
        from meshtastic.protobuf import mesh_pb2, mqtt_pb2, portnums_pb2
    except ImportError as exc:
        raise RuntimeError(
            "Live capture requires optional dependencies: paho-mqtt, meshtastic, cryptography"
        ) from exc

    dedup = MultiGatewayDeduplicator() if out_jsonl is not None else None
    anon = TraceAnonymizer() if out_jsonl is not None else None
    trace_id = f"mqtt_live_{int(time.time())}"
    raw_count = 0
    stop_flag = False

    def _handle_stop(_signum: int, _frame: Any) -> None:
        nonlocal stop_flag
        stop_flag = True

    signal.signal(signal.SIGINT, _handle_stop)
    signal.signal(signal.SIGTERM, _handle_stop)

    raw_fh = None
    if out_raw_jsonl is not None:
        out_raw_jsonl.parent.mkdir(parents=True, exist_ok=True)
        raw_fh = out_raw_jsonl.open("a", encoding="utf-8", buffering=1)

    def on_connect(c: Any, _userdata: Any, _flags: Any, rc: Any, _props: Any = None) -> None:
        print(f"[mqtt-capture] CONNACK rc={rc}", flush=True)
        for t in [x.strip() for x in topic.split(",") if x.strip()]:
            c.subscribe(t)
            print(f"[mqtt-capture] Subscribed to {t}", flush=True)

    def on_message(_client: Any, _userdata: Any, msg: Any) -> None:
        nonlocal raw_count
        if "/2/e/" not in msg.topic:
            return
        env = mqtt_pb2.ServiceEnvelope()
        try:
            env.ParseFromString(msg.payload)
        except DecodeError:
            return
        pkt = env.packet
        if pkt.id == 0:
            return
        raw_count += 1
        now_ms = int(time.time() * 1000)
        hop_start = int(pkt.hop_start)
        hop_limit = int(pkt.hop_limit)
        hops = max(0, hop_start - hop_limit)
        gw_raw = int(env.gateway_id.lstrip("!"), 16) if env.gateway_id.startswith("!") else 0
        from_raw = getattr(pkt, "from")

        portnum_str = "ENCRYPTED_OPAQUE"
        payload_len = len(pkt.encrypted) if pkt.HasField("encrypted") else 0
        decoded_data = None
        if pkt.HasField("decoded"):
            decoded_data = pkt.decoded
            portnum_str = portnums_pb2.PortNum.Name(decoded_data.portnum)
            payload_len = len(decoded_data.payload)
        elif pkt.HasField("encrypted"):
            pt = decrypt_default_meshtastic(pkt.encrypted, pkt.id, from_raw)
            if pt is not None:
                data_msg = mesh_pb2.Data()
                try:
                    data_msg.ParseFromString(pt)
                    portnum_str = portnums_pb2.PortNum.Name(data_msg.portnum)
                    payload_len = len(data_msg.payload)
                    decoded_data = data_msg
                except (DecodeError, ValueError):
                    portnum_str = "ENCRYPTED_OPAQUE"

        if raw_fh is not None:
            raw_rec: dict[str, Any] = {
                "rx_time_ms": now_ms,
                "topic": msg.topic,
                "channel_id": env.channel_id,
                "gateway_id": env.gateway_id,
                "from_node": from_raw,
                "to_node": pkt.to,
                "packet_id": pkt.id,
                "portnum": portnum_str,
                "payload_bytes": payload_len,
                "wire_envelope_bytes": len(msg.payload),
                "hop_start": hop_start,
                "hop_limit": hop_limit,
                "hops": hops,
                "rx_snr": round(float(pkt.rx_snr), 2),
                "rx_rssi": int(pkt.rx_rssi),
                "rx_time_pkt": int(pkt.rx_time),
                "via_mqtt": bool(pkt.via_mqtt),
                "want_ack": bool(pkt.want_ack),
                "relay_node": int(getattr(pkt, "relay_node", 0)),
                "next_hop": int(getattr(pkt, "next_hop", 0)),
                "envelope_b64": base64.b64encode(msg.payload).decode("ascii"),
            }
            if decoded_data is not None and portnum_str == "POSITION_APP":
                pos = mesh_pb2.Position()
                try:
                    pos.ParseFromString(decoded_data.payload)
                    if pos.latitude_i or pos.longitude_i:
                        raw_rec["position"] = {
                            "lat": pos.latitude_i * 1e-7,
                            "lon": pos.longitude_i * 1e-7,
                            "alt_m": pos.altitude,
                        }
                except DecodeError:
                    logger.warning("Discarding malformed position payload")
            elif decoded_data is not None and portnum_str == "NODEINFO_APP":
                usr = mesh_pb2.User()
                try:
                    usr.ParseFromString(decoded_data.payload)
                    raw_rec["nodeinfo"] = {
                        "id": usr.id,
                        "long_name": usr.long_name,
                        "short_name": usr.short_name,
                        "hw_model": int(usr.hw_model),
                        "role": int(usr.role),
                    }
                except DecodeError:
                    logger.warning("Discarding malformed node information payload")
            raw_fh.write(json.dumps(raw_rec, separators=(",", ":")) + "\n")

        if dedup is not None:
            dedup.ingest(
                from_raw=from_raw,
                to_raw=pkt.to,
                packet_id=pkt.id,
                portnum=portnum_str,
                app_payload_bytes=payload_len,
                orig_hop_limit=hop_start or hop_limit,
                obs=GatewayObservation(
                    gw_node_raw=gw_raw,
                    rx_time_ms=now_ms,
                    hops=hops,
                    rx_snr_db=float(pkt.rx_snr),
                    rx_rssi_dbm=int(pkt.rx_rssi),
                    via_mqtt=bool(pkt.via_mqtt),
                ),
            )

    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2)
    client.username_pw_set("meshdev", "large4cats")
    client.on_connect = on_connect
    client.on_message = on_message
    client.connect(broker, port, keepalive=60)
    client.loop_start()
    print(
        f"[mqtt-capture] Connected to {broker}:{port} topic={topic} duration={duration_s}s raw={out_raw_jsonl} dedup={out_jsonl}",
        flush=True,
    )

    start_t = time.monotonic()
    last_flush = start_t
    while not stop_flag and (time.monotonic() - start_t) < duration_s:
        time.sleep(1.0)
        now_t = time.monotonic()
        if (now_t - last_flush) >= flush_every_s:
            last_flush = now_t
            elapsed = int(now_t - start_t)
            if dedup is not None and anon is not None and out_jsonl is not None:
                records = dedup.finalize_records(trace_id, anon)
                tmp_path = out_jsonl.with_suffix(".jsonl.tmp")
                write_outputs(records, tmp_path, None)
                tmp_path.replace(out_jsonl)
                print(
                    f"[mqtt-capture] t={elapsed}s raw_envelopes={raw_count} dedup_events={len(records)}",
                    flush=True,
                )
            else:
                print(f"[mqtt-capture] t={elapsed}s raw_envelopes={raw_count}", flush=True)

    client.loop_stop()
    client.disconnect()
    if raw_fh is not None:
        raw_fh.close()

    if dedup is not None and anon is not None and out_jsonl is not None:
        records = dedup.finalize_records(trace_id, anon)
        write_outputs(records, out_jsonl, out_parquet)
    print(f"[mqtt-capture] Finished: raw_envelopes={raw_count}", flush=True)


def generate_sample_trace(out_jsonl: Path, out_parquet: Path | None, seed: int = 42) -> None:
    """Generate a realistic sanitized multi-gateway deduplicated sample trace for offline replay."""
    rng = random.Random(seed)
    dedup = MultiGatewayDeduplicator()
    anon = TraceAnonymizer(salt=b"deterministic-sample-salt-000000", seed=seed)

    base_ms = 1_700_000_000_000
    port_choices = [
        ("ATAK_PLUGIN", 85, 118),
        ("TEXT_MESSAGE_APP", 32, 128),
        ("POSITION_APP", 24, 48),
        ("TELEMETRY_APP", 30, 64),
        ("NODEINFO_APP", 40, 88),
        ("ENCRYPTED_OPAQUE", 48, 160),
    ]
    for i in range(180):
        t_ms = base_ms + i * 1000 + rng.randint(0, 600)
        from_raw = 0x1000_0000 + rng.randint(1, 192)
        to_raw = 0xFFFF_FFFF if rng.random() < 0.7 else 0x1000_0000 + rng.randint(1, 192)
        port, lo_b, hi_b = rng.choice(port_choices)
        plen = rng.randint(lo_b, hi_b)
        # Simulate 1..4 gateways hearing the same RF packet with slight internet jitter
        for gw_i in range(rng.randint(1, 4)):
            dedup.ingest(
                from_raw=from_raw,
                to_raw=to_raw,
                packet_id=10_000 + i,
                portnum=port,
                app_payload_bytes=plen,
                orig_hop_limit=3,
                obs=GatewayObservation(
                    gw_node_raw=0xA000_0000 + gw_i,
                    rx_time_ms=t_ms + gw_i * rng.randint(40, 220),
                    hops=0 if gw_i == 0 else rng.randint(1, 2),
                    rx_snr_db=rng.uniform(-6.0, 11.0),
                    rx_rssi_dbm=rng.randint(-116, -78),
                ),
                lat_deg=30.315 + rng.uniform(-0.03, 0.03),
                lon_deg=-97.785 + rng.uniform(-0.03, 0.03),
                alt_m=rng.uniform(140.0, 290.0),
            )
        # Also inject ROUTING_APP noise to verify control-plane exclusion
        if i % 5 == 0:
            dedup.ingest(
                from_raw=from_raw,
                to_raw=0xFFFF_FFFF,
                packet_id=90_000 + i,
                portnum="ROUTING_APP",
                app_payload_bytes=16,
                orig_hop_limit=3,
                obs=GatewayObservation(0xA000_0000, t_ms, 0, 5.0, -90),
            )

    records = dedup.finalize_records(f"us_sample_200n_seed{seed}", anon)
    write_outputs(records, out_jsonl, out_parquet)
    print(f"Wrote {len(records)} sanitized sample trace records -> {out_jsonl}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Meshtastic MQTT Trace Capture & Replay Tool")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_live = sub.add_parser("capture", help="Capture live ServiceEnvelope trace from MQTT broker")
    p_live.add_argument("--broker", default="mqtt.meshtastic.org")
    p_live.add_argument("--port", type=int, default=1883)
    p_live.add_argument("--topic", default="msh/US/2/e/#")
    p_live.add_argument("--duration-s", type=int, default=60)
    p_live.add_argument("--out-jsonl", type=Path, default=None)
    p_live.add_argument("--out-raw-jsonl", type=Path, default=None)
    p_live.add_argument("--out-parquet", type=Path, default=None)

    p_samp = sub.add_parser("generate-sample", help="Generate offline sanitized sample trace JSONL")
    p_samp.add_argument("--out-jsonl", type=Path, default=Path("data/traces/sample_us_200n.jsonl"))
    p_samp.add_argument("--out-parquet", type=Path, default=None)
    p_samp.add_argument("--seed", type=int, default=42)

    args = parser.parse_args()
    if args.cmd == "capture":
        run_live_capture(
            args.broker,
            args.port,
            args.topic,
            args.duration_s,
            args.out_jsonl,
            args.out_parquet,
            args.out_raw_jsonl,
        )
    elif args.cmd == "generate-sample":
        generate_sample_trace(args.out_jsonl, args.out_parquet, args.seed)


if __name__ == "__main__":
    main()
