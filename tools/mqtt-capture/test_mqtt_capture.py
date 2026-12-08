"""Unit tests for Meshtastic MQTT multi-gateway deduplication and PII anonymization."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from mqtt_capture import (
    GatewayObservation,
    MultiGatewayDeduplicator,
    TraceAnonymizer,
    generate_sample_trace,
)


class TestMqttCapture(unittest.TestCase):
    def test_deduplication_and_control_plane_exclusion(self) -> None:
        dedup = MultiGatewayDeduplicator(mean_hop_ms=1000)
        anon = TraceAnonymizer(salt=b"test-salt-1234", seed=7)

        # Two gateways hear the exact same RF packet (from=0x1234, id=99)
        dedup.ingest(
            from_raw=0x1234,
            to_raw=0xFFFF_FFFF,
            packet_id=99,
            portnum="ATAK_PLUGIN",
            app_payload_bytes=92,
            orig_hop_limit=3,
            obs=GatewayObservation(0xAA01, rx_time_ms=50_000, hops=0, rx_snr_db=7.5, rx_rssi_dbm=-92),
            lat_deg=30.315,
            lon_deg=-97.785,
            alt_m=210.0,
        )
        dedup.ingest(
            from_raw=0x1234,
            to_raw=0xFFFF_FFFF,
            packet_id=99,
            portnum="ATAK_PLUGIN",
            app_payload_bytes=92,
            orig_hop_limit=3,
            obs=GatewayObservation(0xAA02, rx_time_ms=51_200, hops=1, rx_snr_db=-3.0, rx_rssi_dbm=-112),
        )
        # Control-plane ROUTING_APP must be excluded
        dedup.ingest(
            from_raw=0x1234,
            to_raw=0xFFFF_FFFF,
            packet_id=100,
            portnum="ROUTING_APP",
            app_payload_bytes=18,
            orig_hop_limit=3,
            obs=GatewayObservation(0xAA01, rx_time_ms=50_500, hops=0, rx_snr_db=6.0, rx_rssi_dbm=-95),
        )

        recs = dedup.finalize_records("unit_test", anon)
        self.assertEqual(len(recs), 1)
        r = recs[0]
        self.assertEqual(r["schema_ver"], 1)
        self.assertEqual(r["mqtt_gateway_count"], 2)
        self.assertEqual(r["min_observed_hops"], 0)
        self.assertEqual(r["priority"], "P1")
        self.assertNotEqual(r["origin_node"], 0x1234)
        self.assertEqual(r["dest_node"], 0xFFFF_FFFF)
        self.assertTrue(r["gateway_observations"][0]["direct_rf_edge"])
        self.assertFalse(r["gateway_observations"][1]["direct_rf_edge"])

    def test_sample_trace_generation_jsonl(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "sample.jsonl"
            generate_sample_trace(out, None, seed=42)
            lines = out.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 180)
            first = json.loads(lines[0])
            self.assertEqual(first["schema_ver"], 1)
            self.assertNotEqual(first["portnum"], "ROUTING_APP")


if __name__ == "__main__":
    unittest.main()
