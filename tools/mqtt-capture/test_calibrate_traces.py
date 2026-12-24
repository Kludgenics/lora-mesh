"""Unit tests for `calibrate_traces.py` (MA-47)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import pyarrow as pa
import pyarrow.parquet as pq
from calibrate_traces import (
    BROADCAST_NODE_ID,
    InjectiveAnonymizer,
    compute_local_gaps,
    deduplicate_raw_rows,
    joint_matrix,
    run_calibration,
)


class TestCalibrateTraces(unittest.TestCase):
    def test_dedup_window_sensitivity_and_joint_counts(self) -> None:
        rows = [
            # Packet 10 from node 1 heard by two gateways 2s apart (same group under all windows)
            {"rx_time_ms": 1_000, "from_node": 1, "to_node": BROADCAST_NODE_ID, "packet_id": 10, "channel_id": "LongFast", "gateway_id": "!a", "portnum": "TEXT_MESSAGE_APP", "payload_bytes": 20, "wire_envelope_bytes": 60, "hop_start": 3, "hops": 0, "via_mqtt": False},
            {"rx_time_ms": 3_000, "from_node": 1, "to_node": BROADCAST_NODE_ID, "packet_id": 10, "channel_id": "LongFast", "gateway_id": "!b", "portnum": "TEXT_MESSAGE_APP", "payload_bytes": 20, "wire_envelope_bytes": 60, "hop_start": 3, "hops": 1, "via_mqtt": False},
            # Same (from_node=1, packet_id=10) reused 40s later -> merged under full/300s/60s, split under 15s!
            {"rx_time_ms": 41_000, "from_node": 1, "to_node": 2, "packet_id": 10, "channel_id": "LongFast", "gateway_id": "!a", "portnum": "ENCRYPTED_OPAQUE", "payload_bytes": 35, "wire_envelope_bytes": 75, "hop_start": 3, "hops": 0, "via_mqtt": False},
            # Control-plane packet must be excluded
            {"rx_time_ms": 5_000, "from_node": 1, "to_node": BROADCAST_NODE_ID, "packet_id": 11, "channel_id": "LongFast", "gateway_id": "!a", "portnum": "ROUTING_APP", "payload_bytes": 12, "wire_envelope_bytes": 52, "hop_start": 3, "hops": 0, "via_mqtt": False},
        ]
        g_full, s_full = deduplicate_raw_rows(rows, None, exclude_control=True)
        self.assertEqual(len(g_full), 1)
        self.assertEqual(s_full["control_excluded"], 1)
        self.assertEqual(s_full["reused_packet_id_keys"], 0)

        g_15s, s_15s = deduplicate_raw_rows(rows, 15_000, exclude_control=True)
        self.assertEqual(len(g_15s), 2)
        self.assertEqual(s_15s["reused_packet_id_keys"], 1)
        self.assertEqual(joint_matrix(g_15s, port_key="portnum", to_key="to_node"), {
            "decoded_broadcast": 1,
            "decoded_directed": 0,
            "opaque_broadcast": 0,
            "opaque_directed": 1,
            "total": 2,
        })

    def test_local_gaps_do_not_mix_gateways(self) -> None:
        rows = [
            {"rx_time_ms": 1_000, "from_node": 1, "to_node": BROADCAST_NODE_ID, "packet_id": 1, "channel_id": "LongFast", "gateway_id": "!gw1", "portnum": "TEXT_MESSAGE_APP", "hops": 0, "via_mqtt": False},
            {"rx_time_ms": 11_000, "from_node": 2, "to_node": BROADCAST_NODE_ID, "packet_id": 2, "channel_id": "LongFast", "gateway_id": "!gw1", "portnum": "TEXT_MESSAGE_APP", "hops": 0, "via_mqtt": False},
            # Different gateway 1s apart must NOT create a 1s gap against !gw1
            {"rx_time_ms": 2_000, "from_node": 3, "to_node": BROADCAST_NODE_ID, "packet_id": 3, "channel_id": "LongFast", "gateway_id": "!gw2", "portnum": "TEXT_MESSAGE_APP", "hops": 0, "via_mqtt": False},
        ]
        gaps = compute_local_gaps(rows, portnum_filter="TEXT_MESSAGE_APP")
        self.assertEqual(gaps["active_groups"], 1)
        self.assertEqual(gaps["gap_seconds"]["p50"], 10.0)
        self.assertEqual(gaps["frac_le_15s"], 1.0)

    def test_anonymizer_injective_and_sanitizes_custom_channels(self) -> None:
        anon = InjectiveAnonymizer(seed=9)
        self.assertEqual(anon.node_id(BROADCAST_NODE_ID), BROADCAST_NODE_ID)
        a = anon.node_id(100)
        b = anon.node_id(101)
        self.assertNotEqual(a, b)
        self.assertEqual(anon.node_id(100), a)
        self.assertEqual(anon.channel_label("LongFast"), "LongFast")
        custom = anon.channel_label("SecretSquadCallsign")
        self.assertTrue(custom.startswith("ch_"))
        self.assertNotIn("Secret", custom)

    def test_end_to_end_calibration_exports_snappy_parquet_and_jsonl(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            trace_dir = Path(td) / "in"
            out_dir = Path(td) / "out"
            trace_dir.mkdir()
            base_ms = 1_800_000_000_000
            raw_rows = []
            for i in range(40):
                t_ms = base_ms + i * 1_000_000  # spans > 10h so 6h split creates train & heldout
                raw_rows.append({
                    "rx_time_ms": t_ms,
                    "rx_time_pkt": t_ms // 1000,
                    "channel_id": "LongFast" if i % 2 == 0 else "PrivateSquadAlpha",
                    "gateway_id": "!dead0001",
                    "from_node": 1000 + (i % 5),
                    "to_node": BROADCAST_NODE_ID if i % 3 != 0 else 1000 + ((i + 1) % 5),
                    "packet_id": 500 + i,
                    "portnum": "TEXT_MESSAGE_APP" if i % 4 else "ENCRYPTED_OPAQUE",
                    "payload_bytes": 24 + (i % 20),
                    "wire_envelope_bytes": 70 + (i % 20),
                    "hop_start": 3,
                    "hops": 0,
                    "via_mqtt": False,
                })
            pq.write_table(pa.Table.from_pylist(raw_rows), trace_dir / "live_us_24h_raw.parquet", compression="zstd")

            summary = run_calibration(trace_dir, out_dir, window_hours=6, max_leaves=180, seed=7)
            self.assertIn("heldout_local", summary["exports"])
            local_pq = Path(summary["exports"]["heldout_local"]["parquet"])
            local_jl = Path(summary["exports"]["heldout_local"]["jsonl"])
            self.assertTrue(local_pq.exists() and local_jl.exists())

            pf = pq.ParquetFile(local_pq)
            self.assertEqual(pf.metadata.row_group(0).column(0).compression, "SNAPPY")
            raw_text = (out_dir / "calibration_summary.json").read_text(encoding="utf-8")
            self.assertNotIn("!dead0001", raw_text)
            self.assertNotIn("PrivateSquadAlpha", raw_text)
            self.assertNotIn("PrivateSquadAlpha", local_jl.read_text(encoding="utf-8"))
            parsed = [json.loads(ln) for ln in local_jl.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(parsed), pf.metadata.num_rows)
            self.assertEqual(parsed[0]["audience_attribution"], "inferred_channel_label")


if __name__ == "__main__":
    unittest.main()
