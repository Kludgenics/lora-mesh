"""The oracle comparator fails on mismatches and missing probe responses."""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REPLAY = ROOT / "tools/meshtastic-oracle/replay.py"


class ReplayTests(unittest.TestCase):
    def run_probe(self, returned: object, expected: object) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            fixture = base / "capture.json"
            fixture.write_text(json.dumps({
                "schema": 1, "observation": "decoded_simulator_tx",
                "oracle": {"description": "test oracle"},
                "input_events": [{"op": "tick", "now_ms": 1}],
                "expected_transmissions": expected,
            }))
            probe = base / "probe"
            probe.write_text("#!/usr/bin/env python3\n" + f"print({json.dumps(json.dumps(returned))})\n")
            probe.chmod(0o755)
            return subprocess.run(
                ["python3", str(REPLAY), str(fixture), "--probe", str(probe)],
                text=True, capture_output=True, check=False,
            )

    def test_detects_changed_and_unexpected_transmissions(self) -> None:
        tx = {"kind": "transmit", "id": 1}
        good = {"ok": True, "effects": [tx]}
        self.assertEqual(self.run_probe(good, [tx]).returncode, 0)
        changed = self.run_probe({"ok": True, "effects": [{"kind": "transmit", "id": 2}]}, [tx])
        self.assertNotEqual(changed.returncode, 0)
        self.assertIn("oracle mismatch", changed.stderr)
        self.assertNotEqual(self.run_probe(good, []).returncode, 0)

    def test_probe_rejection_is_not_a_success(self) -> None:
        self.assertNotEqual(self.run_probe({"ok": False, "error": "bad input"}, []).returncode, 0)


if __name__ == "__main__":
    unittest.main()
