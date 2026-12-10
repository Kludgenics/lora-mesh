"""The forwarding trace gate rejects schema drift and wildcard values."""
import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from formal import verify_formal_sync as sync


class MeshtasticTraceTests(unittest.TestCase):
    def test_real_trace_has_strict_replay(self) -> None:
        source = sync.MESHTASTIC_QUINT.read_text(encoding="utf-8")
        self.assertEqual(sync.check_meshtastic_itf(source), [])

    def test_rejects_header_state_and_action_drift(self) -> None:
        source = sync.MESHTASTIC_QUINT.read_text(encoding="utf-8")
        original = json.loads(sync.MESHTASTIC_ITF.read_text(encoding="utf-8"))
        mutations = []
        changed = copy.deepcopy(original); changed["vars"].append("unexpected"); mutations.append(changed)
        changed = copy.deepcopy(original); changed["states"][1]["phase"] = "*"; mutations.append(changed)
        changed = copy.deepcopy(original); changed["states"][1]["#meta"]["index"] = 99; mutations.append(changed)
        changed = copy.deepcopy(original); changed["states"][1]["lastAction"] = {"#bigint": "99"}; mutations.append(changed)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "trace.json"
            with patch.object(sync, "MESHTASTIC_ITF", path):
                for trace in mutations:
                    with self.subTest(trace=trace["states"][1]):
                        path.write_text(json.dumps(trace), encoding="utf-8")
                        self.assertTrue(sync.check_meshtastic_itf(source))

class TimerSplitTests(unittest.TestCase):
    def test_all_original_timer_cases_are_required(self) -> None:
        source = (sync.CORE_DIR / "kani_proofs.rs").read_text(encoding="utf-8")
        self.assertEqual(sync.check_timer_working_split(), [])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / "kani_proofs.rs").write_text(source.replace("proof_timer_working_anchor_eu_dtn", "proof_duplicate_name" ).replace("TimerId::DtnDrain\n);", "TimerId::BeaconTick\n);", 1), encoding="utf-8")
            with patch.object(sync, "CORE_DIR", path):
                self.assertTrue(sync.check_timer_working_split())
