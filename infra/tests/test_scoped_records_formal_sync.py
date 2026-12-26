"""Spec 22 scoped-records formal sync gate rejects schema, invariant, and wildcard drift."""

import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from formal import verify_formal_sync as sync


class ScopedRecordsFormalSyncTests(unittest.TestCase):
    def test_real_spec_and_trace_pass_sync_gate(self) -> None:
        self.assertEqual(sync.check_scoped_records_quint(), [])

    def test_rejects_missing_invariant_in_inv_all(self) -> None:
        src = sync.SCOPED_RECORDS_QUINT.read_text(encoding="utf-8")
        mutated = src.replace("    inv_telemetry_req_resp_correlated,\n", "").replace(
            "    inv_telemetry_req_resp_correlated\n", ""
        )
        self.assertNotEqual(mutated, src)
        with tempfile.TemporaryDirectory() as td:
            qnt = Path(td) / "scoped_records.qnt"
            qnt.write_text(mutated, encoding="utf-8")
            with patch.object(sync, "SCOPED_RECORDS_QUINT", qnt):
                errs = sync.check_scoped_records_quint()
                self.assertTrue(any("inv_telemetry_req_resp_correlated" in e for e in errs), errs)

    def test_rejects_itf_header_wildcard_and_action_drift(self) -> None:
        original = json.loads(sync.SCOPED_RECORDS_ITF.read_text(encoding="utf-8"))
        mutations = []
        changed = copy.deepcopy(original)
        changed["vars"].append("unexpected")
        mutations.append(("extra_var", changed))

        changed = copy.deepcopy(original)
        changed["states"][1]["evictions"] = "*"
        mutations.append(("wildcard_val", changed))

        changed = copy.deepcopy(original)
        changed["states"][1]["#meta"]["index"] = 999
        mutations.append(("bad_index", changed))

        changed = copy.deepcopy(original)
        changed["states"][1]["lastAction"] = {"tag": "ActBogus", "value": {"#tup": []}}
        mutations.append(("bad_action", changed))

        with tempfile.TemporaryDirectory() as td:
            trace_path = Path(td) / "scoped_records.itf.json"
            with patch.object(sync, "SCOPED_RECORDS_ITF", trace_path):
                for label, payload in mutations:
                    with self.subTest(case=label):
                        trace_path.write_text(json.dumps(payload), encoding="utf-8")
                        self.assertTrue(sync.check_scoped_records_quint())


if __name__ == "__main__":
    unittest.main()
