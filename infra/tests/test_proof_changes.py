"""Proof routing must fail open and retain every affected verification."""

import subprocess
import unittest
from unittest.mock import patch

from infra.scripts import proof_changes


class ProofChangesTests(unittest.TestCase):
    def test_only_proven_unrelated_changes_skip_proofs(self) -> None:
        self.assertEqual(proof_changes.classify(["docs/overview.md", "web/app.js"]), dict.fromkeys(proof_changes.JOBS, False))
        self.assertEqual(proof_changes.classify(["formal/quint/lora_reconcile.qnt"]), {"kani": False, "quint": True, "alloy": True})
        self.assertEqual(proof_changes.classify(["formal/alloy/a.als"]), {"kani": False, "quint": False, "alloy": True})
        self.assertEqual(proof_changes.classify(["crates/meshanthrope-core/src/lib.rs"]), {"kani": True, "quint": False, "alloy": True})
        for paths in (None, [], [".github/workflows/ci.yml"], ["Cargo.lock"], ["crates/mesh-sim/src/lib.rs"], ["new-file"]):
            with self.subTest(paths=paths):
                self.assertEqual(proof_changes.classify(paths), dict.fromkeys(proof_changes.JOBS, True))

    def test_unknown_events_and_failed_diffs_run_all(self) -> None:
        self.assertIsNone(proof_changes.changed_paths("schedule", "a", "b"))
        self.assertIsNone(proof_changes.changed_paths("push", "0" * 40, "b"))
        with patch.object(proof_changes.subprocess, "run", side_effect=subprocess.CalledProcessError(1, "git")):
            self.assertIsNone(proof_changes.changed_paths("push", "a", "b"))

    def test_diff_includes_deleted_and_added_paths_for_renames(self) -> None:
        result = subprocess.CompletedProcess([], 0, stdout=b"crates/meshanthrope-core/a.rs\0docs/a.rs\0")
        with patch.object(proof_changes.subprocess, "run", return_value=result) as run:
            paths = proof_changes.changed_paths("pull_request", "base", "head")
        self.assertIn("--no-renames", run.call_args.args[0])
        self.assertEqual(proof_changes.classify(paths), {"kani": True, "quint": False, "alloy": True})

    def test_base_must_have_successful_ci(self) -> None:
        base = "a" * 40
        success = f'{{"workflow_runs":[{{"head_sha":"{base}","event":"push","conclusion":"success"}}]}}'.encode()
        response = subprocess.CompletedProcess([], 0, stdout=success.decode())
        with patch.object(proof_changes.subprocess, "run", return_value=response) as run:
            self.assertTrue(proof_changes.base_has_successful_ci(base, "org/repo", "token", "https://api.github.com"))
            self.assertNotIn("token", " ".join(run.call_args.args[0]))
            self.assertIn("Authorization: Bearer token", run.call_args.kwargs["input"])
        with patch.object(proof_changes.subprocess, "run", side_effect=OSError("unavailable")):
            self.assertFalse(proof_changes.base_has_successful_ci(base, "org/repo", "token", "https://api.github.com"))
        self.assertFalse(proof_changes.base_has_successful_ci(base, "org/repo", "", "https://api.github.com"))
        self.assertFalse(proof_changes.base_has_successful_ci(base, "org/repo", "token", "file:///tmp"))
        self.assertFalse(proof_changes.base_has_successful_ci(base, "org/repo/../../", "token", "https://api.github.com"))

    def test_docs_skip_only_after_a_successful_base_run(self) -> None:
        with patch.object(proof_changes, "changed_paths", return_value=["docs/readme.md"]):
            with patch.object(proof_changes, "base_has_successful_ci", return_value=True):
                self.assertEqual(
                    proof_changes.select_jobs("push", "base", "head", "org/repo", "token", "https://api.github.com"),
                    dict.fromkeys(proof_changes.JOBS, False),
                )
            with patch.object(proof_changes, "base_has_successful_ci", return_value=False):
                self.assertEqual(
                    proof_changes.select_jobs("push", "base", "head", "org/repo", "token", "https://api.github.com"),
                    dict.fromkeys(proof_changes.JOBS, True),
                )


if __name__ == "__main__":
    unittest.main()
