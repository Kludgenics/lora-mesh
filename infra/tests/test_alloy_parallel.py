"""Parallel Alloy execution must enumerate every command or fail closed."""

import json
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

from formal import verify_formal_sync
from formal.verify_formal_sync import parse_alloy_commands


class AlloyCommandListingTests(unittest.TestCase):
    def test_deep_timeout_is_applied_and_timeout_still_fails(self) -> None:
        def run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            self.assertEqual(kwargs["timeout"], 300)
            if "commands" in args:
                return subprocess.CompletedProcess(args, 0, "0 . Check slow_check\n", "")
            raise subprocess.TimeoutExpired(args, 300)

        with (
            patch.object(verify_formal_sync, "REQUIRED_TOPO_COMMANDS", ()),
            patch.object(verify_formal_sync, "REQUIRED_REG_COMMANDS", ()),
            patch.object(verify_formal_sync, "find_alloy_jar", return_value=Path("alloy.jar")),
            patch.object(verify_formal_sync.shutil, "which", return_value="java"),
            patch.object(verify_formal_sync.subprocess, "run", side_effect=run),
        ):
            errors = verify_formal_sync.check_alloy_models("", "", timeout_seconds=300)
        self.assertEqual(len(errors), 2)
        self.assertTrue(all("300-second limit" in error for error in errors))

    def test_solver_timeout_is_a_failure(self) -> None:
        def run(args: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            if "commands" in args:
                return subprocess.CompletedProcess(args, 0, "0 . Check slow_check\n", "")
            raise subprocess.TimeoutExpired(args, 30)

        with (
            patch.object(verify_formal_sync, "REQUIRED_TOPO_COMMANDS", ()),
            patch.object(verify_formal_sync, "REQUIRED_REG_COMMANDS", ()),
            patch.object(verify_formal_sync, "find_alloy_jar", return_value=Path("alloy.jar")),
            patch.object(verify_formal_sync.shutil, "which", return_value="java"),
            patch.object(verify_formal_sync.subprocess, "run", side_effect=run),
        ):
            errors = verify_formal_sync.check_alloy_models("", "")
        self.assertEqual(len(errors), 2)
        self.assertTrue(all("30-second limit" in error for error in errors))

    def test_preserves_checks_and_witnesses_including_double_digit_indices(self) -> None:
        listing = "".join(f"{index} . Check invariant_{index} for 4 Node\n" for index in range(10))
        listing += "10. Run witness for 4 Node\n"
        commands = parse_alloy_commands(listing)
        self.assertEqual(len(commands), 11)
        self.assertEqual(commands[-1], ("10", "run", "witness"))

    def test_rejects_empty_malformed_and_missing_commands(self) -> None:
        for listing in ("", "unrecognized output\n", "0 . Check first\n2 . Run last\n"):
            with self.subTest(listing=listing), self.assertRaises(ValueError):
                parse_alloy_commands(listing)

    def test_all_checks_and_witnesses_are_executed_and_failures_reported(self) -> None:
        def run(args: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            if "commands" in args:
                return subprocess.CompletedProcess(args, 0, "0 . Check bad_check\n1 . Run bad_witness\n", "")
            index = args[args.index("-c") + 1]
            name, kind, solution = ("bad_check", "check", [1]) if index == "0" else ("bad_witness", "run", [])
            receipt = {"commands": {name: {"type": kind, "solution": solution}}}
            (Path(args[args.index("-o") + 1]) / "receipt.json").write_text(json.dumps(receipt))
            return subprocess.CompletedProcess(args, 0, "", "")

        with (
            patch.object(verify_formal_sync, "REQUIRED_TOPO_COMMANDS", ()),
            patch.object(verify_formal_sync, "REQUIRED_REG_COMMANDS", ()),
            patch.object(verify_formal_sync, "find_alloy_jar", return_value=Path("alloy.jar")),
            patch.object(verify_formal_sync.shutil, "which", return_value="java"),
            patch.object(verify_formal_sync.subprocess, "run", side_effect=run),
        ):
            errors = verify_formal_sync.check_alloy_models("", "")
        self.assertEqual(len(errors), 4)
        self.assertEqual(sum("counterexample" in error for error in errors), 2)
        self.assertEqual(sum("vacuous" in error for error in errors), 2)


if __name__ == "__main__":
    unittest.main()
