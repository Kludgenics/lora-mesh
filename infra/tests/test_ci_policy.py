"""Protect the repository's verification and CI trust boundaries."""

import json
import lzma
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/ci.yml"


class CiPolicyTests(unittest.TestCase):
    def test_solver_checks_enforce_individual_30_second_limits(self) -> None:
        workflow = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("--harness-timeout 30s", workflow)
        self.assertIn("cargo kani -p meshanthrope-device", workflow)
        self.assertIn("cargo kani -p mesh-forwarding-api", workflow)
        self.assertIn("cargo kani -p meshtastic-forwarding", workflow)
        self.assertIn("cargo kani -p mesh-sim-scoring", workflow)
        self.assertIn("cargo kani -p meshanthrope-apps", workflow)
        verifications = [line.strip() for line in workflow.splitlines() if "quint verify " in line]
        self.assertTrue(verifications)
        for line in verifications:
            self.assertTrue(line.startswith("timeout 30s "), line)

    def test_new_runs_cancel_older_runs_for_same_source_branch(self) -> None:
        workflow = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn(
            "group: ${{ github.workflow }}-${{ github.event.pull_request.head.repo.full_name || github.repository }}-"
            "${{ github.head_ref || github.ref_name }}",
            workflow,
        )
        self.assertRegex(workflow, r"(?m)^concurrency:\n(?:  .+\n)*  cancel-in-progress: true$")

    def test_required_checks_are_enforced(self) -> None:
        workflow = WORKFLOW.read_text(encoding="utf-8")
        for command in (
            "cargo fmt --all -- --check",
            "cargo clippy --locked --workspace --all-targets -- -D warnings",
            "cargo test --locked --workspace",
            "formal/quint/node_modules/.bin/quint typecheck",
            "formal/quint/node_modules/.bin/quint verify",
            "formal/quint/node_modules/.bin/quint run",
            "sha256sum --check",
            "github.com/zricethezav/gitleaks/v8@",
            "python3 formal/verify_formal_sync.py",
            "model-checking/kani-github-action@",
            "gitleaks\" git --redact --exit-code 1",
            "cargo audit",
            "pip-audit",
            "npm audit --prefix formal/quint --audit-level=high",
            "actionlint",
            "semgrep@",
            "github/codeql-action/analyze@",
        ):
            with self.subTest(command=command):
                self.assertIn(command, workflow)
        self.assertNotIn("continue-on-error:", workflow)
        self.assertNotIn("pull_request_target:", workflow)
        self.assertIn("contents: read", workflow)

    def test_third_party_actions_are_pinned_to_commits(self) -> None:
        workflow = WORKFLOW.read_text(encoding="utf-8")
        actions = re.findall(r"^\s*-\s*uses:\s*(\S+)", workflow, re.MULTILINE)
        self.assertTrue(actions)
        for action in actions:
            with self.subTest(action=action):
                self.assertRegex(action, r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")

    def test_jobs_use_self_hosted_runners_and_proofs_use_fast_nodes(self) -> None:
        workflow = WORKFLOW.read_text(encoding="utf-8")
        jobs_section = workflow.split("\njobs:\n", 1)[1]
        jobs = dict(
            re.findall(r"^  ([\w-]+):\n(.*?)(?=^  [\w-]+:\n|\Z)", jobs_section, re.MULTILINE | re.DOTALL)
        )
        self.assertEqual(
            set(jobs), {"proof-plan", "rust", "python-and-web", "formal", "quint-sim", "alloy", "kani", "security", "codeql"}
        )
        for name, job in jobs.items():
            with self.subTest(job=name):
                self.assertRegex(job, r"runs-on:\s*\n\s+group: Default\s*\n\s+labels: \[self-hosted, Linux(?:,|\])")
                if name in {"formal", "quint-sim", "alloy", "kani"}:
                    self.assertIn("labels: [self-hosted, Linux, fast]", job)
        for name in ("rust", "kani", "security"):
            self.assertIn("mlugg/setup-zig@", jobs[name])
            self.assertIn("bash infra/scripts/ensure-xz.sh", jobs[name])
            self.assertIn("bash infra/scripts/configure-cc.sh", jobs[name])
        for name in ("formal", "alloy"):
            self.assertIn("actions/setup-java@", jobs[name])
        for name in ("python-and-web", "security"):
            self.assertIn("actions/setup-go@", jobs[name])
        self.assertIn("-p meshanthrope-core -j 2", jobs["kani"])
        self.assertIn("uvx --python 3.12 semgrep@", jobs["security"])
        self.assertIn("SEMGREP_SETTINGS_FILE: ${{ runner.temp }}/semgrep-settings.yml", jobs["security"])
        self.assertIn("--apalache-config=formal/quint/apalache-ci.json", jobs["formal"])
        self.assertIn("--inductive-invariant=ind_all", jobs["formal"])
        for mod in (
            "ind_regulatory_storm",
            "ind_reconcile_ferry_micro",
            "ind_config_rollout",
            "ind_sleep_locks",
            "ind_deep_sleep_amnesia",
            "ind_warm_ttl",
            "ind_identity_acl",
        ):
            self.assertIn(mod, jobs["formal"])
        config = json.loads((ROOT / "formal/quint/apalache-ci.json").read_text(encoding="utf-8"))
        self.assertEqual(config["checker"]["tuning"]["search.invariant.mode"], "after")
        self.assertEqual(config["checker"]["tuning"]["z3.smt.threads"], "4")
        self.assertIn("python3 infra/scripts/proof_changes.py", jobs["proof-plan"])
        for name, output in (("formal", "quint"), ("quint-sim", "quint"), ("alloy", "alloy"), ("kani", "kani")):
            self.assertIn("needs: proof-plan", jobs[name])
            self.assertIn(f"if: needs.proof-plan.outputs.{output} == 'true'", jobs[name])

    def test_xz_bootstrap_decompresses_on_minimal_runner(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            for name in ("python3", "mkdir", "chmod", "cat"):
                target = shutil.which(name)
                assert target is not None
                (bin_dir / name).symlink_to(target)
            path_file = root / "github-path"
            path_file.touch()
            env = {**os.environ, "PATH": str(bin_dir), "RUNNER_TEMP": temp, "GITHUB_PATH": str(path_file)}
            subprocess.run(["/bin/bash", str(ROOT / "infra/scripts/ensure-xz.sh")], env=env, check=True)
            result = subprocess.run(
                [str(root / "xz-bin/xz"), "-d"], input=lzma.compress(b"runner archive"), env=env, capture_output=True, check=True
            )
            self.assertEqual(result.stdout, b"runner archive")
            self.assertEqual(path_file.read_text().strip(), str(root / "xz-bin"))

    def test_zig_compiler_translates_rust_target(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            zig = Path(temp) / "zig"
            zig.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
            zig.chmod(0o755)
            env = {**os.environ, "PATH": f"{temp}:{os.environ['PATH']}"}
            result = subprocess.run(
                [str(ROOT / "infra/scripts/zig-cc.py"), "--target=x86_64-unknown-linux-gnu", "-c", "a.c"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(result.stdout.splitlines(), ["cc", "-target", "x86_64-linux-gnu", "-c", "a.c"])

    def test_native_compiler_is_preferred_and_missing_compiler_gets_zig(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            for name in ("mkdir", "ln"):
                target = shutil.which(name)
                assert target is not None
                (bin_dir / name).symlink_to(target)
            path_file = root / "github-path"
            path_file.touch()
            env = {
                **os.environ,
                "PATH": str(bin_dir),
                "RUNNER_TEMP": temp,
                "GITHUB_PATH": str(path_file),
                "GITHUB_WORKSPACE": str(ROOT),
            }
            script = ["/bin/bash", str(ROOT / "infra/scripts/configure-cc.sh")]
            native_cc = bin_dir / "cc"
            native_gcc = bin_dir / "gcc"
            native_cc.touch(mode=0o755)
            native_gcc.touch(mode=0o755)
            subprocess.run(script, env=env, check=True)
            self.assertEqual(path_file.read_text(), "")
            native_gcc.unlink()
            subprocess.run(script, env=env, check=True)
            self.assertEqual(path_file.read_text().strip(), str(root / "cc-bin"))
            self.assertFalse((root / "cc-bin/cc").exists())
            self.assertEqual((root / "cc-bin/gcc").resolve(), ROOT / "infra/scripts/zig-cc.py")
            native_cc.unlink()
            path_file.write_text("")
            subprocess.run(script, env=env, check=True)
            self.assertEqual(path_file.read_text().strip(), str(root / "cc-bin"))
            self.assertEqual((root / "cc-bin/cc").resolve(), ROOT / "infra/scripts/zig-cc.py")
            self.assertEqual((root / "cc-bin/gcc").resolve(), ROOT / "infra/scripts/zig-cc.py")


if __name__ == "__main__":
    unittest.main()
