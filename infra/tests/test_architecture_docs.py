"""Self-maintaining ARCHITECTURE.md and crate AGENTS.md drift tests."""

from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_SCRIPT = ROOT / "tools" / "check_architecture_docs.py"
_SPEC = importlib.util.spec_from_file_location("check_architecture_docs", _SCRIPT)
assert _SPEC is not None and _SPEC.loader is not None
arch_check = importlib.util.module_from_spec(_SPEC)
sys.modules["check_architecture_docs"] = arch_check
_SPEC.loader.exec_module(arch_check)


VALID_CRATE_AGENTS = """# `demo` architecture

Follow the [root rule](../../AGENTS.md#6-anti-apotheosis-covenant--self-maintaining-architecturemd-registry).
Read [ARCHITECTURE.md](ARCHITECTURE.md) before editing.
"""

VALID_CRATE_ARCH = """# `demo` Architecture & Ownership Registry

**Single source of truth** — [`src/lib.rs`](src/lib.rs) owns demo state.

## Ownership & Responsibility Registry

| Responsibility | Module | State | Writers | Callers |
| --- | --- | --- | --- | --- |
| Demo root | [`src/lib.rs`](src/lib.rs) | Stateless | None | Tests |

## Architecture Diagram

```mermaid
flowchart LR
    A["Caller"] --> B["src/lib.rs"]
```

## Stateful Flow Lifecycles

| State | Transition | Notes |
| --- | --- | --- |
| Idle | Run | Stateless |

## Invariants & Verification Evidence

| Invariant | Enforcement | Evidence | Gaps |
| --- | --- | --- | --- |
| No unsafe | `#![forbid(unsafe_code)]` | [`src/lib.rs`](src/lib.rs) | None |
"""


class ArchitectureDocsTests(unittest.TestCase):
    def test_workspace_crates_all_pass_architecture_gate(self) -> None:
        errors = arch_check.check_all_architecture_docs(ROOT)
        self.assertEqual(errors, [], "\n".join(errors))

    def test_detects_unregistered_new_module_and_broken_link_and_missing_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "AGENTS.md").write_text(
                "# Rules\n## 6. Anti-Apotheosis Covenant & ARCHITECTURE.md\n",
                encoding="utf-8",
            )
            (repo / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["crates/demo"]\n',
                encoding="utf-8",
            )
            crate = repo / "crates" / "demo"
            (crate / "src").mkdir(parents=True)
            (crate / "Cargo.toml").write_text(
                '[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2021"\n',
                encoding="utf-8",
            )
            (crate / "src" / "lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")

            # 1. Missing AGENTS.md & ARCHITECTURE.md fails
            missing_errs = arch_check.check_all_architecture_docs(repo)
            self.assertTrue(any("missing crate-root `AGENTS.md`" in e for e in missing_errs))
            self.assertTrue(any("missing crate-root `ARCHITECTURE.md`" in e for e in missing_errs))

            # 2. Complete valid docs pass cleanly
            (crate / "AGENTS.md").write_text(VALID_CRATE_AGENTS, encoding="utf-8")
            (crate / "ARCHITECTURE.md").write_text(VALID_CRATE_ARCH, encoding="utf-8")
            self.assertEqual(arch_check.check_all_architecture_docs(repo), [])

            # 3. Adding `src/new_owner.rs` without updating ARCHITECTURE.md fails
            (crate / "src" / "new_owner.rs").write_text("pub struct NewOwner;\n", encoding="utf-8")
            unreg_errs = arch_check.check_all_architecture_docs(repo)
            self.assertEqual(len(unreg_errs), 1)
            self.assertIn("unregistered source module `src/new_owner.rs`", unreg_errs[0])
            (crate / "src" / "new_owner.rs").unlink()

            # 4. Broken relative link in ARCHITECTURE.md fails
            (crate / "ARCHITECTURE.md").write_text(
                VALID_CRATE_ARCH + "\nSee [ghost](src/deleted.rs).\n",
                encoding="utf-8",
            )
            link_errs = arch_check.check_all_architecture_docs(repo)
            self.assertEqual(len(link_errs), 1)
            self.assertIn("broken local link `src/deleted.rs`", link_errs[0])


if __name__ == "__main__":
    unittest.main()
