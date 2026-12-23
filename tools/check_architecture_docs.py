#!/usr/bin/env python3
"""Mechanical drift checker for crate-level AGENTS.md and ARCHITECTURE.md (`AGENTS.md` §6).

Enforces across every first-party Rust crate in the workspace (and any standalone
`devices/*/Cargo.toml` or `tools/*/Cargo.toml` crates):
1. Both `AGENTS.md` and `ARCHITECTURE.md` exist at the crate root.
2. Crate `AGENTS.md` links to the root `AGENTS.md` rule and local `ARCHITECTURE.md`.
3. `ARCHITECTURE.md` contains the required sections:
   - Ownership & Responsibility Registry (markdown table)
   - Single source of truth statement
   - Mermaid architecture diagram (` ```mermaid `)
   - Stateful flow lifecycles / transition rules
   - Invariants & verification evidence (including explicit Gaps column/notes)
4. Every local markdown link `[...](path)` in `AGENTS.md` and `ARCHITECTURE.md`
   resolves to an existing file on disk.
5. Every `src/*.rs` and `src/*/mod.rs` file in the crate is referenced in that
   crate's `ARCHITECTURE.md`, so adding, renaming, or deleting a module without
   updating `ARCHITECTURE.md` fails automatically.
"""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
MERMAID_BLOCK_RE = re.compile(r"```mermaid\s+([\s\S]*?)```")

REQUIRED_HEADING_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "Ownership registry heading",
        re.compile(r"^##+\s+.*Ownership", re.IGNORECASE | re.MULTILINE),
    ),
    (
        "Architecture diagram heading",
        re.compile(r"^##+\s+.*Architecture Diagram", re.IGNORECASE | re.MULTILINE),
    ),
    (
        "Stateful lifecycles / transitions heading",
        re.compile(r"^##+\s+.*(?:Lifecycle|Transition)", re.IGNORECASE | re.MULTILINE),
    ),
    (
        "Invariants & verification evidence heading",
        re.compile(r"^##+\s+.*(?:Invariant|Verification)", re.IGNORECASE | re.MULTILINE),
    ),
)


def discover_crate_dirs(repo_root: Path) -> list[Path]:
    """Discover all first-party Rust crate directories from workspace + tools/devices."""
    root_manifest = repo_root / "Cargo.toml"
    if not root_manifest.is_file():
        return []
    data = tomllib.loads(root_manifest.read_text(encoding="utf-8"))
    members = data.get("workspace", {}).get("members", [])
    crate_dirs: set[Path] = set()
    for member in members:
        if "*" in member:
            for manifest in repo_root.glob(f"{member}/Cargo.toml"):
                crate_dirs.add(manifest.parent.resolve())
        else:
            candidate = (repo_root / member).resolve()
            if (candidate / "Cargo.toml").is_file():
                crate_dirs.add(candidate)

    for extra_group in ("devices", "firmware", "tools"):
        base = repo_root / extra_group
        if base.is_dir():
            for manifest in sorted(base.glob("*/Cargo.toml")):
                crate_dirs.add(manifest.parent.resolve())

    return sorted(crate_dirs)


def check_local_links(md_path: Path, text: str) -> list[str]:
    errs: list[str] = []
    # Strip fenced code blocks before scanning links so code snippets don't misfire.
    stripped = re.sub(r"```[\s\S]*?```", "", text)
    for raw_target in MD_LINK_RE.findall(stripped):
        target = raw_target.strip()
        if not target or target.startswith(("#", "http://", "https://", "mailto:", "conversation://")):
            continue
        if target.startswith("file://"):
            errs.append(
                f"{md_path}: use repo-relative markdown links instead of absolute `file://` ({target})"
            )
            continue
        path_part = target.split("#", 1)[0]
        if not path_part:
            continue
        resolved = (md_path.parent / path_part).resolve()
        if not resolved.exists():
            errs.append(f"{md_path}: broken local link `{raw_target}` -> {resolved}")
    return errs


def discover_crate_modules(crate_dir: Path) -> list[str]:
    """Return sorted crate-relative paths (`src/...`) for top-level and subdir modules."""
    src_dir = crate_dir / "src"
    if not src_dir.is_dir():
        return []
    modules: set[str] = set()
    for rs_file in src_dir.glob("*.rs"):
        modules.add(rs_file.relative_to(crate_dir).as_posix())
    for sub_rs in src_dir.glob("*/*.rs"):
        modules.add(sub_rs.relative_to(crate_dir).as_posix())
    return sorted(modules)


def check_crate_docs(repo_root: Path, crate_dir: Path) -> list[str]:
    errs: list[str] = []
    rel_crate = crate_dir.relative_to(repo_root).as_posix()
    agents_md = crate_dir / "AGENTS.md"
    arch_md = crate_dir / "ARCHITECTURE.md"

    if not agents_md.is_file():
        errs.append(f"{rel_crate}: missing crate-root `AGENTS.md`")
    else:
        agents_txt = agents_md.read_text(encoding="utf-8")
        if "ARCHITECTURE.md" not in agents_txt:
            errs.append(f"{rel_crate}/AGENTS.md: must link local `ARCHITECTURE.md`")
        if "AGENTS.md#" not in agents_txt:
            errs.append(f"{rel_crate}/AGENTS.md: must link root `AGENTS.md#...` architecture rule")
        errs.extend(check_local_links(agents_md, agents_txt))

    if not arch_md.is_file():
        errs.append(f"{rel_crate}: missing crate-root `ARCHITECTURE.md`")
        return errs

    arch_txt = arch_md.read_text(encoding="utf-8")
    for label, pattern in REQUIRED_HEADING_PATTERNS:
        if not pattern.search(arch_txt):
            errs.append(f"{rel_crate}/ARCHITECTURE.md: missing {label}")

    if "single source of truth" not in arch_txt.lower():
        errs.append(
            f"{rel_crate}/ARCHITECTURE.md: must identify the Single Source of Truth"
        )
    if "gap" not in arch_txt.lower():
        errs.append(
            f"{rel_crate}/ARCHITECTURE.md: invariants table must include honest `Gaps` column/notes"
        )

    mermaid_blocks = MERMAID_BLOCK_RE.findall(arch_txt)
    if not mermaid_blocks:
        errs.append(f"{rel_crate}/ARCHITECTURE.md: missing ```mermaid architecture diagram")

    errs.extend(check_local_links(arch_md, arch_txt))

    for mod_rel in discover_crate_modules(crate_dir):
        if mod_rel not in arch_txt:
            errs.append(
                f"{rel_crate}/ARCHITECTURE.md: unregistered source module `{mod_rel}` "
                "(add its ownership row in the same change)"
            )

    return errs


def check_all_architecture_docs(repo_root: Path = ROOT) -> list[str]:
    errs: list[str] = []
    root_agents = repo_root / "AGENTS.md"
    if not root_agents.is_file():
        return [f"{repo_root}: missing root `AGENTS.md`"]
    root_txt = root_agents.read_text(encoding="utf-8")
    if "ARCHITECTURE.md" not in root_txt or "Anti-Apotheosis" not in root_txt:
        errs.append(
            "Root `AGENTS.md` missing Anti-Apotheosis Covenant & `ARCHITECTURE.md` registry section"
        )

    crate_dirs = discover_crate_dirs(repo_root)
    if not crate_dirs:
        errs.append(f"{repo_root}: zero Rust crates discovered from Cargo.toml")
        return errs

    for crate_dir in crate_dirs:
        errs.extend(check_crate_docs(repo_root, crate_dir))
    return errs


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify self-maintaining AGENTS.md and ARCHITECTURE.md across all crates."
    )
    parser.add_argument(
        "repo_root",
        nargs="?",
        default=str(ROOT),
        help="Path to repository root (defaults to workspace root)",
    )
    args = parser.parse_args()
    root = Path(args.repo_root).resolve()
    errors = check_all_architecture_docs(root)
    if errors:
        print("ARCHITECTURE DOCS CHECK FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    crates = discover_crate_dirs(root)
    print(f"ARCHITECTURE DOCS OK: {len(crates)} crates verified ({root}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
