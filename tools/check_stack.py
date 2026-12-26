#!/usr/bin/env python3
"""Embedded ELF & Rust `.rlib` stack usage analyzer powered by LLVM `.stack_sizes`.

Adapted from OpenDisplay/Rodie (`tools/check_stack.py`) for Meshanthrope (`nRF52840`,
`ESP32-S3`/`ESP32-C6`, and `#![no_std]` library `.rlib` frame audits).

Modes:
1. Full linked embedded ELF mode (default):
   Uses LLVM's architecture-independent `.stack_sizes` section (`-Z emit-stack-sizes`)
   for exact post-regalloc function frame sizes, paired with the final linked ELF's
   call graph (`_stack_start` - `_stack_end`/`__sheap`/`__ebss` reserved stack vs.
   heaviest Embassy/RTOS task poll chain, with ARM Thumb & RISC-V prologue fallbacks
   for precompiled C/C++ vendor blobs).
2. Top-frame / `.rlib` audit mode (`--top N`):
   Inspects `.stack_sizes` across an ELF, `.o`, or Rust `.rlib` archive (compiled with
   `RUSTC_BOOTSTRAP=1 RUSTFLAGS="-Z emit-stack-sizes"`), joins mangled symbols to
   demangled Rust names by `(member, section/address)`, optionally filters by substring
   (`--filter`), and enforces an optional `--max-frame` per-function byte ceiling.
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

FUNC_HEADER_RE = re.compile(r"^([0-9a-f]+) <(.+)>:$")
FILE_HEADER_RE = re.compile(r"^File:\s*(.+)$")
STACK_SIZES_FUNCS_RE = re.compile(r"Functions:\s*\[(.+)\]")
STACK_SIZES_SIZE_RE = re.compile(r"Size:\s*(0x[0-9a-fA-F]+|\d+)")
ARCH_RE = re.compile(r"^\s*Arch:\s*(\S+)", re.MULTILINE)

INSN_DEST_RE = re.compile(r"(?:\t|\s{2,}|^)([a-z][a-z0-9.]*)\s+([a-z][a-z0-9]*),")

ARM_CALL_RE = re.compile(
    r"\b(?:bl|b|b\.w|b\.n)\b[^<]*<(.+?)(?:\+0x[0-9a-f]+)?>\s*(?:@.*)?$"
)
ARM_BRANCH_OR_CALL_RE = re.compile(
    r"\b(?:bl|blx|bx|cbz|cbnz|tbb|tbh|b(?:\.[wn])?|b(?:eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)(?:\.[wn])?)\b"
)
ARM_STORE_OPS = frozenset(
    {"str", "str.w", "strb", "strb.w", "strh", "strh.w", "strd", "stm", "stmia", "stmdb", "vstr"}
)

RISCV_CALL_RE = re.compile(
    r"\b(?:jal|jalr|j|call|tail)\b[^<]*<(.+?)(?:\+0x[0-9a-f]+)?>\s*$"
)
RISCV_BRANCH_OR_CALL_RE = re.compile(
    r"\b(?:jal|jalr|call|tail|ret|jr|beq|bne|blt|bge|bltu|bgeu|beqz|bnez)\b"
)
RISCV_STORE_OPS = frozenset(
    {"sb", "sh", "sw", "sd", "c.sw", "c.swsp", "c.sd", "c.sdsp", "fsw", "fsd"}
)


@dataclass(frozen=True)
class ArchDefaults:
    label: str
    min_reserved: int
    min_remaining: int
    call_re: re.Pattern[str]


def arch_defaults(arch: str) -> ArchDefaults:
    if arch.startswith(("arm", "thumb")):
        return ArchDefaults(
            label="nRF52840",
            min_reserved=49_152,   # 48 KiB floor above .data/.bss/.uninit
            min_remaining=8_192,   # 8 KiB headroom beyond worst-case 8-frame chain
            call_re=ARM_CALL_RE,
        )
    if arch.startswith("riscv"):
        return ArchDefaults(
            label="ESP32-RISCV",
            min_reserved=24_576,   # 24 KiB floor
            min_remaining=16_384,  # 16 KiB headroom beyond worst-case 8-frame chain
            call_re=RISCV_CALL_RE,
        )
    raise ValueError(f"unsupported ELF architecture: {arch!r}")


def find_tool(names: tuple[str, ...]) -> str:
    for tool in names:
        found = shutil.which(tool)
        if found:
            return found
    sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
    for tool in names:
        for path in Path(sysroot).rglob(tool):
            if path.is_file():
                return str(path)
    rustup_home = Path.home() / ".rustup" / "toolchains"
    if rustup_home.is_dir():
        for tool in names:
            for path in sorted(rustup_home.glob(f"*/lib/rustlib/*/bin/{tool}")):
                if path.is_file():
                    return str(path)
    raise SystemExit(f"ERROR: none of {names} found on PATH or in rustup toolchains")


def detect_elf_arch(readobj: str, elf: str) -> str:
    header = subprocess.check_output([readobj, "-h", elf], text=True)
    m = ARCH_RE.search(header)
    if not m:
        raise ValueError(f"could not detect ELF Arch from {readobj} -h {elf}")
    return m.group(1).lower()


def parse_stack_sizes(readobj_output: str) -> dict[str, int]:
    """Parse `llvm-readobj --stack-sizes` (mangled) output into {mangled_sym: max_bytes}."""
    sizes: dict[str, int] = {}
    cur_fns: list[str] = []
    for line in readobj_output.splitlines():
        m = STACK_SIZES_FUNCS_RE.search(line)
        if m:
            cur_fns = [item.strip() for item in m.group(1).split(",") if item.strip()]
            continue
        m = STACK_SIZES_SIZE_RE.search(line)
        if m and cur_fns:
            sz = int(m.group(1), 0)
            for fn in cur_fns:
                prev = sizes.get(fn)
                if prev is None or sz > prev:
                    sizes[fn] = sz
            cur_fns = []
    return sizes


def parse_nm_symbols(nm_output: str) -> dict[int, list[str]]:
    """Parse `llvm-nm` output into {hex_addr_int: [sym_names...]}."""
    by_addr: dict[int, list[str]] = {}
    for line in nm_output.splitlines():
        parts = line.split(None, 2)
        if len(parts) != 3:
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            continue
        by_addr.setdefault(addr, []).append(parts[2])
    return by_addr


def parse_nm_symbol_names_ordered(nm_output: str) -> list[tuple[str, int, str]]:
    """Parse `llvm-nm` output preserving archive member boundaries: [(member, addr, sym)]."""
    entries: list[tuple[str, int, str]] = []
    cur_member = ""
    for line in nm_output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.endswith(":") and " " not in stripped:
            cur_member = stripped[:-1]
            continue
        parts = line.split(None, 2)
        if len(parts) != 3:
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            continue
        entries.append((cur_member, addr, parts[2]))
    return entries


def map_stack_sizes_to_demangled(
    mangled_sizes: dict[str, int],
    nm_mangled: str,
    nm_demangled: str,
) -> dict[str, int]:
    """Map `.stack_sizes` mangled symbol sizes to demangled names via ELF symbol addresses."""
    if not mangled_sizes:
        return {}
    mangled_entries = parse_nm_symbol_names_ordered(nm_mangled)
    demangled_entries = parse_nm_symbol_names_ordered(nm_demangled)
    result: dict[str, int] = {}

    # 1. Exact index join across identical `llvm-nm` vs `llvm-nm -C` streams
    #    (handles `-ffunction-sections` `.rlib` objects where every function is at addr 0x0).
    if len(mangled_entries) == len(demangled_entries) and mangled_entries:
        for (m_mem, m_addr, mname), (d_mem, d_addr, dname) in zip(
            mangled_entries, demangled_entries, strict=True
        ):
            if m_mem == d_mem and m_addr == d_addr:
                sz = mangled_sizes.get(mname)
                if sz is not None:
                    prev = result.get(dname)
                    if prev is None or sz > prev:
                        result[dname] = sz
                    prev_m = result.get(mname)
                    if prev_m is None or sz > prev_m:
                        result[mname] = sz

    # 2. Address join (handles Thumb-bit differences and multi-alias addresses in linked ELFs).
    has_members = any(mem for mem, _, _ in mangled_entries)
    if not has_members:
        mangled_by_addr = parse_nm_symbols(nm_mangled)
        demangled_by_addr = parse_nm_symbols(nm_demangled)
        for addr, mnames in mangled_by_addr.items():
            dnames = demangled_by_addr.get(addr) or demangled_by_addr.get(addr & ~1) or []
            best = None
            for mname in mnames:
                sz = mangled_sizes.get(mname)
                if sz is not None and (best is None or sz > best):
                    best = sz
            if best is None:
                continue
            for name in dnames:
                prev = result.get(name)
                if prev is None or best > prev:
                    result[name] = best
            for mname in mnames:
                prev = result.get(mname)
                if prev is None or best > prev:
                    result[mname] = best

    return result


def compute_reserved_stack(nm_mangled: str) -> int:
    syms: dict[str, int] = {}
    for line in nm_mangled.splitlines():
        parts = line.split(None, 2)
        if len(parts) == 3 and parts[2] in ("_stack_start", "_stack_end", "__sheap", "__ebss"):
            syms[parts[2]] = int(parts[0], 16)
    if "_stack_start" not in syms:
        raise ValueError("missing _stack_start symbol in ELF")
    bottom = syms.get("_stack_end", syms.get("__sheap", syms.get("__ebss")))
    if bottom is None:
        raise ValueError("missing _stack_end / __sheap / __ebss symbol in ELF")
    return syms["_stack_start"] - bottom


# ---------------------------------------------------------------------------
# Fallback prologue estimators (only used for symbols absent from `.stack_sizes`,
# such as precompiled C/C++/asm vendor blobs or non-stack-sizes ELFs).
# ---------------------------------------------------------------------------


def _count_arm_reg_list(reg_list: str) -> tuple[int, int]:
    items = [r.strip() for r in reg_list.split(",") if r.strip()]
    if not items:
        return 0, 4
    width = 8 if items[0].startswith("d") else 4
    return len(items), width


def fallback_prologue_arm(lines: list[str], func_name: str) -> int:
    alloc = 0
    regs: dict[str, int] = {}
    sp_alias: dict[str, int] = {}

    for line in lines[:32]:
        if ARM_BRANCH_OR_CALL_RE.search(line):
            break
        if re.search(r"\bpop(?:\.w)?\s+\{[^}]*\bpc\b", line):
            break

        m = re.search(r"\b(?:push(?:\.w)?|stmdb\s+sp!,)\s*\{([^}]+)\}", line)
        if m:
            cnt, width = _count_arm_reg_list(m.group(1))
            alloc += cnt * width
            continue

        m = re.search(r"\bvpush\s+\{([^}]+)\}", line)
        if m:
            cnt, width = _count_arm_reg_list(m.group(1))
            alloc += cnt * width
            continue

        m = re.search(r"\bstr[a-z.]*\s+\w+,\s*\[sp,\s*#-?(0x[0-9a-f]+|\d+)\]!", line)
        if m and "#-" in line:
            alloc += int(m.group(1), 0)
            continue

        m = re.search(r"\bsub(?:w|\.w)?\s+sp,\s*(?:sp,\s*)?#(0x[0-9a-f]+|\d+)", line)
        if m:
            alloc += int(m.group(1), 0)
            continue

        if re.search(r"\badd(?:w|\.w)?\s+sp,\s*(?:sp,\s*)?#(0x[0-9a-f]+|\d+)", line):
            break

        m = re.search(r"\bmov(?:\.w)?\s+(\w+),\s*sp\b", line)
        if m:
            dst = m.group(1)
            regs.pop(dst, None)
            sp_alias[dst] = 0
            continue

        m = re.search(r"\bbfc\s+(\w+),\s*#0,\s*#(0x[0-9a-f]+|\d+)", line)
        if m and m.group(1) in sp_alias:
            width = int(m.group(2), 0)
            sp_alias[m.group(1)] = max(sp_alias[m.group(1)], (1 << width) - 1)
            continue

        m = re.search(r"\bbic(?:\.w)?\s+(\w+),\s*(\w+),\s*#(0x[0-9a-f]+|\d+)", line)
        if m and m.group(2) in sp_alias:
            dst, src, mask = m.group(1), m.group(2), int(m.group(3), 0)
            regs.pop(dst, None)
            sp_alias[dst] = max(sp_alias[src], mask)
            continue

        m = re.search(r"\bmov(?:\.w)?\s+sp,\s*(\w+)\b", line)
        if m:
            src = m.group(1)
            if src not in sp_alias:
                raise ValueError(
                    f"unknown prologue mov sp, {src!r} in {func_name}: {line.strip()}"
                )
            alloc += sp_alias[src]
            continue

        m = re.search(r"\bmov(?:w|s|\.w)?\s+(\w+),\s*#(0x[0-9a-f]+|\d+)", line)
        if m:
            dst = m.group(1)
            sp_alias.pop(dst, None)
            regs[dst] = int(m.group(2), 0)
            continue

        m = re.search(r"\bmovt\s+(\w+),\s*#(0x[0-9a-f]+|\d+)", line)
        if m:
            dst = m.group(1)
            sp_alias.pop(dst, None)
            if dst in regs:
                regs[dst] = (regs[dst] & 0xFFFF) | (int(m.group(2), 0) << 16)
            continue

        m = re.search(r"\bsub(?:\.w)?\s+sp,\s*(?:sp,\s*)?([a-z][a-z0-9]*)\b", line)
        if m:
            reg = m.group(1)
            if reg not in regs:
                raise ValueError(f"unknown prologue stack sub register {reg!r} in {func_name}")
            alloc += regs[reg]
            continue

        m = re.search(r"\badd(?:\.w)?\s+sp,\s*(?:sp,\s*)?([a-z][a-z0-9]*)\b", line)
        if m:
            reg = m.group(1)
            if reg not in regs:
                raise ValueError(f"unknown prologue stack add register {reg!r} in {func_name}")
            val = regs[reg]
            if val >= (1 << 31):
                val -= 1 << 32
            if val < 0:
                alloc += -val
            continue

        if re.search(r"\bstm(?:ia)?(?:\.w)?\s+sp,\s*\{", line):
            continue

        if re.search(r"\b[a-z][a-z0-9.]*\s+sp,", line):
            raise ValueError(f"unrecognized prologue sp write in {func_name}: {line.strip()}")

        dm = INSN_DEST_RE.search(line)
        if dm and dm.group(1) not in ARM_STORE_OPS:
            regs.pop(dm.group(2), None)
            sp_alias.pop(dm.group(2), None)

    return alloc


def fallback_prologue_riscv(lines: list[str], func_name: str) -> int:
    alloc = 0
    regs: dict[str, int] = {}
    for line in lines[:32]:
        if RISCV_BRANCH_OR_CALL_RE.search(line):
            break
        m = re.search(r"\baddi\s+sp,\s*sp,\s*(-?(?:0x[0-9a-f]+|\d+))", line)
        if m:
            val = int(m.group(1), 0)
            if val < 0:
                alloc += -val
            continue
        m = re.search(r"\blui\s+(\w+),\s*(0x[0-9a-f]+|\d+)", line)
        if m:
            regs[m.group(1)] = int(m.group(2), 0) << 12
            continue
        m = re.search(r"\baddi\s+(\w+),\s*(\w+),\s*(-?(?:0x[0-9a-f]+|\d+))", line)
        if m:
            dst, src, imm = m.group(1), m.group(2), int(m.group(3), 0)
            if src in regs:
                regs[dst] = regs[src] + imm
            else:
                regs.pop(dst, None)
            continue
        m = re.search(r"\bli\s+(\w+),\s*(-?(?:0x[0-9a-f]+|\d+))", line)
        if m:
            regs[m.group(1)] = int(m.group(2), 0)
            continue
        m = re.search(r"\bslli\s+(\w+),\s*(\w+),\s*(0x[0-9a-f]+|\d+)", line)
        if m:
            dst, src, shamt = m.group(1), m.group(2), int(m.group(3), 0)
            if src in regs and 0 <= shamt < 32:
                regs[dst] = (regs[src] << shamt) & 0xFFFFFFFF
            else:
                regs.pop(dst, None)
            continue
        m = re.search(r"\bsub\s+sp,\s*sp,\s*(\w+)", line)
        if m:
            reg = m.group(1)
            if reg not in regs:
                raise ValueError(f"unknown prologue stack sub register {reg!r} in {func_name}")
            alloc += regs[reg]
            continue
        m = re.search(r"\badd\s+sp,\s*sp,\s*(\w+)", line)
        if m:
            reg = m.group(1)
            if reg not in regs:
                raise ValueError(f"unknown prologue stack add register {reg!r} in {func_name}")
            val = regs[reg]
            if val >= (1 << 31):
                val -= 1 << 32
            if val < 0:
                alloc += -val
            continue
        if re.search(r"\b[a-z][a-z0-9.]*\s+sp,", line):
            raise ValueError(f"unrecognized prologue sp write in {func_name}: {line.strip()}")
        dm = INSN_DEST_RE.search(line)
        if dm and dm.group(1) not in RISCV_STORE_OPS:
            regs.pop(dm.group(2), None)
    return alloc


def fallback_prologue(arch: str, lines: list[str], func_name: str) -> int:
    if arch.startswith(("arm", "thumb")):
        return fallback_prologue_arm(lines, func_name)
    if arch.startswith("riscv"):
        return fallback_prologue_riscv(lines, func_name)
    raise ValueError(f"no fallback prologue parser for arch {arch!r} (symbol {func_name})")


# ---------------------------------------------------------------------------
# Generic call-graph & top-frame analysis
# ---------------------------------------------------------------------------


def parse_disassembly(
    disasm: str, call_re: re.Pattern[str]
) -> tuple[dict[str, list[str]], dict[str, set[str]]]:
    prologues: dict[str, list[str]] = {}
    callees: dict[str, set[str]] = {}
    cur_name: str | None = None
    for line in disasm.splitlines():
        m = FUNC_HEADER_RE.match(line)
        if m:
            sym = m.group(2)
            # Local labels (e.g. `.Ltmp*`, `.Lpcrel_hi*`, `.LBB*`) appear inside
            # function bodies and must not start a new function or drop callees.
            if sym.startswith(".L"):
                continue
            cur_name = sym
            prologues.setdefault(cur_name, [])
            callees.setdefault(cur_name, set())
            continue
        if cur_name is None:
            continue
        if len(prologues[cur_name]) < 32:
            prologues[cur_name].append(line)
        cm = call_re.search(line)
        if cm:
            target = cm.group(1)
            if target != cur_name:
                callees[cur_name].add(target)
    return prologues, callees


def analyze_call_chain(
    disasm: str,
    arch: str,
    stack_sizes: dict[str, int] | None = None,
    max_depth: int = 8,
    allow_generic_roots: bool = False,
) -> tuple[list[tuple[str, int, bool]], int]:
    """Find the heaviest call path from Embassy / RTOS task poll roots.

    Returns `([(fn_name, frame_bytes, from_stack_sizes), ...], combined_bytes)`.
    """
    defaults = arch_defaults(arch)
    prologues, callees = parse_disassembly(disasm, defaults.call_re)
    ss = stack_sizes or {}

    main_roots = [
        name
        for name in prologues
        if "____embassy_main_task_inner_function" in name and "::poll" in name
    ]
    targets = [
        name
        for name in prologues
        if (
            ("::app::run::" in name or "::app::run_thread_only::" in name)
            and name.endswith("::{closure#0}")
        )
    ]

    if allow_generic_roots and not main_roots:
        main_roots = [
            name
            for name in prologues
            if name in ("Reset", "main", "__cortex_m_rt_main")
            or (
                name.startswith("<embassy_executor::raw::TaskStorage<")
                and name.endswith(">::poll")
            )
        ]

    if (len(main_roots) != 1 or len(targets) > 1) and not (
        allow_generic_roots and len(main_roots) >= 1
    ):
        raise ValueError(
            f"expected 1 main poll root and <=1 app::run* target, "
            f"found roots={len(main_roots)} targets={len(targets)}"
        )
    main_root = main_roots[0]
    target = targets[0] if targets else None

    poll_roots = [
        name
        for name in prologues
        if name.startswith("<embassy_executor::raw::TaskStorage<")
        and name.endswith(">::poll")
    ]
    for r in main_roots:
        if r not in poll_roots:
            poll_roots.append(r)

    frame_cache: dict[str, tuple[int, bool]] = {}

    def frame_of(fn: str) -> tuple[int, bool]:
        if fn not in frame_cache:
            if fn in ss:
                frame_cache[fn] = (ss[fn], True)
            else:
                frame_cache[fn] = (fallback_prologue(arch, prologues[fn], fn), False)
        return frame_cache[fn]

    def heaviest_from(
        root: str, require_node: str | None
    ) -> tuple[list[str] | None, int]:
        best_path: list[str] | None = None
        best_total = -1

        def dfs(
            node: str,
            visited: set[str],
            path: list[str],
            total: int,
            saw_required: bool,
        ) -> None:
            nonlocal best_path, best_total
            saw_required = (
                saw_required or (require_node is None) or (node == require_node)
            )
            if saw_required and total > best_total:
                best_total = total
                best_path = list(path)
            if len(path) >= max_depth:
                return
            for nxt in callees.get(node, ()):
                if nxt in visited or nxt not in prologues:
                    continue
                visited.add(nxt)
                path.append(nxt)
                sz, _ = frame_of(nxt)
                dfs(nxt, visited, path, total + sz, saw_required)
                path.pop()
                visited.remove(nxt)

        root_bytes, _ = frame_of(root)
        dfs(root, {root}, [root], root_bytes, root == require_node)
        return best_path, best_total

    best_path, best_total = heaviest_from(main_root, target)
    if best_path is None:
        raise ValueError(f"no call path found from {main_root} to {target}")

    for root in poll_roots:
        p, t = heaviest_from(root, None)
        if p is not None and t > best_total:
            best_path, best_total = p, t

    assert best_path is not None
    chain = [(fn, *frame_of(fn)) for fn in best_path]
    return chain, best_total


def rank_top_frames(
    mangled_sizes: dict[str, int],
    demangled_map: dict[str, int],
    *,
    substr_filter: str | None = None,
    limit: int = 20,
) -> list[tuple[str, int]]:
    """Return top `limit` `(demangled_or_mangled_name, frame_bytes)` entries."""
    # Prefer demangled names (excluding raw `_ZN...` duplicates when a demangled twin exists).
    candidates: dict[str, int] = {}
    mangled_keys = set(mangled_sizes.keys())
    for name, sz in demangled_map.items():
        if name in mangled_keys and name.startswith(("_ZN", "_R")):
            continue
        prev = candidates.get(name)
        if prev is None or sz > prev:
            candidates[name] = sz
    if not candidates:
        candidates = dict(mangled_sizes)

    items = [
        (name, sz)
        for name, sz in candidates.items()
        if substr_filter is None or substr_filter in name
    ]
    items.sort(key=lambda kv: (-kv[1], kv[0]))
    return items[: max(limit, 0)]


def run_top_frames_mode(
    target_path: str,
    readobj: str,
    nm_tool: str,
    *,
    top_n: int,
    substr_filter: str | None,
    max_frame: int | None,
    label: str | None,
) -> int:
    ss_out = subprocess.check_output(
        [readobj, "--stack-sizes", target_path], text=True, stderr=subprocess.DEVNULL
    )
    mangled_ss = parse_stack_sizes(ss_out)
    if not mangled_ss:
        print(
            f"ERROR: {target_path} contains zero LLVM .stack_sizes entries "
            f"(compile with RUSTC_BOOTSTRAP=1 RUSTFLAGS='-Z emit-stack-sizes')!",
            file=sys.stderr,
        )
        return 1

    nm_mangled = subprocess.check_output(
        [nm_tool, target_path], text=True, stderr=subprocess.DEVNULL
    )
    nm_demangled = subprocess.check_output(
        [nm_tool, "-C", target_path], text=True, stderr=subprocess.DEVNULL
    )
    demangled_ss = map_stack_sizes_to_demangled(mangled_ss, nm_mangled, nm_demangled)
    ranked = rank_top_frames(
        mangled_ss, demangled_ss, substr_filter=substr_filter, limit=top_n
    )
    tag = label or Path(target_path).name
    print(
        f"=== {tag}: {len(mangled_ss)} functions with .stack_sizes "
        f"(showing top {len(ranked)}{f', filter={substr_filter!r}' if substr_filter else ''}) ==="
    )
    for idx, (fn_name, sz) in enumerate(ranked, start=1):
        print(f"  {idx:2d}. {sz:6d} B  {fn_name}")

    if max_frame is not None and ranked and ranked[0][1] > max_frame:
        worst_fn, worst_sz = ranked[0]
        print(
            f"ERROR: {worst_fn} stack frame ({worst_sz} B) exceeds --max-frame {max_frame} B!",
            file=sys.stderr,
        )
        return 1
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify embedded ELF stack headroom or rank LLVM .stack_sizes frames."
    )
    parser.add_argument("elf", help="Path to compiled ELF binary, .o object, or Rust .rlib")
    parser.add_argument("--min-reserved", type=int, default=None)
    parser.add_argument("--min-remaining", type=int, default=None)
    parser.add_argument("--label", type=str, default=None)
    parser.add_argument(
        "--require-stack-sizes",
        action="store_true",
        help="Fail if the ELF lacks an LLVM .stack_sizes section",
    )
    parser.add_argument(
        "--allow-generic-roots",
        action="store_true",
        help="Allow cortex-m-rt Reset/main or generic Embassy TaskStorage::poll roots",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=None,
        metavar="N",
        help="Rank top N per-function .stack_sizes frames (supports .rlib, .o, and host/MCU ELFs)",
    )
    parser.add_argument(
        "--filter",
        type=str,
        default=None,
        help="Substring filter for --top mode (e.g. 'meshanthrope_core')",
    )
    parser.add_argument(
        "--max-frame",
        type=int,
        default=None,
        help="Optional per-function stack frame ceiling in bytes for --top mode",
    )
    args = parser.parse_args()

    readobj = find_tool(("llvm-readobj", "llvm-readobj-18", "rust-readobj"))
    nm_tool = find_tool(
        ("llvm-nm", "llvm-nm-18", "rust-nm", "arm-none-eabi-nm", "riscv32-esp-elf-nm", "nm")
    )

    if args.top is not None:
        return run_top_frames_mode(
            args.elf,
            readobj,
            nm_tool,
            top_n=args.top,
            substr_filter=args.filter,
            max_frame=args.max_frame,
            label=args.label,
        )

    objdump = find_tool(
        (
            "llvm-objdump",
            "llvm-objdump-18",
            "rust-objdump",
            "arm-none-eabi-objdump",
            "riscv32-esp-elf-objdump",
        )
    )

    try:
        arch = detect_elf_arch(readobj, args.elf)
        defaults = arch_defaults(arch)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    label = args.label or defaults.label
    min_reserved = args.min_reserved if args.min_reserved is not None else defaults.min_reserved
    min_remaining = args.min_remaining if args.min_remaining is not None else defaults.min_remaining

    nm_mangled = subprocess.check_output([nm_tool, args.elf], text=True)
    nm_demangled = subprocess.check_output([nm_tool, "-C", args.elf], text=True)
    try:
        reserved = compute_reserved_stack(nm_mangled)
    except ValueError as exc:
        print(f"ERROR: {exc} in {args.elf}!", file=sys.stderr)
        return 1

    ss_out = subprocess.check_output([readobj, "--stack-sizes", args.elf], text=True)
    mangled_ss = parse_stack_sizes(ss_out)
    if args.require_stack_sizes and not mangled_ss:
        print(
            f"ERROR: {args.elf} has no LLVM .stack_sizes entries "
            f"(build with -Z emit-stack-sizes)!",
            file=sys.stderr,
        )
        return 1
    demangled_ss = map_stack_sizes_to_demangled(mangled_ss, nm_mangled, nm_demangled)

    disasm = subprocess.check_output([objdump, "-d", "-C", args.elf], text=True)
    try:
        chain, combined = analyze_call_chain(
            disasm,
            arch,
            stack_sizes=demangled_ss,
            allow_generic_roots=args.allow_generic_roots,
        )
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    remaining = reserved - combined
    ss_hits = sum(1 for _, _, from_ss in chain if from_ss)
    chain_desc = " -> ".join(
        f"{name.split('::')[-1]}={sz}B{'' if from_ss else '*'}" for name, sz, from_ss in chain
    )
    print(
        f"{label} stack check ({arch}, .stack_sizes={ss_hits}/{len(chain)}): "
        f"reserved={reserved} B ({reserved / 1024:.1f} KiB), "
        f"chain=[{chain_desc}], combined={combined} B, "
        f"remaining={remaining} B ({remaining / 1024:.1f} KiB) [excludes deeper callees/ISRs]"
    )

    if reserved < min_reserved:
        print(
            f"ERROR: reserved stack {reserved} B is below {min_reserved} B floor!",
            file=sys.stderr,
        )
        return 1
    if remaining < min_remaining:
        print(
            f"ERROR: remaining stack {remaining} B (after chain={combined} B) "
            f"is below {min_remaining} B safe floor!",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
