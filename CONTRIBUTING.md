# Contributing to Meshanthrope

Thank you for contributing to **Meshanthrope** (the formally verified LoRa Anchor-Beaconed Mesh protocol and RF simulator).

This repository follows a strict **Spec/Proof-First, Three-Part Feature Rule**. Every feature, protocol extension, power/hardware profile, or behavioral change **must** consist of three synchronized parts—and **no change is complete unless all three parts are updated jointly**.

---

## The Three-Part Feature Rule

```mermaid
flowchart TD
    P1["1. Human-Readable Spec<br/>(What, Why, Diagrams, System Impact)"] --> P2["2. Formal Proof / Spec<br/>(Alloy 6 · Quint/ITF · Kani)"]
    P2 --> P3["3. Implementation & Tests<br/>(Core Crate · Simulator · Conformance)"]
    P3 -.->|"Cross-references & Sync Gate<br/>(verify_formal_sync.py)"| P1
    P3 -.->|"ITF Bridge & Parity Checks"| P2
```

### Part 1: Human-Readable Specification (With Diagrams)
Before writing production code, write or update the canonical human-readable specification in `docs/` inside this repository. Write in **GitHub-Flavored Markdown** (standard relative `[title](./file.md)` links, fenced `mermaid` diagrams, and GFM alerts like `> [!NOTE]` / `> [!IMPORTANT]` / `> [!WARNING]` — avoiding `[[wikilinks]]` that break on GitHub) so `docs/` renders cleanly on GitHub *and* opens directly as an Obsidian vault. Every feature spec must cover:
- **What it is:** Clear definition of the mechanism, wire formats, state machines, constants, and hardware/regulatory boundaries.
- **How it fits together:** Architecture diagrams (Mermaid `flowchart TD`/`TB`, sequence diagrams, or state diagrams wherever appropriate — prefer **vertical** `TD`/`TB` orientation over wide `LR` layouts so diagrams render cleanly in GitHub and Markdown editors) showing how the feature interacts with existing tiers, modules, and layers.
- **Why it is there and why it is important:** The concrete problem it solves, failure modes it prevents, and why simpler alternatives fall short under LoRa RF, power, SRAM, or regulatory constraints.
- **How it affects the system:** Explicit impact on airtime budgets, convergence speed, battery/sleep states, SRAM footprint, cryptographic trust boundaries, and EU868/US915 compliance.
- **How the three parts connect:** Document the exact formal models (Alloy assertions/witnesses, Quint invariants, Kani harnesses) and implementation modules/tests that enforce the specification.

### Part 2: Formal Proof & Mathematical Invariant Spec (Alloy 6 / Quint / Kani)
Before implementing the runtime behavior, specify and verify the mathematical invariants the feature must uphold:
- **Alloy 6 (`formal/alloy/`):** Static relational, topological, ownership/identity, cryptographic isolation, and regulatory policy invariants (`check` assertions proving `UNSAT` + `run` witnesses proving `SAT` non-vacuity).
- **Quint (`formal/quint/`):** Distributed temporal safety and liveness properties, convergence bounds, sleep-locking/power gating, discovery/join flows, and strict zero-wildcard ITF conformance traces (`inv_*` registered in `inv_all`).
- **Kani (`kani_proofs.rs`):** Bit-exact `#![no_std]` bounded proofs for wire codecs, arithmetic/overflow freedom, panic freedom, token buckets, quotas/eviction, SRAM bounds, and fail-closed compliance gates.

### Part 3: Implementation & Unit/Conformance Tests (Cross-Referenced)
Implement the feature in the `#![no_std]`, `#![forbid(unsafe_code)]` core crate (`crates/meshanthrope-core`, crate `meshanthrope_core`) and wire it directly into `crates/mesh-sim` (zero duplication between firmware core and simulator):
- **Explicit Cross-References:** Implementation modules, doc comments, and unit/conformance tests **must** reference the corresponding specification note/section and formal invariants they satisfy (e.g., `// Spec: Note 07 §4, Quint inv_no_broadcast_storm, Kani proof_airtime_token_bucket_priority_conservation`).
- **Tests & Conformance Replay:** Include deterministic unit tests, simulator integration/benchmark tests, and strict zero-wildcard Quint ITF conformance replay checks.
- **Type-Safe State & Silent-Drop Prevention:** Per [AGENTS.md](./AGENTS.md), encode protocol, radio/PHY, lease, sleep-lock, and permission invariants using typed capability tokens (e.g., `PhyLeaseToken`) and explicit FSM enums so illegal states are unrepresentable at compile time, surface silent physical drops in `SimEther`, and cover every optional protocol/PHY flag with multi-mode regression tests.

---

## Mandatory Ordering & Completion Gate

1. **Spec & Proof Come First:** Write the human-readable spec (Part 1) and formal invariants/models (Part 2) **before** writing the implementation (Part 3). If implementation uncovers a design flaw or constraint, update the spec and formal proof *first*, then update the implementation.
2. **Joint Update Requirement:** A change that updates only code, only docs, or only proofs is **incomplete** and will not be accepted. All three parts and their cross-references must be updated together.
3. **Never Weaken Verification:** Per [AGENTS.md](./AGENTS.md), never weaken, skip, `#[ignore]`, loosen assertions in, or delete any Kani harness, Quint invariant, ITF replay test, Alloy check, regulatory RF check, or linter to make a build pass. Fix the underlying defect across all affected layers.

## Pre-Submission Checklist

Before considering any change complete, verify all of the following pass cleanly:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo kani -p meshanthrope-core
python3 formal/verify_formal_sync.py
```

- [ ] **Part 1 (Human Spec):** Updated with what/how/why/system-impact, diagrams where appropriate, and links to the formal models and implementation.
- [ ] **Part 2 (Formal Spec/Proof):** Alloy 6 (`UNSAT` checks + `SAT` witnesses), Quint (`inv_all` + ITF trace), and Kani harnesses updated and passing.
- [ ] **Part 3 (Implementation & Tests):** Core crate (`#![no_std]`, `#![forbid(unsafe_code)]`), simulator, and tests updated with explicit cross-references to the spec and formal invariants.

## Continuous integration and security

The GitHub Actions workflow runs Rust formatting, Clippy and workspace tests; Python lint,
type checks and tests; JavaScript syntax validation; Quint model checks and ITF replay;
Alloy checks and witnesses; and all Kani harnesses. It also scans Git history for secrets,
checks Rust, Python and Quint dependencies for known vulnerabilities, runs Semgrep and CodeQL,
and tests the CI policy itself. Dependabot proposes updates to Cargo, npm, Python and
GitHub Actions dependencies. The workflow runs on pushes, pull requests and weekly.
New CI runs cancel older runs for the same source branch. The repository retains
Actions logs and artifacts for 14 days; the workflow does not upload build artifacts.
Proof jobs can be skipped when their inputs are unchanged and the comparison commit
has a successful CI run. Missing history or API errors run every proof, as do scheduled
and manually dispatched runs.
Kani runs two harnesses concurrently on the 16 GiB x64 runner; Alloy runs up to eight
checks and witnesses concurrently on the 20-core ARM runner. Quint configures Z3 for
16 threads and runs verification and simulation as separate jobs.

Install the local hooks with `uvx pre-commit install`; use `uvx pre-commit run --all-files`
to run them manually. Formal verification requires Java and the Alloy 6.2.0 distribution;
set `ALLOY_JAR` to its path. Install the pinned Quint dependencies with
`npm ci --ignore-scripts --prefix formal/quint`. The complete CI checks are listed in
[the workflow](.github/workflows/ci.yml).
