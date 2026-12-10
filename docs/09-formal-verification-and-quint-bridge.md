# 09 — Three-Tool Formal Verification and the Quint-to-Core/Sim Conformance Bridge

> **Solver budgets:** Routine regression uses 30 seconds per Kani harness, Alloy command, and Quint/Apalache verification. For periodic checks and significant system changes, run `bash formal/validate_deep.sh 60` or `bash formal/validate_deep.sh 300`; the default is 300 seconds. These runs cover the same mandatory proofs and tests with a longer per-check limit; they do not automatically increase model bounds. Install Kani, the pinned Quint and Apalache dependencies, Java, and Alloy 6.2.0 first. The runner reports elapsed time and nonzero status per command and continues to report remaining failures. A timeout fails that run, and a deep pass does not make a 30-second regression timeout pass. Split or refactor slow proofs while preserving assertions and coverage, or tune the solver. Prefer bounded bytes and integers over strings and formatting. Document properties not adequately modeled and validate them with complementary tests or differential checks; those checks do not replace mandatory proofs.

The cursor conformance harnesses use the current packed broadcast `DataBundle` wire fixture in `agent/kani_fixtures.rs`. A native unit test compares the entire fixture with the production `encode_frame` output so later codec changes cannot silently leave the proof exercising obsolete bytes. The cursor advancement assertions remain unchanged.

> [!NOTE]
> **Navigation:** [Architecture MOC](./README.md) · Previous: [RF Physics & Regulations](./08-rf-physics-and-regulations.md) · Next: [Prior Art, Simulation & Optuna](./10-prior-art-simulation-and-optuna.md) · Related: [CONTRIBUTING.md](../CONTRIBUTING.md)

---

## 1. What It Is

Meshanthrope enforces a **three-tool formal verification architecture** paired with a **Zero-Wildcard Quint-to-Implementation ITF Conformance Bridge** (`crates/meshanthrope-core/src/conformance.rs` + `tests/quint_itf_conformance.rs` + `crates/mesh-sim/tests/quint_sim_conformance.rs`), mechanically gated by `formal/verify_formal_sync.py`.

### 1.1 Division of Formal Responsibilities

| Tool | Verification Domain | Key Files |
|---|---|---|
| **Alloy 6.2.0** | Static relational topology, RF↔MQTT echo-loop freedom, `LocalOnly` scope isolation, opaque-repeater & `MicroAnchor` key isolation (`OpaqueMicroAnchorIsolation`, `NoMicroAnchorChaining`, `witness_micro_anchor_shadowed_leaf`), separated `Owner` vs. `DeviceCert` / `DeviceOwnerAcl` $M\text{-of-}N$ control, sleep-lock vs. power-state ordering, discovery/working separation, and EU868/US915 + Ext 1 policy tables (**`14 check` UNSAT + `6 run` SAT** in topology; **`4 check` UNSAT + `3 run` SAT** in regulatory) | `formal/alloy/lora_topology_and_bridge.als`, `formal/alloy/lora_regulatory_policy.als` |
| **Quint + ITF** | Distributed temporal invariants (**`10` `val inv_*` in `inv_all`**) and bounded liveness (**`2` `temporal prop_*`**) across **`8` modeled nodes** (`R1, R2, L1..L4, F1, M1`) and **`20` `ActionEvent` variants**: `P2` storm suppression, `<0.5%` beacon airtime, `inv_micro_anchor_one_hop_and_no_beacon`, two-phase config `STAGE->TRIAL->COMMIT/ROLLBACK`, crystal-drift discovery fallback, ferry + scope isolation, `SleepLock` minimum-needed-now, deep-sleep amnesia, warm TTL bounds, and owner/device integrity (`121`-state, `11`-var strict ITF trace) | `formal/quint/lora_reconcile.qnt`, `formal/quint/traces/lora_reconcile.itf.json`, `formal/quint/test_itf_replay.py` |
| **Kani (`#![no_std]`)** | Bit-exact bounded CBMC proofs (**`19/19` harnesses verified**, `0` failures, `0` `#[ignore]`) over symbolic inputs for `237 B` codec, beacon codec, `MmrLog` wraparound, `DataBundleChunker`, `Negentropy` splitting/Mode 2, `AirtimeBucket`, `MailboxSlot` quotas/tiers, `MicroAnchor` 1-hop opaque no-beacon bounds (`proof_micro_anchor_one_hop_opaque_no_beacon`), `Identity`/`DeviceOwnerAcl`, `WarmState`/`ColdState` TTL & amnesia, `SleepLockTable`, `check_tx_legal`, SRAM `size_of`, and ULP purity | `crates/meshanthrope-core/src/kani_proofs.rs` |

### 1.2 Zero-Wildcard Quint-to-Core/Simulator ITF Conformance Bridge

The conformance bridge enforces strict, mechanical model-to-implementation parity across three layers:

1. **Structured `lastAction` in Quint (`lora_reconcile.qnt`):** Every Quint step emits a structured `lastAction: ActionEvent` sum-type/record (**`20` variants** from `ActInit` to `ActStopGenerating`) carrying the exact action tag AND nondeterministically chosen arguments (`src`, `dst`, `node`, `evId`, `prio`, `ch`, `toaMs`, `utilPct`, `elapsedS`, `ppm`, `targetCell`, `lockKind`, `ttlMs`, `rtcValid`, `owner`, `cmdSeq`, `validSig`).
2. **Deterministic Rust Wrapper (`crates/meshanthrope-core/src/conformance.rs`):** `MeshNodeModel` wraps `meshanthrope-core`'s real `MmrLog`, `NegentropyStore`, `AirtimeBucket`, `AirtimeTokenBucket`, `SleepLockTable`, `WarmState`, `ColdState`, `DeviceOwnerAcl`, `ConfigEpochFsm`, `RendezvousState`, `check_tx_legal`, `authorize_crypto_envelope`, `authorize_owner_command`, and `restore_after_wake`, driven by a 1-to-1 `ConformanceAction` enum (**`20/20` variants**).
3. **Zero-Wildcard Rust & Simulator ITF Replay (`quint_itf_conformance.rs`, `quint_sim_conformance.rs`):**
   - Reads the **`121`-state** `formal/quint/traces/lora_reconcile.itf.json` trace and asserts **exact** `vars` header equality (`vars == EXPECTED_QUINT_VARS`, **`11` variables**) with zero wildcards.
   - Dispatches every `lastAction` (`20/20` tags) with **zero `_ =>` wildcard fallbacks**, stepping both `MeshNodeModel` and `mesh-sim` across states `0..120` and asserting step-by-step equality on `phase`, `activePlanEpoch`, `pendingPlanEpoch`, `knownItems`, `airtimeWindowMs`, `channelDwellMs`, `powerState`, `activeLocks`, `warmCacheValid`, `ownerAclEpoch`, `lastTx`, and `check_tx_legal`.
   - Verified workspace suite: **`30` `meshanthrope-core` unit tests + `mesh-sim` unit test + Quint ITF & adversarial regression suites** (`quint_itf_conformance.rs`, `quint_sim_conformance.rs`).

### 1.3 `formal/verify_formal_sync.py` (3-Stage Cross-Tool Gate)

- **Constant Parity (Rust $\leftrightarrow$ Quint):** `MAX_INNER_MTU` (`237`), `MAX_US_FHSS_DWELL_MS` (`400`), `US_FHSS_NUM_CHANNELS` (`50`), `MAX_BEACON_AIRTIME_PERMILLE` (`5`), `P2_UTIL_SUPPRESS_PCT` (`40`), `DC_RESERVE_PCT` (`30`), `PER_PUBKEY_QUOTA` (`4`), `P0_PER_PUBKEY_QUOTA` (`2`).
- **Constant Parity (Rust $\leftrightarrow$ Alloy pre-scaled `11 Int`):** `400 ms = 40` (`maxDwell10ms`), `50` (`US_FHSS_50CH.fhssMinCh`), `25` (`US_FHSS_25CH.fhssMinCh`), and pre-scaled per-minute `beaconCells * toa24_10ms <= 30` (`<= 1023` inside `11 Int`).
- **1-to-1 Enum Parity:** `Priority`, `RendezvousPhase`, `PowerState`, `SleepLockKind`, `ScopeTag` synced between Rust and Quint; `EuSubBand`, `UsMode`, `HeaderProfile`, `CipherSuite` checked in Rust.
- **Staged Gate Rollout:** Stage 1 (M1) verifies expanded Quint/ITF + Alloy 6.2.0; Stage 2 (M2) switches `CORE_DIR` to `crates/meshanthrope-core/src`, enables full Rust $\leftrightarrow$ Quint parity, and raises `MIN_KANI_HARNESSES = 18`; Stage 3 (M3) enforces zero-wildcard `quint_itf_conformance.rs` coverage.

---

## 2. How It Fits Together

```mermaid
flowchart TD
    Q["formal/quint/lora_reconcile.qnt<br/>(inv_all + prop_* + ActionEvent)"] -->|"quint run --out-itf"| ITF["lora_reconcile.itf.json<br/>(Strict vars Header)"]
    ITF --> PY["test_itf_replay.py<br/>(Schema & Zero-Wildcard Check)"]
    ITF --> CR["crates/meshanthrope-core/tests/<br/>quint_itf_conformance.rs"]
    ITF --> SR["crates/mesh-sim/tests/<br/>quint_sim_conformance.rs"]
    CR -->|"Steps MeshNodeModel"| CORE["meshanthrope-core Modules"]
    SR -->|"Steps Sim State"| SIM["crates/mesh-sim"]

    A["formal/alloy/*.als"] -->|"Alloy 6.2.0 UNSAT/SAT"| SYNC["formal/verify_formal_sync.py"]
    K["kani_proofs.rs (>=18 Harnesses)"] -->|"cargo kani -p meshanthrope-core"| SYNC
    Q --> SYNC
    CR --> SYNC
```

---

## 3. Why It Is There & Why It Is Important

- **Eliminates Model-Code Divergence:** Formal models that are not mechanically checked against implementation code silently drift over time. The zero-wildcard ITF conformance bridge ensures that adding a variable or action in Quint immediately breaks `verify_formal_sync.py` and `cargo test` until Rust and `mesh-sim` implement and replay it identically.
- **Prevents Vacuous Formal Proofs:** Every Alloy `check` is paired with `run witness_*` (`SAT`) to confirm constraints do not collapse to an empty model; every Quint `val inv_*` must appear inside `inv_all`.

---

## 4. System Impact

- **Solver Tractability:** `lora_regulatory_policy.als` uses `11 Int` (`-1024..1023`) pre-scaled `10 kHz`/`10 ms` units; Kani harnesses use bounded slots and a mock `CryptoVerifier`. Some core agent harnesses currently exceed the 30-second regression limit despite splitting and solver tuning. Their full deep-validation status remains to be measured; further refactoring must preserve coverage.
- **Zero Regression Guarantee:** `verify_formal_sync.py`, `cargo kani`, `quint verify`, and `quint_itf_conformance.rs` run as deterministic CI/pre-commit gates.

---

## 5. How the 3 Parts Connect

| Verification / Code Layer | Artifact | Exact Targets & Cross-References |
|---|---|---|
| **Part 1 — Human Spec** | `docs/09-formal-verification-and-quint-bridge.md` | 3-tool architecture, zero-wildcard ITF bridge contract, 3-stage `verify_formal_sync.py` |
| **Part 2a — Alloy 6.2.0** | `formal/alloy/lora_topology_and_bridge.als`, `formal/alloy/lora_regulatory_policy.als` | `14 + 4 = 18` `check` assertions (`UNSAT`, incl. `NoMicroAnchorChaining`, `OpaqueMicroAnchorIsolation`) + `6 + 3 = 9` `run witness_*` (`SAT`, incl. `witness_micro_anchor_shadowed_leaf`) |
| **Part 2b — Quint + ITF** | `formal/quint/lora_reconcile.qnt`, `formal/quint/traces/lora_reconcile.itf.json`, `formal/quint/test_itf_replay.py` | All `10` `inv_*` in `inv_all` (incl. `inv_micro_anchor_one_hop_and_no_beacon`), `2` temporal `prop_*` (`prop_eventual_convergence`, `prop_rendezvous_no_deadlock`), `20` `ActionEvent` variants, `121`-state ITF trace |
| **Part 2c — Kani (`#![no_std]`)** | `crates/meshanthrope-core/src/kani_proofs.rs` | **`19/19`** `#[kani::proof]` harnesses verified (incl. `proof_micro_anchor_one_hop_opaque_no_beacon`) |
| **Part 3 — Rust Core & Sim** | `crates/meshanthrope-core/src/conformance.rs`, `crates/meshanthrope-core/tests/quint_itf_conformance.rs`, `crates/mesh-sim/tests/quint_sim_conformance.rs`, `formal/verify_formal_sync.py` | `MeshNodeModel`, `ConformanceAction` (`20/20`), `EXPECTED_QUINT_VARS` (`11` vars), zero-wildcard dispatch (`30` core unit tests + Quint ITF & adversarial regression suites) |
