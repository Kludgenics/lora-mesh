# LoRa Mesh Reconciliation — Engineering & Formal Verification Guardrails (`AGENTS.md`)

> **Cardinal Integrity Rule:** Never weaken, skip, `#[ignore]`, loosen assertions in, or delete any Kani proof harness, Quint invariant, ITF conformance replay test, Alloy 6 check, regulatory RF compliance check, or linter to make a build pass. Fix the underlying defect across all affected layers.

## 1. Software Craft, Readability & Authoritative Specs
Read [docs/README.md](./docs/README.md) and relevant specs (`docs/01-*.md`–`docs/28-*.md`) before implementing any module.
1. **KISS, DRY & Pre-0.5 Cleanliness:** Readability and maintainability are equal in priority to formal proofs. Never duplicate protocol or compliance logic; with no external users before `0.5`, delete superseded fields, wrappers, and losing experiment flags in the cutover commit rather than carrying legacy compatibility branches.
2. **3-Layer Protocol Decoupling (`meshanthrope-core`):**
   - **Layer 1 (`RadioSession` kernel):** Owns radio power, `RegulatoryGate`, `TxScheduler`, `DeepSleepRetained` wake/rollback, and `OutputSink` rejection rollback once. Protocol actions never duplicate admission or rollback plumbing.
   - **Layer 2 (Vertical protocol-action modules):** Organize by **protocol action** (`join`, `beacon`, `cursor_sync`, `uplink`, `body_fetch`, `direct_p2p`, `inter_anchor`), not `rx.rs`/`tx.rs`/`timers.rs`/`sync.rs` verb buckets or passive noun bags. Each action owns its state, RX, TX, and timers together in one file via narrow `(&mut OwnState, &ReadOnlyCtx, &mut impl ActionSink)` borrows—never `&mut AnchorBeaconedAgent`.
   - **Layer 3 (Swappable strategy seams):** Put active experimental axes (`RepairAndAckStrategy`, `WireCodec`, `TierPolicy`, `LinkRatePolicy`) behind clean static-dispatch seams rather than stacking `if self.cfg.enable_*` branches inside core handlers; prune losing experiments once recorded in Obsidian.

## 2. Shared `#![no_std]` Core & Single Source of Truth
1. `meshanthrope-core`, `meshanthrope-crypto`, `meshanthrope-apps`, and `meshanthrope-device` MUST remain `#![no_std]`, zero-heap, and `#![forbid(unsafe_code)]`.
2. **Zero Firmware/Simulator Duplication:** `crates/mesh-sim` MUST execute the exact same `meshanthrope-core` codec, reconciliation engine, scheduler, eviction policy, and `check_tx_legal` gate that targets `nRF52840`/`ESP32-S3`.
3. **Strict LoRa MTU & Integer Math:** Enforce `<= 237 B` wire frames (`MAX_LORA_PAYLOAD_BYTES`), integer-only compliance/scheduling math (zero `f32`/`f64` in `core`/`device`), and bounded `nRF52840` SRAM (`sram.rs`).

## 3. Mandatory 3-Tool Formal Verification & Sync Gate
1. **Kani (`~1 s` target, `< 30 s` hard regression limit):** Prove narrow production transition owners (never monolithic composition roots) with `--output-format terse`, `100%` satisfied `kani::cover!` witnesses, and at least one reverted broken-mutant kill per changed decision. Retain `60 s` and `300 s` deep-validation runs (`formal/validate_deep.sh`); a timeout fails the selected run. Tune slow proofs with `#[kani::solver(kissat)]`; avoid `format!`, `String`, `Debug`-bearing `.unwrap()`, and symbolic enum-muxing over large structs.
2. **Quint (`formal/quint/`) + Zero-Wildcard ITF Replays:** Verify multi-actor temporal/liveness and protocol mechanics exhaustively with TLC (`0` violations) and Apalache (`< 30 s` per module); include every `inv_*` in `inv_all` and replay named non-vacuous ITF witnesses (`vars` header checked, zero wildcards).
3. **Alloy 6 (`formal/alloy/`):** Exhaustive `UNSAT` checks + `SAT` non-vacuous witnesses for topology/loop freedom, split-horizon/scope isolation, opaque-repeater confidentiality, and EU868/US915 channel policy.
4. **Formal Sync (`formal/verify_formal_sync.py`):** Mechanically enforces constants, enum variants, Kani harness floors, `inv_*` inclusion, strict ITF decoders, Alloy `6.2.0`, and `tools/check_architecture_docs.py`.
5. **Quint-First Workflow (Specify → Implement Cleanly → Simulate):** For any new/changed multi-actor protocol mechanic: (1) verify in Quint + export ITF witness, (2) implement in a clean vertical Rust owner + strict ITF replay + `< 30 s` Kani proof + `verify_formal_sync.py`, (3) validate in `mesh-sim` (`LegalV == 0`) and record `Experimental Results` in the commit message.

## 4. Regulatory & RF Safety (Non-Negotiable)
- `check_tx_legal` MUST fail closed on unknown regions, out-of-band frequencies, excessive TX power/ERP, EU868 (`h1.3`–`h1.7`) duty-cycle exhaustion, or US915 `> 400 ms` dwell.
- Head-to-head benchmarks MUST run all three protocols (Managed Flooding, MeshCore, Anchor-Beaconed) over identical RF traces and channel physics.
- **Experimental Results in Commits:** Any commit changing protocol behavior, scheduling, reconciliation, PHY/radio timing, or simulator physics MUST record the exact command/scenario and before→after metrics (`Util%`, `PDR%`, `MsgPDR%`, `Fresh%`, `Good/s`, `Roof%`, `ShInd%`, `TTC50ms`, `LeafmAh/d`, `LegalV`).

## 5. Class-of-Bug Prevention (Type-System & Silent-Drop Guardrails)
1. **Illegal States Unrepresentable (Pit of Success):** Encode leases, radio/PHY modes, sleep locks, and permissions as private-field capability/witness tokens and sum-type FSM enums (e.g., non-`base_phy` TX requires `PhyLeaseToken`, trusted storage requires a decode/AEAD-minted witness). **Banned:** (a) passing `trusted`/`authenticated`/`verified`/`skip_*` `bool`s across policy or store boundaries (mint a private-field witness token at the single verification boundary + `compile_fail` doctest), (b) adding an optional `*_with_policy` side-method while keeping an unchecked primary default (change the primary entry point so the compiler forces every caller to update), (c) carrying raw wire `flags: u8` past decode, uncoupled `(Option<Peer>, deadline_ms)` timers, or `pub buf + pub len` fields.
2. **Surface Silent Drops & Feature-Matrix Non-Regression:** Track `phy_mismatch_drops` in `SimEther`; every optional protocol/PHY flag needs a multi-mode regression test asserting `LegalV == 0`, non-regression, and bounded mismatch drops.
3. **Commit After Acceptance & Atomic Reset:** Commit dependent state only after `OutputSink`/queue acceptance; on rejection, roll back provisional reservations and keep retryable work intact (test rejection → retry). Deferred queue entries carry their completion obligation (`TxPurpose`); immediate-slot paths require a typed idle permit. `cold_boot()`/`reset()` clear all volatile TX/RX/lease/burst state atomically.
4. **Established Cryptography Only:** Never hand-roll crypto primitives; adapt audited providers with NIST/FIPS KATs and keep key handling at the host/family boundary.
5. **Prove Every Protocol Defect Closed:** Never stop at a point fix—close the bug class in the same commit with the right formal tool (Kani for single-step/bounds, Quint+ITF for multi-step/liveness, Alloy 6 for relational/isolation) plus independent regression tests.
6. **Adversarial Anti-DoS Checklist (Mandatory in Code & Review):**
   - **Priority/`RepTier` Isolation:** Low-tier/`P2Backfill` traffic can never fill 100% of any shared table or evict `P0Sos`/`P1Standard`/`Trusted` entries.
   - **Zero Shared-Scratch Cross-Talk:** Never share one mutable scratch buffer across concurrent multi-step reassembly/fetch slots.
   - **Commit Dedup/Replay/Nonce Only After Full Validation:** Never poison `EventSeenBitmap`/`ReplayWindow` on partial/unverified frames or burn `RebootNonceGuard` on rejected TX.
   - **Hard-Capped Battery RX-Hold Ceilings:** Bound per-burst/per-epoch `RxListen`/`RxPhyLease` holds so spoofed frames cannot deny sleep.
   - **Protected Active Peers & Non-Mutating Local Backpressure:** Protect active `best_anchor`/`best_micro` slots from discovery churn; full local tables return typed errors with `state_after == state_before`.

## 6. Anti-Apotheosis Covenant & Self-Maintaining `ARCHITECTURE.md` Registry
1. **No God Structs or `Coordinator`/`Manager` Bags:** Give every state transition one authoritative owner with narrow inputs and stale-completion fencing (`TxId`, `BurstId`, generation counter; see [docs/Deicide.md](./docs/Deicide.md)).
2. **Mandatory Crate `AGENTS.md` & `ARCHITECTURE.md`:** Every first-party crate MUST have both files (checked by `python3 tools/check_architecture_docs.py`): an **Ownership & Responsibility Registry**, **SSOT & Cache Invalidation**, **Mermaid Architecture & Stateful Flow Diagrams**, and **Invariants, Verification Evidence & Honest Gaps**. Read before editing; update both ends of changed contracts in the same commit.
3. **Embedded Stack & SRAM Discipline:** Keep large scratch buffers off call stacks and async futures (`StaticCell` `&mut` borrows); verify `sram.rs` caps and `python3 tools/check_stack.py`.

## 7. Embedded Firmware Architecture (`Proto / Device / Family / Board`), Power Hygiene & Hardware Crypto
See [docs/23-firmware-architecture-power-and-hw-crypto.md](./docs/23-firmware-architecture-power-and-hw-crypto.md).
1. **Four-Tier Split:** `Proto` (`core`/`crypto`/`apps`) → `Device` (`meshanthrope-device` + `miser`/`hypnos`) → `Family` (`devices/meshanthrope-{nrf,esp32}`) → `Board` (`devices/<board>`, zero crypto flags in board `Cargo.toml`).
2. **Config-Driven `"MHC1"` TLV & `< 1 µA` Power Hygiene:** Validate board pins via `PinReservationSet<N>`; guard leaking HAL peripherals with `DormantPeripheral`/`RailPowerGate` and `audit_idle_peripherals()`; apply ESD-park holds, idle-OCV battery sampling, oscillator-aware RC calibration, and `DeepSleepPermit` wake-capability gating (`nRF5x` stays in `WarmSleep`).
3. **Compile-Time Silicon Crypto (`OD-193`) & Rollback-Safe Flash:** Family crates disable `meshanthrope-crypto` `sw-*` features and run boot KATs; verify `--no-default-features`, feature combinations, and `cargo tree -p meshanthrope-device` (zero `aes`/`sha2` leak). Keep single monomorphization across boards and persist config in 3-sector `"MHCF"` A/B/golden flash tracked by `"MHB1"` `BootLog` (payload before header, at most one commit per healthy boot).

## 8. Rodie "One Thing · One Place · One Way" Engineering, Wire & Proof Hygiene
1. **One Thing (4 Deicide Questions):** Before adding state or logic, ask: *What invariant does it protect? Who is the sole writer? What stale completion must it fence? Could a smaller cohesive owner hold it?*
2. **One Place (`rg` First & Thin UI):** Search before writing a helper, constant, or parser; derived views delegate to the SSOT; mobile/web UIs stay thin shells over Rust core.
3. **One Way (Named Constants, Checked Cursors & Preflight Atomicity):** No magic wire numbers or positional multi-meaning tuples; encode/decode via checked cursors (`TlvReader`/`TlvWriter`, `FramePayloadWriter`) that preflight full capacity before mutating buffers or cursors.
4. **Anti-Pyramid & Anti-Spaghetti Code Style (Enforced in Carbon/Opus Reviews):**
   - **Guard clauses over nesting:** Reject preconditions at the top with `let ... else { return; }` so the happy path stays flat (**max `<= 3` indentation levels**).
   - **Tell, Don't Ask:** Zero cross-owner `.slot(idx)` reach-ins; push domain queries onto the owner (`cursor_handoff.proactive_sync_target(cell_id, now_ms)`).
   - **Small, single-level functions (`<= 60–80` lines):** Top-level `on_rx_*`/`on_timer_*` handlers read like a 15–25 line table of contents (guard → transition → emit).
   - **Exhaustive `match (state, event)` over flag soup:** Prefer algebraic transition matches over chained boolean conditionals.
5. **`#[must_use]` Move-Only RAII Tokens:** Guards, leases, and permits (`!Clone`, `!Copy`, private fields) require paired `compile_fail` + compiling twin doctests.
6. **Independent Proof Oracles & Real Entry-Point Tests:** Assert exact positive outcomes and distinct error variants against independent pinned literals (never restating the code under test); pair unit FSM tests with real dispatcher integration tests.
