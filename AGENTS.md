# LoRa Mesh Reconciliation — Engineering & Formal Verification Guardrails (`AGENTS.md`)

> **Cardinal Integrity Rule:** Never weaken, skip, `#[ignore]`, loosen assertions in, or delete any Kani proof harness, Quint invariant, ITF conformance replay test, Alloy 6 check, regulatory RF compliance check, or linter to make a build pass. Fix the underlying defect across all affected layers.

## 1. Authoritative Design Reference
Read `/home/matthias/SyncThing/SyncThinged/Personal/LoRa Mesh Reconciliation/00 - LoRa Anchor-Beaconed Mesh (MOC).md` and the relevant numbered notes (`01`–`16`) before implementing any module.

## 2. Shared `#![no_std]` Core & Single Source of Truth
1. `crates/mesh-core` MUST remain `#![no_std]` (with optional `alloc` only if strictly needed and bounded) and `#![forbid(unsafe_code)]`.
2. **Zero Duplication Between Firmware & Simulator:** `crates/mesh-sim` MUST execute the exact same `mesh-core` codec, reconciliation engine (`MMR-Cursor` + `Negentropy-LoRa`), DTN airtime/priority scheduler, buffer-eviction policy, and `check_tx_legal` regulatory compliance gate that targets real MCUs (`nRF52840`, `ESP32-S3`).
3. **Strict LoRa MTU & Integer Arithmetic:** All wire frames MUST enforce `<= 237` bytes (`MAX_LORA_PAYLOAD_BYTES`), fixed-point/integer arithmetic for ToA/duty-cycle/dwell-time/token-bucket math (no `f32`/`f64` inside `mesh-core` compliance or scheduling paths), and bounded SRAM footprints suitable for `nRF52840`.

## 3. Mandatory 3-Tool Formal Verification & Sync Gate
1. **Kani (`crates/mesh-core`):** Bounded proofs covering 237 B codec roundtrip/bounds, airtime token bucket, `MMR-Cursor` / `Negentropy-LoRa` range splitting, `P0_PER_PUBKEY_QUOTA` + `RepTier` eviction, EU868 (`h1.3`–`h1.7`) & US915 (FCC Part 15.247 400 ms dwell / 500 kHz DTS) `check_tx_legal` bounds, and crypto-suite/key-scope downgrade rejection. Keep `format!`/`String` out of Kani-checked paths; tune slow harnesses with per-harness `#[kani::solver(kissat)]`.
2. **Quint (`formal/quint/`):** Asymmetric-link convergence, no-storm proofs, unkeyed discovery-to-local-timeslot rendezvous & drift fallback, safe two-phase config rollout, and duty-cycle/dwell compliance — with strict, zero-wildcard ITF trace replays (`vars` header checked).
3. **Alloy 6 (`formal/alloy/`):** Exhaustive SAT proofs (`UNSAT` checks + `SAT` non-vacuous witnesses) for topology/loop-freedom, RF↔MQTT split-horizon & local-scope isolation, opaque-repeater cryptographic isolation, and EU868/US915 channel/sub-band policy.
4. **Formal Sync (`formal/verify_formal_sync.py`):** Mechanically enforces constants, enum variants, Kani harness floor, `inv_*` inclusion in `inv_all`, strict ITF decoders, and Alloy `6.2.0` execution.

## 4. Regulatory & RF Safety (Non-Negotiable)
- `check_tx_legal` MUST fail closed on unknown regions, out-of-band frequencies, excessive TX power/ERP, EU868 sub-band duty-cycle exhaustion, or US915 >400 ms dwell time.
- Simulator head-to-head benchmarks MUST run all three protocols (Managed Flooding, MeshCore Source-Routing, Anchor-Beaconed Reconciliation) over the exact same real/synthetic RF traces and physical channel model.
