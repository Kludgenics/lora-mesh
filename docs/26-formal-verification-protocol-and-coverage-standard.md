# 26 — Formal Verification Protocol & Coverage Standard

> **Why this document exists:** The `MA-48` paired benchmark audit exposed **six real protocol and codec defects** that slipped past an existing suite of 59 Kani proofs, 4 Quint specs, and 3 Alloy models. This document codifies the mandatory verification laws required to close those blind spots permanently.

---

## 1. Post-Mortem: Why Existing Formal Methods Missed Six Real Defects

| # | Defect Discovered in `MA-48` Audit | Why Previous Formal Suite Missed It |
| :--- | :--- | :--- |
| **1** | **Mid-chunk `DataBundle` preemption** (42–60% of 2-chunk bundles killed mid-flight by `begin_burst`) | `lora_reconcile.qnt` replayed a simplified shadow model (`MeshNodeModel`), not `AnchorBeaconedAgent::start_bundle_burst` / `pump_burst_frame`. Single-step Kani never tested a second burst request arriving while `chunk.idx > 0`. |
| **2** | **Unauthorized EU868 `FSK_50K` TX** when `enable_fsk_local == false` (`119k–1.83M` `phy_mismatch_drops`) | Kani verified `check_tx_legal` (whether FSK is *legally* allowed on 869.525 MHz), not the **feature-flag emission contract** (`!cfg.enable_fsk_local => never emits Fsk50k`). |
| **3** | **Multi-hour leaf coma** after stale hilltop + `MicroAnchor` `JoinAck` + simultaneous `JoinAck` churn (`replay_local_180n` stuck at `34%` instead of `98.6%`) | Single-step Kani proofs checked `evaluate_leaf_beacon_wake` in isolation, never the multi-event sequence `FailoverToDiscovery -> JoinAck(MA1) -> JoinAck(MA2) -> MicroAnchorPull(MA1)` or stale-hilltop liveness. |
| **4** | **`DataBundleHeader` silently dropped `FLAG_CHUNK_RLNC`**, `rx.rs:1053` dropped all parity chunks (`chunk_idx >= total_chunks`), and RLNC recovery forgot `last_chunk_stashed` | `rlnc.rs` math was proven in isolation, and XOR FEC had a `DataBundleReassembler` proof, but **no end-to-end wire-header → `rx.rs` admission → reassembler proof** existed for RLNC. |
| **5** | **Double-drift charging on `CalibratedRc`** (`5,000 ppm` at `70 s` caused 100% false `SyncLostFallback`) and `miser` `65 s` RC-cal gap vs `70–75 s` beacon interval | `rtc_margin.rs` and `discovery.rs` were verified separately; no cross-component contract checked `BeaconTick -> RadioRx(Beacon)` drift accounting or `DEFAULT_OBSERVE_MAX_GAP_MS` against `beacon_interval_s`. |
| **6** | **Non-bijective wire codecs** (accepted trailing garbage bytes, silently zeroed elided `RecordIndex` fields, allowed non-zero reserved/tail bytes) | Codec proofs only checked happy-path `decode(encode(v)) == Ok(v)` on canonical inputs, not strict bijection `encode(decode(b)) == Ok(b)` or negative canonicality. |

---

## 2. The Six Mandatory Formal Verification Laws

Every protocol, codec, clock/power, or simulator-scoring change MUST satisfy all six laws before merge:

### Law 1 — Zero Shadow Models (Prove Shipped Production Owners)
- Formal models (Kani harnesses, Quint ITF replays, Alloy policy checks) MUST exercise **production Rust transition owners** directly — never a parallel `MeshNodeModel` or simplified copy.
- When a composition root (`AnchorBeaconedAgent`, `SimEther`) is too large for `< 30 s` CBMC, extract a narrow, `#![no_std]` single-owner state machine (per `AGENTS.md §6.1` & `docs/Deicide.md`) and prove the shipped owner directly.

### Law 2 — Strict Bijective Wire-Codec Law
Every wire-facing `encode` / `decode` pair across `meshanthrope-core`, `meshanthrope-apps`, `meshanthrope-device`, `mesh-forwarding-api`, and `meshtastic-forwarding` MUST have:
1. **Domain → Wire → Domain:** `decode(encode(v)) == Ok(v)` for all canonical `v`.
2. **Wire → Domain → Wire:** `encode(decode(b)) == Ok(b)` for all accepted `b`.
3. **Negative Canonicality:** Exact-length rejection (no silent trailing bytes), non-zero reserved/tail byte rejection, out-of-range enum/count/timestamp rejection, and preflight non-mutation on `Err`.
4. **End-to-End Flag Survival:** Every wire flag set by a sender (`FLAG_CHUNKED`, `FLAG_CHUNK_RLNC`, `RECORD_FLAG_*`) MUST be proven to survive `encode -> decode -> receiver admission`.

### Law 3 — Multi-Step Temporal Liveness via Quint + Zero-Wildcard ITF Replay
Single-step Kani proofs cannot catch multi-event stalls or churn. Every stateful protocol loop MUST have a Quint spec (`formal/quint/*.qnt`) with:
- Explicit **liveness / non-stall invariants** (`inv_leaf_always_has_active_sync_path`, `inv_mid_chunk_burst_completes_without_preemption`, `inv_simultaneous_join_ack_no_churn`), all included in `inv_all`.
- Strict **zero-wildcard (`_ =>` banned)** Rust ITF trace replay against the production transition owners.

### Law 4 — Feature-Flag & Capability Emission Contracts
For every boolean feature flag (`enable_fsk_local`, `enable_adaptive_phy`, `enable_rlnc_broadcast`, `enable_xor_fec`, `enable_cad_wake`, `enable_uplink_ack`):
- Prove a **negative emission contract** in Kani: when `flag == false`, the production selector/dispatcher can *never* emit that feature's PHY, wire flag, or frame type.
- Pair with a `SimEther` multi-mode regression asserting `legal_tx_violations == 0` and `phy_mismatch_drops == 0` (when disabled).

### Law 5 — Cross-Component Timing & Conservation Contracts
- **Clock & Wake Contracts (`miser`/`hypnos` ↔ `meshanthrope-core`):** Prove single-evaluation drift accounting (`BeaconTick -> RadioRx(Beacon)`), bounded guard clamping (`MAX_SLOTTED_BEACON_GUARD_MS`), and RC-calibration cadence compatibility (`rc_cal_interval_ms <= DEFAULT_OBSERVE_MAX_GAP_MS`).
- **Simulator Accounting Completeness (`mesh-sim-scoring` ↔ `mesh-sim`):** Prove 5-bucket byte conservation, multi-chunk attribution completeness (`unknown_share_pct` bounded and explained), and offline-window catch-up scoping.

### Law 6 — Non-Vacuity, Independent Oracles, `< 30 s` Budgets & Broken-Mutant Kills
Per `.agents/skills/rust-formal-verification/SKILL.md`:
1. **100% `kani::cover!` satisfaction** on every boundary and rejection arm after `kani::assume`.
2. **Independent oracles** (pinned wire literals, widened integer arithmetic, or set-based references — never calling the function under test to compute its own expected value).
3. **Hard `< 30 s` budget** per Kani harness at `-j4` (`~1–5 s` target), verified across `30s`, `60s`, and `300s` budgets; zero monolithic `> 30 s` harnesses.
4. **Mandatory Reverted Broken-Mutant Kill:** Every new or modified proof MUST demonstrate killing at least one realistic 1-line production bug before merge, recorded in commit/task notes.

---

## 3. Compile-Time Class-of-Bug Prevention Style Guide

Formal proofs catch what the type system cannot; the type system must first make entire **classes** of bugs unrepresentable at zero runtime cost:

1. **No bitflag-guarded companion fields in domain structs:** Model optional/variant fields with `Option<T>` or sum-type enums in Rust; convert to/from raw `u8` bitfields strictly at the wire `encode`/`decode` boundary so elided fields cannot hold non-zero garbage and flags cannot be silently dropped.
2. **No uncoupled `(Option<Peer>, deadline_ms)` state/timer pairs:** Bundle peer identity, lease, and next-wake timestamp into a single sum-type FSM enum variant so peer switches cannot churn or orphan timers and active modes cannot exist without an armed wake path.
3. **No `pub` fixed-buffer + `pub` length pairs:** Encapsulate `[u8; N]` + `len` behind private-field bounded-buffer newtypes whose constructors guarantee zeroed tails and in-bounds lengths.
4. **Separate queueable control TX from immediate-slot state-machine TX:** Never route stateful/chunked transmissions through a helper that silently enqueues into a fallback queue when busy; require a typed idle/slot permit so busy-path duplication is a compile error.
5. **Deferred-queue entries MUST carry their completion/timeout obligation:** Never strip caller post-TX hooks (timeouts, delivery commits, lease arming) when work is queued (`ctrl_queue`, `dtn_queue`); carry the typed obligation inside the queued entry (`TxPurpose`) so immediate and deferred emission run the exact same post-TX handler.
6. **Capability tokens & `const assert!` for feature flags and cross-crate contracts:** Gate optional feature emissions on private-field capability witnesses minted from config, and assert cross-crate timing/capacity bounds at compile time (`const _: () = assert!(...);`).

---

## 4. Solver Assignment & CI Gate Matrix

| Bug Class | Mandatory Tool | CI Gate |
| :--- | :--- | :--- |
| Codec bijection, bounds, canonicality, feature-flag gates, single-owner FSMs | **Kani (CBMC)** (`< 30 s` at `-j4`) | `cargo kani -p <crate> --harness-timeout 30s` |
| Multi-node / multi-event stalls, failover churn, burst preemption, catch-up liveness | **Quint + Zero-Wildcard ITF Replay** | `verify_formal_sync.py` + `cargo test *_itf_conformance` |
| Topology loop-freedom, scope/key isolation, RF regulatory policy tables | **Alloy 6.2.0** (`UNSAT` checks + `SAT` witnesses) | `verify_formal_sync.py` |
| Move-only leases, capability tokens, dropped obligations | **Rust Types + `compile_fail` Twins** | `cargo test --workspace --doc` |
| Atomic CAS / async cancellation races | **Loom** | `cargo test --features loom` |

---

## 4. Phased Implementation Roadmap (`MA-53` – `MA-59`)

- **MA-53:** Eliminate `MeshNodeModel` shadow-model drift — replay Quint ITF directly against extracted `AnchorBeaconedAgent` sub-owners.
- **MA-54:** Add multi-step temporal liveness Quint specs & ITF replays (`no_leaf_coma`, `burst_no_mid_chunk_preemption`, `join_ack_stability`).
- **MA-55:** Enforce bijective wire-codec & feature-flag emission laws across all 5 wire crates (close remaining gaps in `mesh-forwarding-api`, `meshtastic-forwarding`, `meshanthrope-device`, `meshanthrope-core`, `meshanthrope-apps`).
- **MA-56:** Formalize cross-crate `miser`/`hypnos` ↔ `AnchorBeaconedAgent` clock-drift & RC-calibration contracts.
- **MA-57:** Root-cause and eliminate the remaining `41.4%` `DataBundle` `unknown_bytes` in `mesh-sim` (`TxMultiChunkTracker` / `parse_databundle_raw_spans`) with formal completeness proofs.
- **MA-58:** Automate non-vacuity (`100%` `kani::cover!`) and broken-mutant kill verification in `formal/verify_formal_sync.py` and CI.
- **MA-59:** Decompose the 23 legacy monolithic `AnchorBeaconedAgent` Kani harnesses (`> 30 s` under `-j4`) into `< 5 s` single-owner inductive proofs.
