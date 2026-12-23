# Deicide — Enforcing the Anti-Apotheosis Compact

> [!IMPORTANT]
> **Goal:** Make it obvious who owns every protocol, radio, storage, and regulatory decision, impossible at compile time (or CI check time) to add a silent second writer, and cheap to prove each boundary under Kani, Quint/ITF, and Alloy 6.2.0.

---

## 1. What Counts as a Violation

A module or struct has taken on too much when it can independently change outcomes across unrelated domains. An agent struct holding 54 mutable fields across radio sleep locks, FHSS channel cursors, DTN token buckets, discovery PoW admission, MMR/Negentropy logs, chunk reassembly, and delivery deduplication has eight jobs. A composition root (`AnchorBeaconedAgent`, `SimEther`, or a board firmware task) may construct those owners and connect their interfaces, but it must hold **no duplicate copy of their decisions**.

For every changed state transition, answer four questions:

1. Which type accepts the event and decides the next state?
2. Which other code can write that state or independently recompute that decision?
3. Which adapter performs the external effect and how does completion (`TxDone`, `RadioAdmission`, `TimerId`) correlate to the active attempt?
4. What observable test or Kani/Quint/Alloy check fails if a second owner appears or a stale completion arrives?

---

## 2. Target Ownership Map

| Decision | Authoritative Owner | Allowed Collaborators | Enforceable Boundary |
|---|---|---|---|
| Regulatory RF legality & duty-cycle / dwell accounting | [`regulatory::check_tx_legal`](../crates/meshanthrope-core/src/regulatory.rs) (+ extracted `RegulatoryChannelGate`) | `AnchorBeaconedAgent` and `SimEther` supply `(region, freq_hz, phy, toa_us, power, util_pct)` | Sole writer of `eu_buckets` / `us_dwell_buckets` with atomic rollback on rejected `OutputSink::push`. No path emits `RadioTx` without passing `check_tx_legal`. |
| Radio power state, sleep locks & TX/RX PHY leases | [`agent::radio_power::RadioController`](../crates/meshanthrope-core/src/agent/radio_power.rs) | `NodeAgent` supplies `PhyLeaseToken`, `RxKind`, and `CompletedTx`; `SimEther` / MCU HAL executes mode changes | Private fields + typed `PhyLeaseToken`. Non-`base_phy` TX requires a live peer or discovery lease. `SimEther` integrates power strictly from emitted radio transitions. |
| Wire framing & AEAD sealing/opening | [`codec`](../crates/meshanthrope-core/src/codec.rs) + [`crypto`](../crates/meshanthrope-core/src/crypto.rs) | `meshanthrope-crypto` supplies `AeadCipher`, `CryptoVerifier`, `CryptoHash` | All frames encode/decode via named `codec`/`discovery` types (zero handwritten byte-slice offsets in `agent/`). Authenticated profiles require `crypto` sealing, never unkeyed checksum trailers. |
| Peer admission, device/owner identity & `RepTier` | [`identity::DeviceOwnerAcl`](../crates/meshanthrope-core/src/identity.rs) + [`discovery::JoinAdmissionTable`](../crates/meshanthrope-core/src/discovery.rs) | Discovery/join handlers supply verified `SignedDiscoveryAdvert`, `JoinReq` PoW, and `DeviceCert` | `RepTier` derives exclusively from `JoinAdmissionTable` / verified certs — never hardcoded simulator UIDs (`0xDEAD_BEEF`) in `#![no_std]` core. |
| Scoped record storage & set reconciliation | [`reconcile`](../crates/meshanthrope-core/src/reconcile.rs) (+ `ScopedRecordStore`) | `MmrLog` (append) and `NegentropyStore` (append + latest-wins); application modules supply schemas outside core | Anchors reconcile scoped record indices and opaque bodies (preserving `scope_id` and `recipient_tag`), never `event_id`-only stubs that drop payloads. |
| Host-managed transactional forwarding | [`mesh_forwarding_api::host::HostTransaction`](../crates/mesh-forwarding-api/src/host.rs) + [`meshtastic_forwarding::shim::NativeShim`](../crates/meshtastic-forwarding/src/shim.rs) | `NativeHost` (or future `meshanthrope-ebpf` host) owns state slots and outbox | `TransactionalRouter` holds immutable config only; failed commits publish zero writes and zero effects; radio backpressure avoids full-host heap clones. |

---

## 3. Prioritized Excision Backlog (Audited at `df1f5e5`)

### Priority 1 — Core Protocol State & Conformance Single-Ownership

1. **Decompose [`AnchorBeaconedAgent`](../crates/meshanthrope-core/src/agent/mod.rs) (`7,360` lines across `agent/*.rs`, 54 mutable fields)** into narrow private-field owners (`RegulatoryChannelGate`, `AnchorSelectionTable`, `DtnUplinkQueue`, `ReconcileEngine`) composed by `NodeAgent::step` so sibling files cannot directly mutate each other's state.
2. **Unify [`conformance::MeshNodeModel`](../crates/meshanthrope-core/src/conformance.rs) (`1,119` lines) with `AnchorBeaconedAgent` sub-owners** so multi-node `lora_reconcile.qnt` ITF replays execute the exact production transition owners rather than a second standalone state machine.
3. **Unify [`discovery::{JoinReq, JoinAck}`](../crates/meshanthrope-core/src/discovery.rs) wire codecs and delete `0xDEAD_BEEF` admission checks** (`agent/tx.rs` `send_join_req`, `agent/rx.rs` `on_rx_join_req` / `on_rx_join_ack` / `on_rx_data_bundle` / `on_rx_app_uplink`): replace raw `[u8; 60]` / `[u8; 24]` offsets with canonical codecs, verify `SignedDiscoveryAdvert` signatures and `verify_join_pow`, and read `RepTier` from `JoinAdmissionTable`.
4. **Separate unauthenticated framing from AEAD-sealed profiles ([`codec::encode_frame`](../crates/meshanthrope-core/src/codec.rs) vs. [`crypto`](../crates/meshanthrope-core/src/crypto.rs))**: retire unkeyed `compute_header_binding_bytes` trailers on `Baseline`/`FullAead`/`ScopedAead` in favor of explicit cleartext discovery/beacon frames vs. `AeadCipher` + `RebootNonceGuard` sealed frames.

### Priority 2 — Scoped Records, Application Extensions & Simulator Realism

5. **Replace 13-byte `CompactItemMeta` & `NodeOutput::AppDeliver { event_id }` with `ScopedRecordStore`** so payloads, `scope_id`, `kind`, versions/tombstones, and addressed `recipient_tag`s survive the `AppUplink -> Anchor -> Negentropy/MMR -> DataBundle` path instead of being discarded at anchor ingress.
6. **Build schema-specific mesh services outside `meshanthrope-core`** ([19-layered-protocol-composition.md](./19-layered-protocol-composition.md)): ~200-node `NodeInfo` roster, scoped group chat / bulletin board, full-mesh PLI position table (lifting `latest_pli_by_origin`'s 16-origin cap), public-key / Owner-ACL / pairwise DM key exchange, and on-demand Telemetry Request/Response (replacing blind periodic `TELEMETRY_APP` broadcasts in `workload.rs`).
7. **Split [`SimEther`](../crates/mesh-sim/src/sim_ether.rs) (`1,841` lines) & fix synthetic CAD wake accounting**: separate RF field physics, radio power metering (removing the end-of-sim `total_cad_wakes.max(cad_wakes)` override when `enable_cad_wake == false`), and end-to-end payload/state validation oracles.
8. **Deduplicate regional profiles and shared enums**: reconcile `AnchorAgentConfig::default_us915`/`default_eu868` with `RoleTuningProfileSet::for_region` (`tools/optuna/best_profiles.json`), strip simulation-only fields (`sim_duration_ms`, `max_beacons_in_sim`, `is_spammer`, and `AnchorBeaconedSimAgent`'s `FilterSink`) from MCU protocol config, and reuse `BoardTarget` / `Priority` directly in `mesh-sim`.

### Priority 3 — Forwarding Engines, Embedded SRAM & Stack Headroom

9. **Consolidate [`meshtastic-forwarding`](../crates/meshtastic-forwarding/src/lib.rs) in-struct routers (`FloodingRouter`, `ReliableQueue`, `RouteTable`) with [`TransactionalRouter`](../crates/meshtastic-forwarding/src/transactional.rs)** (`1,222` lines) via shared pure decision helpers so Kani proofs verify the exact predicates executed by `NativeShim`.
10. **Eliminate ~29 KiB `NativeHost::clone()` on poll in [`ExperimentalMeshtasticAgent`](../crates/mesh-sim/src/agents/meshtastic_agent.rs)** via two-phase outbox reservation/acknowledgement, and extract one shared `FhssHopState` across simulator agents.
11. **Bind [`sram.rs`](../crates/meshanthrope-core/src/sram.rs) compile-time budgets to real role-split leaf/anchor types and gate stack frames with `tools/check_stack.py`**: stop carrying anchor-only `JoinAdmissionTable`, `MailboxSlot`, and `W=512` stores inside battery leaves, move `[u8; 384]`/`[u8; 237]` scratch buffers off deep call stacks, and audit frame sizes with `-Z emit-stack-sizes`.

---

## 4. Verification & Cutover Contract

Every Deicide slice must satisfy:
1. **Before editing:** Read the crate's `ARCHITECTURE.md`; name the sole surviving writer, legal inputs, forbidden outcomes, and the old path to delete.
2. **Type/visibility enforcement first:** Use private fields, module visibility, and `#[must_use]` non-`Clone` capability tokens backed by paired `compile_fail` and compiling doctests.
3. **Production-transition proofs:** Every Kani harness (`<= 30 s` individual budget), Quint ITF trace, and broken-mutant check exercises the **shipped** transition owner (never a parallel model).
4. **Atomic cutover & self-maintaining docs:** Delete superseded wrappers/fields and update crate `ARCHITECTURE.md` ownership tables, Mermaid diagrams, lifecycles, and gap columns in the **same commit**, verified mechanically by `tools/check_architecture_docs.py` and `formal/verify_formal_sync.py`.
