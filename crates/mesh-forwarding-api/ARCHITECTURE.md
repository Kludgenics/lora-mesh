# `mesh-forwarding-api` Architecture & Ownership Registry

Protocol-neutral, `#![no_std]`, zero-heap, `#![forbid(unsafe_code)]`, zero-dependency host/forwarding boundary crate ([docs/18-meshtastic-forwarding-crate.md](../../docs/18-meshtastic-forwarding-crate.md), [docs/19-layered-protocol-composition.md](../../docs/19-layered-protocol-composition.md)). Defines the byte-oriented invocation envelope, direct `Forwarding` trait, transactional `HostTransaction` / `TransactionalForwarding` contract (shared between compiled-in Rust and future `meshanthrope-ebpf` guests), and the fixed-capacity `NativeHost` + `NativeWorkspace` transaction store.

Follows the [repository architecture rule](../../AGENTS.md#6-anti-apotheosis-covenant--self-maintaining-architecturemd-registry).

**Single source of truth** — [`src/lib.rs`](src/lib.rs) and [`src/host.rs`](src/host.rs) own the host-to-router event/effect contract. `Transmit` effects are **proposals only**: the host (`SimEther` / MCU radio task) remains the sole owner of channel selection and `check_tx_legal` regulatory admission.

## Ownership & Responsibility Registry

| Responsibility / Resource | Authoritative Module & Symbol | Owned State | Writers | Callers / Readers / External Effects |
| --- | --- | --- | --- | --- |
| Direct byte-oriented forwarding contract | [`src/lib.rs`](src/lib.rs) (`Ingress`, `Context`, `Event`, `Effect`, `Rejected`, `Sink`, `Forwarding`) | Stateless value types and trait definitions | None | Implemented by [`meshtastic-forwarding::FloodingRouter`](../meshtastic-forwarding/src/lib.rs) |
| Versioned `48 B`-header binary invocation envelope | [`src/abi.rs`](src/abi.rs) (`Invocation`, `Error`, `MAGIC`, `VERSION`, `HEADER_BYTES`, `MAX_PACKET_BYTES`) | Stateless atomic encoder/decoder over caller slices | None (preflight validation precedes all writes in `Invocation::encode`) | Future `meshanthrope-ebpf` / subprocess boundary harnesses and [`tests/abi.rs`](tests/abi.rs) |
| Transactional state-table & staged-effect contract | [`src/host.rs`](src/host.rs) (`StateKey`, `ReadResult`, `StagedEffect`, `HostTransaction`, `TransactionalForwarding`, `StepError`) | Stateless trait contract; mandates read-your-own-writes and all-or-nothing `commit` | Implemented by host transaction backends (`NativeTransaction`) | [`meshtastic-forwarding::transactional::TransactionalRouter`](../meshtastic-forwarding/src/transactional.rs) |
| Fixed-capacity `#![no_std]` transactional host & reusable scratch workspace | [`src/native.rs`](src/native.rs) (`NativeHost`, `NativeWorkspace`, `NativeTransaction`, `OwnedEffect`, `EffectKind`, `Error`) | `NativeHost<N, V, E>` owns committed `[Slot<V>; N]` state table and `[Option<OwnedEffect>; E]` FIFO outbox; `NativeWorkspace<N, V, E>` holds caller-allocated staging scratch | `NativeHost::begin` copies committed slots to workspace; `NativeTransaction::{write, delete, stage}` mutates workspace only; `commit` publishes atomically to `NativeHost`; `pop_effect` / `reset_with_effect` drains/resets outbox | [`meshtastic-forwarding::shim::NativeShim`](../meshtastic-forwarding/src/shim.rs), [`mesh-sim::agents::ExperimentalMeshtasticAgent`](../mesh-sim/src/agents/meshtastic_agent.rs) |
| Bounded CBMC proofs for ABI & atomic commit rollback | [`src/proofs.rs`](src/proofs.rs) (`invocation_roundtrip`, `native_outbox_rejection_preserves_state`, `cloned_checkpoint_restores_state_and_outbox`) | `cfg(kani)` proof harnesses | None | Verified in CI via `cargo kani -p mesh-forwarding-api --harness-timeout 30s` |

## Architecture Diagram

```mermaid
flowchart LR
    Adapter["Host Adapter (mesh-sim / MCU / future eBPF Host)"]
    ABI["abi::Invocation (48 B Header + <=237 B Payload)"]
    NH["native::NativeHost<N, V, E> (Committed Slots + Effect Outbox)"]
    NW["native::NativeWorkspace<N, V, E> (Caller-Owned Scratch)"]
    NT["native::NativeTransaction (host::HostTransaction)"]
    Router["Protocol Engine (TransactionalForwarding)"]

    Adapter -->|"decode / encode"| ABI
    Adapter -->|"begin(&mut workspace)"| NH
    NH --> NT
    NW --> NT
    Adapter -->|"step(Context, Event, &mut txn)"| Router
    Router -->|"read / write / delete / stage"| NT
    NT -->|"commit() all-or-nothing"| NH
    NH -->|"peek_effect / pop_effect"| Adapter
```

## Stateful Flow Lifecycles

### `NativeHost` Transaction & Outbox Lifecycle (`src/native.rs`)

| State / Step | Action | Failure / Backpressure / Reset Behavior |
| --- | --- | --- |
| `Idle` (`NativeHost`) | `host.begin(&mut workspace)` | Copies `host.slots` into `workspace.slots` and zeroes `workspace.effects` without mutating `host` |
| `InTransaction` (`NativeTransaction`) | `read`, `write`, `delete`, `stage` | Reads observe uncommitted workspace writes/deletes; `ValueTooLarge` / `StateFull` / `EffectFull` / `PacketTooLarge` returns `Err` |
| `Commit` | `txn.commit()` | Checks `workspace.effect_count <= E - host.effect_count`; if `EffectFull`, publishes **zero** state writes and **zero** effects; on `Ok`, copies slots and appends effects atomically |
| `Abort` / Drop | `txn.abort()` | Leaves `NativeHost` slots and outbox bit-for-bit unchanged |
| `Reset` | `host.reset_with_effect(effect)` | Validates `E > 0` and packet size first, then wipes all `N` slots and replaces the outbox with a single barrier effect (e.g., `CancelTimer`) |

## Invariants & Verification Evidence

| Invariant | Enforcement Mechanism | Evidence | Gaps & Follow-Ups |
| --- | --- | --- | --- |
| `#![no_std]`, zero heap, `#![forbid(unsafe_code)]` | Crate attributes in [`src/lib.rs`](src/lib.rs), zero dependencies in [`Cargo.toml`](Cargo.toml) | `cargo test -p mesh-forwarding-api`, `cargo clippy --workspace` | Add `unsafe_code = "forbid"` to `[lints.rust]` in [`Cargo.toml`](Cargo.toml) for manifest parity with `meshanthrope-core` |
| `abi::Invocation::encode` preflights bounds before writing; canonical roundtrip for `<= 237 B` packets and zeroed reserved words | Checked arithmetic and reserved-word checks in [`src/abi.rs`](src/abi.rs) | Kani proof `invocation_roundtrip` in [`src/proofs.rs`](src/proofs.rs) + unit/integration tests in [`tests/abi.rs`](tests/abi.rs) | Symbolic payload in `invocation_roundtrip` uses `2 B` for `< 30 s` CBMC budget; boundary lengths (`0`, `237`, `238`) covered in [`tests/abi.rs`](tests/abi.rs) |
| Failed `NativeTransaction::commit` (e.g. outbox backpressure) mutates zero committed `NativeHost` slots and zero queued effects | Staging isolation in `NativeWorkspace` + capacity check before copy in [`src/native.rs`](src/native.rs) | Kani proof `native_outbox_rejection_preserves_state` in [`src/proofs.rs`](src/proofs.rs) | **Deicide III Item 10:** `ExperimentalMeshtasticAgent` currently clones `NativeHost<96, 257, 16>` (~29 KiB) before `Event::Poll` in case radio admission rejects a popped `Transmit`; adding a two-phase outbox reservation API to `NativeHost` will eliminate full-host cloning |
