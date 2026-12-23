# `meshtastic-forwarding` Architecture & Ownership Registry

Bounded, allocation-free `#![no_std]` and `#![forbid(unsafe_code)]` Meshtastic L2/L3 wire header, protobuf routing-control codec, and forwarding transition crate ([docs/18-meshtastic-forwarding-crate.md](../../docs/18-meshtastic-forwarding-crate.md)). Channel encryption/decryption (`AES-CTR` PSK), radio channel selection, and `check_tx_legal` regulatory gating stay strictly at the host boundary (e.g., [`mesh-sim::agents::ExperimentalMeshtasticAgent`](../mesh-sim/src/agents/meshtastic_agent.rs)).

Follows the [repository architecture rule](../../AGENTS.md#6-anti-apotheosis-covenant--self-maintaining-architecturemd-registry) and [docs/Deicide.md](../../docs/Deicide.md).

**Single source of truth** — `Header` (`16 B` wire header, `<= 237 B` frame ceiling) in [`src/lib.rs`](src/lib.rs) and `TransactionalRouter` in [`src/transactional.rs`](src/transactional.rs) (driven via [`src/shim.rs`](src/shim.rs) `NativeShim`) form the production dual-execution path exercised by `mesh-sim` and synchronized with [`formal/quint/meshtastic_forwarding.qnt`](../../formal/quint/meshtastic_forwarding.qnt) and [`formal/alloy/meshtastic_forwarding.als`](../../formal/alloy/meshtastic_forwarding.als).

## Ownership & Responsibility Registry

| Responsibility / Resource | Authoritative Module & Symbol | Owned State | Writers | Callers / Readers / External Effects |
| --- | --- | --- | --- | --- |
| `16 B` Meshtastic L2 wire header, generation-fenced `PacketPool`, & in-struct `FloodingRouter` | [`src/lib.rs`](src/lib.rs) (`Header`, `Frame`, `PacketKey`, `Handle`, `PacketPool`, `Role`, `Config`, `FloodingRouter`, `Diagnostics`) | `PacketPool<N>` owns generation-fenced frame slots; `FloodingRouter<H, Q>` owns in-struct `[Option<Seen>; H]` and `[Option<Pending>; Q]` (standalone profile; see Gaps below) | `PacketPool::{insert, remove, clear}`; `FloodingRouter::{submit, receive, poll, reset}` | `Header`/`Config`/`Role` shared crate-wide; `FloodingRouter` exercised by [`tests/forwarding.rs`](tests/forwarding.rs) and [`tests/interface.rs`](tests/interface.rs) |
| Host-stored dual-execution router (`CLOCK`, `HISTORY`, `QUEUE`, `RETRY`, `ROUTE`, `FAVORITE` tables) | [`src/transactional.rs`](src/transactional.rs) (`TransactionalRouter`, `ProtocolError`, `AckPolicy`, `FavoriteKind`, `AirtimeObservation`) | Immutable router configuration only; all mutable forwarding, dedup, relayer-suppression, retry, next-hop route, and favorite state lives in caller's `HostTransaction` tables (`1..=6`) | Mutates state exclusively through `T: HostTransaction` (`step`, `submit_with_delay`, `receive_radio`, `receive_decoded`, `receive_decoded_radio`, `observe_airtime`, `set_favorite`) | Sole router used in production/simulator via [`src/shim.rs`](src/shim.rs) `NativeShim` and replayed against `meshtastic_forwarding.itf.json` in [`tests/transactional.rs`](tests/transactional.rs) |
| Compiled-in `NativeHost` transaction wrapper | [`src/shim.rs`](src/shim.rs) (`NativeShim`, `Error`) | Ephemeral borrowed references `(&TransactionalRouter, &mut NativeHost, &mut NativeWorkspace)` | Begins transaction, delegates to `TransactionalRouter`, and calls `commit()` (or `abort()` on error; `reset_with_effect` on `Event::Reset`) | [`mesh-sim::agents::ExperimentalMeshtasticAgent`](../mesh-sim/src/agents/meshtastic_agent.rs), [`tests/native_host.rs`](tests/native_host.rs) |
| Minimal bounded `Data` / `Routing` protobuf codec (`ROUTING_APP = 5`) | [`src/control.rs`](src/control.rs) (`Data`, `Routing`, `Error`, `decode_data`, `decode_routing`, `encode_ack`) | Stateless bounded varint/wire-type parser & ACK encoder over decrypted plaintext slices | None | `TransactionalRouter::receive_decoded*`, `ack::build_frame`, `mesh-sim` `ExperimentalMeshtasticAgent` |
| Host-sealed routing ACK frame builder | [`src/ack.rs`](src/ack.rs) (`AckRequest`, `ChannelSealer`, `build_frame`, `RequestError`, `BuildError`) | Stateless builder writing into caller `&mut [u8]`; delegates encryption to host's `ChannelSealer` | None | `ExperimentalMeshtasticAgent` (consumes `EffectKind::AckNeeded` and submits sealed ACK frame back through `NativeShim`) |
| Contention-window & retry backoff timing arithmetic | [`src/timing.rs`](src/timing.rs) (`snr_rebroadcast_delay_ms`, `retry_delay_ms`, `Error`) | Stateless checked integer functions | None | `TransactionalRouter`, `ExperimentalMeshtasticAgent`, Kani proof `timing_helpers_fail_closed_on_overflow` |
| Standalone bounded retransmission queue | [`src/reliable.rs`](src/reliable.rs) (`ReliableQueue`, `RetryProfile`, `ReliableEffect`, `ReliableSink`) | `[Option<Entry>; N]` (`Ready \| Waiting \| Failed`), `last_now`, `rejected` | `start`, `delay_for_airtime`, `observe_rebroadcast`, `observe_ack`, `poll`, `reset` | Exercised by [`tests/reliability.rs`](tests/reliability.rs); **gap:** `TransactionalRouter` maintains its own `RETRY` table (`table = 4`) rather than delegating to `ReliableQueue` |
| Standalone next-hop route cache | [`src/route.rs`](src/route.rs) (`RouteTable`, `Entry`) | Fixed-capacity learned `(destination -> next_hop, confidence)` slots | `observe`, `lookup`, `invalidate` | Exercised by unit/integration tests; **gap:** `TransactionalRouter` maintains its own `ROUTE` table (`table = 5`) |
| Bounded CBMC formal proof suite | [`src/proofs.rs`](src/proofs.rs) (`header_roundtrip`, `stale_pool_handle_is_rejected`, `hop_update_preserves_other_flags`, `parser_enforces_frame_bounds`, `timing_helpers_fail_closed_on_overflow`) | `cfg(kani)` proof harnesses | None | Verified in CI via `cargo kani -p meshtastic-forwarding --harness-timeout 30s` |

## Architecture Diagram

```mermaid
flowchart TB
    SimHost["Host Adapter (ExperimentalMeshtasticAgent / Oracle Stdio)"]
    Sealer["Host ChannelSealer (AES-CTR PSK Outside Crate)"]

    subgraph Crate["meshtastic-forwarding"]
        Shim["shim::NativeShim"]
        TR["transactional::TransactionalRouter (Tables 1..=6)"]
        Hdr["lib::Header (16 B Wire Header <= 237 B)"]
        Ctrl["control::{decode_data, decode_routing, encode_ack}"]
        Ack["ack::{AckRequest, build_frame}"]
        Tim["timing::{snr_rebroadcast_delay_ms, retry_delay_ms}"]
        Legacy["Standalone In-Struct Modules: FloodingRouter / PacketPool / ReliableQueue / RouteTable"]
    end

    Api["mesh-forwarding-api::{HostTransaction, NativeHost, NativeWorkspace}"]

    SimHost -->|"receive_decoded_radio / step / observe_airtime"| Shim
    Shim --> TR
    TR --> Api
    TR --> Hdr
    TR --> Ctrl
    TR --> Tim
    SimHost -->|"on AckNeeded"| Ack
    Ack --> Ctrl
    Ack --> Hdr
    Sealer -.->|"seal()"| Ack
```

## Stateful Flow Lifecycles

### `TransactionalRouter` Packet & Retry Lifecycle (`src/transactional.rs`)

| Event / Ingress | Host Table Mutations (`HostTransaction`) | Staged Effects (`StagedEffect`) | Rollback / Suppression Rules |
| --- | --- | --- | --- |
| `Event::Submit(frame)` / `submit_with_delay` | Advances `CLOCK` (`1`), inserts `HISTORY` (`2`) & `QUEUE` (`3`), arms `RETRY` (`4`) if `wants_ack()` | `SetTimer { token: 1, at_ms }` | Rejects regressed `now_ms`, duplicate `(origin, id)`, or `origin != config.node`; aborts transaction on `StateFull` / `EffectFull` |
| `receive_decoded_radio` (first sight) | Updates `HISTORY`, learns `ROUTE` (`5`) relay byte, queues rebroadcast in `QUEUE` if `hop_limit > 0` and role permits | `Deliver` (if addressed/broadcast) + `AckNeeded` (if unicast `wants_ack` & `AckPolicy::Allow`) + `SetTimer` | Zero state/effects committed if outbox rejects |
| `receive_decoded_radio` (duplicate overheard on RF) | Updates `HISTORY` `relayers`; cancels pending `QUEUE` relay on non-`Router` roles; clears `RETRY` if passive rebroadcast confirms local origin | Updates or cancels `SetTimer` | Implicit ACK / Routing `Error(0)` retires matching `RETRY` entry; non-zero routing error or exhausted retries emits `Notify(NOTIFY_MAX_RETRANSMIT)` and invalidates `ROUTE` |
| `Event::Poll` | Pops due `QUEUE` or `RETRY` entry (falling back to broadcast `next_hop = 0` on final retry) | `Transmit { bytes, token }` + next `SetTimer` / `CancelTimer` | `Event::Reset` via `NativeShim` wipes all tables and stages `CancelTimer { token: 1 }` |

## Invariants & Verification Evidence

| Invariant | Enforcement Mechanism | Evidence | Gaps & Planned Deicide Follow-Ups |
| --- | --- | --- | --- |
| `#![no_std]`, zero heap, `#![forbid(unsafe_code)]`, `16..=237 B` frame bounds & hop-limit bitfield preservation | Crate attributes + checked `Header::decode`/`encode`/`set_hop_limit` in [`src/lib.rs`](src/lib.rs) | Kani proofs `header_roundtrip`, `hop_update_preserves_other_flags`, `parser_enforces_frame_bounds`, `stale_pool_handle_is_rejected`, `timing_helpers_fail_closed_on_overflow` in [`src/proofs.rs`](src/proofs.rs) | Add `unsafe_code = "forbid"` to `[lints.rust]` in [`Cargo.toml`](Cargo.toml) |
| Transactional backpressure safety: rejected outbox/commit preserves pending work; `Reset` clears all state | `NativeShim` + `HostTransaction` commit/abort + Quint/Alloy forwarding models | Alloy [`meshtastic_forwarding.als`](../../formal/alloy/meshtastic_forwarding.als) (`RejectedKeepsWork`, `AcceptedMovesToOutbox`, `ResetClearsWork`), Quint [`meshtastic_forwarding.qnt`](../../formal/quint/meshtastic_forwarding.qnt) + strict ITF replay in [`tests/transactional.rs`](tests/transactional.rs) | **Deicide Item 9:** `FloodingRouter`, `ReliableQueue`, and `RouteTable` duplicate state-machine logic separately implemented inside `TransactionalRouter` tables; extract shared pure predicates and add direct Kani harnesses on `TransactionalRouter` + `control::{decode_data, decode_routing}` |
| Oracle replay fidelity against captured stock-firmware fixtures | `meshtastic_stdio` runner + [`tools/meshtastic-oracle/replay.py`](../../tools/meshtastic-oracle/replay.py) | CI oracle fixture replays (`broadcast_relay_v1.json`, `zero_hop_v1.json`) and [`tests/`](tests/transactional.rs) | Not yet certified interoperable with full upstream firmware (PKI DMs and all role-specific edge cases remain open per [`README.md`](README.md)) |
