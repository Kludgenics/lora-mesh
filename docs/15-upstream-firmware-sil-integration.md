# 15 — Upstream Firmware Software-in-the-Loop (SIL) Integration Plan (MeshCore & Meshtastic)

> **Status:** Design Spec / Roadmap (builds directly on the byte-only `NodeAgent` / `SimEther` seam)

## 1. Goal & Why the Byte-Only `NodeAgent` Seam Makes True SIL Possible

In `crates/mesh-sim`, `SimEther` (`crates/mesh-sim/src/sim_ether.rs`) models the physical LoRa channel and device hardware (`TerrainGrid` Fresnel propagation, `evaluate_reception_flat_mw` preamble-aware capture + Croce inter-SF rejection + PER, half-duplex deafness, continuous preamble-to-end `RxListen` gating, `NodeRadioState::authorize_tx_at_freq` -> `check_tx_legal` regulatory gating, and board `mAh/day` power integration).

At the byte-only **`meshanthrope_core::agent::NodeAgent`** boundary (`step(&mut self, input: NodeInput<'_>, out: &mut dyn OutputSink)`), **all** simulated nodes exchange only local hardware events and raw `<= 237 B` (`MAX_INNER_MTU`) LoRa frames:

- **Inputs (`NodeInput`):**
  - `Timer { now_ms, timer_id }`
  - `AppTx { now_ms, event_id, priority, dst, payload }`
  - `RadioRx { now_ms, freq_hz, phy, rssi_dbm, snr_db_x4, bytes }` (delivered *only* when `rx` has remained continuously in `RadioMode::RxListen { freq_hz, phy, until_ms }` from `tx.start_ms` through `tx.end_ms` and RF reception succeeds)
  - `TxDone { now_ms, tx_id }`
- **Outputs (`NodeOutput`):**
  - `RadioTx { tx_id, freq_hz, phy, bytes: [u8; MAX_INNER_MTU], len }`
  - `SetRadioMode(RadioMode)` (`Sleep | Cad | RxListen { freq_hz, phy, until_ms }`)
  - `SetTimer { at_ms, timer_id }`
  - `AppDeliver { event_id }` (metrics hook only)

Because `SimEther` never inspects routing tables, SNRs, or peer state across nodes, **upstream C++ firmware** (`ripplebiz/MeshCore` and `meshtastic/firmware`) can plug into the exact same `SimEther` + `SimProtocolAgent` (`NodeAgent` + `bootstrap`) harness as `#![no_std]` `AnchorBeaconedAgent` (`crates/mesh-sim/src/agents/anchor_adapter.rs`), `ManagedFloodingAgent` (`crates/mesh-sim/src/agents/flooding_agent.rs`), and `MeshCoreAgent` (`crates/mesh-sim/src/agents/meshcore_agent.rs`) with **zero changes to `SimEther`**.

### Crate & License Isolation Rule
- `crates/meshanthrope-core` MUST remain `#![no_std]`, `#![forbid(unsafe_code)]`, and dependency-free.
- All C/C++ FFI or WASM runtime glue MUST live in optional feature-gated adapter crates:
  - `crates/mesh-sil-meshcore` (`--features sil-meshcore`)
  - `crates/mesh-sil-meshtastic` (`--features sil-meshtastic`)
- Default `cargo build` / `cargo test` in `mesh-sim` stays 100% pure Rust with no external submodule or C++ toolchain requirement.

The driver echoes the node-local `tx_id` from `RadioTx` in `TxDone`. The sequence survives the agent’s in-place cold boot and configuration reset, so an old completion cannot release a new TX lock or arm a new reply lease. SimEther carries this ID with its air-end event alongside its simulator-wide transmission identity. The ID remains host metadata and adds zero bytes to LoRa frames. Reconciliation burst pump timers identify their burst, cursor timeouts identify their request TX, and discovery-window timers carry the deadline they close.

---

## 2. Track A: Wiring Real Upstream MeshCore (`ripplebiz/MeshCore`, C++)

### Why MeshCore Is the Cleanest First Target
Upstream MeshCore (`MIT` license) separates its core mesh engine (`src/Mesh.cpp`, `src/Packet.cpp`, `src/Dispatcher.cpp`, `src/helpers/SimpleMeshTables.cpp`, plus compact `ed25519`/`sha256` helpers) behind pure C++ virtual interfaces:
- `mesh::Radio`: `recvRaw(uint8_t* bytes, int sz)`, `startSendRaw(const uint8_t* bytes, int len)`, `isSendComplete()`, `isReceiving()`, `getLastRSSI()`, `getLastSNR()`, `getEstAirtimeFor(int len)`.
- `mesh::MillisecondClock`: `getMillis()`.
- `mesh::RNG`: hardware/seeded randomness for backoff jitter and nonces.
- `mesh::RTCClock`: epoch timestamp source.

### Adapter Architecture (`crates/mesh-sil-meshcore`)
1. **Vendored/Pinned Upstream Source:** Git submodule or pinned commit tarball under `third_party/meshcore` (compiled only when `--features sil-meshcore` is enabled).
2. **C++ Virtual Shim (`SimMeshCoreRadio`, `SimMeshCoreClock`, `SimMeshCoreRng`):**
   - `SimMeshCoreRadio`: Holds a 1-frame RX queue (`rx_buf`, `last_rssi`, `last_snr`) fed by `NodeInput::RadioRx`, and a 1-frame TX staging buffer (`tx_buf`, `tx_len`) drained into `NodeOutput::RadioTx` when `startSendRaw()` is called.
   - `SimMeshCoreClock`: Returns `SimEther`'s `now_ms` (`u32`/`u64`) — **zero wall-clock calls**.
   - `SimMeshCoreRng`: Deterministic `SplitMix64` seeded by `(sim_seed, node_id)` so repeated benchmarks are bit-for-bit reproducible.
3. **Role Mapping:**
   - `NodeRole::RepeaterHilltop` -> MeshCore Repeater / Room Server (`allow_forward = true`, room server post/sync enabled).
   - `NodeRole::MobileLeaf` / `IndoorNode` / `NewClient` -> MeshCore Client (`allow_forward = false`, flood-discover + cached hop-path routing + room poll).
4. **C ABI Surface (`extern "C"` compiled via `cc::Build`):**
   - `mc_node_new(node_uid, role, seed) -> *mut SimMeshCoreNode`
   - `mc_node_free(ptr)`
   - `mc_node_step_rx(ptr, now_ms, rssi_dbm, snr_db_x4, bytes, len)`
   - `mc_node_step_app_tx(ptr, now_ms, event_id, dst_uid, payload, len)`
   - `mc_node_step_tick(ptr, now_ms)`
   - `mc_node_pop_tx(ptr, out_bytes_237, out_len) -> bool`
   - `mc_node_pop_delivered(ptr, out_event_id) -> bool`

### MeshCore Pitfalls & Mitigations
- **C++ `static` / global state:** Audit MeshCore `src/` for any file-scope mutable statics before enabling `rayon` parallelism across nodes; keep one heap-allocated `SimMeshCoreNode` per node (`Send` wrapper only if proven static-free, otherwise run MeshCore SIL on a single thread or shard per process).
- **Polling vs. discrete events:** MeshCore expects `Mesh::loop()` to be polled. Drive `mc_node_step_tick` on every `RadioRx`/`AppTx`/`TxDone` plus a `SetTimer` wake at `now_ms + 20 ms` (or next `Dispatcher` deadline if exposed) so backoff timers fire accurately without spinning idle nodes.
- **Event correlation:** Encode `(event_id: u32)` in the 4-byte prefix of the simulated application payload so `AppDeliver { event_id }` measures exact PDR, latency, rooftop, and shadowed-indoor metrics identically to `AnchorBeaconed`.

---

## 3. Track B: Wiring Real Upstream Meshtastic (`meshtastic/firmware`, C++ / Portduino)

### Why Meshtastic Requires Memory Isolation
Upstream Meshtastic (`GPLv3`) already supports Linux native execution (`pio run -e native` / Portduino, with an existing `SimRadio` abstraction in `src/mesh/SimRadio.cpp`), including nanopb protobufs, `MeshService`, `FloodingRouter`, `ReliableRouter`, and `RadioInterface`.

However, unlike MeshCore, Meshtastic relies heavily on **process-wide C++ singletons** (`router`, `nodeDB`, `service`, `radioIf`, `config`, `moduleConfig`) and OS/FreeRTOS thread wrappers (`concurrency::OSThread`). Instantiating 200 nodes directly inside one shared C++ address space would collide on globals unless refactored upstream.

### Two-Stage Integration Strategy

#### Stage B1: Portduino Native Golden Reference (`10–30 nodes`, IPC)
- **Zero upstream fork required:** Launch `N` isolated `meshtasticd` (`-e native`) worker processes connected to `SimEther` via Unix domain sockets / shared-memory ring buffers, replacing `SimRadio`'s multicast/UDP transport with `SimEther`'s `RadioRx` / `RadioTx`.
- **Virtual clock:** Step Meshtastic's Portduino `millis()` / `delay()` via deterministic virtual time sync frames from `SimEther` so multi-second SNR-weighted rebroadcast delays run faster than real time and remain deterministic.
- **Purpose:** Serves as the **golden calibration reference** to verify that `mesh-sim`'s fast pure-Rust `ManagedFloodingAgent` matches real `meshtastic/firmware` on rebroadcast backoff, implicit-ACK cancellation, hop-limit decrement, and channel utilization within `< 2%`.

#### Stage B2: Single-Process 200-Node SIL via `wasm32-wasi` (`wasmtime`)
- Compile Meshtastic's `native` routing + radio state machine (`FloodingRouter`, `ReliableRouter`, `MeshService`, `nanopb`, `SimRadio` stub) once to **`wasm32-wasi`** (or namespace-isolated shared libraries via `dlmopen`).
- Instantiate **200 independent WASM instances** inside `crates/mesh-sil-meshtastic` — each node gets its own isolated linear memory, eliminating C++ global-singleton collisions without patching upstream Meshtastic.
- **Host imports (`SimEther` -> WASM):**
  - `sim_now_ms() -> u64`
  - `sim_rand_u32() -> u32` (deterministic `(sim_seed, node_id)`)
  - `sim_radio_tx(ptr, len, freq_hz, sf, bw_khz)` -> queues `NodeOutput::RadioTx`
  - `sim_app_deliver(event_id)` -> queues `NodeOutput::AppDeliver`
- **Exported step (`SimEther` -> WASM):**
  - `mt_init(node_uid, role, hop_limit, phy_preset)`
  - `mt_step_rx(now_ms, rssi_dbm, snr_db_x4, ptr, len)`
  - `mt_step_app_tx(now_ms, event_id, dst_uid, ptr, len)`
  - `mt_step_timer(now_ms) -> next_wake_ms`

---

## 4. Fairness, Regulatory, & Verification Guardrails

1. **Identical Ether & RF Physics:** Upstream SIL nodes receive frames *only* from `evaluate_reception_flat_mw` (same preamble capture, inter-SF rejection, PER, half-duplex deafness, and sleep-RX window rules as `AnchorBeaconed`).
2. **Honest `check_tx_legal` Enforcement:** Every `NodeOutput::RadioTx` emitted by MeshCore or Meshtastic passes through `meshanthrope_core::regulatory::check_tx_legal`. If an upstream firmware exceeds EU868 10% duty cycle or US915 400 ms dwell, `mesh-sim` increments `legal_tx_violations` / `rf_compliance_violations` and blocks or flags the transmission honestly.
3. **License & Build Separation:** Never vendor GPLv3 (`meshtastic/firmware`) code into `crates/meshanthrope-core` or default workspace targets. Keep `mesh-sil-meshtastic` optional behind Cargo features and external git submodules.

---

## 5. Implementation Roadmap

| Phase | Deliverable | Scope | Verification |
|---|---|---|---|
| **Phase 1** *(implemented)* | `meshanthrope-core::agent::{NodeAgent, AnchorBeaconedAgent}` + `SimEther` + `AnchorBeaconedSimAgent` + `ManagedFloodingAgent` + `MeshCoreAgent` | Pure Rust, byte-only seam | `cargo test --workspace --release`, `verify_formal_sync.py` |
| **Phase 2** | `crates/mesh-sil-meshcore` (`cc::Build` C++ FFI) | 200-node real `ripplebiz/MeshCore` SIL | Compare vs `MeshCoreAgent` + full US915/EU868 run |
| **Phase 3** | `crates/mesh-sil-meshtastic` Stage B1 (Portduino IPC) | 20–30 node golden calibration | Match `ManagedFloodingAgent` SNR-backoff & hop-limit `< 2%` |
| **Phase 4** | `crates/mesh-sil-meshtastic` Stage B2 (`wasm32-wasi` + `wasmtime`) | 200-node real `meshtastic/firmware` head-to-head | Full 200-node 300s/600s US915 & EU868 benchmarks |
