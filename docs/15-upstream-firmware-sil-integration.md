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

**License provenance and limits:** The upstream [firmware](https://github.com/meshtastic/firmware), [Python client](https://github.com/meshtastic/python), and [protobuf definitions](https://github.com/meshtastic/protobufs) repositories identify GPL-3.0 licenses; the Python package `meshtastic` 2.7.11 declares `GPL-3.0-only`. [Meshtasticator](https://github.com/meshtastic/Meshtasticator) states CC BY 4.0. Keep upstream sources, generated schema artifacts and the GPL Python client outside the MIT/Apache workspace and distribution unless separately reviewed; a local test may use independently installed tools and a separately run firmware process. Communication through a public TCP protocol is a useful boundary, but it is not a legal guarantee: the [FSF GPL FAQ](https://www.gnu.org/licenses/gpl-faq.html#MereAggregation) notes that communication semantics also matter. This implementation was developed while consulting upstream GPL firmware and protobuf definitions; it is not a documented clean-room implementation. Assess code provenance, generated-code licensing, dependency distribution, and the planned bridge with qualified counsel before making a licensing or distribution claim.

The driver echoes the node-local `tx_id` from `RadioTx` in `TxDone`. The sequence survives the agent’s in-place cold boot and configuration reset, so an old completion cannot release a new TX lock or arm a new reply lease. SimEther carries this ID with its air-end event alongside its simulator-wide transmission identity. The ID remains host metadata and adds zero bytes to LoRa frames. Reconciliation burst pump timers identify their burst, cursor timeouts identify their request TX, and discovery-window timers carry the deadline they close.

`SimProtocolAgent::radio_admission` separately reports whether a proposed TX passed the shared simulator radio gate, before any `TxDone`. Its default implementation preserves existing agent behavior; an adapter that stages work provisionally must implement it. A future external firmware bridge needs to distinguish admission, physical completion, and failure and must not send a synthetic success on rejection.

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
- Launch `N` isolated `meshtasticd` (`-e native`) worker processes and bridge them to `SimEther` through a separately versioned host adapter. The public [Meshtasticator interactive simulator](https://github.com/meshtastic/Meshtasticator/blob/master/INTERACTIVE_SIM.md) drives native firmware over TCP; its [forwarding implementation](https://github.com/meshtastic/Meshtasticator/blob/master/lib/interactive.py) uses simulator protobuf messages and `ToRadio`/`FromRadio` rather than a documented raw-LoRa byte socket. Do not treat the TCP stream as raw encrypted radio frames or assume a UDP interface. Pin a Meshtasticator revision and compatible firmware/protobuf revisions before implementing a bridge; audit which metadata and wire bytes are recoverable and whether a firmware adapter is needed. No live bridge is implemented yet.
- **Virtual clock:** Investigate whether Portduino's `millis()` / `delay()` can be controlled externally. Deterministic virtual-time synchronization may require an upstream hook or a separate firmware build; it has not been demonstrated by Meshtasticator's TCP interface. Until then use explicitly labeled real-time integration tests.
- **Purpose:** Serves as the **golden calibration reference** to verify that `mesh-sim`'s fast pure-Rust `ManagedFloodingAgent` matches real `meshtastic/firmware` on rebroadcast backoff, implicit-ACK cancellation, hop-limit decrement, and channel utilization within `< 2%`.

#### Initial live probe (not an interoperability certification)

An initial two-party test ran one `meshtasticd` simulation-mode process and our compiled-in Rust agent through a temporary external Python harness. The harness used the independently installed official Python client and its generated protobuf classes. It converted the upstream simulator's `Compressed` payload and packet metadata to the Rust probe's locally encrypted synthetic frame, and converted the Rust agent's decoded output back into a simulator `ToRadio` message. The native node received `hello-from-rust`; the Rust agent delivered `hello-from-native`; and the native firmware logged that the Rust routing ACK stopped retransmission of the native message. This confirms the decoded simulator-message exchange for that case, **not** a raw-radio, channel-crypto, RF-model, or timing parity test.

Versions used: Meshtasticator source inspected at `17ceb8231079d87b070abc6132181e4c6b20202d`; external Python client `2.7.11`; Docker image `meshtastic/meshtasticd@sha256:23e92b1331a3a471eaef0c63cbca4365ca40b3111a9781cfdbe5a5114e5773d4`, reporting `2.7.26.54e0d8d`. That image is **not** the pinned firmware revision from spec 18. The pinned firmware checkout and Python harness used for this local experiment were kept under `/tmp`; they are not workspace or distribution dependencies. [`meshtastic_stdio.rs`](../crates/mesh-sim/examples/meshtastic_stdio.rs) is the independently written Rust-side test transport. It uses immediate simulated admission/completion and does not run `SimEther` or authorize RF transmission; do not use it as a physical radio driver.

For the next milestone, pin a firmware build and the independently supplied Python/protobuf versions, specify the external harness and license boundary, run mixed nodes over `SimEther`, and compare complete event traces. A true raw-frame gate additionally needs upstream access to encrypted on-air bytes; the decoded `SIMULATOR_APP` path does not establish those bytes or their crypto.

An additional side-by-side experiment fed the same broadcast metadata and decoded payload to the same native simulator version and our Rust agent. The native and Rust relay fields and decoded payload matched; in a zero-hop case neither produced a relay during a five-second window. The independently captured observations can be replayed with the standard-library-only [oracle comparator](../tools/meshtastic-oracle/README.md). The upstream tool is external, and the replay compares decoded outputs, not encrypted RF frames, full `Data` bytes, RNG, clocks, delivery, or unobserved state. The tested image remains different from the spec-18 pinned firmware.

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

## Execution assignments in SimEther

`ExecutionPlan` assigns a `SimProtocolAgent` and a protocol kind to each scenario node. An assignment runs in one RF world, so different backends share propagation, interference, airtime admission and radio events. Protocol adapters still determine what they can decode or translate. Merely putting two protocols in the same RF world does not create a gateway.

`run_execution_plans` runs a list of assignments against the same terrain, scenario and RF configuration. Each assignment starts with independent agents and event state. Run one assignment for a standalone or heterogeneous mesh, or two assignments for an A/B comparison. The result includes the protocol kind of every node and the name of the assignment. The legacy summary protocol field identifies the first node's protocol for mixed runs. Aggregate delivery is measured against the whole workload, so a mixed run can report low delivery when nodes speak different protocols.

The `mesh-sim execute --plans plans.json --nodes 200 --duration-s 300 --seed 42` command accepts a JSON array. Each entry has a `label` and `backends` containing either one built-in backend for all nodes or one backend per node in scenario order. An optional `profiles` path sets the agent profiles for that assignment, allowing two Meshanthrope configurations to run against the same RF inputs.

```json
[
  {"label":"Meshtastic Rust","backends":["experimental_meshtastic"]},
  {"label":"MeshCore","backends":["mesh_core"]},
  {"label":"Meshanthrope","backends":["anchor_beaconed"]}
]
```

The stepped upstream Meshtastic harness already provides shared-memory command acknowledgments, decoded packet output and next wake times. It still needs an adapter that maps SimEther application submissions, RF frames, TX admission and completion to upstream firmware events. The current shared-memory ring harness does not provide that mapping. An upstream MeshCore adapter would use the same execution-plan API.

An execution entry with `"tunnel_members": [0, 10, 20]` assigns the Rust Meshtastic carrier to every node and adds a Meshanthrope endpoint at the listed indices. This simulator adapter wraps eligible base-channel Meshanthrope frames inside encrypted Meshtastic private-app broadcasts. The outer frame starts with hop limit 1, allowing one retransmission on any path. Several neighbors can still retransmit the same packet. Admission counts distinguish origin transmissions, relays by paired endpoints, and relays by plain Meshtastic nodes. The packet ID range reserved for the tunnel must be disjoint from workload event IDs. Off-channel and oversized inner proposals are rejected at the adapter boundary. The adapter uses continuous carrier listening and does not implement a second physical radio. The tunnel run uses the Rust carrier throughout.

For a relay-only control, pass `--passive-nodes` with comma-separated scenario indices to `mesh-sim execute`. The command removes application events that originate at or are addressed to those indices from the common scenario. Their application deliveries are excluded from the numerator and they are excluded from the broadcast leaf target in all assignments. A passive node still receives and can relay. Set `"passive_silent": true` in an assignment to suppress that cohort's RF transmissions as well. The result reports the cohort indices and their count of admitted transmissions. For a silent tunnel comparison, use the same indices in `tunnel_members` and `--passive-nodes`, and use a second assignment with the Meshtastic backend and the default `passive_silent: false`.

Independent execution plans run on Rayon workers and share precomputed terrain and mobility inputs. Each world owns its RF event queue, radio state, and agents. The result order follows the supplied plan order. Within a world, SimEther still commits events in time and sequence order so radio admission and overlapping transmissions see consistent state. The stepped upstream harness runs separate firmware processes and uses its shared-memory acknowledgments to synchronize them.
