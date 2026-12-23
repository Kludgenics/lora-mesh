# `mesh-sim` Architecture & Ownership Registry

Terrain-aware, cheat-proof discrete-event LoRa RF simulator, 3-protocol head-to-head benchmark harness, Optuna profile evaluation CLI, and interactive web visualizer server. Executes the exact `#![no_std]` [`meshanthrope-core`](../meshanthrope-core/ARCHITECTURE.md) (`AnchorBeaconedAgent`, `RecordIndex`/`RecordEnvelope`), [`meshanthrope-apps`](../meshanthrope-apps/ARCHITECTURE.md) (`NodeRosterApp`, `MessageBoardApp`, `LocationApp`, `KeyExchangeApp`, `TelemetryRpcApp`), [`meshanthrope-crypto`](../meshanthrope-crypto/ARCHITECTURE.md) (`RustCryptoProvider`), and [`meshtastic-forwarding`](../meshtastic-forwarding/ARCHITECTURE.md) (`TransactionalRouter` via `NativeShim`) binaries over raw `<= 237 B` wire frames.

Follows the [repository architecture rule](../../AGENTS.md#6-anti-apotheosis-covenant--self-maintaining-architecturemd-registry) and [docs/Deicide.md](../../docs/Deicide.md).

**Single source of truth** — `SimEther` ([`src/sim_ether.rs`](src/sim_ether.rs)) owns physical RF causality, clock progression, and independent host-side `check_tx_legal` enforcement (`legal_tx_violations`), while never reading protocol headers or teleporting state across nodes. Regional role-tuning defaults originate from [`tools/optuna/best_profiles.json`](../../tools/optuna/best_profiles.json) and [`src/protocols.rs`](src/protocols.rs) (`RoleTuningProfileSet::for_region`).

## Ownership & Responsibility Registry

| Responsibility / Resource | Authoritative Module & Symbol | Owned State | Writers | Callers / Readers / External Effects |
| --- | --- | --- | --- | --- |
| Library module exports | [`src/lib.rs`](src/lib.rs) | Stateless crate root | None | Exposes `agents`, `parquet_report`, `protocols`, `radio`, `server`, `sim_ether`, `terrain`, `workload` to `main.rs`, examples, and integration tests |
| CLI entry point (`benchmark` & `serve`) | [`src/main.rs`](src/main.rs) (`Cli`, `Commands`, `TerrainChoice`, `main`) | Stateless CLI argument parser & JSON/Parquet/table output writer | None | Invoked by developers, CI, and [`tools/optuna/tune_meshanthrope.py`](../../tools/optuna/tune_meshanthrope.py) (`--terrain austin\|hill`, `--profile-json`, `--out-json`, `--parquet-dir`, `--realistic`) |
| Post-hoc Apache Parquet report writer (6 DuckDB/Polars tables) | [`src/parquet_report.rs`](src/parquet_report.rs) (`SimTraceCollector`, `ParquetReportSummary`, `NodeReportRow`, `EventReportRow`, `TxFrameRow`, `RxOutcomeRow`, `DeliveryRow`, `MissingStateRow`) | Append-only post-hoc trace buffers + Snappy Parquet writers (`nodes`, `events`, `tx_frames` using SSOT `unpack_ver_type` + `BeaconFrame` dispatch, `rx_outcomes`, `deliveries`, `missing_state`) | `SimEther` (strictly read-only observer hooks when tracing enabled; zero overhead when disabled) | Exported via `mesh-sim benchmark --parquet-dir <DIR>` and [`tests/parquet_report_regression.rs`](tests/parquet_report_regression.rs) |
| DEM / AWS Terrarium terrain grid & knife-edge diffraction link loss | [`src/terrain.rs`](src/terrain.rs) (`TerrainGrid`, `LinkMetrics`, `LinkProfile`) | `TerrainGrid` elevation heightmap (`elev_m: Vec<f32>`, dimensions) | Constructed once at scenario load (`load_austin_or_fallback`, `procedural_hill_country`) | Read-only during `SimEther` matrix precomputation and `/api/link_profile` |
| Non-cheating LoRa/FSK physical reception, SIR capture, BER/PER, & node power/compliance meter | [`src/radio.rs`](src/radio.rs) (`RegionConfig`, `PhyPreset`, `AirTransmission`, `NodeRadioState`, `NodeRadioState::record_rx_interval`, `evaluate_reception_flat_mw`) | `NodeRadioState` owns independent host-side `eu_buckets` / `us_dwell_buckets`, `SleepLockTable<8>`, integrated `energy_mah`, `total_tx_ms`, exact interval-union `total_rx_ms` (`<= sim_duration_ms`), and `total_cad_wakes` | `SimEther` (`authorize_tx_at_freq`, `record_rx_interval`, `acquire_lock`, `release_lock`, `integrate_power_to`) | Evaluates co-SF/inter-SF collisions, crystal drift, half-duplex deafness, and board-datasheet battery drain (`mAh/day`) |
| Civic 200-node Austin / Hill Country scenario, realistic workload builder, & MQTT JSONL trace loader | [`src/workload.rs`](src/workload.rs) (`NodeRole`, `SimBoardTarget`, `SimNode`, `AppPriority`, `AppEvent`, `Scenario`, `ScenarioOptions`, `build_scenario`, `build_realistic_scenario`, `austin_xy_to_latlon`) | Immutable `Scenario` (`nodes`, `events`, `roadways`) once built, carrying real non-zero `AppEvent::payload` bytes and optional `RecordIndex` headers (0 unsolicited `TELEMETRY_APP` in realistic mode) | `build_scenario` / `build_realistic_scenario` (seeded `StdRng` or `MqttTraceRecord` JSONL replay) | Consumed read-only by `protocols::run_head_to_head`, `SimEther`, and `tests/realistic_mesh_milestone.rs` |
| Cheat-proof discrete-event RF ether, dynamic 5s mobility field, & silent-drop diagnostics | [`src/sim_ether.rs`](src/sim_ether.rs) (`SimEther`, `NodeRadioTiming`, `compute_rf_matrices_flat`, `precompute_mobile_buckets`) | `BinaryHeap<EtherEvent>`, `DynamicRfField`, per-node `Box<dyn SimProtocolAgent>`, `radios`, `node_timing`, `active_air`, delivery bitmaps, `phy_mismatch_drops`, `targeted_phy_mismatch_drops`, optional `observe_tx` & `observe_record_deliver` hooks | `SimEther::run_protocol` / `run_agents_with_observers` (`bootstrap_and_run` -> `process_outputs`) | Executes all protocol runs (injecting real `AppTx` / `RecordTx` bytes) and emits `ProtocolRunResult` + per-second `TickFrame` telemetry |
| 3-protocol head-to-head orchestrator, `RoleTuningProfileSet`, & summary schemas (`MsgPDR%`, `StateFresh%`, `Goodput/s`) | [`src/protocols.rs`](src/protocols.rs) (`ProtocolKind`, `RoleTuningProfileSet`, `SimConfig`, `ProtocolSummary`, `HeadToHeadResult`, `run_head_to_head`) | Stateless parallel orchestrator (`rayon::par_iter` over `ManagedFlooding`, `MeshCore`, `AnchorBeaconed` sharing precomputed RF matrices) | None | Called by `main.rs`, `server.rs`, and `tests/sim_ether_node_agent_acceptance.rs` |
| Embedded HTTP server for Interactive Web Visualizer (`web/`) | [`src/server.rs`](src/server.rs) (`serve_web`) | Blocking `tiny_http::Server` request loop | None | Serves `web/` static assets and `/api/scenario`, `/api/simulate`, `/api/link_profile` |
| `SimProtocolAgent` lifecycle, admission feedback, & read-only brain snapshot contract | [`src/agents/mod.rs`](src/agents/mod.rs) (`SimProtocolAgent`, `RadioAdmission`, `NodeBrainSnapshot`) | Stateless trait extension over `meshanthrope_core::agent::NodeAgent` | Implemented by simulator protocol adapters | `SimEther` invokes `bootstrap`, `channel_utilization`, `step`, `radio_admission`, and post-hoc `inspect_brain` |
| Heap-boxed `AnchorBeaconedAgent<512, RustCryptoProvider, 32768>` adapter | [`src/agents/anchor_adapter.rs`](src/agents/anchor_adapter.rs) (`AnchorBeaconedSimAgent`) | `Box<AnchorBeaconedAgent<512, RustCryptoProvider, 32768>>` + `allow_beacons: bool` | `AnchorBeaconedSimAgent::for_node`, `NodeAgent::step`, `SimProtocolAgent::bootstrap` | Bridges `SimNode` + `SimConfig` into `#![no_std]` `AnchorBeaconedAgent` without placing the 512-slot struct on the call stack; exposes `inspect_brain()` for Parquet export |
| Meshtastic Managed Flooding baseline agent | [`src/agents/flooding_agent.rs`](src/agents/flooding_agent.rs) (`ManagedFloodingAgent`) | `seen_events`, `relayed_events`, `received_payloads`, `pending_relays` (carrying real payload bytes), `tx_queue`, `fhss_hop_cursor`, `active_tx` | `NodeAgent::step` (`AppTx` + `RecordTx` -> `AppDeliver` / `RecordDeliver`) | Head-to-head baseline #1 (`ProtocolKind::ManagedFlooding`) |
| MeshCore Repeater Source-Routing + Room Server Poll baseline agent | [`src/agents/meshcore_agent.rs`](src/agents/meshcore_agent.rs) (`MeshCoreAgent`) | `seen_events`, `room_store`, `room_payloads`, `received_payloads`, `repeater_snrs`, `cached_repeater_uid`, `pending_relays`, `pending_poll_resps`, `tx_queue` | `NodeAgent::step` (`AppTx` + `RecordTx` -> `AppDeliver` / `RecordDeliver`, real-payload `RoomPollResp`) | Head-to-head baseline #2 (`ProtocolKind::MeshCore`) |
| Experimental `TransactionalRouter` + legacy PSK Meshtastic adapter | [`src/agents/meshtastic_agent.rs`](src/agents/meshtastic_agent.rs) (`ExperimentalMeshtasticAgent`) | `NativeHost<96, 257, 16>`, `NativeWorkspace<96, 257, 16>`, `TransactionalRouter`, `inputs`, `provisional_poll`, `Channel`, `active_tx` | `NodeAgent::step`, `SimProtocolAgent::radio_admission` | Opt-in paired simulator & oracle harness ([`tests/experimental_meshtastic.rs`](tests/experimental_meshtastic.rs), [`examples/meshtastic_stdio.rs`](examples/meshtastic_stdio.rs)) |
| Legacy Meshtastic `AES-CTR` PSK stream cipher helper | [`src/agents/meshtastic_channel.rs`](src/agents/meshtastic_channel.rs) (`Channel`, `ChannelError`) | Validated 16 B (`AES-128`) or 32 B (`AES-256`) channel key + 1-byte XOR channel hash | Immutable after `Channel::new` | Used by `ExperimentalMeshtasticAgent` and `MeshtasticTunnel` (`ChannelSealer`) |
| Mode-1 Meshtastic `PRIVATE_APP` (`port = 256`) underlay carrier wrapper | [`src/agents/meshtastic_tunnel.rs`](src/agents/meshtastic_tunnel.rs) (`MeshtasticTunnel`) | Inner `SimProtocolAgent` + carrier `SimProtocolAgent` + `pending: HashMap<TxId, (bool, TxId)>` | `NodeAgent::step`, `SimProtocolAgent::radio_admission` | Simulation harness for Mode-1 underlay tunneling ([docs/13-compatibility-and-border-gateways.md](../../docs/13-compatibility-and-border-gateways.md)) |
| Non-originating RF relay / silent listener wrapper | [`src/agents/workload_passive.rs`](src/agents/workload_passive.rs) (`WorkloadPassive`) | Wrapped `Box<dyn SimProtocolAgent>` + `silent: bool` | `NodeAgent::step` (filters out `AppTx` and optionally `RadioTx`) | Mixed-protocol interference / border-relay experiments (`participates_in_workload() == false`) |

## Architecture Diagram

```mermaid
flowchart TB
    CLI["main.rs (benchmark / serve) & tools/optuna"] --> Proto["protocols::run_head_to_head (rayon 3-way parallel)"]
    Web["server::serve_web (tiny_http)"] --> Proto
    Terrain["terrain::TerrainGrid"] --> Workload["workload::build_scenario"]
    Terrain --> RF["sim_ether::{compute_rf_matrices_flat, precompute_mobile_buckets}"]
    Workload --> Proto
    RF --> Proto

    Proto --> Ether["sim_ether::SimEther (BinaryHeap Discrete-Event Loop)"]
    Ether --> Radio["radio::{evaluate_reception_flat_mw, NodeRadioState}"]

    subgraph Agents["Byte-Only NodeAgent Implementations (src/agents/)"]
        AB["anchor_adapter::AnchorBeaconedSimAgent"]
        MF["flooding_agent::ManagedFloodingAgent"]
        MC["meshcore_agent::MeshCoreAgent"]
        EM["meshtastic_agent::ExperimentalMeshtasticAgent + meshtastic_channel + meshtastic_tunnel + workload_passive"]
    end

    Ether <-->|"NodeInput / NodeOutput (<=237B raw bytes) + RadioAdmission"| Agents
    AB --> Core["meshanthrope-core::AnchorBeaconedAgent + meshanthrope-crypto::RustCryptoProvider"]
    EM --> Fwd["meshtastic-forwarding::NativeShim + mesh-forwarding-api::NativeHost"]
    Radio --> CoreReg["meshanthrope-core::{regulatory::check_tx_legal, boards, power}"]
```

## Stateful Flow Lifecycles

### `SimEther` Discrete-Event & Radio Admission Loop (`src/sim_ether.rs`)

| Event / Output | Physical & Radio State Mutation | Diagnostic / Compliance Counter |
| --- | --- | --- |
| `bootstrap(0)` | Initializes each node's initial `SetRadioMode` and `SetTimer` outputs; enqueues `AppOrigin` events | None |
| `NodeOutput::RadioTx` | Validates `1 <= len <= 237`, checks half-duplex TX busy, calls `NodeRadioState::authorize_tx_at_freq` (`check_tx_legal`), acquires `RadioTxActive`, notifies `agent.radio_admission(...)`, pushes `AirTransmission` + `AirEnd` event, wakes audible `RadioMode::Cad` neighbors via `CadActivity` | Increments `legal_tx_violations` and rejects transmission if `check_tx_legal` or frame bounds fail |
| `EtherEventKind::AirEnd` | Evaluates all `audible[src]` peers: checks `is_listening_for` (`freq_hz`, `phy`, crystal drift), runs `evaluate_reception_flat_mw` (SIR capture + length BER), delivers `TxDone` to `src` and `RadioRx` to surviving receivers | Increments `phy_mismatch_drops` (and `targeted_phy_mismatch_drops` when `dst_idx.is_none() \|\| dst_idx == Some(rx)`) on awake mismatched receivers; increments `collisions` on co-SF/inter-SF loss |
| `NodeOutput::AppDeliver { event_id }` / `RecordDeliver { event_id, envelope }` | Records bit in `node_rx_bits`, updates `event_latencies`, `event_delivered_nodes`, `event_rx_times` (`TTC50`/`TTC95`), `new_client_catchup_*_ms`, and invokes `observe_record_deliver` when set | Ignores deliveries originating from `NodeRole::Spammer` |

## Invariants & Verification Evidence

| Invariant | Enforcement Mechanism | Evidence | Gaps & Planned Deicide Follow-Ups |
| --- | --- | --- | --- |
| Zero protocol cheating & real-payload fidelity in `SimEther` (byte-only `NodeInput`/`NodeOutput` seam, real `AppEvent::effective_payload` / `RecordTx` bytes, independent host `check_tx_legal` oracle, protocol-blind capture/BER) | Private `SimEther` internals + `NodeAgent` trait boundary + `observe_tx`/`observe_record_deliver` oracles | [`tests/protocol_fairness_regression.rs`](tests/protocol_fairness_regression.rs), [`tests/adversarial_rf_regression.rs`](tests/adversarial_rf_regression.rs), [`tests/quint_sim_conformance.rs`](tests/quint_sim_conformance.rs), [`tests/realistic_mesh_milestone.rs`](tests/realistic_mesh_milestone.rs) | End-to-end 200-node Austin & Hill Country milestone validates NodeInfo roster, public/AEAD private board convergence (0 anchor plaintext leaks), >16-origin vehicle/static GNSS location freshness, Hybrid-KEM DM + OwnerControl ACLs, and strictly on-demand telemetry (`0` unsolicited `TELEMETRY_APP`) |
| Multi-mode feature-matrix non-regression (`legal_tx_violations == 0`, bounded `targeted_phy_mismatch_drops`, `PDR%`/`ShInd%`/battery floors across Austin & Hill Country terrains) | Explicit assertions per feature flag (`baseline`, `adaptive_phy`, `fsk_local`, `no_cell_tdma`, `no_uplink_ack`, `eu868_cad_wake`) | [`tests/sim_ether_node_agent_acceptance.rs`](tests/sim_ether_node_agent_acceptance.rs), [`tests/challenger_edge_probes.rs`](tests/challenger_edge_probes.rs) | **Deicide III Item 7:** `sim_ether.rs` end-of-run power integration applies a synthetic `total_cad_wakes.max(duration_ms / wor_cad_interval_ms)` floor even when `enable_cad_wake == false`; `AnchorBeaconedSimAgent` wraps `AnchorBeaconedAgent` with an extra `allow_beacons` `FilterSink` |
| Eliminate duplicate cross-crate config/enum definitions & full-host clones | Pending Deicide cuts | Documented in [docs/Deicide.md](../../docs/Deicide.md) Items 8 & 10 | `SimBoardTarget` / `AppPriority` duplicate `meshanthrope-core` enums; `ExperimentalMeshtasticAgent` clones `NativeHost<96, 257, 16>` (~29 KiB) on `Poll`; FHSS channel hopping is repeated across 4 agents |
