# Meshanthrope — LoRa Anchor-Beaconed Mesh Architecture (MOC)

> [!IMPORTANT]
> **Architectural Thesis:** Splitting a ~200-node sub-GHz LoRa mesh into **6–12 always-on repeater cell anchors** emitting staggered **16–32 B passive beacons every 60–120 s** (`< 0.5%` total airtime at `SF7/250–500 kHz` or `SF8/250 kHz`) and **~190 quiet leaf nodes** pulling deltas via **237 B MTU** targeted unicast `MMR-Cursor` + `Negentropy-LoRa` reconciliation eliminates $O(N^2)$ flooding collapse, cuts `nRF52840` leaf power to `0.22–0.30 mAh/day`, enforces separated user/device identity and EU868/US915 compliance, and is jointly governed by an **Alloy 6 + Quint/ITF + Kani `#![no_std]` Rust** stack (`crates/meshanthrope-core`, crate `meshanthrope_core`) shared identically by embedded firmware and `crates/mesh-sim`.

---

## 1. What It Is

**Meshanthrope** is a formally verified, two-tier Delay-Tolerant Networking (DTN) and set-reconciliation protocol designed for constrained LoRa transceivers (`255 B` hardware FIFO, `237 B` inner payload MTU) and bare-metal microcontrollers (`nRF52840` `256 KB` SRAM, `ESP32-S3` `512 KB` SRAM).

Key architectural pillars:
- **Zero-Heap Shared Core (`crates/meshanthrope-core`):** Pure `#![no_std]` and `#![forbid(unsafe_code)]` Rust kernel (`meshanthrope_core`) with compile-time static SRAM budgets (`LeafProtocolFootprint` and `AnchorProtocolFootprint`), deterministic `MeshNodeModel` conformance hooks, and zero duplication between MCU firmware and `crates/mesh-sim`.
- **Two-Tier Anchor-Beaconed Reconciliation (+ 1-Hop Micro-Anchor Proxy):** `6–12` stationary Anchor repeaters maintain per-cell Merkle Mountain Range (`MMR`) logs (`MAX_PEAKS = 32`) and `Negentropy-LoRa` (`0x61`) range stores; `~190` quiet Leaf nodes stay asleep (`WarmSleep`/`DeepSleep`/`PowerDown`) and pull only missing deltas via `31 B` `SYNC_CURSOR_REQ`, multi-frame `DATA_BUNDLE` chunks, or `NEG_SYNC_FRAME`. Stationary powered nodes (`MicroAnchor`) may additionally serve permanently shadowed indoor leaves via **0-beacon, 0-flood, non-chaining, cryptographically opaque 1-hop unicast proxy pull**.
- **Separated User/Owner & Device Identities:** Hardware `DeviceId` + `DeviceCert` are strictly separated from `OwnerId` + `DeviceOwnerAcl`, supporting multi-device ownership, authorized remote owner control, multi-owner $M\text{-of-}N$ thresholds, opaque-repeater isolation, `41 B` scoped AEAD (`25 B` cleartext AAD), and `Hybrid-X25519-MLKEM768` (`0x10`) handshakes.
- **Unkeyed Joining, Warm/Cold Persistence & Power Discipline:** Explicit `ColdState` vs. `WarmState` with TTL validation, `PowerState` hierarchy (`PowerDown < DeepSleep < WarmSleep < Active`), leak-free `SleepLockTable` maintaining the minimum-needed-now power state, deep-sleep amnesia recovery, validated board profiles (Seeed XIAO, Heltec V3, RAK4631, T-Beam, T-Echo), and ULP coprocessor offload boundaries.
- **Fail-Closed RF Compliance & Non-Cheating Simulation:** `check_tx_legal` enforces `EU868` (`h1.3`–`h1.7`) and `US915` (`FCC 47 CFR §15.247` 400 ms FHSS / 500 kHz DTS) in fixed-point integer math; `crates/mesh-sim` benchmarks Meshanthrope head-to-head against Meshtastic Managed Flooding and MeshCore Source-Routing under variable SNR capture, length-dependent BER/PER, crystal/temperature drift, half-duplex deafness, and Optuna role-profile tuning.
- **Intended Client Architecture (Flutter UI + Rust Core, Including Web):** All user-facing clients (Android, iOS, Desktop, and **Web**) are planned as a unified **Flutter UI** backed directly by the shared Rust **`meshanthrope-core`** crate (via `flutter_rust_bridge` native FFI on mobile/desktop and WebAssembly on Flutter Web), keeping framing, crypto/identity scoping, reconciliation state, and compliance checks single-source-of-truth from bare-metal MCU to browser.
  - **Client Execution & iOS App Store Compliance (Guideline 2.5.2 / no `MAP_JIT`):**
    - **Android / Desktop / Web:** Support both `#![no_std]` `eBPF` and sandboxed `WASM` (`wasmi` via `flutter_rust_bridge` on Android/Desktop; browser WASM on Flutter Web) alongside Declarative SDUI.
    - **iOS:** The native iOS Flutter binary MUST stay **pure Declarative SDUI** (never bundle/execute downloaded `eBPF` or `wasmi` bytecode, or request `MAP_JIT`), falling back offline to the companion radio MCU (`nRF52840`/`ESP32-S3`) / Border Gateway over BLE, or to the **Flutter Web / Safari PWA** (over an online gateway or local Wi-Fi/loopback HTTP, since iOS Safari lacks Web Bluetooth) whenever custom WASM/bytecode execution is required (see [16-ui-displays-and-pluggable-codec-vm.md](./16-ui-displays-and-pluggable-codec-vm.md)).

---

## 2. How It Fits Together

```mermaid
flowchart TB
    subgraph FORMAL["Part 2: Formal Verification & Conformance Bridge"]
        direction TB
        A6["Alloy 6.2.0<br/>Topology, RF-MQTT Loops, Identity/ACL,<br/>Opaque Repeaters, Regulatory Policy"]
        QT["Quint + ITF Replay<br/>Convergence, Storm Gate, Sleep Locks,<br/>Warm/Cold TTL, Drift, 2-Phase Config"]
        KN["Kani (#![no_std] Rust)<br/>237 B Codec, Chunking, Token Bucket,<br/>Identity/ACL, Amnesia, SRAM Bounds"]
        A6 -->|"Legal Channel & Identity Bounds"| KN
        QT -->|"Zero-Wildcard ITF Traces"| BRIDGE["Quint-to-Core/Sim Bridge<br/>(MeshNodeModel)"]
    end

    subgraph CORE["Part 3: Shared #![no_std] Kernel (crates/meshanthrope-core)"]
        direction TB
        T1["Tier 1: Cell Anchors (6-12 Repeaters)<br/>Staggered 24 B Beacons (<0.5% Airtime)<br/>MMR + Negentropy + Mailboxes + Bridge"]
        T2["Tier 2: Quiet Leaves (~190 Handhelds/Ferries)<br/>Slotted/WoR Sleep + SleepLockTable + ULP<br/>31 B Cursor / 1-Hop P2P / DTN Ferry"]
        SEC["Identity, Crypto & Compliance Gate<br/>DeviceCert / OwnerAcl / 41 B Scoped AEAD<br/>Warm/Cold TTL + check_tx_legal"]
    end

    subgraph SIM["Simulator, Clients & Hardware Targets"]
        MSIM["crates/mesh-sim<br/>Non-Cheating RF Physics + Optuna Role Profiles<br/>(vs. Meshtastic & MeshCore)"]
        CLI["Intended Client: Flutter UI (Mobile / Desktop / Web)<br/>Backed by meshanthrope-core (FFI & WASM)"]
        FW["Embedded MCU & Concentrator Targets<br/>(nRF52840, ESP32-S3, SX1262, LR1121, SX1302/03)"]
    end

    CORE --> BRIDGE
    CORE --> MSIM
    CORE --> CLI
    CORE --> FW
    T1 -.->|"Passive 16-32 B Beacon"| T2
    T2 -->|"Stage 1: 31 B SYNC_CURSOR_REQ (1 RTT)"| T1
    T2 <-->|"Stage 2: <=237 B NEG_SYNC_FRAME + DATA_BUNDLE"| T1
```

---

## 3. Canonical Specification Index (`docs/`)

This `docs/` directory is pure **GitHub-Flavored Markdown** (relative links, Mermaid diagrams, and GFM alerts — zero Obsidian-style double-bracket wikilinks), rendering natively on GitHub and opening directly as an Obsidian vault. Every document satisfies [CONTRIBUTING.md](../CONTRIBUTING.md)'s **Three-Part Feature Rule**.

| # | Document | Core Scope |
|---|---|---|
| **01** | [Architecture and Reconciliation](./01-architecture-and-reconciliation.md) | Two-tier anchor/leaf split, 16/24/32 B beacons (`< 0.5%` airtime), `MMR-Cursor` (`MAX_PEAKS=32`), `Negentropy-LoRa` (`0x61`), multi-frame `DATA_BUNDLE` chunking, multi-hop inter-anchor sync, `1-Hop Micro-Anchor / Unicast Proxy`, `P0 > P1 > P2` DTN priority |
| **02** | [P2P Flows, ATAK-CoT, and Mobile DTN Ferrying](./02-p2p-atak-and-ferry.md) | 1-hop direct P2P (`+6 dB`, `<= 180 s`, ACK fallback), `TAKPacketV2` + `zstd`, in-place PLI coalescing, `recipient_hint` Bloom mailboxes (`64 b` / `640 b`), mobile vehicle DTN ferries |
| **03** | [RF-MQTT Bridge Scoping and Protocol Evolution](./03-bridge-scoping-and-evolution.md) | Split-horizon anti-echo rules, `ScopeTag` (`LocalOnly`, `CellCluster`, `GlobalBackhaul`) + `IngressDomain` (`RfOrigin`, `MqttOrigin`), mixed-version capability negotiation, `ConfigEpochFsm` two-phase rollout |
| **04** | [Identity, Ownership, and Cryptography](./04-identity-ownership-and-crypto.md) | Strict `DeviceId`/`DeviceCert` vs. `OwnerId` separation, multi-device per owner, `DeviceOwnerAcl` ($M\text{-of-}N$ shared control), `OwnerControlCmd`, anti-spoofing, `41 B` scoped AEAD (`25 B` AAD), `RebootNonceGuard`, `Hybrid-X25519-MLKEM768` (`0x10`), downgrade rejection |
| **05** | [Joining, Warm/Cold Persistence, and TTLs](./05-joining-warm-cold-persistence-and-ttls.md) | Unkeyed discovery channel, `90 B` signed `DISCOVERY_ADVERT`, `JOIN_REQ`/`JOIN_ACK`, adaptive PoW, `JoinAdmissionTable` + `RepTier`, `ColdState` vs. `WarmState`, bounded TTL validation (`restore_after_wake`) |
| **06** | [Power States, Sleep Locks, Amnesia, ULP, and Board Profiles](./06-power-sleep-locks-amnesia-ulp-and-boards.md) | `PowerState` hierarchy (`PowerDown..Active`), `is_low_power()`, `SleepLockTable` minimum-needed-now invariant, unified `RadioPowerState` & `RadioController` FSM, deep-sleep amnesia & RTC recovery, `GpioHold` low-power declarations, 6 validated board profiles (XIAO nRF52840/ESP32-S3, Heltec V3, RAK4631, T-Beam, T-Echo), ULP offload boundary |
| **07** | [SRAM Budgets and Memory Safety](./07-sram-budgets-and-memory-safety.md) | Zero `alloc`/`std`/`unsafe`, `LeafProtocolFootprint` & `AnchorProtocolFootprint` compile-time `const` assertions across feature sets (`--no-default-features` vs. `ext1,ext2,ext3`), overflow/panic/bounds freedom |
| **08** | [RF Physics and Regional Regulations](./08-rf-physics-and-regulations.md) | Non-cheating RF channel (variable SNR-margin capture, length-dependent BER/PER, crystal/temperature drift, half-duplex deafness, continuous mobility), Semtech CSS/FSK ToA, EU868 `h1.3–h1.7` & US915 `§15.247` FHSS/DTS, `check_tx_legal` |
| **09** | [Formal Verification and Quint Conformance Bridge](./09-formal-verification-and-quint-bridge.md) | Alloy 6.2.0 (`16+5` `UNSAT` checks, `7+4` `SAT` witnesses), Quint (`14` `inv_*` in `lora_reconcile.qnt` + `7` in `node_agent.qnt` + `2` `prop_*` + `24` `ActionEvent`s), Kani `35/35` harnesses, `verify_formal_sync.py`, zero-wildcard Quint-to-Core/Sim ITF replay bridge |
| **10** | [Prior Art, Simulation, and Optuna Tuning](./10-prior-art-simulation-and-optuna.md) | Meshtastic vs. MeshCore vs. Meshanthrope, MQTT trace capture/anonymization, root-cause audit of `87.5%` (`71%–98%`) baseline, real per-second `TickFrame` metrics, `RoleTuningProfileSet`, & measured Optuna EU868/US915 head-to-head benchmarks |
| **11** | [Extensions: Pairwise PHY Adaptation and DESYNC TDMA](./11-extensions-phy-tdma.md) | Extension 1 (`ext1`) `41 B` `PHY_LEASE_REQ`/`ACK`, `(G)FSK 50–300 kbps`, `LR1121` `2.4 GHz`, TPC; Extension 2 (`ext2`) selective info-class beaconing, DESYNC TDMA, crystal-drift guard bands, `SX1262`/`LR1121` hardware modes |
| **12** | [LoRaWAN Concentrator Integration Plan (`SX1302`/`SX1303`)](./12-lorawan-concentrator-plan.md) | Why Meshtastic flooding fails on concentrators, viable Meshanthrope anchor/oracle roles (permanent discovery + 7 working channels, `LR1121` LR-FHSS, `SX1303` TDOA, solar sizing), hard physical/regulatory impossibilities |
| **13** | [Meshtastic & MeshCore Compatibility Layer](./13-compatibility-and-border-gateways.md) | Mode 1 underlay tunneling (`TransportAdapter`: `237 B` / `227 B` / `164 B` MTU) and Mode 2 border translation gateways (`ExternalBridgeOrigin` echo-loop prevention, `BRIDGE_MESHTASTIC`/`BRIDGE_MESHCORE` scope isolation, `SX1302`/`SX1303` border role) |
| **14** | [Wire Protocol & Reconciliation Math Audit](./14-wire-protocol-and-sync-math-audit.md) | Proven mathematical counterexamples & fix blueprint across `commutative_fingerprint`, half-open `[lo, hi)` bounds, `Negentropy-LoRa (0x61)` `Mode 0 Skip` framing, `MmrLog` $O(1)$ ULP collision & reboot cursor, `FullAead` 4 B nonce reuse, `RecipientBloom64/640` `h2=1` collapse, and `DataBundle` cross-cell splicing |
| **15** | [Upstream Firmware SIL Integration Plan](./15-upstream-firmware-sil-integration.md) | Byte-only `NodeAgent` / `SimEther` SIL architecture for compiling real `ripplebiz/MeshCore` (`cc::Build` C++ FFI) and `meshtastic/firmware` (Portduino golden reference + `wasm32-wasi` 200-node isolation) under identical RF physics & `check_tx_legal` compliance |
| **16** | [UI as a Syncable Record, Bare-Metal Displays, & Pluggable Codec VM](./16-ui-displays-and-pluggable-codec-vm.md) | Content-addressed (`state_id`) UI templates & OpenDisplay BLE e-paper records, Embassy single/dual-core concurrency, 5-layer `#![no_std]` eBPF vs. `wasmi`, and SigComp UDVM (`cycles_per_bit`, `STATE_NOT_FOUND`) resource discipline |
| **17** | [`#![no_std]` Micro-eBPF VM & Meshanthrope Host ABI](./17-micro-ebpf-vm-spec.md) | Two-crate split (`meshanthrope-ebpf` generic RFC 9669 `-mcpu=v4` VM + `meshanthrope-ebpf-abi`), `ulp` reduced profile, standardized `PermFlags` trust tiers, Embassy async `VmState` yield/resume, and hardware-offloaded primitives (`1..=24`) |
| **18** | [Meshtastic Forwarding Crate Specification](./18-meshtastic-forwarding-crate.md) | Planned bounded `no_std` forwarding, next-hop routing and reliability, simulator and eBPF host boundaries, application-module extension points, and upstream conformance gates |
| **19** | [Layered Protocol Composition and Compatibility Roadmap](./19-layered-protocol-composition.md) | Packet and forwarding foundations, optional channel/identity/messaging services, compiled-in and future VM capability composition, feature status and verification gates |
| **20** | [Cross-Protocol Owner Identities and Device Claims](./20-cross-protocol-identity-claims.md) | Namespaced multi-device ownership, out-of-band identity exchange, evidence and verifiable claiming approaches for Meshanthrope, Meshtastic and MeshCore |
| **21** | [HF Profile and Transport Generalization Plan](./21-hf-profile-and-transport-generalization.md) | Design/roadmap for HF (3 kHz `codec2` OFDM sub-channels, ALE probes, batch channel digest), per-transport MTU (`237 B` LoRa / HF / `1500 B` Ethernet), per-message crypto/auth policy + `check_tx_legal` gating, "Decode Anywhere" IQ/SDR DTN, BPv7/APRS/Lazy IMAP gateways, and mutual LoRa benefits |
| **22** | [Mesh Data Records, Scoped Stores, and Subscriber-Driven Retention](./22-mesh-data-records-and-stores.md) | Unified `RecordIndex` / `RecordEnvelope` / `ScopedRecordStore` design for roster, device info/position, group & direct chat, and bulletin boards with subscriber-driven retention |
| **23** | [Embedded Firmware Architecture, Power Hygiene & HW Crypto](./23-firmware-architecture-power-and-hw-crypto.md) | Four-tier `Proto / Device / Family / Board` split, `"MHC1"` TLV peripherals, Rodie `< 1 µA` power hygiene (`DormantPeripheral`, `SleepController`, `"MHCF"`/`"MHB1"`), and `OD-193` silicon crypto |
| **24** | [Battery Impact Analysis & Parquet/DuckDB Benchmark Methodology](./24-battery-impact-and-benchmark-methodology.md) | Same-hardware `mesh-sim` battery comparison across Hilltop Anchors, Micro-Anchors, Leaves, and Mobile Ferries (Meshanthrope vs. Meshtastic vs. MeshCore) + reproducible `mesh-sim` & `duckdb` CLI queries |
| **25** | [Task: Device-Layer Sleep States, Forced-Awake Packing & `mesh-sim` as a Device (`MA-51`)](./25-task-device-sleep-states-and-sim-as-device.md) | Port Rodie `SleepLock` (`Light`/`Deep`), `WakeScheduler` (`Overlap`/`PostWake` forced-awake slot packing), and `OD-195` RC-cal/clock/retention into `meshanthrope-device`, decouple ESP32-S3 Light Sleep from autonomous SX1262 RX, and drive `mesh-sim` as a `meshanthrope-device` consumer |
| **26** | [Formal Verification Protocol & Coverage Standard](./26-formal-verification-protocol-and-coverage-standard.md) | Mandatory verification laws closing `MA-48` audit gaps: production-owner Kani proofs (`< 30 s`), Quint-first protocol modeling with zero-wildcard ITF replay, and cross-component timing contracts |
| **28** | [Anchor Election (Ad-Hoc and Fallback Anchors)](./28-anchor-election.md) | Coverage-optimization election and duty roster allowing ordinary nodes to assume/yield the anchor role when infrastructure is absent |

---

## 4. Why It Is There & Why It Is Important

Existing LoRa mesh protocols fail at ~200 nodes for coupled physical, protocol, and verification reasons:
- **Flat Flooding Collapse (Meshtastic):** `LongFast` (`SF11/250 kHz`, `1,968.13 ms` per `237 B` frame) exceeds the `400 ms` US915 FHSS dwell ceiling, fails `< 500 kHz` DTS bandwidth rules, saturates EU868 `1%` sub-bands in 7 packets/hr, and collapses under $O(N^2)$ rebroadcasts and `146–1,190 mAh/day` continuous RX battery drain.
- **Fragile Source-Routing & Single-Node BBS (MeshCore):** Eliminates leaf relaying but breaks `ROUTE_TYPE_DIRECT` hop chains whenever mobile nodes move behind ridges, lacks multi-writer set reconciliation across disconnected cells, lacks `P0 > P1 > P2` DTN shedding, and mixes device identity with flat room/channel keys.
- **Spec-to-Simulator-to-Firmware Drift:** Research simulators often teleport state across repeaters, assume binary SNR thresholds with zero packet-length BER, ignore crystal drift across sleep intervals, and diverge from actual embedded C/Rust code. Meshanthrope eliminates that drift by executing `crates/meshanthrope-core` directly inside `crates/mesh-sim` under Alloy 6, Quint/ITF, and Kani constraints.

---

## 5. System Impact

| System Dimension | Baseline / Failure Mode | Meshanthrope Target & Bound |
|---|---|---|
| **Control / Beacon Airtime** | `1.85%–19.74%` (`SF11` beacons) | **`0.283%–0.480%`** (`< 0.5%`, `MAX_BEACON_AIRTIME_PERMILLE = 5`) across 6–12 cells @ 60–120 s |
| **LoRa Wire Framing** | Unbounded/variable path vectors or 0 B MAC | Strict **`<= 237 B`** inner MTU (`16 B` ext hdr + `237 B` = `253 B <= 255 B` FIFO); `21 B` / `33 B` / `41 B` headers |
| **Leaf Battery Draw** | `~146.4 mAh/day` (`nRF52840` cont. RX) | **`~0.22 mAh/day`** (Slotted RX 60 s) / **`~0.30 mAh/day`** (WoR CAD 2 s) via `SleepLockTable` + ULP |
| **MCU SRAM Footprint** | Unbounded heap / OOM risks | **`0 B` heap (`no_std`, no `alloc`)**; `<= 16 KB` baseline leaf, `<= 28 KB` full leaf, `<= 36 KB` nRF anchor, `<= 72 KB` ESP32-S3 anchor |
| **Regulatory Safety** | Single-ch `LongFast` illegal in US915/EU868 | **0 RF compliance violations** via fail-closed `check_tx_legal` (EU868 `h1.3–h1.7`, US915 FHSS/DTS) |
| **Trust Boundaries** | Flat channel PSKs / conflated node IDs | Separated `DeviceId` (`DeviceCert`) vs. `OwnerId` (`DeviceOwnerAcl`), opaque repeaters, `41 B` scoped AEAD + `0x10` PQC |

---

## 6. How the 3 Parts Connect

Per [CONTRIBUTING.md](../CONTRIBUTING.md), every feature across `docs/01`–`docs/13` maps explicitly across all three verification and implementation layers:

| Layer | Repository Artifact | Verification Scope |
|---|---|---|
| **Part 1 — Human Spec** | `docs/README.md` + `docs/01-...md` through `docs/13-...md` | Complete wire layouts, state machines, Mermaid flows, physics/regulatory math, hardware profiles, and cross-references |
| **Part 2a — Alloy 6.2.0** | `formal/alloy/lora_topology_and_bridge.als`, `formal/alloy/lora_regulatory_policy.als` | `16 + 5 = 21` `UNSAT` safety assertions (`NoRfMqttEchoLoops`, `LocalScopeNeverCrossesMqtt`, `OpaqueRepeaterIsolation`, `NoMicroAnchorChaining`, `OpaqueMicroAnchorIsolation`, `NoLoopUnderDynamicMicroAnchorReparenting`, `DynamicReparentPreservesOpaqueIsolation`, `DeviceIdDistinctFromOwnerId`, `SleepLockPreventsLowerPowerState`, `Eu868H17RejectsShortTurbo`, `Eu868H15DiscoveryRejectsHighErpAndWideBw`, etc.) + `7 + 4 = 11` `SAT` witnesses |
| **Part 2b — Quint + ITF** | `formal/quint/lora_reconcile.qnt`, `formal/quint/node_agent.qnt`, `formal/quint/traces/*.itf.json`, `formal/quint/test_itf_replay.py` | `14` `inv_*` in `lora_reconcile.qnt` + `7` `inv_*` in `node_agent.qnt`, `2` temporal `prop_*` liveness checks, `24` `ActionEvent` variants across `8` nodes, strict zero-wildcard ITF traces |
| **Part 2c — Kani (`#![no_std]`)** | `crates/meshanthrope-core/src/kani_proofs.rs` | **`35/35` verified** bounded CBMC proofs (`agent::step`, `codec`, `dtn`, `reconcile`, `mailbox`, `MicroAnchor`, `identity`, `persistence`, `power`, `regulatory`, `sram`, `ulp`) |
| **Part 3a — Shared Core** | `crates/meshanthrope-core/src/*.rs` + `tests/quint_itf_conformance.rs` | `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, compile-time SRAM `const` assertions, `MeshNodeModel` ITF bridge (`30` unit tests + Quint ITF & adversarial regression suites) |
| **Part 3b — Simulator & Optuna** | `crates/mesh-sim/src/{sim_ether,protocols,radio}.rs` + `agents/*.rs` + `tests/quint_sim_conformance.rs` + `tools/optuna/` | Cheat-proof `SimEther` + byte-only `NodeAgent` implementations (`AnchorBeaconed`, `ManagedFloodingAgent`, `MeshCoreAgent`), multi-hop inter-anchor Negentropy, chunked `DATA_BUNDLE`, 1-hop `MicroAnchor`, Optuna `best_profiles.json` |
| **Sync Gate** | `formal/verify_formal_sync.py` | Mechanically enforces constants, enums, Kani floor, `inv_*` in `inv_all`, strict zero-wildcard ITF vars/`lastAction`, and Alloy 6.2.0 execution |
