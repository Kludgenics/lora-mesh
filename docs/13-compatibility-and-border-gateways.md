# 13 — Meshtastic & MeshCore Compatibility Layer (Underlay Tunneling & Border Gateways)

> **Status clarification:** The bidirectional tunnel, application translation, multi-role capability, failure propagation and verification plans are in [19](./19-layered-protocol-composition.md). The local `TransportAdapter` enum and limits below exist, but they do not establish an application translation gateway, end-to-end tunneling, stock-node forwarding, or a complete wrapped-frame MTU calculation. Treat earlier per-carrier byte budgets and performance statements in this document as hypotheses until validated against the selected versions and the project's whole-frame 237-byte limit.

> [!NOTE]
> **Navigation:** [Architecture MOC](./README.md) · Previous: [LoRaWAN Concentrator Plan](./12-lorawan-concentrator-plan.md) · Related: [Architecture & Reconciliation](./01-architecture-and-reconciliation.md) · [Bridge Scoping & Evolution](./03-bridge-scoping-and-evolution.md) · [Prior Art & Simulation](./10-prior-art-simulation-and-optuna.md)

> [!IMPORTANT]
> **Architectural Thesis:** Bootstrapping **Meshanthrope** in cities with existing **Meshtastic** and **MeshCore** hilltop repeaters requires Day-1 coexistence without sacrificing Meshanthrope's `< 0.5%` native beacon floor, cryptographic isolation, or loop-freedom guarantees. Because `crates/meshanthrope-core` framing (`<= 237 B` inner MTU) and split-horizon provenance (`origin_domain`, `scope_id`) are transport-agnostic, Meshanthrope interoperates via two cleanly separated modes: **(1) Underlay Tunneling** across unmodified community repeaters, and **(2) Border Translation Gateways** (ideally backed by multi-SF/multi-channel `SX1302`/`SX1303` concentrators) to exchange messages with stock users.

---

## 1. What It Is

### 1.1 Two Interoperability Modes

| Dimension | Mode 1: Underlay Tunneling | Mode 2: Border Translation Gateway |
|---|---|---|
| **Primary Goal** | Bootstrap Meshanthrope connectivity across unmodified Meshtastic/MeshCore repeaters on Day 1 | Let stock Meshtastic / MeshCore users chat & share positions with Meshanthrope users without reflashing |
| **Native Meshanthrope PHY Impact** | Inherits underlay PHY (`ShortFast`/`LongFast`), syncword, and congestion on tunneled frames | **Zero impact** — native Meshanthrope stays fast (`SF7/250–500`) and quiet (`< 0.5%` beacons) |
| **Hardware Needed** | Single standard transceiver (`SX1262`) per node | Dual-radio gateway or multi-SF/multi-ch `SX1302`/`SX1303` concentrator |
| **End-to-End Crypto** | Preserved end-to-end (inner Meshanthrope AEAD ciphertext stays opaque to relays) | Terminates at gateway for stock-user plaintext (`BRIDGE_MESHTASTIC` / `BRIDGE_MESHCORE` scope only) |

### 1.2 `TransportAdapter` & Exact MTU Budgets (`crates/meshanthrope-core`)

`crates/meshanthrope-core` remains transport-agnostic via a `#![no_std]` `TransportAdapter` interface enforcing exact per-underlay MTU ceilings and `P2` bulk restrictions:

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportAdapter {
    /// Native Meshanthrope L2 framing (237 B inner MTU)
    NativeLora,
    /// Meshtastic opaque secondary PSK relay (237 B inner MTU)
    MeshtasticOpaquePsk,
    /// Meshtastic AQ== outer wrapper + PRIVATE_APP portnum (227 B inner MTU)
    MeshtasticPrivateApp,
    /// MeshCore PAYLOAD_TYPE_RAW_CUSTOM (0x0F) tunnel (164 B inner MTU)
    MeshCoreRawCustom,
}

impl TransportAdapter {
    pub const fn max_inner_mtu(self) -> usize {
        match self {
            Self::NativeLora | Self::MeshtasticOpaquePsk => 237,
            Self::MeshtasticPrivateApp => 227,
            Self::MeshCoreRawCustom => 164,
        }
    }

    pub const fn allows_p2_bulk(self) -> bool {
        matches!(self, Self::NativeLora)
    }
}
```

- **Mode 1A — Meshtastic Opaque Secondary PSK (`237 B` MTU):** Stock Meshtastic `ROUTER`/`CLIENT` repeaters relay un-decryptable packets whenever the external `16 B` clear `PacketHeader` is valid (`hop_limit > 0`). All `21/33/41 B` Meshanthrope headers (`8` Mode-1 ranges / `12` Mode-2 IDs) fit unmodified.
- **Mode 1B — Meshtastic `AQ==` Outer Key + `PRIVATE_APP` (`227 B` MTU):** When traversing `AQ==`-filtering bridges, the outer `MeshPacket.encrypted` wraps a minimal `Data` protobuf (`portnum = PRIVATE_APP`, `256..511`, `~6–10 B` header overhead) carrying the opaque Meshanthrope AEAD frame (`227 B` usable: `8` Mode-1 ranges / `12` Mode-2 IDs @ `21 B` baseline [`222 B <= 227 B`], or `7` ranges [`217 B`] / `11` IDs [`226 B`] @ `41 B` scoped AEAD), with zero UI pollution on stock Meshtastic apps.
- **Mode 1C — MeshCore `PAYLOAD_TYPE_RAW_CUSTOM` (`0x0F`) / `GRP_DATA` (`164 B` MTU):** After MeshCore's `~184 B` payload cap minus variable path hashes, `MAX_TUNNEL_MTU = 164 B` accommodates `24/32 B` beacons, `31 B` `SYNC_CURSOR_REQ`, and `NEG_SYNC_FRAME`:
  - `21 B` baseline (`143 B` body): **`5` Mode-1 ranges** (`126 B`; total `147 B <= 164 B`) or **`8` Mode-2 short-IDs** (`137 B`; total `158 B <= 164 B`).
  - `41 B` scoped AEAD (`123 B` body): **`4` Mode-1 ranges** (`101 B`; total `142 B <= 164 B`) or **`7` Mode-2 short-IDs** (`121 B`; total `162 B <= 164 B`).
- **Polite Bootstrap-Only Rule:** Tunneled adapters (`allows_p2_bulk() == false`) bar `P2` bulk/telemetry permanently and run strictly under `AirtimeBucket` and `check_tx_legal`.

### 1.3 Mode 2 — Border Translation Gateways, `ExternalBridgeOrigin`, and Scope Isolation

- **Split-Horizon `ExternalBridgeOrigin` (`MeshtasticOrigin`, `MeshCoreOrigin`):** Extending `IngressDomain` in `lora_topology_and_bridge.als` and `crates/meshanthrope-core`, any event ingested from an external RF mesh binds immutable `(origin_domain, origin_gw, origin_node, packet_id)` inside the `25 B` AEAD AAD. A second border gateway (`GW2`) seeing `origin_domain == ExternalBridgeOrigin` **never re-injects** the item back onto the same external RF domain, eliminating multi-gateway `Meshtastic -> Meshanthrope -> Meshtastic` amplification loops.
- **Strict Bridge Scope Containment (`BRIDGE_MESHTASTIC`, `BRIDGE_MESHCORE`):** Only events explicitly tagged `BRIDGE_MESHTASTIC` or `BRIDGE_MESHCORE` may cross a border translation gateway. `LocalOnly`, `CellCluster`, `TAK_TEAM`, and private P2P scopes are mathematically barred from translation.
- **`SX1302`/`SX1303` Border Gateway Role:** A single ridge `SX1302`/`SX1303` concentrator simultaneously demodulates `8 × 125 kHz` channels across `SF5–SF12` + `1 × 250/500 kHz` + `1 × (G)FSK`, listening to native Meshanthrope working/discovery channels and legacy Meshtastic/MeshCore channels in parallel on one board (see [LoRaWAN Concentrator Plan](./12-lorawan-concentrator-plan.md)).

---

## 2. How It Fits Together

```mermaid
flowchart TB
    subgraph M1["Mode 1: Underlay Tunneling (Bootstrap on Unmodified Repeaters)"]
        direction TB
        MA["Meshanthrope Node A<br/>(TransportAdapter)"] -->|"Opaque PSK (237 B) / PRIVATE_APP (227 B)<br/>or MeshCore RAW_CUSTOM 0x0F (164 B)"| CR["Unmodified Community<br/>Meshtastic / MeshCore Repeater"]
        CR -->|"Blind L2 Relay (P0/P1 Only)"| MB["Meshanthrope Node B<br/>(End-to-End AEAD Preserved)"]
    end

    subgraph M2["Mode 2: Border Translation Gateway (Stock User Interop)"]
        direction TB
        MN["Native Meshanthrope Mesh<br/>(SF7/250-500, <0.5% Beacons)"] <-->|"Native Anchors<br/>(BRIDGE_MESHTASTIC / BRIDGE_MESHCORE)"| GW["Dual-Radio / SX1302 Border Gateway<br/>(ExternalBridgeOrigin + Scope Guard)"]
        GW <-->|"AQ== TEXT_MESSAGE_APP /<br/>POSITION_APP"| MT["Stock Meshtastic Users"]
        GW <-->|"MeshCore Public Channel"| MC["Stock MeshCore Users"]
    end
```

```mermaid
sequenceDiagram
    participant MT as Stock Meshtastic User (LongFast)
    participant GW1 as Border Gateway 1 (SX1302)
    participant MN as Native Meshanthrope Mesh
    participant GW2 as Border Gateway 2

    MT->>GW1: TEXT_MESSAGE_APP (from=M1, id=42, AQ==)
    Note over GW1: Wrap as Meshanthrope event:<br/>scope_id = BRIDGE_MESHTASTIC<br/>origin_domain = ExternalBridgeOrigin<br/>origin_gw = GW1 (immutable 25 B AAD)
    GW1->>MN: Native Anchor Sync (SF7/250, P1)
    MN-->>GW2: Inter-Anchor Negentropy Sync
    Note over GW2: Sees origin_domain == ExternalBridgeOrigin<br/>Splits horizon: NEVER re-injects back<br/>onto Meshtastic RF! (Zero Echo Loop)
```

---

## 3. Why It Is There & Why It Is Important

- **Solves Day-1 Adoption Chicken-and-Egg:** Operators do not need to replace every community hilltop repeater before deploying Meshanthrope; Mode 1 hitchhikes transparently without polluting stock Meshtastic UIs (`PRIVATE_APP` instead of `TEXT_MESSAGE_APP`) or breaking Meshanthrope's end-to-end AEAD.
- **Prevents Multi-Gateway Amplification & Scope Leaks:** Naive cross-protocol repeaters amplify external traffic infinitely across overlapping border gateways and risk leaking tactical `LocalOnly`/`TAK_TEAM` frames onto unencrypted `AQ==` channels. Immutable `ExternalBridgeOrigin` + `BRIDGE_*` scope separation stops both failure classes structurally.

---

## 4. System Impact

- **Underlay vs. Native Isolation:** Mode 1 inherits host PHY ToA (`1,968 ms` on `LongFast` + `P2` barred) and is strictly bootstrap-only; Mode 2 isolates legacy slow-SF traffic on the gateway's external radio/IF channel so native Meshanthrope preserves `< 0.5%` beacons and `0.22–0.30 mAh/day` leaf battery draw.
- **Compliance:** Every `TransportAdapter` TX still passes through `check_tx_legal` and `AirtimeBucket` (`allows_p2_bulk() == false` for tunneled adapters).
- **SRAM:** `TransportAdapter` is a zero-allocation `#[repr(u8)]` / `Copy` enum (`1 B`), adding zero dynamic memory pressure.

---

## 5. How the 3 Parts Connect

| Verification / Code Layer | Artifact | Exact Targets & Cross-References |
|---|---|---|
| **Part 1 — Human Spec** | `docs/13-compatibility-and-border-gateways.md` | `TransportAdapter` (`237 B` / `227 B` / `164 B`), `ExternalBridgeOrigin`, `BRIDGE_MESHTASTIC`/`BRIDGE_MESHCORE`, `SX1302`/`SX1303` border gateway |
| **Part 2a — Alloy 6.2.0** | `formal/alloy/lora_topology_and_bridge.als` | `IngressDomain` (`ExternalBridgeOrigin` extension), `NoRfMqttEchoLoops` / border anti-echo, `LocalScopeNeverCrossesMqtt` / `BRIDGE_*` scope isolation |
| **Part 2b — Quint + ITF** | `formal/quint/lora_reconcile.qnt` | `inv_ferry_and_scope_isolation`, `inv_no_broadcast_storm` (`P2` barred on tunneled underlays) |
| **Part 2c — Kani (`#![no_std]`)** | `crates/meshanthrope-core/src/kani_proofs.rs` | `proof_frame_codec_237b_roundtrip_no_panic`, `proof_crypto_scope_and_suite_boundaries`, `proof_check_tx_legal_eu868_all_subbands_and_us915_dwell` |
| **Part 3 — Rust Core & Sim** | `crates/meshanthrope-core/src/{codec,crypto,regulatory}.rs` | `TransportAdapter::max_inner_mtu()`, `allows_p2_bulk()`, `authorize_crypto_envelope()`, `check_tx_legal()` |
