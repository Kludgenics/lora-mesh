# 03 — RF-MQTT Bridge Scoping and Protocol Evolution

> [!NOTE]
> **Navigation:** [Architecture MOC](./README.md) · Previous: [P2P Flows, ATAK-CoT, and DTN Ferrying](./02-p2p-atak-and-ferry.md) · Next: [Identity, Ownership, and Cryptography](./04-identity-ownership-and-crypto.md) · Related: [Formal Verification & Quint Bridge](./09-formal-verification-and-quint-bridge.md)

---

## 1. What It Is

Hybrid deployments bridge RF-only hilltop anchors with internet-connected MQTT gateways (`GW1`, `GW2`) and must evolve RF channel plans without stranding remote solar repeaters. Meshanthrope enforces four structural mechanisms:

### 1.1 Scope Tags & Split-Horizon Provenance (`ScopeTag` & `IngressDomain`)

- **`ScopeTag` Enum (`crates/meshanthrope-core` & Quint):**
  - `LocalOnly = 0x00`: Contained within originating cell or 1-hop P2P. **Strictly barred** from `MQTT_EGRESS` and dropped on `MQTT_INGRESS`.
  - `CellCluster = 0x01`: Reconciled across adjacent RF cells and DTN ferries; **barred from public MQTT** (`TAK_TEAM` ATAK CoT traffic never exceeds `CellCluster`).
  - `GlobalBackhaul = 0x02`: Eligible for authorized `MQTT_EGRESS` / `MQTT_INGRESS` bridging.
- **`IngressDomain` & Immutable `via_mqtt` (`0x08`) Provenance:**
  - Every reconciled item binds `origin_domain: IngressDomain { RfOrigin = 0, MqttOrigin = 1 }` (`via_mqtt` bit `0x08`) and `scope_id` inside **immutable item metadata and the `25 B` cleartext AAD** of `ScopedAead`.
  - **RF $\rightarrow$ MQTT Egress Rule:** A gateway MUST drop any item with `origin_domain == MqttOrigin` (`via_mqtt == 1`), even if it arrived via intermediate RF repeaters or a DTN ferry, and MUST verify `scope_tag == GlobalBackhaul` under both header and AEAD AAD.
  - **MQTT $\rightarrow$ RF Ingress Rule:** A gateway ignores its own `bridge_gw_id` echoes and checks `(origin_node, msg_id)` against its bounded `seen_set` LRU before RF injection.
- **Per-Scope Reconciliation Partitioning:** `MmrLog` and `NegentropyStore` views partition by `(scope_tag, scope_id)` so `LocalOnly` items never leak into `GlobalBackhaul` fingerprints.

### 1.2 Mixed-Version Coexistence (`proto_ver` & `cap_bitmap`)

- `proto_ver` (`1 B`, `major:4 | minor:4`, e.g. `0x10 = v1.0`, `0x11 = v1.1`) sits at Byte 0 nibble of beacons and Byte 1 of `21/33/41 B` headers.
- `cap_bitmap` (`u32`) in `90 B` `SignedDiscoveryAdvert` and `JOIN_REQ` negotiates optional capabilities via bitwise intersection `cap_A & cap_B`:
  - Bit `0`: `CAP_MMR_CURSOR`, Bit `1`: `CAP_NEGENTROPY_V1`, Bit `2`: `CAP_ZSTD_COT_V2`, Bit `3`: `CAP_BLOOM_MAILBOX`, Bit `4`: `CAP_TDMA_DESYNC`, Bit `5`: `CAP_EXT_PHY_FSK`, Bits `6..7`: `CAP_AEAD_SCOPED`.
  - Optional PHY/compression features downgrade via intersection; security policy `min_allowed_suite` **never** downgrades silently.

### 1.3 Two-Phase Signed Configuration Evolution (`ConfigEpochFsm`)

```mermaid
stateDiagram-v2
    [*] --> ActiveEpoch
    ActiveEpoch --> ActiveEpoch : Invalid Sig / Illegal check_tx_legal() Rejected
    ActiveEpoch --> Staged : Signed ConfigEpoch Propose (next_epoch = cur + 1)<br/>Passes check_tx_legal Pre-Stage Gate
    Staged --> Trial : Reach apply_at_ms<br/>Persist prev_plan, Start grace_deadline_ms (e.g. 300 s)
    Trial --> ActiveEpoch : Signed CONFIG_CONFIRM on New Channel<br/>(Commit next_epoch)
    Trial --> RollbackRecovery : grace_deadline_ms Expires Without CONFIRM
    RollbackRecovery --> ActiveEpoch : Atomically Restore prev_plan & Beacon Recovery
```

- `ConfigEpoch` wire frame (`MsgType = 0x0A`, **`120 B <= 237 B`**): `33 B` `FullAead` header + `op_code (1B) + cfg_epoch (4B) + apply_hlc (8B) + freq_hz (4B) + sf_bw (1B) + tx_db (1B) + grace_sec (2B) + reg_domain (2B) + Ed25519 sig (64B)`.

---

## 2. How It Fits Together

```mermaid
flowchart TB
    subgraph RF["Sub-GHz RF Mesh"]
        L1["Leaf A (LocalOnly CoT)"] -->|"Scope=LocalOnly"| R1["Opaque RF Repeater R1"]
        R1 <-->|"CellCluster / GlobalBackhaul Sync"| GW1["Gateway Anchor GW1"]
        R1 <-->|"CellCluster / GlobalBackhaul Sync"| GW2["Gateway Anchor GW2"]
    end

    subgraph MQTT["Internet / MQTT Broker"]
        BR["msh/REGION/2/e/..."]
    end

    GW1 <-->|"GlobalBackhaul Only<br/>origin_domain=RfOrigin -> Egress"| BR
    GW2 <-->|"origin_domain=MqttOrigin Blocked on Egress"| BR
    GW1 -.->|"LocalOnly / CellCluster / TAK_TEAM Blocked"| L1
```

---

## 3. Why It Is There & Why It Is Important

- **Prevents RF↔MQTT Echo Storms:** Without immutable `via_mqtt` item metadata and AAD binding, an MQTT-injected packet relayed by an RF-only repeater `R1` or a vehicle ferry loses its outer flag and gets re-published to MQTT by `GW2`, creating an unbounded ping-pong loop.
- **Prevents Tactical CoT Leaks:** Misconfigured gateways cannot leak `LocalOnly` or `TAK_TEAM` coordinates onto public brokers (`mqtt.meshtastic.org`), because both routing scope tags and cryptographic `scope_id` AAD reject non-`GlobalBackhaul` egress.
- **Prevents Bricked Hilltop Repeaters:** Remote frequency/bandwidth changes cannot permanently strand an unreachable mountaintop repeater: illegal RF params are blocked before `Staged`, and unconfirmed trials automatically roll back after `grace_sec`.

---

## 4. System Impact

- **Compliance Safety:** `ConfigEpochFsm` invokes `validate_rf_compliance` / `check_tx_legal` *before* entering `Staged`, guaranteeing no OTA config can push `500 kHz` into EU868 `h1.7` or `> 400 ms` dwell into US915 FHSS.
- **Zero Stranded Leaves:** During `Staged`/`Trial`, anchor beacons advertise both `activePlanEpoch` and `pendingPlanEpoch`, guaranteeing `rs.activePlanEpoch - ls.activePlanEpoch <= 1` for sleeping leaves.

---

## 5. How the 3 Parts Connect

| Verification / Code Layer | Artifact | Exact Targets & Cross-References |
|---|---|---|
| **Part 1 — Human Spec** | `docs/03-bridge-scoping-and-evolution.md` | `ScopeTag`, `IngressDomain`, `via_mqtt` split-horizon, `cap_bitmap`, `ConfigEpochFsm` |
| **Part 2a — Alloy 6.2.0** | `formal/alloy/lora_topology_and_bridge.als` | `check NoRfMqttEchoLoops`, `check LocalScopeNeverCrossesMqtt`, `check SubsettedKeyScopeIsolation`, `run witness_bridged_mesh` |
| **Part 2b — Quint + ITF** | `formal/quint/lora_reconcile.qnt` | `ScopeTag`, actions `prepareConfigEpoch`, `commitConfigEpoch`, `rollbackConfigEpoch`; invariants `inv_two_phase_config_no_stranding`, `inv_ferry_and_scope_isolation` |
| **Part 2c — Kani (`#![no_std]`)** | `crates/meshanthrope-core/src/kani_proofs.rs` | `proof_crypto_scope_and_suite_boundaries`, `proof_check_tx_legal_eu868_all_subbands_and_us915_dwell` |
| **Part 3 — Rust Core & Sim** | `crates/meshanthrope-core/src/{crypto,persistence,conformance}.rs`, `crates/mesh-sim/src/protocols.rs` | `ScopeTag`, `IngressDomain`, `ConfigEpochFsm`, `quint_itf_conformance.rs` (`PrepareConfigEpoch` / `CommitConfigEpoch` / `RollbackConfigEpoch`) |
