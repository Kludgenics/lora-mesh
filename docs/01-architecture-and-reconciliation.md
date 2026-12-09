# 01 — Two-Tier Architecture, Beacons, and Hybrid Reconciliation

> [!NOTE]
> **Navigation:** [Architecture MOC](./README.md) · Next: [P2P Flows, ATAK-CoT, and DTN Ferrying](./02-p2p-atak-and-ferry.md) · Related: [SRAM Budgets](./07-sram-budgets-and-memory-safety.md) · [RF Physics & Regulations](./08-rf-physics-and-regulations.md)

---

## 1. What It Is

Meshanthrope separates a ~200-node LoRa deployment into **6–12 always-on Tier 1 Cell Anchors** and **~190 quiet Tier 2 Leaf Nodes**, exchanging state strictly inside the **`MAX_INNER_MTU = 237` B** LoRa inner envelope (`16 B` external clear `PacketHeader` + `237 B` = `253 B <= 255 B` Semtech SX1262 hardware FIFO).

### 1.1 Wire Framing & Constants (`crates/meshanthrope-core/src/codec.rs`)

- **Inner MTU & Header Profiles (`HeaderProfile`):**
  - `Baseline = 0` (`HDR_BASELINE_LEN = 19` B unicast / `15` B broadcast): `11 B` unicast base (`ver_type 1B + src_node 4B + dst_node 4B + epoch 1B + flags_suite 1B`; broadcast omits `dst_node` for `7 B` base) + `4 B` `nonce_trunc` + `4 B` `mic_trunc` $\rightarrow$ **`218 B` payload** (`222 B` broadcast).
  - `FullAead = 1` (`HDR_FULL_AEAD_LEN = 31` B unicast / `27` B broadcast): `11 B` base (`7 B` broadcast) + `4 B` `nonce_trunc` + `16 B` Poly1305/AES-GCM tag $\rightarrow$ **`206 B` payload** (`210 B` broadcast).
  - `ScopedAead = 2` (`HDR_SCOPED_AEAD_LEN = 39` B unicast / `35` B broadcast): `11 B` base (`7 B` broadcast) + `4 B` `scope_id` + `8 B` `wire_nonce` + `16 B` tag $\rightarrow$ **`198 B` payload** (`202 B` broadcast).
- **Native L2 Anchor Beacons (`BeaconFrame`):** Transmitted directly on the LoRa PHY without the external `16 B` `PacketHeader`:
  - `BEACON_MIN_LEN = 16` B: `ver_flags (1B) + cell_id (4B) + beacon_seq (2B) + util_pct (1B) + cell_state_fp (8B)`.
  - `BEACON_STD_LEN = 24` B (**default**): adds `epoch (2B) + active_cnt (2B) + mac_trunc (4B)`.
  - `BEACON_EXT_LEN = 32` B: adds `ext_mailbox_bloom (8B)` (`RecipientBloom64`).
- **Canonical `MsgType` Registry (`codec.rs`):**

| Value | Variant | Purpose & Framing |
|---|---|---|
| `0x01` | `Beacon` | `16 / 24 / 32 B` native L2 anchor beacon |
| `0x02` | `SyncCursorReq` | `29 B` (`19 B` hdr + `cell_id 4B + last_seq 4B + mmr_tip_trunc 2B`) |
| `0x03` | `DataBundle` | Multi-item sync burst: `9 B` bundle metadata (`cell_id 4B + base_seq 4B + count_flags 1B` packing `FLAG_CHUNKED` in bit 7 and `count` in bits `0..6`) + optional `4 B` `ChunkHeader` (`bundle_id u16 + chunk_idx u8 + total_chunks u8` when `count_flags & FLAG_CHUNKED != 0`) + packed items `<= 237 B` |
| `0x04` | `NegSyncFrame` | `NEGENTROPY_VERSION = 0x61`: Mode `0` Skip, Mode `1` Fingerprint (`<= 8` ranges @ `Baseline/FullAead` or `<= 7` @ `ScopedAead`), Mode `2` IdList (`<= 12` IDs @ `Baseline/FullAead` or `<= 11` @ `ScopedAead`) |
| `0x05` | `DiscoveryAdvert` | `18 B` compact body or `90 B` `SignedDiscoveryAdvert` (`26 B` body + `64 B` Ed25519 sig) |
| `0x06` | `MailboxIndex` | `12 B` metadata + `80 B` `RecipientBloom640` (`111–131 B <= 237 B`) |
| `0x07` | `DirectP2p` | Compact 1-hop P2P data frame (`9 B` body: `subtype 1B + event_id 4B + ts_prio 4B` + up to `209 B` payload; `origin_uid` inherited from `FrameHeader.src_node`) + `LinkAck` / `UplinkAck` subtypes |
| `0x08` / `0x09` | `JoinReq` / `JoinAck` | Unkeyed discovery onboarding with PoW + `DeviceCert` digest |
| `0x0A` | `ConfigEpoch` | `120 B` two-phase `STAGE`/`TRIAL`/`CONFIRM` signed config frame |
| `0x0B` | `PhyLease` | Extension 1 `41 B` `PHY_LEASE_REQ` / `PHY_LEASE_ACK` / `LEASE_DONE_ACK` |
| `0x0C` | `OwnerControl` | Signed remote `OwnerControlCmd` / `DeviceOwnerAcl` update |
| `0x0D` | `KemHandshake` | Extension 3 chunked `KEM_INIT` / `KEM_RESP` |
| `0x0E` | `AppUplink` | Compact client-to-anchor uplink (`8 B` body: `event_id 4B + ts_prio 4B` + up to `210 B` payload, `214 B` broadcast; `origin_uid` inherited from `FrameHeader.src_node`, `cell_id` from `dst_node` — `27 B` unicast / `23 B` broadcast total overhead) |

### 1.2 Two-Stage Hybrid Reconciliation (`reconcile.rs`)

- **Stage 1 — `MmrLog<N>` (`MAX_PEAKS = 32`):** True append-only Merkle Mountain Range peak accumulator over `(cell_id, seq)` (`u32` sequence numbers require at most `32` bagged peaks). `MmrLog::append` uses monotonic `u64` write indexing (zero underflow on `head_seq == 0` wraparound). `deltas_since(since_seq)` returns items strictly in ascending `seq` order, or returns `Err(MmrError::HistoryEvicted)` if `since_seq` fell outside the `N`-item window — triggering deterministic Stage-2 escalation.
- **Stage 2 — `NegentropyStore<N>` & `NegentropyEngine`:** Canonical sorting by **`(ts_delta_ms, id)`** (deterministic tie-breaking when multiple items share a millisecond timestamp). `ts_delta_ms` is capped at `MAX_EPOCH_TS_DELTA_MS = (1 << 28) - 1` (`1–4 B` varint). `split_range_mid(lo, hi)` uses overflow-free `lo + (hi - lo) / 2` (and sub-splits by `id_prefix` when timestamps span 1 ms). `reconcile_step` compares peer `Mode 1` fingerprints, emits `Mode 0`/`Mode 1`/`Mode 2`, and computes exact `missing_from_peer` / `needed_by_peer` ID lists via `decode_neg_mode2`.
- **Multi-Frame `DataBundleChunker` & `DataBundleReassembler<MAX_BUF, MAX_CHUNKS>`:** Splits oversized event bursts (`> 205 B` net body) into `<= 237 B` `DataBundle` chunks tagged with `ChunkHeader`, tracking received chunks via a bounded bitmask for zero-panic, zero-heap reassembly.
- **Multi-Hop Inter-Anchor Negentropy:** Anchors do **not** teleport events. Neighbor anchors (`R0 <-> R1 <-> R2`) maintain per-neighbor `NegentropyStore` cursors and exchange `NEG_SYNC_FRAME` + chunked `DATA_BUNDLE` frames over real half-duplex RF channels gated by `check_tx_legal` and `evaluate_reception`.

> [!WARNING]
> **Known gap — app payloads are not stored or synced (to be fixed).** In the current core, an anchor's `MmrLog` / `NegentropyStore` hold only item metadata (`event_id`, `origin_uid`, `ts_delta_ms`, priority/PLI flag; `13 B` per item in burst packing). The `AppUplink` / `DirectP2p` payload is used on the uplink hop and then dropped; cursor, Negentropy and `DATA_BUNDLE` sync move item IDs, not message bodies, so nothing can retrieve what an event said. `AppDeliver` and the simulator's delivery metrics are keyed by `event_id`, i.e. they measure metadata propagation.
>
> **Consequences:** (1) Anchor-Beaconed delivery, airtime and leaf-power benchmarks understate the cost of the intended design relative to Managed Flooding and MeshCore, which carry payloads; the three-way comparison should not be treated as like-for-like until fixed. (2) The per-PHY MTU guard (`app_payload_exceeds_mtu`) only bounds the uplink hop. (3) Whether a payload store was originally specified is unconfirmed; the expectation is a bounded anchor dataset that nodes pull deltas from.
>
> **Needed work:** define a bounded payload store at anchors (with eviction by the existing `RepTier`/priority policy and PLI latest-wins), a fetch/sync path that carries bodies in MTU-sized chunks (`phy_max_frame_bytes`-aware, with segmentation for payloads larger than one frame), SRAM budget updates in [07](./07-sram-budgets-and-memory-safety.md), simulator metrics that count payload (not just ID) delivery, and Kani/Quint/Alloy coverage for the new store.

> [!WARNING]
> **Known gap — addressed messages lose their recipient on the anchor path (to be fixed).** In `handle_app_tx`, a non-infrastructure sender emits `AppUplink` with `FrameHeader.dst_node` set to its chosen anchor; the message's intended `dst` is used only for the `DirectP2p` eligibility check and local retry state, and is not encoded in the `AppUplink` body (`event_id`, `ts_prio`, payload) or header. The anchor's mailbox accounting (`insert_mailbox_generic`) and `mailbox_bloom` therefore key on the anchor's own UID instead of the recipient, so `recipient_hint` mailboxes cannot route addressed messages. Fixing this needs a wire decision (recipient field in `AppUplink`, or a recipient hint carried per item/bundle), a version bump, codec/Kani updates, and sim/Quint coverage. Confirmed by code reading only; no test yet.

### 1.3 Airtime-Aware DTN Priority Queue (`dtn.rs`)

Every node gates transmissions through `AirtimeBucket` (`P0_SOS > P1_Standard > P2_Backfill`):
- **`P0Sos`:** Preempts queue; admitted up to 95% of hard regulatory window cap; uses `p0_reserve_ms`.
- **`P1Standard`:** Live chat, `TAKPacketV2` CoT/PLI (latest-wins coalesced), and reconciliation deltas; admitted while `tokens_ms - toa_ms >= p0_reserve_ms` and `channelUtilPct < 70%`.
- **`P2Backfill`:** Bulk telemetry, `NodeInfo`, historical backfill; **barred** whenever `util_pct >= P2_UTIL_SUPPRESS_PCT (40)` OR remaining regulatory bucket `< DC_RESERVE_PCT (30)` (`remaining_pct()` strictly clamped `<= 100`). Temporarily shed `P2` items are **queued in a bounded per-node DTN priority queue** for deferred drain once utilization/tokens recover, rather than silently dropped.

### 1.4 1-Hop Micro-Anchor / Unicast Proxy (`MicroAnchor`)

Stationary, powered leaf-adjacent nodes—such as a neighbor's rooftop home node or a headless always-on `ESP32-S3` oracle—can operate in the **`MicroAnchor`** role to bridge **permanently shadowed indoor leaves** that cannot hear any hilltop Tier-1 anchor directly:

1. **Zero Periodic Beacons & Zero Flood-Relaying:** A `MicroAnchor` emits **zero** periodic beacons (preserving the `< 0.5%` Tier-1 anchor beacon budget across 6–12 cells) and **never** flood-relays broadcast packets.
2. **Strict 1-Hop Unicast Proxy (Max 1 Extra Hop, No Chaining):** The `MicroAnchor` syncs with its upstream Tier-1 Hilltop Anchor (`SYNC_CURSOR_REQ` / `NEG_SYNC_FRAME`) and serves directly-audible shadowed indoor leaves exclusively via targeted **1-hop unicast `Negentropy-LoRa` / `SYNC_CURSOR_REQ` pull**. Micro-anchor-to-micro-anchor chaining or multi-hop forwarding loops are strictly forbidden (`NoMicroAnchorChaining`).
3. **Cryptographically Opaque Proxy (`OpaqueMicroAnchorIsolation`):** Like Tier-1 repeaters, a `MicroAnchor` holds **zero** payload decryption keys for proxied traffic (unless the node itself is an authorized endpoint for a distinct scope), storing and reconciling only opaque ciphertext envelopes and `25 B` cleartext AAD metadata.

Leaf cursor pulls, cursor timeouts, and MicroAnchor pull timers retain the full 32-bit cell identifier carried on the wire. A timer lookup uses that cell identifier even when another tracked cell has the same low 16 bits.

---

## 2. How It Fits Together

```mermaid
flowchart TB
    subgraph T1["Tier 1: Always-On Cell Anchors (6-12 Repeaters)"]
        R0["Anchor R0<br/>MmrLog + NegentropyStore"] <-->|"Real RF: NEG_SYNC_FRAME<br/>+ Chunked DATA_BUNDLE"| R1["Anchor R1<br/>MmrLog + NegentropyStore"]
        R1 <-->|"Multi-Hop RF Sync"| R2["Anchor R2<br/>MmrLog + NegentropyStore"]
    end

    subgraph T2["Tier 2: Quiet Leaf Nodes (~190 Handhelds)"]
        L1["Leaf L1 (Best Anchor = R0)<br/>Cache Hit: 0 B TX"]
        L2["Leaf L2 (Uplink EWMA Switch)<br/>Asymmetric Alligator Avoidance"]
        L3["Leaf L3 (Dead-Zone Catch-Up)<br/>Stage 2 Negentropy"]
    end

    R0 -.->|"Staggered 24 B Beacon (t+phi_0)"| L1
    L1 -->|"Stage 1: 31 B SYNC_CURSOR_REQ"| R0
    R0 -->|"DATA_BUNDLE Chunk 1..K (<=237 B)"| L1

    R1 -.->|"Beacon OK, Uplink Failed"| L2
    L2 -->|"Switches to R2 via uplink_ok_ewma"| R2

    R2 -.->|"Beacon + HistoryEvicted"| L3
    L3 <-->|"NEG_SYNC_FRAME (0x61, 1-3 RTT)"| R2
```

### 1-Hop Micro-Anchor / Unicast Proxy Flow (`Shadowed Indoor Leaf`)

```mermaid
flowchart TB
    HA["Tier-1 Hilltop Anchor<br/>(24 B Staggered Beacon <0.5%)"] <-->|"Unicast SYNC_CURSOR_REQ /<br/>NEG_SYNC_FRAME + DATA_BUNDLE"| MA["1-Hop Micro-Anchor / Unicast Proxy<br/>(Rooftop Home / Headless ESP32-S3 Oracle)<br/>0 Beacons · 0 Flood Relay · 0 Payload Keys"]
    MA <-->|"1-Hop Unicast Pull Only<br/>(Max +1 Hop · No Micro-Anchor Chaining)"| SL["Shadowed Indoor Leaf<br/>(Cannot Hear Hilltop Anchor)"]
```

```mermaid
sequenceDiagram
    participant HA as Tier-1 Hilltop Anchor
    participant MA as Micro-Anchor (0 Beacons, Opaque)
    participant SL as Shadowed Indoor Leaf

    HA-->>MA: 24 B Beacon (cell_state_fp advanced)
    MA->>HA: SYNC_CURSOR_REQ / NEG_SYNC_FRAME (Unicast Pull)
    HA-->>MA: Chunked DATA_BUNDLE (Opaque Ciphertext)
    Note over MA: Emits 0 Beacons & 0 Flood Relays<br/>Rejects Micro-Anchor Chaining
    SL->>MA: Targeted 1-Hop Unicast SYNC_CURSOR_REQ / NEG_SYNC_FRAME
    MA-->>SL: Chunked DATA_BUNDLE (Max +1 Hop from Anchor)
```

### Leaf Sync & Bidirectional Anchor Selection State Machine

```mermaid
stateDiagram-v2
    [*] --> QUIET_IDLE
    QUIET_IDLE --> BEACON_LISTEN : Wake Timer / WoR CAD / ULP Check
    BEACON_LISTEN --> QUIET_IDLE : cell_state_fp == local_fp (0 B TX)
    BEACON_LISTEN --> BACKOFF_WAIT : State Mismatch Detected
    BACKOFF_WAIT --> STAGE1_CURSOR : Same Epoch & Within MMR Window
    STAGE1_CURSOR --> QUIET_IDLE : Chunked DATA_BUNDLE Complete & FP Matches
    STAGE1_CURSOR --> STAGE2_NEG : HistoryEvicted / Tip Mismatch / Multi-Cell
    STAGE1_CURSOR --> ANCHOR_SWITCH : Uplink ACK Timeout (uplink_ok_ewma Drop)
    STAGE2_NEG --> QUIET_IDLE : Reconciled (<= 3 RTT)
    ANCHOR_SWITCH --> BACKOFF_WAIT : Select Next Highest-Bidirectional-SNR Anchor
```

---

## 3. Why It Is There & Why It Is Important

1. **Eliminates Teleportation & Single-Frame Hacks:** Early simulator baselines teleported events across anchors with zero ToA/collisions and shoved arbitrary-length deltas into one magical `210 B` `DATA_BUNDLE`. Real `DataBundleChunker` + multi-hop inter-anchor Negentropy enforces `237 B` framing, half-duplex deafness, and real collision/retry dynamics.
2. **Fixes the `87.5%` (`71%–98%`) Rooftop Reconstruction Baseline:** Auditing the baseline uncovered four root causes of incomplete rooftop convergence: (a) skipping broadcast `AppOrigin` reception on leaves, (b) downlink-only `leaf_best_anchor` selection stranding leaves on asymmetric "alligator" uplinks, (c) permanently dropping `P2` frames rejected by `AirtimeBucket` instead of deferring them in a bounded DTN queue, and (d) lacking multi-hop inter-anchor Negentropy and chunked retry recovery.
3. **Eliminates `O(N^2)` Flooding & Wraparound Panics:** `MmrLog::deltas_since` in monotonic `seq` order and overflow-safe `u64` write indexing close integer-underflow panics when `head_seq` wraps `u32::MAX -> 0`.
4. **Bridges Shadowed Indoor Leaves Without Beacon Bloat:** Naive repeater promotion turns every rooftop home into a beaconing/flooding router, blowing past `< 0.5%` beacon airtime and reintroducing `O(N^2)` collisions. Restricting rooftop/oracle helpers to the non-beaconing, non-chaining, opaque `MicroAnchor` role recovers shadowed indoor leaves at zero beacon cost.

---

## 4. System Impact

- **Beacon Airtime (`< 0.5%`):** `12` cells × `30.85 ms` (`24 B` @ `SF7/250`) / `90 s` = **`0.411%`**, or `8` cells @ `60 s` = **`0.411%`**, or `12` cells @ `60 s` on `SF7/500` (`15.42 ms`) = **`0.308%`**. `SF11/250` (`LongFast`) requires `1.853%–8.233%` and fails both `< 0.5%` and US915 `400 ms` dwell. `MicroAnchor` proxies contribute **`0%` beacon airtime** and add at most **+1 hop** for shadowed indoor leaves.
- **Reconciliation Efficiency:** Steady-state catch-up completes in **1 RTT** (`31 B` `SYNC_CURSOR_REQ` = `35.97 ms` @ `SF7/250`). Multi-writer divergence converges in **1–3 RTT** via `Negentropy` (`8` ranges or `12` IDs per `222 B` frame; `7`/`11` under `41 B` scoped AEAD).
- **SRAM & Power:** `MmrLog<512> + NegentropyStore<512>` stays within `<= 24 KB` (`<= 28 KB` full `LeafProtocolFootprint` on `nRF52840` `256 KB` SRAM), while keeping quiet leaves at `0.22–0.30 mAh/day`.

---

## 5. How the 3 Parts Connect

| Verification / Code Layer | Artifact | Exact Targets & Cross-References |
|---|---|---|
| **Part 1 — Human Spec** | `docs/01-architecture-and-reconciliation.md` | Framing tables, `MsgType`, `MmrLog`, `NegentropyEngine`, `DataBundleChunker`, `AirtimeBucket` |
| **Part 2a — Alloy 6.2.0** | `formal/alloy/lora_topology_and_bridge.als` | `fact TopologyConstraints`, `sig MicroAnchor`, `pred BidirectionalHomeLinks`, `check BidirectionalAnchorReachability`, `check NoMicroAnchorChaining`, `check OpaqueMicroAnchorIsolation`, `run witness_asymmetric_alligator_via_ferry`, `run witness_micro_anchor_shadowed_leaf` |
| **Part 2b — Quint + ITF** | `formal/quint/lora_reconcile.qnt` | Actions `originateEvent`, `syncViaNegentropy`, `transmitQueuedFrame`, `stopGenerating`; invariants `inv_no_broadcast_storm`, `inv_beacon_airtime_under_half_pct`, `inv_micro_anchor_one_hop_and_no_beacon`; temporal `prop_eventual_convergence` |
| **Part 2c — Kani (`#![no_std]`)** | `crates/meshanthrope-core/src/kani_proofs.rs` | `proof_frame_codec_237b_roundtrip_no_panic`, `proof_beacon_codec_roundtrip_no_panic`, `proof_airtime_token_bucket_priority_conservation`, `proof_negentropy_range_split_terminates_and_fits_mtu`, `proof_mmr_wraparound_and_cursor_order_no_panic`, `proof_databundle_chunk_reassembly_237b_bounds`, `proof_negentropy_mode2_roundtrip_and_diff_soundness`, `proof_micro_anchor_one_hop_opaque_no_beacon` |
| **Part 3 — Rust Core & Sim** | `crates/meshanthrope-core/src/{codec,dtn,reconcile,conformance}.rs`, `crates/mesh-sim/src/protocols.rs` | `encode_frame`, `MmrLog`, `NegentropyStore`, `NegentropyEngine`, `DataBundleChunker`, `DataBundleReassembler`, `AirtimeBucket`, `MicroAnchor` 1-hop proxy policy, multi-hop anchor Negentropy, `quint_itf_conformance.rs` |
