# 02 — P2P Flows, ATAK-CoT, and Mobile DTN Ferrying

> [!NOTE]
> **Navigation:** [Architecture MOC](./README.md) · Previous: [Architecture & Reconciliation](./01-architecture-and-reconciliation.md) · Next: [Bridge Scoping & Protocol Evolution](./03-bridge-scoping-and-evolution.md) · Related: [Identity & Crypto](./04-identity-ownership-and-crypto.md)

---

## 1. What It Is

Meshanthrope supports four operational traffic flows inside the `237 B` inner MTU without requiring continuous global flooding:

1. **Direct 1-Hop P2P (`MsgType::DirectP2p = 0x07`):**
   - Triggered only when `dst_node` is in the sender's bounded neighbor cache (`8–16` entries) with **`age_s <= 180`** and **`link_margin >= +6 dB`** above the active SF demodulation floor (e.g., `SNR >= -1.5 dB` for `SF7`).
   - Uses `HopLimit = 0` (`no_rebroadcast`) and awaits a `LinkAck` within `T_ack = 2 * T_pkt + 150 ms`. On ACK timeout, the sender immediately falls back to its highest-bidirectional-SNR Anchor repeater (at most **one** direct attempt per miss).
2. **Anchor-Assisted Delivery & Hysteresis-Gated Anchor Selection:**
   - Leaves switch primary anchor from $R_{\text{cur}}$ to $R_{\text{cand}}$ only if $\text{SNR}(R_{\text{cand}}) \ge \text{SNR}(R_{\text{cur}}) + 4.0\text{ dB}$ for 2 consecutive beacons (or $T_{\text{dwell}} \ge 30\text{ s}$), OR if $R_{\text{cur}}$ misses 2 beacons, OR if `uplink_ok_ewma` drops due to asymmetric uplink failure (alligator-link avoidance).
3. **ATAK / Cursor-on-Target (`TAKPacketV2` + Channel-Synced Custom DEFLATE `dict_id`) & In-Place PLI Coalescing:**
   - XML-to-`TAKPacketV2` translation runs on the EUD/companion app, while short-string / CoT payload compression uses a zero-heap `#![no_std]` DEFLATE inflater (adapted from Rodie `OD-103`, **no on-device `zstd`**) backed by a compiled-in `.rodata` baseline (`dict_id = 0`) or a `ScopedAead`-encrypted, channel-synced `RecordKind::CompressionDict` (`160 B` packed 4-bit canonical Huffman lengths + zero-window-RAM `preset_dict: &[u8]` back-references, Kraft-validated via `validate_tree_lengths` with `dict_id == 0` non-circularity)—yielding **`~65–90 B` median** payloads (`<= 195 B` strict cap + `1 B` flags inside `41 B` scoped AEAD `196 B` budget) decodable standalone on `nRF52840` (`~64 B` stack, `0 B` heap).
   - **Latest-Wins PLI Coalescing (`anchor_latest_pli`):** Queued and reconciled PLIs are keyed by `(origin_node, cot_uid)` and replaced **in-place** before TX and during `NEG_SYNC`, so obsolete coordinates are never transmitted over the air (`TAK_TEAM` never maps to `GlobalBackhaul`).
4. **TTL-Bounded Encrypted Mailboxes (`MsgType::MailboxIndex = 0x06`) & Mobile DTN Ferrying:**
   - **Blinded Tag:** $`\text{recipient\_tag} = \text{Trunc}_{64}(\text{HMAC-SHA256}(K_{\text{hint\_epoch}}, \text{dst\_pubkey} \parallel \text{epoch}))`$ keeps repeaters blind to `dst_pubkey`.
   - **Two Bloom Profiles (`mailbox.rs`):**
     - `RecipientBloom64` (`8 B = 64 bits`, $n \le 8$, $k = 5$, $`p \approx 2.17\%`$) embedded in `32 B` Extended Beacons.
     - `RecipientBloom640` (`80 B = 640 bits`, $n \le 64$, $k = 7$, $`p \approx 0.819\%`$) inside `MAILBOX_INDEX` (`113–133 B <= 237 B`).
   - **Mobile DTN Ferry (`FerrySync`):** Vehicle nodes (`MobileFerry`) actively schedule `NEG_SYNC_FRAME` (`0x61`) + chunked `DATA_BUNDLE` exchanges via `authorize_tx` and `evaluate_reception` whenever entering partitioned anchor cells, merging disconnected cell histories order-independently while preserving immutable `(origin_node, msg_id)` and `via_mqtt` provenance.

---

## 2. How It Fits Together

```mermaid
flowchart TB
    A["Leaf A"] -->|"Neighbor Cache: age <= 180 s<br/>and SNR >= floor + 6 dB"| D["Direct 1-Hop P2P<br/>(MsgType::DirectP2p, HopLimit=0)"]
    D -->|"LinkAck OK"| B["Leaf B"]
    D -->|"ACK Timeout (2*T_pkt + 150 ms)"| R1["Fallback: Best Bidirectional Anchor R1"]
    A -->|"Stale / Shadowed / Sleeping"| R1
    R1 -->|"B in Cell (Beacon Hint / MailboxIndex)"| B
    R1 -.->|"Partitioned Island: FerrySync (NEG_SYNC_FRAME)"| F["Mobile DTN Ferry"]
    F -.->|"Chunked DATA_BUNDLE"| R2["Remote Anchor R2"]
    R2 -->|"1 RTT SYNC_CURSOR_REQ"| B
```

```mermaid
sequenceDiagram
    participant CA as Partitioned Anchor R1
    participant F as Mobile DTN Ferry (F1)
    participant CB as Remote Anchor R2
    participant L3 as Dead-Zone Leaf L3

    CA-->>F: 24 B Beacon (cell_state_fp_R1)
    F->>CA: NEG_SYNC_FRAME (0x61, Scoped Mode 1)
    CA-->>F: Chunked DATA_BUNDLEs (P0/P1, P2 barred if util >= 40%)
    Note over F: Travels across RF dead zone (0 TX)
    CB-->>F: 24 B Beacon (cell_state_fp_R2)
    F->>CB: NEG_SYNC_FRAME (0x61, <= 8 ranges / 12 IDs)
    CB-->>F: NEG_SYNC_FRAME + DATA_BUNDLEs (Bidirectional Merge)
    CB-->>L3: Delivers R1 events (or F1 directly syncs L3 on route)
```

---

## 3. Why It Is There & Why It Is Important

- **Stops Alligator-Link & Stale-Route Stranding:** Unlike MeshCore `ROUTE_TYPE_DIRECT`, leaves never maintain fragile multi-hop source routes. Unlike naive SNR selection, `uplink_ok_ewma` + `DirectP2p` ACK fallback prevents a node from endlessly shouting at a high-power hilltop anchor whose receiver is locally jammed or obstructed.
- **Stops Reconnection PLI Storms:** 30 SAR operators offline for 15 minutes at 30 s PLI cadence generate 900 positions. In-place `anchor_latest_pli` coalescing collapses those 900 entries to **30 current positions** (`~3 KB` vs. `~90 KB`).
- **Fixes Unscheduled/Teleported `FerrySync`:** In earlier simulator versions, `DesEventKind::FerrySync` was dead code that teleported full vectors in one `222 B` TX without `evaluate_reception`. Executing real `NEG_SYNC_FRAME` + chunked `DATA_BUNDLE` frames over `evaluate_reception` makes dead-zone ferry convergence physically truthful.

---

## 4. System Impact

- **Airtime:** Direct 1-hop P2P consumes **0 repeater airtime**. `32 B` Extended Beacons (`35.97 ms` @ `SF7/250`) let `>97.8%` of leaves with empty mailboxes stay silent (`0 B TX`).
- **SRAM:** Bounded neighbor cache (`8–16` entries), bounded `MailboxSlot` array (`16` proof slots / `64–128` anchor slots, `PER_PUBKEY_QUOTA = 4`, `P0_PER_PUBKEY_QUOTA = 2`), and `<= 512`-item ferry reconciliation buffer fit comfortably inside `nRF52840` `256 KB` SRAM.
- **Privacy & Trust:** Repeaters index mailboxes only by HMAC-blinded 64-bit `recipient_tag` and never hold group or P2P decryption keys.

---

## 5. How the 3 Parts Connect

| Verification / Code Layer | Artifact | Exact Targets & Cross-References |
|---|---|---|
| **Part 1 — Human Spec** | `docs/02-p2p-atak-and-ferry.md` | `DirectP2p`, `TAKPacketV2`, `anchor_latest_pli`, `RecipientBloom64`/`640`, `FerrySync` |
| **Part 2a — Alloy 6.2.0** | `formal/alloy/lora_topology_and_bridge.als` | `sig MobileFerry`, `sig BloomHint`, `fact OpaqueRepeaterSecurity`, `check OpaqueRepeaterIsolation`, `run witness_asymmetric_alligator_via_ferry`, `run witness_multi_device_and_shared_owner` |
| **Part 2b — Quint + ITF** | `formal/quint/lora_reconcile.qnt` | `ferryAtCell`, action `moveFerry(targetCell)`, `syncViaNegentropy`, `inv_ferry_and_scope_isolation`, `prop_eventual_convergence` |
| **Part 2c — Kani (`#![no_std]`)** | `crates/meshanthrope-core/src/kani_proofs.rs` | `proof_mailbox_per_pubkey_quota_anti_dos`, `proof_recipient_bloom64_zero_false_negatives`, `proof_databundle_chunk_reassembly_237b_bounds` |
| **Part 3 — Rust Core & Sim** | `crates/meshanthrope-core/src/{mailbox,reconcile,codec}.rs`, `crates/mesh-sim/src/protocols.rs` | `RecipientBloom64`, `insert_mailbox`, `P0_PER_PUBKEY_QUOTA`, `PER_PUBKEY_QUOTA`, `RepTier`, active `DesEventKind::FerrySync`, `DirectP2p` + ACK fallback, `anchor_latest_pli` in-place replacement |
