# 11 — Extensions: Pairwise PHY Adaptation (`ext1`) and DESYNC TDMA (`ext2`)

> [!NOTE]
> **Navigation:** [Architecture MOC](./README.md) · Previous: [Prior Art, Simulation & Optuna](./10-prior-art-simulation-and-optuna.md) · Next: [LoRaWAN Concentrator Plan](./12-lorawan-concentrator-plan.md) · Related: [RF Physics & Regulations](./08-rf-physics-and-regulations.md) · [Power & Board Profiles](./06-power-sleep-locks-amnesia-ulp-and-boards.md)

---

## 1. What It Is

Meshanthrope layers two optional RF/MAC extensions (`ext1` and `ext2` Cargo features in `crates/meshanthrope-core`) atop the baseline two-tier protocol while preserving `237 B` framing and EU868/US915 legality.

### 1.1 Extension 1 (`ext1`): Pairwise PHY Lease & Regulatory Adaptation

- **Mechanism (`MsgType::PhyLease = 0x0B`):** High-SNR neighbors tracking EWMA link telemetry (`snr_ewma_q8`, `rssi_ewma_dbm`, `per_permille`, `link_margin_db`) negotiate a temporary, bounded-TTL **`41 B`** `PHY_LEASE_REQ` / `PHY_LEASE_ACK` (`21 B` hdr + `20 B` lease body: `lease_id`, `target_freq_hz`, `phy_mod`, `sf_or_kbps`, `bw_or_fdev`, `cr_flags`, `tx_pwr_i8`, `lease_ttl_ms <= 4,000 ms`, `fallback_ch`, `reg_policy_id`, `snr_obs_i8`).
- **Supported Modulations & Speedup vs. `LongFast` (`1,968.13 ms` / `237 B`):**
  - `LoRa SF7/250` (`187.01 ms`, **$10.5\times$**), `SF7/500` (`93.50 ms`, **$21.0\times$**, US915 DTS only)
  - `LoRa 2.4 GHz SF7/812.5` on `LR1121` (`57.54 ms`, **$34.2\times$**, bypasses EU868 sub-GHz `1%/10%` duty cycle under EN 300 328)
  - `(G)FSK 50 kbps` (`39.20 ms`, **$50.2\times$**; fits inside `250 kHz` EU868 `h1.7`)
  - `(G)FSK 300 kbps` (`6.53 ms`, **$301.4\times$**; barred in `250 kHz` EU868 `h1.7` due to OBW, legal in US915 DTS / wide EU `h1.4` / `2.4 GHz`)
- **Transmit Power Control (TPC) & Stability:** Stepping `SX1262` PA from `+22 dBm` (`118 mA`) to `+10..+14 dBm` (`30–50 mA`) cuts TX energy `58–70%` and mitigates near-far desensitization. Hysteresis requires `SNR_ewma >= floor + 6.0 dB` and `PER <= 20 permille` over `>= 4` frames; `2` missed ACKs or `lease_ttl_ms` triggers deterministic return to `fallback_ch` (and `PhyLease` always expires across `DeepSleep`).

**Cursor-pull PHY selection.** The cursor request travels on the base PHY and carries an alternate reply PHY only when the estimated sync diff or weak-link fallback justifies it. The requester arms its RX lease after the request actually finishes transmitting, including when the request waited in the control queue. Only a unicast cursor request addressed to the serving node can authorize an alternate-PHY burst. The responder binds that authorization to the requester's node ID and a deadline, and every transmission still passes the regional airtime and power checks. An accepted non-final chunk from the matching peer renews the receive window even while bundle reassembly is incomplete. Once a complete at-head reply arrives, any remaining post-beacon snoop uses the base PHY.

### 1.2 Extension 2 (`ext2`): Selective Info-Class Beaconing, DESYNC TDMA, and Radio Silicon

- **Selective Info-Class Superframe & `CLASS_SCHED_IE` (`10 B`):** Separates `Class A` Cell Health (`24 B`, `60–120 s`), `Class B` ATAK-CoT/PLI (`15–30 s` only when `active_pli > 0`), `Class C` Mailbox `RecipientBloom64` (`32 B` even epochs), and `Class D` DTN Bulk (`P2`, barred when `util >= 40%` or `DC < 30%`).
- **DESYNC Distributed TDMA:** `6–12` anchors update cyclic phases $\phi_i \in [0, T_{\text{frame}})$ via $\phi_i' = (1-\alpha)\phi_i + \alpha \frac{\phi_{i-1}+\phi_{i+1}}{2} \pmod{T_{\text{frame}}}$ ($\alpha \in [0.6, 0.9]$) using overheard neighbors or leaf `neighbor_phase_hint`s, converging in $O(N^2)$ frames (~5–15 epochs) without GPS.
- **Crystal-Drift Guard Bands (`T_guard`):**
  - `±20 ppm`: `4.40 ms` (`60 s`), `6.80 ms` (`120 s`), `26.00 ms` (`600 s`), `146.00 ms` (`3,600 s`).
  - `±50 ppm`: `8.00 ms` (`60 s`), `14.00 ms` (`120 s`), `62.00 ms` (`600 s`), `362.00 ms` (`3,600 s`).
  - Missing `K = 3` beacons or exceeding `max_guard_ms` triggers `SyncLostFallback` $\rightarrow$ `UnkeyedDiscovery`.
- **Transceiver Hardware Mapping:**
  - `SX1262`/`SX1268`: `150–960 MHz` (`SX1268`: `410–810 MHz`), hardware CAD/WoR (`SetRxDutyCycle`), `(G)FSK 300 kbps`, `T_S_OSC = 150 us`, `T_S_FS = 40 us`, `T_S_HOP = 30 us` (`~1.0–1.5 ms` SPI retune; `15–20 ms` lease `start_offset`).
  - `LR1121`: Sub-GHz + `2.4 GHz` LoRa (`BW203/406/812`) + TX-only `LR-FHSS` (`DR8–DR11`, `488 Hz` intra-packet hopping over `137`/`336 kHz` OCW).

---

## 2. How It Fits Together

```mermaid
sequenceDiagram
    participant L as Leaf (SX1262 / LR1121)
    participant A as Anchor Repeater

    Note over L,A: Common DESYNC TDMA Working Slot (e.g. SF7/250)
    L->>A: PHY_LEASE_REQ (41 B, target=FSK 50k/300k or 2.4GHz, ttl<=4000ms)
    A->>A: Validate check_tx_legal() & beacon slot non-overlap
    A-->>L: PHY_LEASE_ACK (41 B, start_offset=20ms)
    rect rgb(235, 248, 240)
        Note over L,A: Adapted Pairwise Window (<= 4,000 ms)
        L->>A: NEG_SYNC_FRAME / KEM_INIT
        A-->>L: Chunked DATA_BUNDLE / KEM_RESP
        L->>A: LEASE_DONE_ACK (or hard TTL expiry)
    end
    Note over L,A: Return to Anchor fallback_ch + SYNC_CURSOR_REQ if needed
```

---

## 3. Why It Is There & Why It Is Important

- **Avoids Lowest-Common-Denominator Airtime Tax:** Without `ext1`, high-SNR hilltop-to-mobile links (`-70 dBm`) crawl at the slowest cell-edge LoRa rate, starving the shared anchor channel and wasting battery.
- **Avoids GPS Dependency & Beacon Collisions:** Without `ext2` DESYNC + drift guard bands, unsynchronized anchors collide on `:00` boundaries and GPS-less leaves lose sync under thermal XTAL drift.

---

## 4. System Impact

- **Throughput & Energy:** Offloading a 6-frame `1,422 B` backlog from `SF7/250` (`1.12 s`) to `FSK 300 kbps` (`39.2 ms`) cuts repeater half-duplex blocking by **`28.6×`**, and makes `13–14`-frame `ML-KEM-768` handshakes take `< 92 ms`.
- **Regulatory Safety:** `PhyLease` cannot bypass EU868 `h1.7` (`250 kHz` cap forbids `ShortTurbo` and `FSK 300k`) or US915 `400 ms` FHSS dwell; invalid leases fail closed before `PHY_LEASE_ACK`.

---

## 5. How the 3 Parts Connect

| Verification / Code Layer | Artifact | Exact Targets & Cross-References |
|---|---|---|
| **Part 1 — Human Spec** | `docs/11-extensions-phy-tdma.md` | `PhyLease`, `FSK 50/300`, `2.4 GHz`, TPC, `CLASS_SCHED_IE`, DESYNC TDMA, drift guard |
| **Part 2a — Alloy 6.2.0** | `formal/alloy/lora_regulatory_policy.als`, `formal/alloy/lora_topology_and_bridge.als` | `Fsk50k`, `Fsk300k`, `Lora2G4`, `check Fsk300kRejectedInEuH17`, `run witness_ext1_fsk_and_2g4`, `check DiscoveryAndWorkingChannelSeparated` |
| **Part 2b — Quint + ITF** | `formal/quint/lora_reconcile.qnt` | `advanceCrystalDrift`, `recoverOnDiscovery`, `prop_rendezvous_no_deadlock`, `inv_regulatory_airtime_safe` |
| **Part 2c — Kani (`#![no_std]`)** | `crates/meshanthrope-core/src/kani_proofs.rs` | `proof_check_tx_legal_eu868_all_subbands_and_us915_dwell`, `proof_sram_budgets_and_ulp_wake_boundary` |
| **Part 3 — Rust Core & Sim** | `crates/meshanthrope-core/src/{codec,regulatory,discovery,sram}.rs`, `crates/mesh-sim/src/{radio,protocols}.rs` | `MsgType::PhyLease`, `--features "ext1,ext2,ext3"`, `PhyLease` state, drift guard fallback |
