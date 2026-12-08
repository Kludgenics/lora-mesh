# 12 — LoRaWAN Concentrator (`SX1302`/`SX1303`) Integration Plan and Feasibility

> [!NOTE]
> **Navigation:** [Architecture MOC](./README.md) · Previous: [Extensions: Pairwise PHY & TDMA](./11-extensions-phy-tdma.md) · Related: [RF Physics & Regulations](./08-rf-physics-and-regulations.md) · [Power & Board Profiles](./06-power-sleep-locks-amnesia-ulp-and-boards.md)

---

## 1. What It Is

This specification evaluates Semtech **`SX1302`/`SX1303` + `SX1250`** multi-channel, multi-SF LoRaWAN concentrators as **Tier 1 Anchor/Oracle Gateways** in Meshanthrope — contrasting why they fail in Meshtastic-style flooding while unlocking high-value roles in Meshanthrope, and explicitly documenting hard physical and regulatory impossibilities.

### 1.1 Why LoRaWAN Concentrators Fit Poorly with Meshtastic Flooding

1. **7 of 8 Demodulators Sit Idle:** Meshtastic operates on a single fixed channel and spreading factor (e.g., `LongFast` `SF11/250 kHz`), leaving the `SX1302`'s `8 × 125 kHz` multi-SF LoRa demodulators mostly unused.
2. **Inverted-IQ Mismatch:** Standard LoRaWAN concentrator HALs default to **inverted IQ** (`iq_inverted = true`) on uplink/downlink splits, which is incompatible with standard peer-to-peer LoRa IQ unless baseband polarity is explicitly reconfigured.
3. **Single Half-Duplex TX Chain Deafness:** `SX1302`/`SX1303` pairs with a single `SX1250` TX RF path behind an antenna switch. During a single `1.97 s` Meshtastic `LongFast` rebroadcast (`237 B`), **all 8 RX channels go completely deaf**, dropping concurrent incoming traffic.

### 1.2 High-Value Meshanthrope Concentrator Roles

| Concentrator Capability | Meshanthrope Anchor / Oracle Integration | Concrete Benefit |
|---|---|---|
| **8 × `125 kHz` Multi-SF (`SF5–SF12`) Demodulators** | Dedicate **1 × `125 kHz` IF channel permanently** to unkeyed regional discovery (`868.100 MHz` EU `h1.5` or `906.875 MHz` US); dedicate the remaining **7 × `125 kHz` channels** to parallel multi-leaf `SYNC_CURSOR_REQ` / `NEG_SYNC_FRAME` ingestion (`SF7–SF10`) | **Eliminates the `T_disc_dwell = 1,000 ms` deaf-repeater window** (`0%` retuning loss on `JOIN_REQ`) and ingests 7 simultaneous leaf uplinks |
| **1 × High-Speed LoRa (`125/250/500 kHz`) + 1 × `(G)FSK` Demodulator** | Run the primary working cell (`SF7/250` `ShortFast` or `SF7/500` `ShortTurbo`) AND an Extension 1 `(G)FSK 50 kbps` pairwise burst channel simultaneously with discovery | Zero frequency-hopping retune overhead for pairwise `ext1` bursts |
| **`LR1121` Asymmetric `LR-FHSS` (`DR8–DR11`) Ingestion** | Leaves/ferries with `LR1121` transmit dense `P0` emergency uplinks via frequency-hopped `LR-FHSS`; `SX1302`/`SX1303` base stations demodulate them alongside standard LoRa | Dramatically lowers capture collisions during mass-casualty/SAR bursts |
| **`SX1303` Fine-Timestamp Hardware** | 3+ ridge `SX1303` anchors record sub-microsecond arrival timestamps on `Class A/B` leaf frames | Enables **GPS-free TDOA geolocation** while leaves keep GNSS powered off (`0.22 mAh/day`) |

### 1.3 Solar & Power Sizing for Concentrator Anchors

- **MCU-Hosted `SX1302`/`SX1303` (SPI to `STM32`/`nRF`/`ESP32`):** Module draws `~60 mA @ 3.3 V` (`17 mA` `1.2 V` core @ 25°C + `SX1250`), totaling **`4.75 Wh/day` (`~1,284 mAh/day` @ 3.7 V)** $\rightarrow$ **`25–40 W` solar panel + `20–30 Ah` @ 3.2 V LiFePO4** (`13–20` days zero-sun autonomy; enforce `< 0 °C` LiFePO4 charge cutoff).
- **Linux-SBC-Hosted `SX1302`/`SX1303` (IP/MQTT Backhaul Gateway):** Concentrator (`4.75 Wh/day`) + SBC (`~24.0 Wh/day`) + DC-DC loss = **`~29–33 Wh/day` (`~7,800–8,900 mAh/day` @ 3.7 V)** $\rightarrow$ **`50–100 W` solar panel + `12.8 V 20–30 Ah` LiFePO4** (`8–12` days autonomy).

### 1.4 Hard Physical & Regulatory Impossibilities (Non-Negotiable Constraints)

> [!WARNING]
> The following concentrator modes are **physically or legally impossible** and MUST NOT be promised in Meshanthrope deployments:
> 1. **No Simultaneous Co-Band TX+RX:** Because `SX1302`/`SX1303` uses a single TX/RX antenna switch, **every anchor TX (`DATA_BUNDLE` / beacon) still deafens all 8 RX channels**. Full-duplex TX+RX with separate antennas and `> 50 dB` cavity duplexers is physically impossible inside the `250 kHz`-wide EU868 `h1.7` slice.
> 2. **Only 1 × `250/500 kHz` Channel:** `SX1302` silicon contains `8 × 125 kHz` LoRa demodulators, **only 1** `125/250/500 kHz` single-SF LoRa demodulator, and **1** `(G)FSK` demodulator. It **cannot** receive 8 parallel `ShortFast` (`250 kHz`) or `ShortTurbo` (`500 kHz`) channels simultaneously.
> 3. **No Sub-Band Duty-Cycle Bypass:** Concentrators on EU868 remain strictly bound by `ERC/REC 70-03` TX duty-cycle caps (`10%` in `h1.7`, `1%` in `h1.4/h1.5`), though splitting RX across `h1.4`/`h1.5` (`125 kHz`) and TX on `h1.7` (`250 kHz`) maximizes legal airtime.
> 4. **No `2.4 GHz` Support:** `SX1302`/`SX1303` + `SX1250` are sub-GHz only (`150–960 MHz`). `LR1121` `2.4 GHz` bypass links (`ext1`) require a dedicated `2.4 GHz` transceiver at the anchor.

---

## 2. How It Fits Together

```mermaid
flowchart TB
    subgraph LEAVES["Tier 2 Leaves & Ferries"]
        L_DISC["New Leaf: JOIN_REQ<br/>(868.100 / 906.875 MHz, 125 kHz)"]
        L_WORK["Working Leaves: SYNC_CURSOR_REQ<br/>(7x 125 kHz SF7-SF10 or 1x 250/500 kHz)"]
        L_FSK["Ext 1 High-SNR Pair: (G)FSK 50 kbps"]
        L_FHSS["LR1121 Emergency Leaf: LR-FHSS P0"]
    end

    subgraph CONC["SX1302/SX1303 Concentrator Anchor (MCU-Hosted 4.75 Wh/day)"]
        CH0["IF0 (125 kHz): Permanent Discovery RX<br/>(0 ms Deaf Window)"]
        CH17["IF1-IF7 (125 kHz): Parallel Multi-Leaf<br/>& LR-FHSS Ingestion"]
        CHHS["1x 250/500 kHz + 1x FSK Demod"]
        TS["SX1303 Fine Timestamp (TDOA)"]
        TXSW["Single Half-Duplex TX Chain (SX1250)<br/>Deafens All RX During Anchor TX!"]
    end

    L_DISC --> CH0
    L_WORK --> CH17
    L_WORK --> CHHS
    L_FSK --> CHHS
    L_FHSS --> CH17
    CH17 --> TS
    CH0 & CH17 & CHHS --> CORE["meshanthrope-core<br/>check_tx_legal() + MMR/Negentropy"]
    CORE --> TXSW
```

---

## 3. Why It Is There & Why It Is Important

- **Solves the Single-Radio Discovery/Working Bottleneck:** Standard single-radio anchors go deaf on the working channel for `1,000 ms` during discovery dwell (`T_disc_dwell`) and deaf to discovery during working bursts. Parking `IF0` permanently on the discovery channel removes that tradeoff at ridge hubs.
- **Prevents Hardware Mis-Engineering:** Explicitly documenting the `1 × 250/500 kHz` channel cap, single-PA TX deafness, EU868 duty-cycle ceiling, and absence of `2.4 GHz` prevents future firmware/hardware designs from assuming impossible concentrator modes.

---

## 4. System Impact

- **Airtime & Scalability:** Multi-channel RX ingestion lets 7+ leaves submit `SYNC_CURSOR_REQ` or `P0` `LR-FHSS` uplinks simultaneously on distinct `125 kHz` channels, while TX scheduling still passes through `meshanthrope-core`'s `check_tx_legal` token buckets (`10%` `h1.7` / `1%` `h1.5` / `400 ms` US915).
- **Power & Cost:** Only 2–3 primary ridge hubs need `SX1302`/`SX1303` (`25–40 W` solar); secondary relays stay on ultra-lean `nRF52840 + SX1262` (`5 W` solar, `155.9 mAh/day`).

---

## 5. How the 3 Parts Connect

| Verification / Code Layer | Artifact | Exact Targets & Cross-References |
|---|---|---|
| **Part 1 — Human Spec** | `docs/12-lorawan-concentrator-plan.md` | `SX1302`/`SX1303` channel split, `LR-FHSS`, `TDOA`, solar budgets, and 4 hard impossibilities |
| **Part 2a — Alloy 6.2.0** | `formal/alloy/lora_topology_and_bridge.als`, `formal/alloy/lora_regulatory_policy.als` | `check DiscoveryAndWorkingChannelSeparated`, `LegalChannelPlan` EU868/US915 sub-band limits (still binding on concentrators) |
| **Part 2b — Quint + ITF** | `formal/quint/lora_reconcile.qnt` | `inv_regulatory_airtime_safe`, `inv_beacon_airtime_under_half_pct` |
| **Part 2c — Kani (`#![no_std]`)** | `crates/meshanthrope-core/src/kani_proofs.rs` | `proof_check_tx_legal_eu868_all_subbands_and_us915_dwell`, `proof_regulatory_rf_policy_bounds` |
| **Part 3 — Rust Core & Sim** | `crates/meshanthrope-core/src/regulatory.rs`, `crates/mesh-sim/src/{radio,protocols}.rs` | `check_tx_legal` sub-band/dwell enforcement, half-duplex TX deafness constraint on single-PA anchors |
