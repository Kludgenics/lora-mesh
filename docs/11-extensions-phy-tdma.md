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
- **Transmit Power Control (TPC) & Closed-Loop ADR (`LinkTpcOwner`):** Stepping `SX1262` PA from `+22 dBm` (`118 mA`) to `+10..+14 dBm` (`30–50 mA`) or `+2 dBm` (`~18 mA`) cuts TX energy `58–85%` and mitigates near-far desensitization and co-channel interference.
  - **Closed-Loop TX→ACK Causality & Asymmetric-Link Protection (`crates/meshanthrope-core/src/agent/link_tpc.rs`, `formal/quint/link_tpc_adr.qnt`):** Unicast TPC feedback is armed only upon an **accepted** unicast TX (`awaitingUnicastAck` + generation counter `activeTxGen`); rejected TX attempts (`RegulatoryGate`/`OutputSink` backpressure) and stale, duplicate, or wrong-peer ACKs mutate zero TPC state (`AGENTS.md` §5.5). Stepping down requires explicit **peer-reported uplink SNR** (`adr_tpc_byte != 0` in single-radio `LinkAck`) — never local downlink RX SNR — so an asymmetric hilltop-to-leaf link cannot blackhole the leaf's uplink. An ACK with `adr_tpc_byte == 0` clears `consecutiveMisses` and decays PER, but resets `goodFrames = 0` and never steps down power. When talking to an SX1302 concentrator peer (`isConcentratorPeer`), single-radio `LinkTpcOwner` holds full legal power and leaves off-channel backoff strictly to `decode_concentrator_adr_tpc` (zero double-backoff).
  - **Integer EWMA/PER, Safe ADR-Before-TPC Hysteresis & Proactive Brownout Step-Up:** Exact `#![no_std]` integer EWMA (`alpha = 1/2`, truncating toward zero) tracks uplink SNR and PER (1 missed ACK raises PER to `500 permille`, decaying `500 -> 250 -> 125 -> 62 -> 31 (> 20) -> <= 15` over ACKs, blocking step-down until `<= 20 permille`). Per-tier demod floors (`base = 0 dB`, `fast = +4 dB` / `+16 qdb`, margin `+6.0 dB` / `+24 qdb`) prevent simultaneous ADR promotion and PA step-down: on the 4th qualifying ACK in `ADR_TIER_BASE`, if `SNR_ewma >= +10 dB` (`+40 qdb`), `LinkTpcOwner` promotes `ADR_TIER_BASE -> ADR_TIER_FAST` **first** while holding TX power constant; otherwise (`>= +6 dB` / `+24 qdb`), it steps down by `2 dB` (`200 cb`) bounded by `[200 cb (+2 dBm), min(configured_max_power_cb, reg_max_power_cb)]`. Dropping below `+7 dB` (`+28 qdb`) on `ADR_TIER_FAST` demotes back to `ADR_TIER_BASE`. To prevent brownout fade traps under alternating `1 miss` + `1 weak-SNR ACK`, any non-concentrator ACK whose `SNR_ewma < +2.0 dB` (`+8 qdb`) immediately demotes to `ADR_TIER_BASE` and proactively steps TX power **UP** by `STEP_CB` (clearing `leaseOverrideActive` upon reaching full legal power).
  - **Dynamic Sub-Band Ceilings, `PhyLease` Clamps & Fast Restore:** Switching regulatory sub-band (e.g., EU868 `h1.7` `+27 dBm` <-> `h1.4` `+14 dBm`) immediately clamps `currentPowerCb <= fullLegalPowerCb(regMaxPowerCb)` (and restores to `newFull` if in fail-restore or concentrator mode). Peer-proposed `PhyLeaseBody.tx_pwr_dbm` clamping (`LinkTpcOwner::{apply_phy_lease_power_cb, apply_phy_lease_tx_pwr_dbm}` -> `[200 cb, fullLegalPowerCb]`, resetting hysteresis/miss counters) is owner-ready and Quint+Kani+ITF verified; wiring it to the inbound `MsgType::PhyLease` RX handler remains an explicit follow-up (documented in `crates/meshanthrope-core/ARCHITECTURE.md`). Reaching `>= 2` consecutive missed ACKs/retries, link/lease timeout, peer switch, `DeepSleep`, `cold_boot()`, or `reset()` immediately restores full legal TX power and `ADR_TIER_BASE`, clearing all volatile TPC/EWMA/lease state atomically (`AGENTS.md` §5.4).
  - **Safety Bypass & Admitted Radio Boundary:** Broadcast beacons, discovery adverts, and `P0Sos` frames ALWAYS transmit at full legal power without arming/consuming `awaitingUnicastAck` or altering unicast TPC state. Every emitted `NodeOutput::RadioTx` (and `meshanthrope-device::radio_bridge::TxFrame`) carries regulatory-admitted `tx_power_cb: i16` minted strictly from `AdmittedTx` (`RegulatoryGate::admit_tx`). `PhyLease` always returns to `fallback_ch` on `2` missed ACKs, `lease_ttl_ms`, or `DeepSleep`.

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
| **Part 2b — Quint + ITF** | `formal/quint/lora_reconcile.qnt`, `formal/quint/link_tpc_adr.qnt` | `advanceCrystalDrift`, `recoverOnDiscovery`, `prop_rendezvous_no_deadlock`, `inv_regulatory_airtime_safe`; `LinkTpcOwner` closed-loop TPC/ADR (`inv_power_within_legal_bounds`, `inv_safety_bypass_always_full_power`, `inv_misses_restore_full_power`, `inv_deep_sleep_clears_volatile_tpc`, `witness_link_tpc_adr`) |
| **Part 2c — Kani (`#![no_std]`)** | `crates/meshanthrope-core/src/kani_proofs.rs` | `proof_check_tx_legal_eu868_all_subbands_and_us915_dwell`, `proof_sram_budgets_and_ulp_wake_boundary`, `proof_link_tpc_owner_bounds_bypass_restore_and_reset` |
| **Part 3 — Rust Core & Sim** | `crates/meshanthrope-core/src/{codec,regulatory,discovery,sram}.rs`, `crates/meshanthrope-core/src/agent/link_tpc.rs`, `crates/meshanthrope-device/src/radio_bridge.rs`, `crates/mesh-sim/src/{radio,sim_ether,protocols}.rs` | `MsgType::PhyLease`, `--features "ext1,ext2,ext3"`, `PhyLease` state, `LinkTpcOwner`, `NodeOutput::RadioTx { tx_power_cb }`, `TxFrame::tx_power_cb`, per-frame `SimEther` `delta_db` & SX1262 PA power curve, drift guard fallback |
