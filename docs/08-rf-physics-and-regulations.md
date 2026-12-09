# 08 — Non-Cheating RF Physics and Regional RF Regulations (EU868 vs. US915)

> [!NOTE]
> **Navigation:** [Architecture MOC](./README.md) · Previous: [SRAM Budgets & Memory Safety](./07-sram-budgets-and-memory-safety.md) · Next: [Formal Verification & Quint Bridge](./09-formal-verification-and-quint-bridge.md) · Related: [Extensions: PHY & TDMA](./11-extensions-phy-tdma.md)

---

## 1. What It Is

Meshanthrope couples a **non-cheating physical RF channel model** in `crates/mesh-sim/src/radio.rs` with a **fail-closed statutory compliance gate** (`check_tx_legal` and `validate_rf_compliance`) in `crates/meshanthrope-core/src/regulatory.rs` using pure integer/fixed-point arithmetic (`centibels` `0.01 dB`, `toa_us`).

### 1.1 Non-Cheating Physical RF Channel (`crates/mesh-sim/src/radio.rs`)

All three benchmarked protocols (`ManagedFlooding`, `MeshCore`, `AnchorBeaconed`) execute over the exact same physical radio model with **zero protocol shortcuts**:

1. **Variable SNR-Margin Capture & Preamble/Payload Overlap:**
   - Interferer overlapping during the 8-symbol preamble (`t < start_ms + t_pre_ms`): requires **`6.0 dB` SIR** to capture/survive.
   - Interferer arriving *after* preamble lock (`t >= start_ms + t_pre_ms`): required capture SIR scales smoothly with target SNR margin above the demodulation floor:
     $$\text{req\\_sir} = \max\big(3.0,\\; 6.0 - 0.15 \cdot \operatorname{clamp}(\text{snr\\_margin}, 0.0, 20.0)\big)\text{ dB}$$
   - Imperfect inter-SF cross-correlation rejection follows the Croce et al. SIR matrix (`-8 dB` to `-25 dB`).
2. **Length-Dependent BER / PER (`packet_error_probability`):**
   - Given SNR margin $`m = \text{snr\_sig} - \text{phy.demod\_snr\_db}()`$, symbol error probability $p_{\text{sym}}(m) = 0.5 \cdot \operatorname{erfc}(\sqrt{10^{(m + \Delta_{\text{coding}})/10}})$ yields payload-length-dependent packet loss:
     $$P_{\text{loss}}(\text{SNR}, L) = 1 - \big(1 - p_{\text{sym}}(m)\big)^{N_{\text{sym}}(L)}$$
   - Deterministically seeded per `(tx_id, rx_idx)` so `237 B` `DATA_BUNDLE` frames naturally suffer higher loss on marginal links than `24 B` beacons.
3. **Crystal & Temperature Drift Across Sleep Intervals:**
   - Each node draws crystal tolerance `xtal_ppm` (`±20..50 ppm`) + diurnal thermal offset, using `guard_ms = (2 * ppm * elapsed_s) / 1000 + 2`. Exceeding `guard_ms` causes missed slotted RX and `SyncLostFallback` $\rightarrow$ `UnkeyedDiscovery`.
4. **True Multi-Channel Frequency Tracking & Half-Duplex Deafness:**
   - `AirTransmission.freq_hz` tracks actual hopping channels (`902.3 + ch * 0.2/0.5 MHz` for US915 FHSS; `868.100 MHz` `h1.5` discovery vs. `869.525 MHz` `h1.7` working for EU868) — never collapsing FHSS onto one frequency.
   - **Every** TX (`AnchorBeacon`, `SYNC_CURSOR_REQ`, `DATA_BUNDLE`, `NEG_SYNC_FRAME`, `FerrySync`, `DirectP2p`, `InterAnchorSync`, `MeshCoreRoomPoll` req+resp) passes through `authorize_tx` AND `evaluate_reception` against `active_air` and `radios[rx].tx_busy_until_ms`.
5. **Continuous/Interpolated Mobility Link Updates:** RF profiles interpolate continuously/per-5 s bucket rather than 3 static coarse snapshots.

### 1.2 Semtech SX1261/2 CSS & FSK Time-on-Air (`toa.rs`)

Using $IH = 0$, $CRC = 1$, $CR = 4/5$, $N_{\text{pre}} = 8$, $DE = 1$ iff $T_{\text{sym}} \ge 16.38\text{ ms}$:

| Profile | SF / BW (kHz) | $T_{\text{sym}}$ (ms) | DE | 24 B ToA (ms) | 32 B ToA (ms) | 237 B ToA (ms) | 12 Cells @ 60–120 s Beacon % |
|---|---|---|---|---|---|---|---|
| **FSK 300 kbps** | GFSK / 300k | — | — | `0.85` | `1.07` | `6.53` | Local Ext 1 burst only |
| **FSK 50 kbps** | GFSK / 50k | — | — | `5.12` | `6.40` | `39.20` | Local Ext 1 burst only |
| **ShortTurbo** | SF7 / 500 | `0.256` | `0` | `15.42` | `17.98` | `93.50` | **`0.308%–0.360%`** (US915 DTS) |
| **ShortFast** | SF7 / 250 | `0.512` | `0` | `30.85` | `35.97` | `187.01` | **`0.308%–0.480%`** (8@60s / 12@90–120s) |
| **SF8 / 250** | SF8 / 250 | `1.024` | `0` | `56.58` | `66.82` | `327.94` | **`0.283%–0.334%`** (6@120s) |
| **SF7 / 125** | SF7 / 125 | `1.024` | `0` | `61.70` | `71.94` | `374.02` | **`0.308%–0.360%`** (6@120s) |
| **MeshCore US** | SF7 / 62.5 | `2.048` | `0` | `123.39` | `143.87` | `748.03` | **FAILS at full MTU** (`237 B` > `400 ms` US915 dwell; ≤ ~`120 B` payloads fit) |
| **LongFast** | SF11 / 250 | `8.192` | `0` | `370.69` | `411.65` | `1,968.13` | **FAILS** (`1.853%–8.233%`; `>400 ms` dwell) |
| **SF11 / 125** | SF11 / 125 | `16.384` | `1` | `823.30` | `987.14` | `4,673.54` | **FAILS** (`4.116%–19.743%`; 1 cell `>1%`) |

### 1.3 Regional RF Regulations (`EU868` vs. `US915`, `regulatory.rs`)

- **EU868 (`ETSI EN 300 220` / `CEPT ERC/REC 70-03 Annex 1`, `EuSubBand`):**
  - `H1_3` (`863.0–865.0 MHz`): `0.1%` DC (`3.6 s/hr`), `+14 dBm` ERP.
  - `H1_4` (`865.0–868.0 MHz`): `1.0%` DC (`36 s/hr`), `+14 dBm` ERP.
  - `H1_5` (`868.0–868.6 MHz`, `600 kHz`): `1.0%` DC (`36 s/hr`), `+14 dBm` ERP (**Discovery channel `868.100 MHz` `SF7/125`**).
  - `H1_6` (`868.7–869.2 MHz`): `0.1%` DC (`3.6 s/hr`), `+14 dBm` ERP.
  - `H1_7` (`869.4–869.65 MHz`, **`250 kHz` wide**): **`10.0%` DC (`360 s/hr`)**, **`+27 dBm` (`500 mW`) ERP** (**Primary working channel `869.525 MHz` `SF7/250`**; `500 kHz` `ShortTurbo` is **illegal** here).
- **US915 (`FCC 47 CFR §15.247`, `902–928 MHz`, `UsMode`):**
  - `Fhss50Ch` (`BW < 250 kHz`, `>= 50` hop ch): `<= 400 ms` dwell / 20 s, `+30 dBm` conducted / `+36 dBm` EIRP.
  - `Fhss25Ch` (`250 <= BW <= 500 kHz`, `>= 25` hop ch): `<= 400 ms` dwell / 10 s, capped at **`+24 dBm` conducted**.
  - `Dts500k` (`6 dB BW >= 500 kHz`): zero dwell limit, `+30 dBm` conducted / `+36 dBm` EIRP, PSD `<= +8 dBm / 3 kHz`.
- **Fail-Closed `check_tx_legal`:** Rejects `SimRegime::Unknown`, out-of-band frequencies, excessive ERP/EIRP, EU868 sub-band duty-cycle exhaustion, US915 `> 400 ms` dwell, non-hopping `< 500 kHz` on US915, and `P2` traffic when `util >= 40%` or remaining bucket `< 30%`.

---

## 2. How It Fits Together

```mermaid
flowchart TD
    REQ["Tx Request (Sim or Firmware)<br/>(Region, Freq, BW, ToA, Power, Gain, Prio)"] --> GATE["meshanthrope_core::regulatory::check_tx_legal()"]
    GATE -->|"Unknown / Out-of-Band / Over-ERP /<br/>>400ms Dwell / DC Exhausted"| REJ["FAIL CLOSED: Reject TX<br/>(0 RF Violations Allowed)"]
    GATE -->|"Legal TX + Bucket Deducted"| AIR["mesh-sim::radio::evaluate_reception()<br/>(Active Air Matrix)"]
    AIR -->|"Check Half-Duplex tx_busy + Drift Guard"| CAP["Preamble-Aware Variable SIR Capture<br/>+ Inter-SF Rejection"]
    CAP -->|"Margin Above Floor"| PER["Length-Dependent BER/PER<br/>P_loss(SNR, payload_len)"]
```

---

## 3. Why It Is There & Why It Is Important

- **Eliminates Simulator "Cheating":** Without length-dependent PER, preamble-aware capture, FHSS frequency tracking, crystal drift, and `evaluate_reception` on every TX, a simulator artificially inflates `237 B` `DATA_BUNDLE` success over marginal links and hides alligator-link/collision failures.
- **Prevents Illegal RF Firmware:** Single-channel `LongFast` (`SF11/250`, `1,968.13 ms`) is legally invalid on both US915 (`> 400 ms` dwell, `< 500 kHz` DTS) and EU868 `1%` sub-bands (`SF11/125` single 60 s beacon `> 1%`). Embedding `check_tx_legal` in `meshanthrope-core` guarantees both simulator and MCU fail closed.

---

## 4. System Impact

- **Beacon Overhead:** Strictly `< 0.5%` (`MAX_BEACON_AIRTIME_PERMILLE = 5`) on `SF7/250`, `SF7/500`, `SF8/250`, and `SF7/125`.
- **Link Budget vs. ToA:** `SF7/250` (`-121.5 dBm` RX sensitivity, `187.01 ms` / `237 B`) sacrifices only `10 dB` vs. `SF11/250` (`1,968.13 ms`) while delivering **$10.5\times$ shorter ToA**, cutting half-duplex repeater blindness by an order of magnitude.

---

## 5. How the 3 Parts Connect

| Verification / Code Layer | Artifact | Exact Targets & Cross-References |
|---|---|---|
| **Part 1 — Human Spec** | `docs/08-rf-physics-and-regulations.md` | Non-cheating RF channel equations, CSS/FSK ToA table, EU868/US915 policy bounds |
| **Part 2a — Alloy 6.2.0** | `formal/alloy/lora_regulatory_policy.als` | `check Eu868H17RejectsShortTurbo`, `check Us915RejectsSingleChLongFast`, `check Eu868TightSubBandsRejectSf11_125`, `check Fsk300kRejectedInEuH17`, `run witness_eu868_h17_shortfast`, `run witness_us915_compliant_pair`, `run witness_ext1_fsk_and_2g4` |
| **Part 2b — Quint + ITF** | `formal/quint/lora_reconcile.qnt` | `inv_regulatory_airtime_safe`, `inv_beacon_airtime_under_half_pct`, `MAX_US_FHSS_DWELL_MS`, `US_FHSS_NUM_CHANNELS` |
| **Part 2c — Kani (`#![no_std]`)** | `crates/meshanthrope-core/src/kani_proofs.rs` | `proof_regulatory_rf_policy_bounds`, `proof_check_tx_legal_fail_closed_and_bounds`, `proof_check_tx_legal_eu868_all_subbands_and_us915_dwell` |
| **Part 3 — Rust Core & Sim** | `crates/meshanthrope-core/src/{regulatory,toa}.rs`, `crates/mesh-sim/src/radio.rs` | `check_tx_legal`, `validate_rf_compliance`, `packet_error_probability`, variable SIR capture, crystal/temp drift, FHSS channel `freq_hz` |
