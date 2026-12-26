# 24 — Battery Impact Analysis & Parquet/DuckDB Benchmark Methodology

> [!NOTE]
> **Navigation:** [Architecture MOC](./README.md) · Previous: [Embedded Firmware Architecture, Power Hygiene & HW Crypto](./23-firmware-architecture-power-and-hw-crypto.md) · Next: [Device-Layer Sleep States & `mesh-sim` as a Device](./25-task-device-sleep-states-and-sim-as-device.md) · Related: [Power States & Board Profiles](./06-power-sleep-locks-amnesia-ulp-and-boards.md) · [Prior Art, Simulation & Optuna](./10-prior-art-simulation-and-optuna.md) · [LoRaWAN Concentrators](./12-lorawan-concentrator-plan.md)

---

## 1. Executive Summary

Meshanthrope's two-tier architecture intentionally shifts radio duty cycle **off ~190 sleeping battery leaves and onto 6–12 always-on infrastructure anchors**, while using shared [`miser`](https://github.com/mgranberry/miser) / [`meshanthrope-device`](../crates/meshanthrope-device/ARCHITECTURE.md) power-hygiene primitives (`SleepLock` `Light` vs. `Deep`, autonomous `SX1262` continuous RX + MCU Light Sleep, forced-awake `WakeScheduler` job packing, and RC oscillator calibration) across both firmware and `SimDevice`:

| Role | Default Power Mode | Meshanthrope vs. Meshtastic (`ShortFast` SF7/250 kHz) | Primary Driver |
|---|---|---|---|
| **Hilltop Anchor** (`HilltopAnchor`) | Autonomous `SX1262` continuous RX + MCU Light Sleep (`WarmSleep` + `DIO1` wake, applied uniformly across **all** protocols on `RepeaterHilltop`) | **Same idle floor** (`~115–125 mAh/d` `RAK4631` nRF52840, `~125–135 mAh/d` `XIAO ESP32-S3`); **+34% to 4.1× higher** under busy sync bursts; **−9% to −11% lower** under spam storms | Anchors absorb coalesced `DataBundle` catch-up TX (`7–35%` TX DC); decoupling `SX1262` RX (`4.6 mA`) from ESP32-S3 Light Sleep (`0.6 mA`) cuts the ESP32-S3 idle floor by **~6.4×** (`840 → ~130 mAh/d`) |
| **Rooftop Micro-Anchor** (`MicroAnchor`) | Autonomous-RX 1-hop proxy (`PowerSource::Mains`, optional `PowerSource::Battery` + CAD) | **4.3× to 6.2× lower** (`150–230 mAh/d` vs. `929–1,166 mAh/d` on stock always-awake ESP32-S3/Heltec V3 Meshtastic clients) | 0 beacons, 0 flood rebroadcasts (`0.5–2.1%` TX DC) + MCU Light Sleep between `DIO1` packet wakes (`apply_radio_holds = false` keeps RF switch & TCXO live) |
| **Battery Leaves** (Rooftop / Handheld / Indoor `nRF52840`) | Slotted RX / WoR CAD sleep (`PowerSource::Battery`) | **2.6× to 36× lower** in active 300 s bursts (`10–110 mAh/d` vs. `212–453 mAh/d`); **>500× lower** on quiet meshes (`0.22–0.30 mAh/d` vs. `146 mAh/d`) | Sleep-locked radio (`RadioPowerState` + `SleepLockTable`), `0.12–0.29%` TX DC, zero flood relaying, and `WakeScheduler` packing maintenance into forced-awake slots |
| **Mobile Ferry** (`LilyGoTBeam` `ESP32-S3`) | Sleep + periodic ferry sync (`PowerSource::Battery`, external `32.768 kHz` XTAL) | **5.2× to 15.6× lower** (`66–203 mAh/d` vs. `988–1,217 mAh/d`) | Sleeps between opportunistic anchor/leaf sync windows instead of continuous `38 mA` awake RX |

> [!WARNING]
> **Real-World `LongFast` vs. Simulator `ShortFast`:** `mesh-sim` runs all three protocols on `ShortFast` (`SF7/250 kHz`) because `LongFast` (`SF11/250 kHz`, `1,968 ms` per `237 B` frame) violates US915 `400 ms` FHSS dwell limits (`check_tx_legal` blocks it). Against a real-world Meshtastic `ROUTER` running `LongFast` (`~10–20×` longer ToA per rebroadcast), a busy Meshtastic router spends dramatically more time in `+22 dBm` TX, erasing or reversing Meshanthrope's extra anchor TX count.

---

## 2. Energy Model & Hardware Current Profiles

Energy integration splits autonomous radio RX from MCU sleep/clock tiers in [`SimDevice`](../crates/mesh-sim/src/sim_device.rs) and [`NodeRadioState`](../crates/mesh-sim/src/radio.rs) using the board constants in [`boards.rs`](../crates/meshanthrope-core/src/boards.rs):

| Board Target | MCU + Radio | `32k` XTAL | Deep Sleep | MCU Light Sleep | `SX1262` RX | Active MCU (`LowMhz` / `HighMhz`) | `+22 dBm` TX | Autonomous-RX Idle Floor (`0%` TX) |
|---|---|:---:|---:|---:|---:|---:|---:|---:|
| `XiaoNrf52840Sx1262` | `nRF52840` + `Wio-SX1262` | Yes | `1.5 µA` | `5.7 µA` | `4.6 mA` | `1.5 mA` / `1.5 mA` | `118.0 mA` | `~110.5 mAh/d` (`146.4` CPU-awake) |
| `Rak4631WisBlock` | `nRF52840` + `SX1262` | Yes | `2.0 µA` | `5.7 µA` | `4.8 mA` | `1.5 mA` / `1.5 mA` | `118.0 mA` | `~115.3 mAh/d` (`151.2` CPU-awake) |
| `LilyGoTEcho` | `nRF52840` + `SX1262` + E-Ink | Yes | `3.0 µA` | `8.0 µA` | `5.2 mA` | `1.5 mA` / `1.5 mA` | `120.0 mA` | `~125.0 mAh/d` (`160.8` CPU-awake) |
| `XiaoEsp32S3WioSx1262` | `ESP32-S3` + `Wio-SX1262` | **No (RC)** | `15.0 µA` | `600.0 µA` | `4.6 mA` | `16.0 mA` / `30.4 mA` | `150.0 mA` | **`~124.8 mAh/d`** (`840.0` CPU-awake) |
| `HeltecV3` | `ESP32-S3` + `SX1262` + OLED | **No (RC)** | `18.0 µA` | `650.0 µA` | `4.6 mA` | `16.5 mA` / `31.4 mA` | `152.0 mA` | **`~126.0 mAh/d`** (`864.0` CPU-awake) |
| `LilyGoTBeam` | `ESP32-S3` + `SX1262` + GNSS | Yes | `35.0 µA` | `700.0 µA` | `4.6 mA` | `17.0 mA` / `33.4 mA` | `155.0 mA` | **`~127.2 mAh/d`** (`912.0` CPU-awake) |
| `SX1302`/`SX1303` (MCU-hosted) | `STM32`/`nRF`/`ESP32` + `SX1302` | — | — | — | `~60 mA @ 3.3 V` | — | — | `~1,284 mAh/d` @ 3.7 V (`4.75 Wh/d`) |

### Energy Equations

- **Autonomous-RX Infrastructure Nodes** (`RepeaterHilltop` across **all three protocols** and `MicroAnchor` in `AnchorBeaconed`, driven by `SimDevice::estimate_autonomous_rx_mah_per_day`):
  $$\text{mAh/day} = t_{\text{tx,h}} \cdot I_{\text{tx}} + t_{\text{rx,h}} \cdot I_{\text{radio\_rx}} + t_{\text{mcu\_light,h}} \cdot I_{\text{mcu\_light}} + t_{\text{low\_mhz,h}} \cdot I_{\text{mcu\_low}} + t_{\text{high\_mhz,h}} \cdot I_{\text{mcu\_high}}$$
- **Duty-Cycled Leaves / Battery `MicroAnchor` / Mobile Ferry** (`AnchorBeaconed` with `PowerSource::Battery`):
  $$\text{mAh/day} = t_{\text{tx,h}} \cdot I_{\text{tx}} + t_{\text{rx,h}} \cdot (I_{\text{rx}} + 1.5) + t_{\text{wait,h}} \cdot I_{\text{wait}} + t_{\text{cad,h}} \cdot 4.6 + t_{\text{warm,h}} \cdot I_{\text{warm}} + t_{\text{deep,h}} \cdot I_{\text{deep}} + \Delta_{\text{SimDevice\_hooks/boost}}$$

> [!IMPORTANT]
> **Known Model Limitations (`ENERGY_MODEL_LIMITATIONS_NOTE`):** As documented in [metrics.rs](../crates/mesh-sim-scoring/src/metrics.rs#L24-L29), `battery_mah_per_day` integrates TX (including per-frame SX1262 PA current curve), RX, non-overlapping `LowMhz`/`HighMhz` MCU wake bursts, packed `WakeScheduler` hooks, standalone quiet-interval wakes, and sleep states (`WarmSleep` vs. `DeepSleep` gated by `McuSleepCapabilities`); opt-in per-peripheral rail tables (Wi-Fi/Thread/Display/GNSS) are tracked under follow-up task `MA-52`.

### 2.1 Rodie `OD-139` Measured ESP32 RC Clock Drift & BLE Light-Sleep Calibration (MA-66)

Hardware measurements across **`2,898` deduplicated TIMG0 16-cycle `RC_SLOW` (~136 kHz) calibration windows** (`7` overnight runs on `ESP32-C3` against `40 MHz` `XTAL_CLK` in `rodie` `OD-139`) establish why RC-only ESP32 boards (`XiaoEsp32S3WioSx1262`, `HeltecV3`) **cannot** assume `600 µA` BLE Light Sleep:

| Metric (`2,898` Hardware RC Windows, 25–30 s Cadence) | Measured Value | Implication for BLE & LoRa Sleep |
|---|---:|---|
| **`p50(\|residual_ppm\|)` (median step drift)** | **`631.15 ppm`** | **`61.25%` of calibrated 25–30 s intervals exceed Bluetooth's `<= 500 ppm` SCA!** |
| **`p90` / `p95(\|residual_ppm\|)`** | **`2,292.65` / `3,144.65 ppm`** | Running BLE on `RC_SLOW` without a `32.768 kHz` XTAL triggers `ATT error 0x0e` / local connection aborts. |
| **`p99` / `max(\|residual_ppm\|)`** | **`4,603.38` / `6,679.09 ppm`** | `SimDevice::pack_due_hooks` synthesizes Rodie-calibrated RC offsets (`p50 ~ 630 ppm`, `p95 ~ 3,145 ppm`) rather than optimistic `±122 ppm` steps. |

Consequently, ESP32 firmware without an external `32.768 kHz` crystal must select **`LPCLK_SEL_MAIN_XTAL` (`MainXtalDivided`)**, keeping the `40 MHz` main crystal powered during BLE Light Sleep:

| Board Cohort | `32.768 kHz` XTAL | Normal Mesh Sleep Tier | BLE `LowPower` Idle Policy | BLE Connected Idle Draw (`BlePowerMode::LowPower`) |
|---|:---:|---|---|---:|
| **`XiaoNrf52840Sx1262` / `Rak4631WisBlock`** (`nRF52840`) | Yes | **`WarmSleep` (`5.7 µA`, 100% SRAM + `LinkTpcOwner` retained, `0` `DeepSleep` entries)** | `StayConnected` | **`~35.7 µA`** (`+30 µA` over `WarmSleep`, `~0.86 mAh/d`) |
| **`LilyGoTEcho`** (`nRF52840`) | Yes | **`WarmSleep` (`8.0 µA`, 100% SRAM + `LinkTpcOwner` retained)** | `StayConnected` | **`~38.0 µA`** (`+30 µA` over `WarmSleep`, `~0.91 mAh/d`) |
| **`LilyGoTBeam`** (`ESP32-S3`) | Yes | `DeepSleep` (`35.0 µA`, `RtcRetainedState` preserved) when idle | `StayConnected` | **`850 µA`** (`~20.4 mAh/d`; 32k XTAL lets 40 MHz XTAL power down) |
| **`XiaoEsp32S3WioSx1262`** (`ESP32-S3`) | **No (RC)** | `DeepSleep` (`15.0 µA`) / Light Sleep BLE-off (`600–690 µA` w/ flash DPD) | **`DisconnectAfterIdle { 180 s }`** | **`3,700 µA` (`3.7 mA`, `~88.8 mAh/d`)** (`40 MHz` XTAL forced ON; `~17.9 mA` Modem Sleep) |
| **`HeltecV3`** (`ESP32-S3`) | **No (RC)** | `DeepSleep` (`18.0 µA`) / Light Sleep BLE-off (`650 µA` w/ flash DPD) | **`DisconnectAfterIdle { 180 s }`** | **`3,900 µA` (`3.9 mA`, `~93.6 mAh/d`)** (`40 MHz` XTAL forced ON; `~18+ mA` Modem Sleep) |

Additionally, `BlePowerMode::LowPower` keeps `CpuClockProfile::LowMhz` (avoiding the Rodie `OD-139` pitfall where holding `HighMhz` during idle BLE starved `80 MHz` TIMG0 RC calibration and expired `CalibratedGuardState` after `35 s`).

---

## 3. Measured Same-Hardware Head-to-Head Results

All runs below use `mesh-sim benchmark` (`200 nodes`, `300 s`, `ShortFast` `SF7/250 kHz`, Austin terrain, promoted [best_profiles.json](../tools/optuna/best_profiles.json) for the first three scenarios; default profile for `--inject-spammer`).

> [!CAUTION]
> **Always Group by `(role, board, is_micro_anchor)` in `nodes.parquet`:** `RepeaterHilltop` nodes (`4 × RAK4631` + `4 × XIAO ESP32-S3`) use `SimDevice` autonomous-RX Light Sleep **identically across all three protocols**. The 29 rooftop `ESP32-S3`/`HeltecV3` nodes act as `MicroAnchor` infrastructure (autonomous-RX Light Sleep) in `AnchorBeaconed`, whereas in stock `ManagedFlooding` and `MeshCore` they act as always-awake client leaves (`35–36 mA`).

### 3.1 US915 Real Texas MQTT Trace (`sample_us_200n.jsonl`, 180 events)

| Role & Board Cohort (`n`) | Meshanthrope `mAh/d` (`TX%`) | Meshtastic `mAh/d` (`TX%`) | MeshCore `mAh/d` (`TX%`) | Meshanthrope vs. Meshtastic |
|---|---:|---:|---:|---:|
| **Hilltop `RAK4631` (`n=4`)** | **316.64** (`7.35%`) | 237.08 (`4.43%`) | 241.42 (`4.63%`) | `+34%` |
| **Hilltop `XIAO ESP32-S3` (`n=4`)** | **428.13** (`8.28%`) | 294.84 (`4.44%`) | 290.06 (`4.63%`) | `+45%` (down from `1,069` pre-Light-Sleep!) |
| **Rooftop `MicroAnchor` S3/HV3 (`n=29`)** | **183.59** (`1.26%`) | 971.64 (`4.33%`) | 852.42 (`0.03%`) | **`5.3×` lower** |
| **Rooftop Battery Leaf nRF (`n=29`)** | **10.21** (`0.12%`) | 262.50 (`4.32%`) | 146.95 (`0.02%`) | **`25.7×` lower** |
| **Handheld Outdoor Leaf nRF (`n=61`)** | **11.78** (`0.13%`) | 262.91 (`4.12%`) | 152.69 (`0.02%`) | **`22.3×` lower** |
| **Indoor Leaf nRF (`n=68`)** | **9.90** (`0.14%`) | 250.95 (`3.81%`) | 149.67 (`0.03%`) | **`25.3×` lower** |
| **Mobile Ferry `T-Beam` S3 (`n=4`)** | **66.02** (`0.70%`) | 1,032.40 (`4.29%`) | 915.62 (`0.13%`) | **`15.6×` lower** |

### 3.2 US915 Heavy `--realistic` Workload (367 multi-record events, ~189 B avg anchor frame)

| Role & Board Cohort (`n`) | Meshanthrope `mAh/d` (`TX%`) | Meshtastic `mAh/d` (`TX%`) | MeshCore `mAh/d` (`TX%`) | Meshanthrope vs. Meshtastic |
|---|---:|---:|---:|---:|
| **Hilltop `RAK4631` (`n=4`)** | **972.23** (`31.44%`) | 263.02 (`5.32%`) | 295.14 (`6.59%`) | `+270% (3.7×)` |
| **Hilltop `XIAO ESP32-S3` (`n=4`)** | **1,379.29** (`35.31%`) | 340.56 (`5.26%`) | 364.32 (`6.63%`) | `+305% (4.1×)` |
| **Rooftop `MicroAnchor` S3/HV3 (`n=29`)** | **230.47** (`2.05%`) | 995.52 (`5.19%`) | 852.68 (`0.04%`) | **`4.3×` lower** |
| **Rooftop Battery Leaf nRF (`n=29`)** | **109.57** (`0.17%`) | 285.22 (`5.17%`) | 147.31 (`0.03%`) | **`2.6×` lower** |
| **Handheld Outdoor Leaf nRF (`n=61`)** | **104.69** (`0.17%`) | 280.99 (`4.79%`) | 152.98 (`0.03%`) | **`2.7×` lower** |
| **Indoor Leaf nRF (`n=68`)** | **73.50** (`0.17%`) | 266.19 (`4.37%`) | 149.73 (`0.03%`) | **`3.6×` lower** |
| **Mobile Ferry `T-Beam` S3 (`n=4`)** | **202.54** (`1.81%`) | 1,048.76 (`4.87%`) | 926.48 (`0.52%`) | **`5.2×` lower** |

### 3.3 EU868 `--realistic` Workload (`h1.7` 10% DC + `h1.5` 1% Discovery)

| Role & Board Cohort (`n`) | Meshanthrope `mAh/d` (`TX%`) | Meshtastic `mAh/d` (`TX%`) | MeshCore `mAh/d` (`TX%`) | Meshanthrope vs. Meshtastic |
|---|---:|---:|---:|---:|
| **Hilltop `RAK4631` (`n=4`)** | **427.05** (`11.44%`) | 191.61 (`2.79%`) | 232.88 (`4.31%`) | `+123% (2.2×)` |
| **Hilltop `XIAO ESP32-S3` (`n=4`)** | **640.73** (`14.60%`) | 227.00 (`2.83%`) | 278.83 (`4.32%`) | `+182% (2.8×)` |
| **Rooftop `MicroAnchor` S3/HV3 (`n=29`)** | **150.26** (`0.50%`) | 929.49 (`2.81%`) | 852.68 (`0.04%`) | **`6.2×` lower** |
| **Rooftop Battery Leaf nRF (`n=29`)** | **22.37** (`0.26%`) | 222.83 (`2.85%`) | 147.31 (`0.03%`) | **`10.0×` lower** |
| **Handheld Outdoor Leaf nRF (`n=61`)** | **24.37** (`0.25%`) | 224.68 (`2.70%`) | 152.98 (`0.03%`) | **`9.2×` lower** |
| **Indoor Leaf nRF (`n=68`)** | **22.23** (`0.29%`) | 212.18 (`2.36%`) | 149.74 (`0.03%`) | **`9.5×` lower** |
| **Mobile Ferry `T-Beam` S3 (`n=4`)** | **129.55** (`1.47%`) | 987.74 (`2.70%`) | 926.48 (`0.52%`) | **`7.6×` lower** |

### 3.4 US915 Synthetic + Spammer (`--inject-spammer`, 380 events)

| Role & Board Cohort (`n`) | Meshanthrope `mAh/d` (`TX%`) | Meshtastic `mAh/d` (`TX%`) | MeshCore `mAh/d` (`TX%`) | Meshanthrope vs. Meshtastic |
|---|---:|---:|---:|---:|
| **Hilltop `RAK4631` (`n=4`)** | **395.86** (`10.25%`) | 442.87 (`11.95%`) | 459.81 (`12.65%`) | **`−11%` (lower)** |
| **Hilltop `XIAO ESP32-S3` (`n=4`)** | **523.10** (`10.87%`) | 573.38 (`12.02%`) | 573.60 (`12.68%`) | **`−9%` (lower)** |
| **Rooftop `MicroAnchor` S3/HV3 (`n=29`)** | **197.22** (`1.51%`) | 1,165.53 (`11.33%`) | 852.40 (`0.03%`) | **`5.9×` lower** |
| **Rooftop Battery Leaf nRF (`n=29`)** | **12.54** (`0.12%`) | 452.64 (`11.40%`) | 147.04 (`0.02%`) | **`36.1×` lower** |
| **Handheld Outdoor Leaf nRF (`n=60`)** | **13.27** (`0.14%`) | 443.98 (`10.78%`) | 154.08 (`0.03%`) | **`33.5×` lower** |
| **Indoor Leaf nRF (`n=68`)** | **11.71** (`0.13%`) | 414.74 (`9.91%`) | 149.45 (`0.02%`) | **`35.4×` lower** |
| **Mobile Ferry `T-Beam` S3 (`n=4`)** | **94.70** (`1.01%`) | 1,217.10 (`10.87%`) | 918.04 (`0.22%`) | **`12.9×` lower** |

---

## 4. Architectural & Operational Implications

```mermaid
flowchart LR
    subgraph MT["Meshtastic (Flat Managed Flooding)"]
        direction TB
        MT_R["Hilltop Router (Light Sleep)<br/>Autonomous RX + Flood TX<br/>192-443 (nRF) / 227-573 (S3) mAh/d"]
        MT_L["~190 Leaves<br/>Always-On RX + Flood TX<br/>212-453 (nRF) / 929-1166 (S3) mAh/d"]
        MT_R <-->|"O(N^2) rebroadcasts"| MT_L
    end

    subgraph MA["Meshanthrope (2-Tier Anchor-Beaconed + miser)"]
        direction TB
        MA_A["6-12 Hilltop Anchors (Light Sleep)<br/>Autonomous RX + DataBundle TX<br/>~125 (idle) / 317-972 (nRF) / 428-1379 (S3) mAh/d"]
        MA_M["Micro-Anchors (1-Hop Proxy + Light Sleep)<br/>0 Beacons, 0 Floods<br/>150-230 mAh/d (S3/HV3) or Battery+CAD"]
        MA_L["~190 Sleeping Leaves<br/>Slotted RX / WoR CAD + WakeScheduler<br/>0.22 (idle) / 10-110 mAh/d (active nRF)"]
        MA_A -.->|"<0.5% Beacon + Coalesced DataBundle"| MA_L
        MA_A <-->|"1-Hop Pull (0.5-2.1% TX)"| MA_M
        MA_M <-->|"Shadowed Indoor Rescue"| MA_L
    end
```

1. **ESP32-S3 Anchors Now Match nRF52840 Idle Territory (`840 → ~125–135 mAh/d`):** With `SleepLock` (`SleepLevel::Deep` allowing `WarmSleep`), `BoardPowerPlan::apply_radio_holds = false`, and `SleepPinPlan::from_resolved_for_mode(..., true)` keeping `RfSwitchRxEn` and `TcxoEnable` powered while the ESP32-S3 sleeps between `DIO1` interrupts, an `ESP32-S3 + SX1262` anchor draws `~5.2 mA` idle (`4.6 mA` SX1262 + `0.6 mA` ESP32-S3 Light Sleep) instead of `35 mA`. Under active traffic (`7–35%` TX DC), `+22 dBm` PA airtime dominates both nRF52840 and ESP32-S3 anchors (`10–15 W` solar + `10–15 Ah` LiFePO4 recommended).
2. **RC-Only Rooftop Repeaters (`XIAO ESP32-S3`, `Heltec V3`):** No external `32.768 kHz` crystal is required on continuous-RX anchors or micro-anchors; `SleepClockState::InternalRc` schedules periodic `Overlap` RC calibrations (`5.0` runs per `300 s`, `0` standalone wakes when traffic is present) into existing packet wakes via `WakeScheduler` and persists `RtcMarginRetention` across sleep cycles.
3. **Leaves (Where the 10–500× Win Lives):** Even during dense 300 s synthetic/realistic bursts, leaves draw `10–110 mAh/d` vs. `212–453 mAh/d` in Meshtastic (`0.22–0.30 mAh/day` on quiet 24 h duty).

---

## 5. Reproducible Benchmark & DuckDB Methodology

### 5.1 Tools Required
- **`mesh-sim`** (built in release mode: `cargo build --release -p mesh-sim`)
- **`duckdb` CLI** (installed via `uv tool install duckdb-cli`)

### 5.2 Step 1 — Export Parquet Forensics from `mesh-sim`

Run any scenario with `--parquet-dir <dir>` to emit per-protocol `nodes.parquet` (`58` columns including `uses_ext_xtal32k`, `packed_wake_jobs`, `standalone_wakes`, `rc_cal_runs`, `wake_hook_active_us`, and `mcu_high_mhz_us`), `events.parquet`, `tx_frames.parquet`, `rx_outcomes.parquet`, `deliveries.parquet`, `missing_state.parquet`, and `memberships.parquet`:

```bash
# US915 real Texas MQTT trace with promoted Optuna profile
./target/release/mesh-sim benchmark \
  --region us915 --phy short_fast --duration-s 300 \
  --trace data/traces/sample_us_200n.jsonl \
  --profile-json tools/optuna/best_profiles.json \
  --parquet-dir /tmp/bench_us915_real

# US915 realistic application-layer scenario
./target/release/mesh-sim benchmark \
  --region us915 --phy short_fast --duration-s 300 --realistic \
  --profile-json tools/optuna/best_profiles.json \
  --parquet-dir /tmp/bench_us915_realistic

# EU868 realistic scenario (h1.7 10% + h1.5 1% duty-cycle gated)
./target/release/mesh-sim benchmark \
  --region eu868 --phy short_fast --duration-s 300 --realistic \
  --profile-json tools/optuna/best_profiles.json \
  --parquet-dir /tmp/bench_eu868_realistic
```

### 5.3 Step 2 — Query Same-Hardware Role Battery Draw & `SimDevice` Wake-Packing with `duckdb`

```bash
duckdb -markdown -c "
SELECT
  CASE
    WHEN role = 'RepeaterHilltop' AND board LIKE '%Rak4631%' THEN '1_Hilltop_RAK4631'
    WHEN role = 'RepeaterHilltop' THEN '2_Hilltop_ESP32S3'
    WHEN is_micro_anchor THEN '3_MicroAnchor_S3_HV3'
    WHEN role = 'RooftopNode' THEN '4_Rooftop_Leaf_nRF'
    WHEN role = 'HandheldOutdoor' THEN '5_Handheld_Leaf_nRF'
    WHEN role = 'IndoorNode' THEN '6_Indoor_Leaf_nRF'
    WHEN role = 'MobileVehicle' THEN '7_Mobile_TBeam_S3'
    ELSE '8_Other'
  END AS cohort,
  protocol,
  COUNT(*) AS n,
  ROUND(AVG(battery_mah_per_day), 2) AS avg_mah_d,
  ROUND(AVG(tx_ms) / 3000.0, 2) AS tx_dc_pct,
  ROUND(AVG(packed_wake_jobs), 1) AS packed_jobs,
  ROUND(AVG(standalone_wakes), 1) AS stand_wakes,
  ROUND(AVG(rc_cal_runs), 1) AS rc_cals
FROM read_parquet('/tmp/bench_us915_real/*/nodes.parquet')
WHERE role NOT IN ('Spammer', 'NewClient')
GROUP BY 1, 2
ORDER BY 1, 2;
"
```

### 5.4 Step 3 — Break Down Hilltop Anchor TX Airtime by Message Type

```bash
duckdb -markdown -c "
SELECT
  msg_type,
  COUNT(*) AS pkts,
  ROUND(SUM(toa_ms) / 8.0, 1) AS ms_per_anchor,
  ROUND(SUM(toa_ms) / 8.0 / 3000.0, 2) AS tx_dc_pct,
  ROUND(AVG(frame_bytes), 1) AS avg_bytes
FROM read_parquet('/tmp/bench_us915_realistic/anchor_beaconed/tx_frames.parquet')
WHERE src_role = 'RepeaterHilltop'
GROUP BY 1
ORDER BY ms_per_anchor DESC;
"
```
