# 25 — Task: Device-Layer Sleep States, Forced-Awake Task Packing & `mesh-sim` as a Device (`MA-51`)

> [!NOTE]
> **Navigation:** [Architecture MOC](./README.md) · Previous: [Battery Impact & Benchmark Methodology](./24-battery-impact-and-benchmark-methodology.md) · Related: [Power States & Board Profiles](./06-power-sleep-locks-amnesia-ulp-and-boards.md) · [Firmware Architecture & Power Hygiene](./23-firmware-architecture-power-and-hw-crypto.md)
> **Status:** Implemented (`MA-51`, shared zero-dependency `#![no_std]` kernel extracted to [`miser`](https://github.com/mgranberry/miser) and wired into both `~/Play/rodie` `od-device` and `meshanthrope-device` + `mesh-sim::SimDevice`; opt-in `#[cfg(feature = "power-model")]` per-peripheral current tables tracked in follow-up task `MA-52`).

---

## 1. Problem Statement

1. **Over-billed ESP32-S3 Anchor Floor (`840 mAh/d` vs. `~135 mAh/d`):** Today `RadioController` ([radio_power.rs](../crates/meshanthrope-core/src/agent/radio_power.rs)) maps `RxKind::AlwaysOn` (and `RxKind::Ordinary`) to `PowerState::Active`, and `mesh-sim` ([radio.rs](../crates/mesh-sim/src/radio.rs#L1030-L1038)) bills full `active_rx_tenths_ma` (`35 mA` on `XIAO ESP32-S3`, `36 mA` on `Heltec V3`) for all 24 hours. On real silicon, the `SX1262` runs autonomous continuous RX (`4.6 mA`) while the `ESP32-S3` sits in **Light Sleep (`~0.24–0.8 mA`)** with `DIO1` RTC-GPIO wakeup — cutting idle anchor draw by **~5–6×** (`840 mAh/d` → `~135–160 mAh/d`).
2. **Incomplete Rodie Wake-Packing in `meshanthrope-device`:** [crates/meshanthrope-device/src/wake_hooks.rs](../crates/meshanthrope-device/src/wake_hooks.rs) has a minimal skeleton, whereas Rodie's `od-device::wake_hooks` (`~/Play/rodie/crates/od-device/src/wake_hooks.rs`) and `od-device::power::sleep_lock` (`~/Play/rodie/crates/od-device/src/power/sleep_lock.rs`) already solve:
   - Two-level cooperative RAII sleep inhibition (`SleepLevel::Light` vs. `SleepLevel::Deep` — inhibiting deep sleep while still allowing CPU Light Sleep during autonomous radio RX).
   - **Forced-awake slot packing** (`WakePhase::Overlap` + `WakePhase::PostWake`): piggybacking short periodic/deferred maintenance (battery OCV ADC, RC oscillator calibration, WDT feed, telemetry/flash housekeeping) onto existing mandatory radio wakes instead of paying extra sleep-exit/entry cycles, bounded by per-wake budget and next-radio-slot headroom safety margin.
3. **Simulator / Device Divergence:** `mesh-sim` currently talks directly to `meshanthrope-core` and maintains its own parallel energy/sleep integration in [radio.rs](../crates/mesh-sim/src/radio.rs) and [sim_ether.rs](../crates/mesh-sim/src/sim_ether.rs), bypassing `meshanthrope-device` (`SleepController`, `WakeScheduler`, `RadioBridge`, `BoardPowerPlan`). **`mesh-sim` should be "another, slightly odd, device"** sitting on top of `meshanthrope-device` so firmware and simulator execute the exact same power-state and wake-packing invariants.

---

## 2. Target Architecture (`Proto → Device → {Silicon Family | SimDevice}`)

```mermaid
flowchart TB
    Core["meshanthrope-core<br/>(AnchorBeaconedAgent, RadioController, PowerState, SleepLockTable)"]
    subgraph Dev["meshanthrope-device (#![no_std], zero-heap, #![forbid(unsafe_code)])"]
        SL["sleep_lock.rs<br/>SleepLock / SleepGuard (Light vs Deep)"]
        WH["wake_hooks.rs<br/>WakeScheduler (Overlap + PostWake packing,<br/>priority + aging, radio-slot headroom)"]
        SC["sleep_controller.rs<br/>SleepController -> BoardPowerPlan<br/>(MCU LightSleep + Autonomous Radio RX)"]
        RB["radio_bridge.rs<br/>RadioBridge (sole OutputSink)"]
    end
    NRF["devices/meshanthrope-nrf<br/>(nRF52840 / nRF54L15)"]
    ESP["devices/meshanthrope-esp32<br/>(ESP32-S3 / ESP32-C6 LightSleep + DIO1)"]
    SIM["crates/mesh-sim (SimDevice)<br/>Consumes BoardPowerPlan + WakePlan<br/>Integrates exact mAh/day from device state"]

    Core --> Dev
    Dev --> NRF
    Dev --> ESP
    Dev --> SIM
```

---

## 3. Concrete Work Items

### 3.1 Decouple MCU Sleep Depth from Autonomous Radio RX (`meshanthrope-core` + `meshanthrope-device`)
- **Board electrical model ([boards.rs](../crates/meshanthrope-core/src/boards.rs)):** Separate `radio_rx_tenths_ma` (e.g. `SX1262` `4.6 mA`) from `mcu_active_tenths_ma` (`1.5 mA` nRF52840, `30.4 mA` ESP32-S3 @ 240 MHz / `16 mA` @ 80 MHz) and `mcu_light_sleep_tenths_ua` (`~57` nRF52840, `~5_000–8_000` ESP32-S3 Light Sleep w/ RTC+SRAM).
- **Two-level `SleepLock` / `SleepGuard` (ported from Rodie `od-device::power::sleep_lock`):**
  - `SleepLevel::Deep` (`acquire_no_deep_sleep`): inhibits `DeepSleep`/`PowerDown` while **allowing `WarmSleep` (MCU Light Sleep)** — used during autonomous `SX1262` continuous RX (`RxKind::AlwaysOn`), `RxKind::CadWake`, and `WifiPowerMode::ModemSleep`.
  - `SleepLevel::Light` (`acquire_no_light_sleep`): inhibits both light and deep sleep (forces `PowerState::Active`) — used during SPI FIFO drain, `Tx`, crypto, and NOR flash writes.
- **`SleepController` & `BoardPowerPlan` ([sleep_controller.rs](../crates/meshanthrope-device/src/sleep_controller.rs)):** Extend `BoardPowerPlan` to emit `radio_rx_autonomous: bool` alongside `mcu_state: PowerState` so an always-on ESP32-S3 anchor settles to `(mcu_state: WarmSleep, radio_rx_autonomous: true)` between packets and wakes to `Active` only for packet processing and TX.

### 3.2 Upgrade `meshanthrope-device::wake_hooks` to Rodie's Forced-Awake Slot Packer
Port the proven scheduling mechanics from `~/Play/rodie/crates/od-device/src/wake_hooks.rs`:
- **Two-phase packing per forced-awake slot:**
  - `WakePhase::Overlap`: non-blocking hardware work started *before* mandatory radio/protocol work (e.g., RC calibration, I2C sensor trigger) and harvested *after*.
  - `WakePhase::PostWake`: short sequential work packed greedily in descending `priority` (with round-robin + anti-starvation aging `< 255`) *after* mandatory radio work while the CPU is already awake.
- **32-bit `WakeQueue` bitmask** for lock-free/critical-section deferral of idle tasks (`id < 32`) into the next forced-awake radio slot.
- **Headroom & budget enforcement:** Reserve `min_radio_headroom_us` (analogous to Rodie's `min_ble_headroom_us`) before the next scheduled beacon/TDMA/CAD wake, and auto-suspend hooks exceeding `max_overruns`.

### 3.3 RC Calibration, Sleep-Clock Selection, CPU Clock Scaling & RTC Retention (`OD-195` Parity)
Port Rodie's clock-tree, RC-calibration, and RTC-retention primitives (`~/Play/rodie/crates/od-device/src/power/{clocks,retention}.rs` and `rtc_margin.rs`) into `meshanthrope-device`:
- **Low-Frequency Sleep-Clock Policy (`clocks.rs`):** `BoardClocks`, `LowFreqClockDiscovery`, `XtalProbeOutcome`, `SleepClockPlan`, and `SleepClockPolicy` (`Xtal32kClock` vs. `InternalRcClock`) — only registering and running the periodic RC-calibration hook (`register_rc_cal_hook`, `sync_rc_cal_hook`, `finish_rc_cal_hook`) via `WakeScheduler` (`WakePhase::Overlap`) when running on internal RC rather than a 32 kHz crystal.
- **Shadow RTC Drift Margin & Warm Retention (`rtc_margin.rs` + `retention.rs`):** Checksummed, torn-write-safe `RtcRetentionSlot` (`invalidate -> payload -> checksum -> commit`) backing `RtcClockRetention` and `RtcMarginRetention` (`CalibratedGuardState` + two-epoch drift histogram) so warm wakes preserve calibrated guard bands across timed deep sleep and feed directly into `meshanthrope-core`'s `ClockSource` / crystal-drift guard calculations.
- **Active CPU Clock-Speed Selection (`CpuClockProfile`):** Model and select active CPU frequency tiers per board/workload (e.g., `ESP32-S3` `80 MHz` default for LoRa SPI/protocol wake vs. `240 MHz` boost only for heavy PQC/Ed25519 handshakes or display rendering), tying active MCU `mA` directly to the selected clock tier in both `BoardPowerPlan` and `SimDevice`.

### 3.4 Make `mesh-sim` a `meshanthrope-device` Consumer (`SimDevice`) with Wired Clock States & Job Scheduling
- Add `meshanthrope-device` as a dependency of `crates/mesh-sim`.
- Introduce a `SimDevice` wrapper per simulated node that owns `SleepController`, `SleepLock`, `SleepClockPolicy` (`Xtal32kClock` / `InternalRcClock`), `CpuClockProfile`, `WakeScheduler`, and `RadioBridge`, receiving `NodeOutput` from `AnchorBeaconedAgent` and emitting `BoardPowerPlan` transitions on every event/timer.
- **Wire real simulated jobs into `WakeScheduler`:** schedule periodic/deferred maintenance (`WakePhase::Overlap` RC calibration on RC-clocked boards, `WakePhase::PostWake` battery OCV ADC, housekeeping, and telemetry) so `mesh-sim` actually exercises forced-awake slot packing, defers jobs when `min_radio_headroom_us` is tight, and models standalone wakes only when no radio slot arrives in time.
- **Wire clock-state transitions into energy integration:** replace the ad-hoc `continuous_rx` branch in `NodeRadioState::estimate_mah_per_day_for_board` ([radio.rs](../crates/mesh-sim/src/radio.rs#L1012-L1066)) with exact integration over `(mcu_state, cpu_clock, radio_mode, rc_cal_us, wake_hook_active_us)` driven by `BoardPowerPlan` — including `~5 ms` MCU wake bursts per received packet on Light-Sleep anchors, `80 MHz` vs. `240 MHz` active CPU draw, and RC-cal/hook execution time. Export per-node sleep/clock/packed-job counters in `nodes.parquet`.
- Re-run the `mesh-sim` + `duckdb` battery benchmarks from [24-battery-impact-and-benchmark-methodology.md](./24-battery-impact-and-benchmark-methodology.md) and record before→after `Hilltop_ESP32S3`, `MicroAnchor_S3_HV3`, and `Leaf` `mAh/d` in the commit message (`AGENTS.md` §4).

### 3.5 Opt-In Per-Peripheral Power Model (`#[cfg(feature = "power-model")]`, Zero MCU Cost)
Keep firmware flash/SRAM impact at **0 bytes** by placing per-peripheral current tables and energy accounting behind an opt-in Cargo feature (`power-model`, **off by default** in `meshanthrope-device`, enabled by `mesh-sim` and host sizing tools):
- **`PeripheralPowerProfile` (integer tenths-of-µA / tenths-of-mA, `#![no_std]`):**
  - `LoRaRadioPower`: `rx_tenths_ma`, `cad_tenths_ma`, `tx_14dbm_tenths_ma`, `tx_22dbm_tenths_ma`, `tcxo_tenths_ua`, `sleep_tenths_ua`.
  - `WifiPowerProfile`: `off_tenths_ua`, `modem_sleep_tenths_ma`, `active_tenths_ma`.
  - `BlePowerProfile`: `off_tenths_ua`, `low_power_adv_tenths_ua`, `active_tenths_ma`.
  - `ThreadPowerProfile`: `off_tenths_ua`, `sed_tenths_ua`, `active_tenths_ma`.
  - `DisplayPowerProfile`: `off_tenths_ua`, `epd_refresh_tenths_ma`, `oled_active_tenths_ma`.
  - `GnssPowerProfile`: `off_tenths_ua`, `tracking_tenths_ma`.
  - `FlashPowerProfile`: `dpd_tenths_ua`, `standby_tenths_ua`, `active_write_tenths_ma`.
- **Single Source of Truth:** `BoardPowerModel::for_board(BoardTarget)` (and `BoardPowerPlan::instantaneous_tenths_ua(&model)`) lives in `meshanthrope-device::power_model` (compiled only when `feature = "power-model"` is enabled).
- **Firmware Isolation Guarantee:** Board crates (`devices/*`) never enable `power-model`, so zero current tables or energy-integration code can enter MCU `.rodata` or `.text`. `SimDevice` in `mesh-sim` enables `meshanthrope-device/power-model` and integrates `BoardPowerPlan::instantaneous_tenths_ua` directly across all active rails, TX power tiers, and clock states.

---

## 4. Verification & Acceptance Criteria

1. **Kani (`< 30 s` hard limit, `~1 s` target):**
   - `proof_sleep_lock_nested_light_and_deep_guards` (port from Rodie `od-device`).
   - `proof_wake_scheduler_radio_headroom_safety_margin`, `proof_wake_scheduler_aging_ceiling_below_255`, `proof_wake_scheduler_overrun_suspension`.
   - `proof_sleep_controller_autonomous_rx_allows_warm_sleep_and_forbids_deep_sleep`.
   - `proof_clock_probe_gate_plan_and_tagged_state_invariants`, `proof_sleep_clock_wake_scheduler_rc_cal_gating`, and `proof_rtc_retention_slot_torn_write_always_rejected` (port from Rodie `OD-195`).
2. **Compile-fail + twin doctests:** `#[must_use]` non-`Clone` `SleepGuard` cannot be cloned or leaked across threads (`AGENTS.md` §8.4).
3. **Formal Sync & Architecture Gates:**
   - `python3 formal/verify_formal_sync.py` passes (including `check_architecture_docs.py` after updating `meshanthrope-device/ARCHITECTURE.md` and `mesh-sim/ARCHITECTURE.md`).
   - `cargo tree -p meshanthrope-device` confirms zero `aes`/`sha2 v0.10` leakage.
4. **Simulator Non-Regression:**
   - `ESP32-S3` idle anchor drops from `840 mAh/d` to `~135–160 mAh/d` (matching `nRF52840 + SX1262` physics).
   - Zero `legal_tx_violations`, zero `PDR%`/`ShInd%` regressions across US915 and EU868 benchmarks.
