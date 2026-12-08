# 06 — Power States, Sleep-Locking, Deep-Sleep Amnesia, ULP Offload, and Board Profiles

> [!NOTE]
> **Navigation:** [Architecture MOC](./README.md) · Previous: [Joining, Warm/Cold Persistence, and TTLs](./05-joining-warm-cold-persistence-and-ttls.md) · Next: [SRAM Budgets and Memory Safety](./07-sram-budgets-and-memory-safety.md) · Related: [RF Physics & Regulations](./08-rf-physics-and-regulations.md)

---

## 1. What It Is

Meshanthrope explicitly models hardware power domains, leak-free sleep-state locking, deep-sleep amnesia, ULP coprocessor offload, and board-level GPIO/radio pin holds inside `crates/meshanthrope-core/src/{power,boards,ulp}.rs`.

### 1.1 `PowerState` Hierarchy & Observable Predicates (`power.rs`)

Ordered strictly from lowest power (`0`) to highest power (`3`):

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum PowerState {
    PowerDown = 0, // Cold sleep; RTC off/minimal; all volatile SRAM lost (~0.4-1.5 uA)
    DeepSleep = 1, // RTC timer active; SRAM lost (ESP32-S3) or minimal retention; amnesia applies
    WarmSleep = 2, // System ON w/ SRAM retained + LFXO RTC + SX1262 RC64k/WoR CAD (nRF52840 5.66 uA)
    Active    = 3, // CPU + SPI/radio RX or TX active
}
```

Verifiable predicates exposed on node state and `MeshNodeModel`:
- `node.power_state() -> PowerState`
- `node.is_low_power() -> bool` (`matches!(state, PowerState::WarmSleep | PowerState::DeepSleep | PowerState::PowerDown)`)
- `node.min_required_power_state() -> PowerState`

### 1.2 Sleep-State Locking Protocol (`SleepLockTable<const MAX_LOCKS: usize>`)

Any active radio, crypto, retention, or peripheral subsystem acquires a bounded-TTL lock from `SleepLockKind`:

| `SleepLockKind` | Minimum Required `PowerState` | Max Bounded TTL | Purpose |
|---|---|---|---|
| `RadioTxActive` | `Active (3)` | `10_000 ms` | Active RF transmission + PA ramp |
| `RadioRxWindow` | `Active (3)` | `5_000 ms` | Scheduled beacon / `DATA_BUNDLE` RX |
| `DiscoveryDwell` | `Active (3)` | `2_000 ms` | `T_disc_dwell = 1,000 ms` discovery RX |
| `CryptoHandshake` | `Active (3)` | `15_000 ms` | `ML-KEM-768` / `Ed25519` / PoW computation |
| `SramSessionRetention` | `WarmSleep (2)` | `3_600_000 ms` | Keep volatile SRAM / `MmrLog` cursor warm |
| `CadWorArmed` | `WarmSleep (2)` | `120_000 ms` | `SX1262` `SetRxDutyCycle` / CAD armed |
| `PeripheralDisplayOrBle` | `WarmSleep (2)` or `Active (3)` | Bounded TTL | E-Ink/OLED refresh or BLE companion active |

**Minimum-Needed-Now Invariant (`evaluate_power_state(now_ms)`):**
1. **Leak-Free Reaping:** Every lock with `now_ms >= lock.expires_at_ms` is deterministically reaped.
2. **Minimum Floor Calculation:** `min_req = max(lock.min_state for active locks, board_min_sleep_floor)`.
3. **Exact Settlement:** `actual_state == min_req` whenever gates allow, and `actual_state >= min_req` **always** while any lock of level `min_req` is held.

The agent commits a requested radio mode and its associated RX locks only after the output sink accepts the command. A rejected TX command leaves the agent idle and rolls back the attempted transmission’s airtime debit. The agent counts rejected radio outputs so a bounded firmware sink can surface them.

### 1.3 Deep-Sleep Amnesia Semantics

- Entering `DeepSleep` or `PowerDown` immediately drops volatile state: `neighbor_snr_cache`, active `PhyLease`, unpersisted volatile RX queues, ephemeral `CryptoHandshake` state, and any volatile `WarmSleep` locks once released.
- Upon `WakeFromDeepSleep(rtc_valid, elapsed_s)`:
  - If `rtc_valid == true`: `WarmState` entries whose `(issued_at_s, ttl_s)` remain unexpired survive (`mmr_cursors`, `WorkingCellLease` if `drift_ms <= max_guard_ms`), while `PhyLease` and `neighbor_snr_cache` start empty.
  - If `rtc_valid == false` (`PowerDown` / RTC loss) or `drift_ms > max_guard_ms`: all time-bounded warm leases expire, `phase` resets to `UnkeyedDiscovery`, and `ColdState.monotonic_reboot_epoch` increments.

### 1.4 Validated Hardware Low-Power Board Profiles (`boards.rs`)

Every supported target declares a `BoardProfile` (`sram_total_bytes`, `sram_protocol_cap_bytes`, `wifi_off_required`, `ble_off_required`, `usb_uart_power_gate`, `gpio_holds: &'static [GpioHold]`, `deep_sleep_ua`, `warm_sleep_ua`, `active_rx_ma`, `active_tx_22dbm_ma`, `has_ulp_coprocessor`, `has_display`) using `GpioHold { pin: u8, function: PinFunction, hold_level: PinHoldLevel }`:

| Board Target (`BoardTarget`) | MCU + Radio | SRAM Total / Protocol Cap | Radio & Power Gates | Critical `GpioHold` Sleep Levels | Sleep Floor (`uA`) | ULP |
|---|---|---|---|---|---|---|
| **`XiaoNrf52840Sx1262`** | `nRF52840` + `Wio-SX1262` | `256 KB` / `28 KB` leaf (`36 KB` anchor) | BLE off | `RfSwitchRxEn=Low`, `RfSwitchTxEn=Low`, `TcxoEnable=Low`, `RadioNss=High`, `Dio1Wake=InputPullDown` | `5.66 uA` warm / `1.5 uA` deep | No |
| **`XiaoEsp32S3WioSx1262`** | `ESP32-S3` + `Wio-SX1262` | `512 KB` / `72 KB` | WiFi off, BLE off, USB-UART note | `RfSwitchRxEn=Low`, `TcxoEnable=Low`, `Dio1Wake` RTC_GPIO wake | `~15 uA` custom / `~45 uA` mod | Yes (RISC-V) |
| **`HeltecV3`** | `ESP32-S3` + `SX1262` + OLED | `512 KB` / `72 KB` | WiFi/BT off, USB-UART gated | `VextPeripheral (GPIO36)=High` (off), `AdcCtrl=Low`, `Dio1Wake` | Custom/gated deep sleep | Yes |
| **`Rak4631WisBlock`** | `nRF52840` + `SX1262` | `256 KB` / `28 KB` | BLE off | `VextPeripheral (WB_IO2)=Low`, `TcxoEnable=Low`, `Dio1Wake` | `~5.66 uA` warm | No |
| **`LilyGoTBeam`** | `ESP32-S3` + `SX1262` + AXP2101 + GNSS | `512 KB` / `72 KB` | WiFi/BT off, PMU ALDO/BLDO off | `GnssPower=Low`, `VextPeripheral=Low`, `Dio1Wake` | PMU-gated sleep | Yes |
| **`LilyGoTEcho`** | `nRF52840` + `SX1262` + E-Ink + GNSS | `256 KB` / `28 KB` | BLE off | `EinkPower=Low/HiZ`, `Backlight=Low`, `GnssPower=Low`, `Dio1Wake` | `~8 uA` warm | No |

### 1.5 ULP Coprocessor Offload vs. Main-Core Wake Boundary (`ulp.rs`)

- **Handled by ULP / `SX1262` Hardware (Main Core Stays in `DeepSleep`/`WarmSleep`):**
  - `SX1262` `SetRxDutyCycle` / CAD polling (`1.5 ms` @ `4.6 mA`) and `DIO1` preamble IRQ counting.
  - ESP32-S3 ULP RISC-V SPI read of a `24 B` beacon header (`cell_id`, `beacon_seq`, `cell_state_fp`) compared against a `16 B` RTC-memory cache: **on `cell_state_fp == cached_fp` and `!ext_bloom_hit`, ULP updates RTC drift/timestamp and returns radio to sleep with ZERO main-core wake.**
  - RTC crystal-drift accumulation and watchdog checks.
- **Requires Main-Core Wake (`Active`):**
  - Any `cell_state_fp` mismatch or `RecipientBloom64` hit (`MMR-Cursor` / `Negentropy` / `DATA_BUNDLE` RX+TX).
  - `Ed25519`, `ChaCha20-Poly1305`, `AES-256-GCM`, `ML-KEM-768`, or `JOIN_REQ` PoW hashing.
  - `ConfigEpochFsm` transition, `OwnerControlCmd` verification, E-Ink/OLED refresh, or BLE/USB companion sync.

---

## 2. How It Fits Together

```mermaid
stateDiagram-v2
    [*] --> PowerDown : Cold Boot (rtc_valid=false)
    PowerDown --> Active : Power-On / Wake Pin → UnkeyedDiscovery
    Active --> WarmSleep : Only SramSessionRetention / CadWorArmed Locks Held
    Active --> DeepSleep : Zero >= WarmSleep Locks & RTC Timer Armed (Amnesia!)
    Active --> PowerDown : Zero Locks & No Timer Needed
    WarmSleep --> Active : DIO1 IRQ / ULP FP Mismatch / Scheduled Slot
    DeepSleep --> WarmSleep : RTC Wake → restore_after_wake(rtc_valid=true)
    DeepSleep --> Active : ULP Escalation / Expired Warm TTL → Discovery
```

```mermaid
flowchart TD
    DIO1["SX1262 DIO1 / CAD IRQ"] --> ULP["ULP / RTC Domain<br/>Read 24 B Beacon Header<br/>Compare 16 B RTC Cache"]
    ULP -->|"FP Match & No Bloom Hit"| SLEEP["Return to DeepSleep/WarmSleep<br/>(0 Main-Core Wake Energy)"]
    ULP -->|"FP Mismatch / Bloom Hit / Drift > Guard"| LOCK["Acquire RadioRxWindow Lock<br/>Wake Main Core -> Active"]
    LOCK -->|"MMR / Negentropy / Crypto Done"| REAP["Release / Expire Locks<br/>evaluate_power_state() -> Min-Needed-Now"]
```

---

## 3. Why It Is There & Why It Is Important

- **Eliminates Silent Power Bugs & Lock Leaks:** On real MCUs, forgetting to release a peripheral/radio lock or leaving `Vext` (`Heltec V3`), `WB_IO2` (`RAK4631`), or `GNSS` (`T-Beam`/`T-Echo`) floating burns `10–240 mAh/day` instead of `0.22–0.79 mAh/day`. Bounded-TTL `SleepLockTable` + declarative `GpioHold` profiles prevent both lock leaks and board-specific quiescent current traps.
- **Models Deep-Sleep Reality:** `ESP32-S3` loses normal SRAM in `DeepSleep`; pretending `neighbor_snr_cache` or `PhyLease` survives deep sleep causes simulator-vs-hardware bugs. Explicit amnesia modeling makes recovery deterministic.

---

## 4. System Impact

- **Battery Life:** `nRF52840 + SX1262` drops from `146.4 mAh/day` (continuous RX) to **`~0.30 mAh/day`** (2 s WoR CAD) or **`~0.22 mAh/day`** (60 s Slotted RX) — extending a `3,000 mAh` cell from `20.5 days` to `> 1,500 days`. Custom `ESP32-S3 + SX1262` with ULP beacon filtering reaches **`~0.79 mAh/day`** (vs. `~1,190 mAh/day` continuous RX or `24–240 mAh/day` un-gated USB dev-kits).
- **Solar Anchors:** `nRF52840 + SX1262` needs only **`~155.9 mAh/day`** (`5 W` panel + `6 Ah` LiFePO4), vs. `~1,210 mAh/day` (`20–25 W` panel) for `ESP32-S3`.

---

## 5. How the 3 Parts Connect

| Verification / Code Layer | Artifact | Exact Targets & Cross-References |
|---|---|---|
| **Part 1 — Human Spec** | `docs/06-power-sleep-locks-amnesia-ulp-and-boards.md` | `PowerState`, `SleepLockTable`, deep-sleep amnesia, 6 `BoardProfile`s, ULP wake boundary |
| **Part 2a — Alloy 6.2.0** | `formal/alloy/lora_topology_and_bridge.als` | `check SleepLockPreventsLowerPowerState`, `run witness_sleep_lock_and_discovery_handoff` |
| **Part 2b — Quint + ITF** | `formal/quint/lora_reconcile.qnt` | `PowerState`, `SleepLockKind`, `powerState`, `sleepLocks`; actions `acquireSleepLock`, `releaseSleepLock`, `enterDeepSleep`, `wakeFromDeepSleep`; invariants `inv_sleep_lock_min_needed_now`, `inv_deep_sleep_amnesia_safe` |
| **Part 2c — Kani (`#![no_std]`)** | `crates/meshanthrope-core/src/kani_proofs.rs` | `proof_sleep_lock_minimum_needed_now_and_bounded_release`, `proof_warm_cold_ttl_and_deep_sleep_amnesia_recovery`, `proof_sram_budgets_and_ulp_wake_boundary` |
| **Part 3 — Rust Core & Sim** | `crates/meshanthrope-core/src/{power,boards,ulp,conformance}.rs`, `crates/mesh-sim/src/protocols.rs` | `PowerState`, `is_low_power`, `SleepLockTable`, `BoardTarget`, `evaluate_ulp_beacon_check`, energy integration (`mAh/day`), `quint_itf_conformance.rs` |
