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

### 1.2.1 Unified Radio-Power State Machine (`RadioPowerState` & `RadioController`)

> [!IMPORTANT]
> **Single Source of Truth:** Radio hardware state and radio-owned sleep locks (`RadioTxActive`, `RadioRxWindow`, `DiscoveryDwell`, `CadWorArmed`) MUST NOT be maintained as independent mutable fields synchronized by convention. They are governed by one mutually exclusive sum-type FSM (`RadioPowerState`) inside a private `RadioController`, while non-radio locks (`CryptoHandshake`, `SramSessionRetention`, `PeripheralDisplayOrBle`) remain in an orthogonal `SleepLockTable`.

#### Orthogonal Power Domains

At any instant, MCU power demand is the join (`max`) of two independent domains:

1. **Domain A — Half-Duplex Radio Transceiver (`RadioPowerState<TxMeta, RxMeta>`, mutually exclusive & protocol-generic):**
   Parameterizing protocol-specific continuation metadata (`TxMeta`, `RxMeta`) lets `AnchorBeaconedAgent`, Meshtastic (`ManagedFloodingAgent`), MeshCore (`MeshCoreAgent`), Border Gateways (`docs/13`), and bare-metal MCU drivers share one verified radio-power FSM:
   ```rust
   pub enum RxKind {
       Ordinary,        // RadioRxWindow (Active) — scheduled/ACK/reply/light-sleep RX
       Discovery,       // DiscoveryDwell (Active) — unkeyed discovery or channel scan
       PostBeaconSnoop, // RadioRxWindow (Active) — post-beacon broadcast snoop
       CadWake,         // CadWorArmed (WarmSleep — ULP/WoR preamble wake)
       AlwaysOn,        // Continuous RX (Mains anchor, Meshtastic/MeshCore router)
   }

   pub enum AuxSleepLockKind {
       CryptoHandshake,
       SramSessionRetention,
       PeripheralDisplayOrBle,
   }

   pub struct RxWindow<RxMeta = ()> {
       pub freq_hz: u32,
       pub phy: PhyModulation,
       pub until_ms: u64,       // Single authoritative deadline (replaces dual until_ms / lock TTL)
       pub kind: RxKind,
       pub meta: RxMeta,        // e.g., Option<RxPhyLease> for AnchorBeaconedAgent, () for Meshtastic/MeshCore
   }

   pub enum RadioPowerState<TxMeta = (), RxMeta = ()> {
       Sleep,
       CadArmed {
           expires_at_ms: u64,  // Bounded by CadWorArmed.max_ttl_ms()
       },
       Rx(RxWindow<RxMeta>),
       Tx {
           tx_id: TxId,
           started_at_ms: u64,
           lock_until_ms: u64,  // Bounded by RadioTxActive.max_ttl_ms()
           meta: TxMeta,        // e.g., PostBeaconPlan + Option<RxPhyLease> for AnchorBeaconedAgent
           /// Active RX window interrupted by TX (e.g., DiscoveryDwell before JOIN_REQ)
           /// or pre-programmed during TX (e.g., ACK / P2P fallback RX window).
           resume_rx: Option<RxWindow<RxMeta>>,
       },
   }
   ```
2. **Domain B — Non-Radio Subsystems (`aux_locks: SleepLockTable<4>`, concurrent):**
   Holds only `AuxSleepLockKind` locks (`CryptoHandshake`, `SramSessionRetention`, `PeripheralDisplayOrBle` — including Meshtastic/MeshCore BLE companion & E-Ink/OLED wake windows), managed via `acquire_aux_lock` / `release_aux_lock` on `RadioController`, which may overlap freely with any `RadioPowerState`.

#### Derived Projections (Zero Mirror Drift)

| Derived View | Projection Rule from `RadioPowerState` (+ `aux_locks`) |
|---|---|
| **`radio_power_floor(now_ms)`** | `Sleep` → `PowerDown`; `CadArmed` (unexpired) → `WarmSleep`; `Rx(CadWake)` → `WarmSleep`; `Rx(Ordinary \| Discovery \| PostBeaconSnoop \| AlwaysOn)` → `Active`; `Tx` → `Active` |
| **`effective_power_state(now_ms)`** | If `is_always_on`: `Active`. Otherwise: `max(radio_power_floor(now_ms), aux_locks.min_required_power_state(now_ms), idle_floor(warm_cache_retained, rtc_armed))`. |
| **Wire `RadioMode`** (`NodeOutput::SetRadioMode`) | `Sleep` → `RadioMode::Sleep`; `CadArmed` → `RadioMode::Cad`; `Rx(w)` → `RadioMode::RxListen { freq_hz, phy, until_ms }`; `Tx { resume_rx: Some(w), .. }` → `RadioMode::RxListen { .. }` (driver's pre-programmed post-TX RX target); `Tx { resume_rx: None, .. }` → `RadioMode::Sleep`. |
| **Formal `SleepLockTable<8>` View** | **Pure on-read projection** (`sleep_locks() -> SleepLockTable<8>`, zero stored radio-lock mirror): synthesizes the union of `aux_locks` with the radio lock(s) implied by `RadioPowerState` (`Tx` → `RadioTxActive` plus `resume_rx`'s lock if unexpired; `Rx(Discovery)` → `DiscoveryDwell`; `Rx(Ordinary \| PostBeaconSnoop)` → `RadioRxWindow`; `Rx(CadWake) \| CadArmed` → `CadWorArmed`; `Sleep` → none). Drift between radio state and sleep locks is structurally impossible. |

#### Single Commit-After-Acceptance Transition Gate (`RadioController`)

All radio and power mutations pass through private methods on `RadioController` (replacing `open_rx_listen`, `open_rx_listen_with_lock`, `finish_rx_listen`, `maybe_enter_sleep`, and scattered `sleep_locks.release(...)` calls):

| Transition | Preconditions & Commit Semantics |
|---|---|
| `try_begin_tx(now_ms, tx_req, out)` | Pushes `NodeOutput::RadioTx` first. **Only if accepted**: captures any unexpired `Rx(w)` into `resume_rx`, transitions `RadioPowerState` → `Tx { .. }`, recomputes `power_state` and lock projection. On rejection, leaves `RadioPowerState` unchanged and rolls back airtime debit. |
| `try_open_rx(now_ms, win, out)` | Computes merged `until_ms` if already in matching `(freq_hz, phy)`. Pushes `NodeOutput::SetRadioMode(RxListen)` if the projected wire `RadioMode` changes. **Only if accepted**: if currently `Tx`, stores `win` in `Tx.resume_rx`; otherwise transitions to `Rx(win)`. Clears stale `rx_lease` on PHY mismatch and recomputes `power_state`. |
| `on_tx_done(now_ms, tx_id, out)` | Validates active `Tx { tx_id, started_at_ms <= now_ms }`, consumes `Tx`, then prioritizes: (1) unexpired `then_listen` lease → `try_open_rx`, (2) unexpired `resume_rx` → transition to `Rx(win)` (emitting `SetRadioMode` if needed), (3) otherwise `settle_idle`. |
| `end_rx_window(now_ms, filter_kind, out)` | Ends a matching `Rx(w)` (or `Tx.resume_rx`) early — replacing `finish_rx_listen` and manual `release(RadioRxWindow \| DiscoveryDwell)` calls — and delegates to `settle_idle` so `uses_cad_wor()` is never bypassed. |
| `settle_idle(now_ms, ctx, out)` | Single idle settlement path: no-op while in `Tx` or unexpired `Rx`; otherwise selects target (`AlwaysOn` → working/discovery `Rx`, `uses_cad_wor()` → `CadArmed`, else `Sleep`), pushes `SetRadioMode` if needed, commits only on acceptance, recomputes `power_state`, and applies `apply_deep_sleep_amnesia` on `DeepSleep`/`PowerDown`. |
| `wake_from_cad(token, now_ms, freq_hz, phy, out)` | `CadWakeToken` can only be minted when matching `RadioPowerState::CadArmed { .. }` (impossible during `Tx`, `Rx`, or `Sleep`). Transitions via `try_open_rx` with `RxKind::CadWake`. |
| `reset(initial_mode)` | Atomically resets `RadioPowerState`, `aux_locks`, `power_state`, and volatile queues (`AGENTS.md` §5.4). |

### 1.2.2 Board-Level `SleepController` (WiFi, BLE, Flash, GNSS, Display)

While `RadioController` governs the half-duplex LoRa transceiver, whole-device sleep on real MCUs (`nRF52840`, `ESP32-S3`) must also gate **WiFi**, **BLE**, **External/XIP Flash**, **GNSS**, and **Display** rails cleanly so no peripheral leaks quiescent current or loses power mid-operation.

#### Typed Subsystem Power Modes

Wireless and storage subsystems are **not** merely binary on/off — each has an explicit ordered power hierarchy:

| Subsystem Enum | Variants (Lowest → Highest) | Min MCU `PowerState` | Hardware Semantics |
|---|---|---|---|
| **`WifiPowerMode`** | `Off` → `ModemSleep` → `Active` | `PowerDown` / `WarmSleep` / `Active` | `Off`: `esp_wifi_stop()`; `ModemSleep`: 802.11 DTIM PS (`WIFI_PS_MIN/MAX_MODEM`, AP association retained in Light Sleep — **forbids `DeepSleep`/`PowerDown`**); `Active`: MQTT/OTA/Web TX/RX. Fails closed on non-WiFi boards (`nRF52840`). |
| **`BlePowerMode`** | `Off` → `LowPower` → `Active` | `PowerDown` / `WarmSleep` / `Active` | `Off`: BLE stack stopped; `LowPower`: low-duty advertising or connected idle; `Active`: GATT transfer / pairing / scan. |
| **`FlashPowerMode`** | `DeepPowerDown` → `Standby` → `Active` | `PowerDown` / `WarmSleep` / `Active` | `DeepPowerDown`: JEDEC `0xB9` + `CS=High` (external QSPI) or `VDD_SPI` off (ESP32-S3 sleep); **forbidden** whenever `ExtFlash` write/erase lease is held or `mcu_state == Active`. |
| **Simple Rails (`Display`, `Gnss`)** | `Off` → `LowPower` (`WarmSleep`) → `Active` | `PowerDown` / `WarmSleep` / `Active` | Controlled via `BoardProfile` `GpioHold` pins (`VextPeripheral`, `EinkPower`, `Backlight`, `GnssPower`). Fails closed on headless/non-GNSS boards. |

#### Bounded-TTL Rail Leases & `BoardPowerPlan`

`SleepController` holds bounded-TTL leases per `PowerRail` (`Wifi`, `Ble`, `Display`, `Gnss`, `ExtFlash`, `Crypto`, `SramRetention`) alongside a `BoardTarget` profile. Calling `evaluate(now_ms, radio_floor, is_always_on, warm_cache_retained, rtc_armed)` deterministically reaps expired leases and emits a **`BoardPowerPlan`**:

```rust
pub struct BoardPowerPlan {
    pub mcu_state: PowerState,          // max(radio_floor, rail_floor, idle_floor)
    pub wifi: WifiPowerMode,            // Off | ModemSleep | Active
    pub ble: BlePowerMode,              // Off | LowPower | Active
    pub flash: FlashPowerMode,          // DeepPowerDown | Standby | Active
    pub display_powered: bool,
    pub gnss_powered: bool,
    pub apply_gpio_holds: bool,         // true iff mcu_state.is_low_power()
    pub apply_amnesia: bool,            // true iff DeepSleep | PowerDown
}
```

**Hard Safety Invariants:**
1. **WiFi ModemSleep Retention:** `wifi == WifiPowerMode::ModemSleep` enforces `mcu_state >= PowerState::WarmSleep` (never `DeepSleep`/`PowerDown`), preserving 802.11 AP association and TCP/MQTT sockets across Light Sleep.
2. **Flash Write/Erase Protection:** `flash == FlashPowerMode::DeepPowerDown` is **only** emitted when `!ext_flash_active && mcu_state.is_low_power() && board.flash_dpd_supported` (never mid-write or while CPU is `Active`).
3. **Fail-Closed Board Capabilities:** Acquiring `PowerRail::Wifi` on `nRF52840`, `PowerRail::Display` on a headless board, or `PowerRail::Gnss` on a non-GNSS board returns `Err(SleepControllerError::UnsupportedOnBoard)`.
4. **Formal Parity Projection:** `SleepController::project_sleep_locks(now_ms, radio_locks)` projects every active rail lease onto the canonical 7-variant `SleepLockTable<8>` (`Wifi | Ble | Display | Gnss | ExtFlash` → `PeripheralDisplayOrBle`, `Crypto` → `CryptoHandshake`, `SramRetention` → `SramSessionRetention`), and projects `SleepLockKind::SramSessionRetention` whenever hardware wake-capability or mission-sleep gates enforce a `WarmSleep` floor.

### 1.2.3 Hardware Wake Capabilities, Mission Sleep & BLE Idle Policy (MA-66)

> [!IMPORTANT]
> **`nRF52840` Never Uses `DeepSleep` (`System OFF`) for Scheduled Mesh Sleep:** On `nRF52840`, `System OFF` (`1.5–3.0 µA`) powers down all 256 KiB SRAM and stops the `32.768 kHz` LFXO RTC — only external GPIO/NFC/LPCOMP/Reset pins can wake it, and wake triggers a full Cortex-M reset (`BoardProfile::retains_sram_in_deep_sleep()` returns **`false`** for both `Nrf52840` and `Esp32S3`). Meanwhile `nRF52840` `System ON` (`WarmSleep`, `5.7–8.0 µA`) retains 100% of SRAM and the RTC.

#### Typed `McuSleepCapabilities` & `WakePinMask` (`boards.rs` → `meshanthrope-device::config`)
- **`WakePinSource` & private-field `WakePinMask(u8)`:** Distinguishes `Dio1Radio` (valid **only** when radio CAD or autonomous continuous RX is armed — cannot wake when `RadioMode::Sleep` holds `TcxoEnable=Low` / `RfSwitchRxEn=Low`) from unconditional external wake pins (`UserButton0 | UserButton1 | SensorIrq | VbusOrPmu`, tested by `has_external_wake()`).
- **`McuSleepCapabilities`:** `{ deep_sleep_timer_wake, deep_sleep_retains_sram, has_external_32k_xtal, configured_wake_pins }` derived from one SSOT (`BoardProfile` / `McuSleepCapabilities::for_board`, parity-checked against `ResolvedBoardPeripherals::sleep_capabilities()` from `"MHC1"` flash TLV):
  - `Nrf52840` (`XiaoNrf52840Sx1262`, `Rak4631WisBlock` headless `btn0=0xFF`; `LilyGoTEcho` `btn0=42`): `deep_sleep_timer_wake = false`, `deep_sleep_retains_sram = false`, `has_external_32k_xtal = true`.
  - `Esp32S3` (`XiaoEsp32S3WioSx1262`, `HeltecV3`, `LilyGoTBeam` `btn0=0`): `deep_sleep_timer_wake = true`, `deep_sleep_retains_sram = false`, `has_external_32k_xtal = false` on XIAO S3 / Heltec V3 and `true` on T-Beam.

#### Single-Owner Mission Sleep Resolver (`crates/meshanthrope-core/src/mission_sleep.rs`)
Both `RadioController::settle_idle` (`AnchorBeaconedAgent`) and `meshanthrope-device::SleepController` delegate idle power settlement to `resolve_mission_power_state(MissionSleepInputs) -> PowerState`:
1. **`PowerState::Active` required** when `is_always_on`, `radio_floor == Active`, `rail_or_aux_floor == Active`, or `(radio_cad_armed || radio_rx_autonomous) && !configured_wake_pins.contains(Dio1Radio)` (missing `"MHC1"` `DIO1` wake pin cannot wake from CAD/autonomous RX).
2. **`DeepSleep` and `PowerDown` are FORBIDDEN (enforced floor `>= PowerState::WarmSleep`)** whenever ANY of the four mission gates hold:
   - **(a) Armed timer without DeepSleep timer wake:** `timer_armed && !deep_sleep_timer_wake` → keeps 100% of `nRF52840` schedules in `WarmSleep` (`0` `DeepSleep` entries, `0` `apply_deep_sleep_amnesia()`, `LinkTpcOwner` + `neighbors` + `tracked_anchors` retained across wakes).
   - **(b) Un-wakeable brick prevention:** `!timer_armed && !configured_wake_pins.has_external_wake()` → prevents permanently stranding headless nodes in un-wakeable `PowerDown`.
   - **(c) Active mission rails:** `BlePowerMode::LowPower` (connected BLE), `ThreadPowerMode::SleepyEndDevice`, `WifiPowerMode::ModemSleep`, `CadArmed`, or autonomous RX.
   - **(d) Unpersisted volatile obligations or unprotected EU868 duty-cycle debt:** Non-empty `uplinks`, `deferred_records`, `dtn_queue`, `ctrl_queue`, `pending_burst`, `pending_coalesce`, `pending_body_fetches`, `reassemblers`, `MobileFerry` bag, `RadioBridge` staged/queued commands, or `eu868_duty_cycle_debt_unretained` (`PowerDown` is always forbidden when EU868 1-hour duty debt is non-zero because `PowerDown` cuts RTC RAM).
3. **Commit-After-Acceptance (`AGENTS.md` §5.5):** `RadioController::settle_idle` pushes `NodeOutput::SetRadioMode` *before* committing `power_state` or running `apply_deep_sleep_amnesia()` / `link_tpc.enter_deep_sleep()`; an `OutputSink` rejection leaves all power, SRAM, and TPC state unchanged.

#### Companion BLE Idle Policy (`meshanthrope-device::cadence`)
- **`BleIdlePolicy::StayConnected`:** Default for mains nodes and 32.768 kHz XTAL boards (`nRF52840`, `LilyGoTBeam`), where BLE Light Sleep meets Bluetooth's `<= 500 ppm` SCA cleanly (`+30 µA` on nRF52840, `~850 µA` on T-Beam).
- **`BleIdlePolicy::DisconnectAfterIdle { idle_timeout_ms: 180_000 }`:** Default for RC-only battery ESP32 boards (`XiaoEsp32S3WioSx1262`, `HeltecV3`), where internal `RC_SLOW` exceeds `500 ppm` even when calibrated and forces `LPCLK_SEL_MAIN_XTAL` (`40 MHz` XTAL ON at `~3.7–3.9 mA`). After `180 s` with zero GATT traffic, `BleCompanionController` drops to `BlePowerMode::Off` so the node can transition directly `WarmSleep -> DeepSleep` (`15–18 µA`).
- **`LowMhz` Calibration Guard (Rodie `OD-139`):** `BlePowerMode::LowPower` keeps `CpuClockProfile::LowMhz` so `80 MHz` TIMG0 RC calibration continues uninterrupted; `HighMhz` / `PowerState::Active` is reserved strictly for `BlePowerMode::Active` (active GATT transfer / pairing).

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
    [*] --> Sleep : Cold Boot / Reset
    Sleep --> Rx : try_open_rx (Ordinary / Discovery / AlwaysOn)
    Sleep --> Tx : try_begin_tx (accepted by OutputSink)
    Sleep --> CadArmed : settle_idle (uses_cad_wor)
    CadArmed --> Rx : wake_from_cad (CadWakeToken → CadWake)
    CadArmed --> Tx : try_begin_tx (accepted by OutputSink)
    Rx --> Tx : try_begin_tx (captures RxWindow into resume_rx)
    Tx --> Rx : on_tx_done (then_listen lease or unexpired resume_rx)
    Tx --> Sleep : on_tx_done → settle_idle (non-CAD)
    Tx --> CadArmed : on_tx_done → settle_idle (uses_cad_wor)
    Rx --> Sleep : end_rx_window / expiry → settle_idle (non-CAD)
    Rx --> CadArmed : end_rx_window / expiry → settle_idle (uses_cad_wor)
```

```mermaid
flowchart TD
    RPS["RadioPowerState (Mutually Exclusive)<br/>Sleep | CadArmed | Rx(RxWindow) | Tx(resume_rx, meta)"]
    AUX["aux_locks: SleepLockTable (Non-Radio)<br/>CryptoHandshake | SramSessionRetention | PeripheralDisplayOrBle"]
    FLOOR["Idle Floor<br/>warm_cache_retained / rtc_armed"]

    RPS -->|"radio_power_floor(now_ms)"| JOIN["PowerState = max(...)"]
    AUX -->|"min_required_power_state(now_ms)"| JOIN
    FLOOR --> JOIN

    RPS -->|"wire projection"| RM["NodeOutput SetRadioMode(RadioMode)"]
    RPS -->|"pure on-read projection"| VIEW["sleep_locks() → SleepLockTable<br/>(Zero Stored Mirror · Formal / Kani Parity)"]
    AUX --> VIEW
```

```mermaid
flowchart TD
    RC["RadioController<br/>radio_power_floor(now_ms)"]
    SC["SleepController (BoardTarget)<br/>Bounded-TTL Rail Leases:<br/>Wifi | Ble | Display | Gnss | ExtFlash | Crypto | SramRetention"]
    RC --> PLAN["BoardPowerPlan"]
    SC --> PLAN
    PLAN --> MCU["MCU PowerState<br/>Active / WarmSleep / DeepSleep / PowerDown"]
    PLAN --> WIFI["WifiPowerMode<br/>Off / ModemSleep / Active"]
    PLAN --> BLE["BlePowerMode<br/>Off / LowPower / Active"]
    PLAN --> FLASH["FlashPowerMode<br/>DeepPowerDown / Standby / Active"]
    PLAN --> GPIO["BoardProfile GpioHold Pins<br/>Vext / Gnss / Eink / FlashCs"]
```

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
- **Eliminates Radio-Mode vs. Sleep-Lock Desync by Construction:** Replacing four convention-synced fields (`radio.mode`, `radio.tx`, `sleep_locks`, `power_state`) with one `RadioPowerState` enum inside `RadioController` makes illegal states unrepresentable at compile time: `Tx` and `CadArmed` cannot coexist, `rx_lease`/`rx_purpose` cannot leak past `Rx`, `RxListen.until_ms` cannot skew from its sleep lock, `finish_rx_listen` cannot bypass `uses_cad_wor()` or require manual lock rollback, and TX-interrupted discovery/ACK windows (`resume_rx`) are explicitly modeled instead of relying on a stale `radio.mode`.
- **Models Deep-Sleep Reality:** `ESP32-S3` loses normal SRAM in `DeepSleep`; pretending `neighbor_snr_cache` or `PhyLease` survives deep sleep causes simulator-vs-hardware bugs. Explicit amnesia modeling makes recovery deterministic.

---

## 4. System Impact

- **Battery Life:** `nRF52840 + SX1262` drops from `146.4 mAh/day` (continuous RX) to **`~0.30 mAh/day`** (2 s WoR CAD) or **`~0.22 mAh/day`** (60 s Slotted RX) — extending a `3,000 mAh` cell from `20.5 days` to `> 1,500 days`. Custom `ESP32-S3 + SX1262` with ULP beacon filtering reaches **`~0.79 mAh/day`** (vs. `~1,190 mAh/day` continuous RX or `24–240 mAh/day` un-gated USB dev-kits).
- **Solar Anchors:** `nRF52840 + SX1262` needs only **`~155.9 mAh/day`** (`5 W` panel + `6 Ah` LiFePO4), vs. `~1,210 mAh/day` (`20–25 W` panel) for `ESP32-S3`.
- **SRAM & Verification Impact:** `RadioPowerState` replaces separate `mode`, `tx`, `rx_purpose`, and `rx_lease` fields with a single tagged enum (zero heap, `#![no_std]`, neutral/smaller SRAM footprint). Preserving `SleepLockKind` and `SleepLockTable<8>` projection maintains 100% parity with Alloy 6, Quint (`lora_reconcile.qnt` + `node_agent.qnt`), and strict zero-wildcard ITF replays.

---

## 5. How the 3 Parts Connect

| Verification / Code Layer | Artifact | Exact Targets & Cross-References |
|---|---|---|
| **Part 1 — Human Spec** | `docs/06-power-sleep-locks-amnesia-ulp-and-boards.md` | `PowerState`, `SleepLockTable`, `RadioPowerState` & `RadioController` (§1.2.1), deep-sleep amnesia, 6 `BoardProfile`s, ULP wake boundary |
| **Part 2a — Alloy 6.2.0** | `formal/alloy/lora_topology_and_bridge.als` | `check SleepLockPreventsLowerPowerState`, `run witness_sleep_lock_and_discovery_handoff` |
| **Part 2b — Quint + ITF** | `formal/quint/lora_reconcile.qnt`, `formal/quint/node_agent.qnt`, `formal/quint/mission_sleep.qnt` | `PowerState`, `SleepLockKind`, `RadioMode`, `mission_sleep.qnt` (`10` `inv_*` invariants in `inv_all`, TLC-verified `7.13M` states / `417k` distinct in `3.4 s`: `inv_no_unwakeable_deep_sleep`, `inv_nrf_never_deep_sleeps_with_active_schedule`, `inv_ble_connected_forbids_deep_sleep`, `inv_mission_rails_and_volatile_work_forbid_deep_sleep`, `inv_duty_cycle_debt_protected_across_sleep`, `inv_warm_sleep_preserves_sram_and_tpc`, `inv_rc_ble_idle_policy_enforced`, `inv_sink_rejection_preserves_state`, `inv_always_on_and_missing_dio1_stay_active`, `inv_domain_bounds`) + zero-wildcard ITF traces (`mission_sleep.itf.json`, `node_agent.itf.json`, `lora_reconcile.itf.json`) |
| **Part 2c — Kani (`#![no_std]`)** | `crates/meshanthrope-core/src/kani_proofs.rs`, `crates/meshanthrope-device/src/kani_proofs.rs` | `proof_sleep_lock_minimum_needed_now_and_bounded_release`, `proof_warm_cold_ttl_and_deep_sleep_amnesia_recovery`, `proof_sram_budgets_and_ulp_wake_boundary`, `proof_node_agent_radio_mode_and_sleep_lock_valid`, `proof_cad_wake_preserves_locks_and_cooldown`, `proof_radio_controller_unified_state_and_rejection_atomicity`, `proof_sleep_controller_rail_modes_and_flash_safety`, `proof_mission_sleep_wake_capabilities_and_duty_debt_bounds`, `proof_radio_controller_settle_idle_sink_rejection_non_mutation`, `proof_ble_companion_controller_idle_policy_and_sleep_capabilities`, `proof_rtc_allocator_storable_handles_and_deep_sleep_permit` |
| **Part 3 — Rust Core & Sim** | `crates/meshanthrope-core/src/{power,boards,ulp,conformance}.rs`, `crates/meshanthrope-core/src/agent/{mod,radio_power,tx,rx,timers}.rs`, `crates/mesh-sim/src/protocols.rs` | `PowerState`, `is_low_power`, `SleepLockTable`, `SleepController`, `BoardPowerPlan`, `WifiPowerMode`, `BlePowerMode`, `FlashPowerMode`, `RadioPowerState`, `RadioController`, `BoardTarget`, `evaluate_ulp_beacon_check`, energy integration (`mAh/day`), `quint_itf_conformance.rs`, `node_agent_itf_conformance.rs` |
