# 23 — Embedded Firmware Architecture (`Proto / Device / Family / Board`), Power Hygiene & Hardware Crypto

> Status: Architecture baseline & `#![no_std]` device-crate foundation (`crates/meshanthrope-device` + `OD-193` feature-gated `crates/meshanthrope-crypto`). Adapted from `~/Play/rodie` (`OD-184`, `OD-192`, `OD-193`) and OpenDisplay's config-driven peripheral model.

## 1. Four-Tier Crate Split (`Proto → Device → Family → Board`)

To keep MCU firmware maintainable across `nRF52840`, `nRF54L15/H20`, `ESP32-S3`, and `ESP32-C6` without duplicating protocol logic, sleep hygiene, or crypto selection across boards, Meshanthrope adopts a strict four-tier split:

```mermaid
flowchart TB
    subgraph Proto["1. Proto (Pure #![no_std], Zero-Heap, Host + MCU)"]
        Core["crates/meshanthrope-core\n(wire codec, MMR/Negentropy, regulatory, RadioController, SleepLockTable)"]
        Crypto["crates/meshanthrope-crypto\n(OD-193 feature-gated sw-*, Aes128/Aes256/Sha256 engine traits, zero-SW KATs)"]
        Apps["crates/meshanthrope-apps\n(record schemas, SDUI, telemetry)"]
    end

    subgraph Device["2. Device (Pure #![no_std], Zero-Heap, Board-Agnostic Runtime Invariants)"]
        Dev["crates/meshanthrope-device\n(OwnerLease, DormantPeripheral, MHC1 TLV, BatterySampler, WakeScheduler, SleepController, MHCF/MHB1, RadioBridge)"]
        DevBle["future: meshanthrope-device-ble"]
        DevNet["future: meshanthrope-device-net"]
    end

    subgraph Family["3. Family (Silicon HAL, HW Crypto, DMA Radio, Sleep Entry)"]
        Nrf["future: devices/meshanthrope-nrf\n(nRF52840 / nRF54L15: RNG, ECB AES-128 / CRACEN, MPSL, SX1262)"]
        Esp["future: devices/meshanthrope-esp32\n(ESP32-S3 / ESP32-C6: TRNG, SHA-256, AES-128/256, ECC, ULP, SX1262)"]
    end

    subgraph Board["4. Board (Thin Wiring, Defaults, ZERO Crypto Feature Flags)"]
        B1["devices/xiao-nrf52840"]
        B2["devices/rak4631"]
        B3["devices/heltec-v3"]
        B4["devices/xiao-esp32s3"]
        B5["devices/tbeam-supreme"]
        B6["devices/techo"]
    end

    Apps --> Core
    Crypto --> Core
    Dev --> Core
    Dev --> Crypto
    DevBle --> Dev
    DevNet --> Dev
    Nrf --> Dev
    Esp --> Dev
    B1 --> Nrf
    B2 --> Nrf
    B6 --> Nrf
    B3 --> Esp
    B4 --> Esp
    B5 --> Esp
```

### Rules per Tier
1. **Proto (`meshanthrope-core`, `meshanthrope-crypto`, `meshanthrope-apps`):** Zero HAL imports, zero board rail logic, zero heap, `#![forbid(unsafe_code)]`. `meshanthrope-core` keeps `PowerState`, `SleepLockKind`, `SleepLockTable`, and `apply_deep_sleep_amnesia` because they are synchronized 1-to-1 with Quint/Alloy.
2. **Device (`meshanthrope-device`):** Owns board-agnostic hardware invariants — RAII ownership leases, dormant peripheral wrappers, `"MHC1"` TLV hardware config, Rodie `< 1 µA` power hygiene, `SleepController` (relocated from `meshanthrope-core::power`), `"MHCF"`/`"MHB1"` rollback-safe NOR flash config/boot log, token-fenced `BoardCrypto`, and `RadioBridge`. Depends only on `meshanthrope-core` and `meshanthrope-crypto` with `default-features = false` so **zero** `aes` (`0.8`) or `sha2` (`0.10`) cipher crates are pulled directly (`ed25519-dalek v3` still depends internally on `sha2 v0.11` for Ed25519 SHA-512).
3. **Family (`devices/meshanthrope-nrf`, `devices/meshanthrope-esp32`):** Implements silicon `Sha256Engine` / `Aes256BlockEngine` / `Aes128BlockEngine` / `BoardCrypto` adapters, binds TRNG at compile time, disables `sw-*` cipher crates, and implements MCU sleep/wake/ESD-park hooks.
4. **Board (`devices/<board>`):** Declares pins, `BoardHardwareDefaults::for_board`, optional `"MHC1"` config override, and task wiring only. **Board `Cargo.toml` files MUST NOT set crypto feature flags.**

### Single Monomorphization Rule
Avoid monomorphizing multiple copies of `AnchorBeaconedAgent<N, R>` across boards or runtime modes. Instantiate the agent once in the family/app runtime crate with compile-time SRAM constants verified by `sram.rs` and `tools/check_stack.py`.

---

## 2. Config-Driven Peripherals (`"MHC1"` TLV Schema)

Adapted from OpenDisplay's config-driven peripheral model, hardware configuration is encoded as a CRC-protected TLV blob rather than scattered `#[cfg(feature = "...")]` branches:

- **Header (`8 B`):** `magic = b"MHC1"` (`4 B`) + `version: u8 = 1` + `flags: u8` + `payload_len: u16` (LE)
- **Trailer (`2 B`):** `crc16_ccitt_false` (LE) over header + payload
- **Sentinel:** `PIN_UNUSED = 0xFF`
- **Pin Uniqueness:** Every non-`PIN_UNUSED` pin is inserted into `PinReservationSet<N>`; duplicate pin assignment fails closed with a conflict error and falls back cleanly to `BoardHardwareDefaults::for_board(target)`.

| TLV Tag | Section | Key Fields |
| --- | --- | --- |
| `0x01` | Board Identity | `board_target: u8`, `mcu_kind: u8`, `hw_rev: u16`, `name_hash: u32` |
| `0x10` | LoRa Radio | `radio_kind: u8`, `spi_sck/mosi/miso/nss`, `busy`, `dio1`, `reset`, `rx_en`, `tx_en`, `tcxo_en`, `tcxo_mv: u16` |
| `0x20` | Display / EPD | `display_kind: u8`, `pwr_pin`, `cs`, `dc`, `rst`, `busy`, `backlight_pin`, `width: u16`, `height: u16` |
| `0x30` | Power / Rails / Battery | `vext_pin`, `adc_ctrl_pin`, `adc_pin`, `divider_num: u16`, `divider_den: u16`, `chemistry: u8`, `flash_cs_pin`, `has_flash_dpd: u8` |
| `0x40` | Wireless & Coprocessor | `caps_bits: u8` (`bit0=wifi`, `bit1=ble`, `bit2=thread`, `bit3=gnss`, `bit4=ulp`, `bit5=sx1302`), `gnss_pwr_pin`, `gnss_tx`, `gnss_rx` |
| `0x50` | Buttons / Sensors / User IO | `btn0`, `btn1`, `led_pin`, `i2c_sda`, `i2c_scl`, `sensor_mask: u16` |

### Derived Plans
1. `resolve_board_peripherals(target, tlv_bytes)` parses and validates `"MHC1"` (CRC, length, pin conflicts) or falls back to `BoardHardwareDefaults::for_board(target)`.
2. `SleepPinPlan::from_resolved(&resolved)` emits deterministic sleep hold states (`RfSwitchRxEn`, `RfSwitchTxEn`, `TcxoEnable`, `RadioNss`, `RadioReset`, `Dio1Wake`, `VextPeripheral`, `GnssPower`, `EinkPower`, `Backlight`, `AdcCtrl`, `FlashCs`).
3. `RailCapabilities::from_resolved(&resolved)` configures `SleepController` so unsupported rails (`Wifi`, `Thread`, `Ble`, `Display`, `Gnss`) fail closed with `SleepControllerError::UnsupportedOnBoard`.

---

## 3. Rodie `< 1 µA` Power Hygiene Playbook

Every technique below is implemented as a `#![no_std]` pure-Rust primitive in `crates/meshanthrope-device`:

| Technique | Module & Symbol | Purpose / Leak Prevented |
| --- | --- | --- |
| **RAII Exclusive Ownership** | `lease::{ExclusiveOwner, OwnerLease, LocalExclusiveOwner, PortableExclusiveOwner}` | Prevents concurrent bus/radio/flash owners from leaving CS or power rails asserted; lease release restores ownership on drop |
| **Dormant Peripheral Guard (`OD-192`)** | `dormant::{PeripheralDormancy, DormantPeripheral, ActivePeripheral}` | Wraps `Qspi`, `Spim`, `Saadc`, `Twim`, `Uarte`, `Tsens` so peripherals rest in `sleep()` by default; `inner_ref()` inspects without waking; `wake()` returns `#[must_use]` `ActivePeripheral` which calls `sleep()` automatically on drop (`WAKE_ON_DROP` supported for safe recovery) |
| **Rail Power Gate & Idle Audit** | `dormant::{RailPowerGate, RailGateError, IdleLeakFlags, IdleAuditReport}` | Non-`Clone` checked refcount rail gate (`RefCountOverflow` / `AlreadyReleased`) + leak bitmask (`u16`) so `audit_idle_peripherals()` fails loudly before sleep entry |
| **Shared CRC-16 & Atomic TLV Cursors** | `tlv::{crc16_ccitt_false, TlvError, TlvReader, TlvWriter}` | Single home for CRC-16/CCITT-FALSE and checked TLV cursors shared by `config` and `storage`; preflights capacity/length before mutating buffer or cursor |
| **ESD-Park GPIO Holds** | `config::SleepPinPlan` | Parks RF switches, TCXO, active-low `Vext`, `AdcCtrl`, and `FlashCs` high/low/Hi-Z in sleep to eliminate phantom back-powering and floating-input shoot-through |
| **Idle-OCV Battery Sampling** | `battery::{BatterySamplerPolicy, BatteryChemistry, is_battery_safe_for_flash_write}` | Holds off ADC sampling after high-current LoRa TX (`post_tx_holdoff_ms`), applies bounded median-of-3 + integer EMA smoothing, and blocks NOR flash erase/program when voltage is unsafe for `LiIon`, `LiFePO4`, `LiMnO2`, or `Alkaline` |
| **Budgeted Wake Scheduler** | `wake_hooks::{WakeScheduler, WakeQueue, WakePhase, HookSpec, HookOutcome, HookStats}` | Reserves sleep-entry headroom, tracks per-hook execution time, and suspends hooks that overrun their budget so a runaway sensor/UI hook cannot drain a battery node |
| **Poll / Thread SED / Wi-Fi Cadence** | `cadence::{AdaptivePollCadence, ThreadSedCadence, WifiPowerPolicy}` | Exponentially backs off idle CAD/poll intervals, coordinates OpenThread Sleepy End Device (`SED`) poll intervals with LoRa sleep, and enforces Wi-Fi `Active → ModemSleep → Off` hysteresis without spontaneously waking from `Off` |
| **Whole-Board `SleepController`** | `sleep_controller::{SleepController, PowerRail, ThreadPowerMode, WifiPowerMode, BlePowerMode, FlashPowerMode, RailCapabilities}` | Relocated from `meshanthrope-core::power`; delegates `RailCapabilities::for_board` to `BoardHardwareDefaults::for_board` (SSOT), prevents lease downgrade, coalesces shared `SleepLockKind` entries in `project_sleep_locks`, and guarantees flash `DeepPowerDown` is never entered while `ExtFlash` is active or MCU is `Active` |
| **Rollback-Safe NOR Flash Config** | `storage::{PersistentConfigStore, BootLog, FailedSectors, InMemoryNorFlash, SlotHeader, step_boot_streak, select_active_slot, plan_slot_commit}` | 3-sector (`4096 B` × 3 = `12 KiB`) `"MHCF"` A/B config store + `"MHB1"` 4-byte word-stride `BootLog` (`1023` entries, NOR `0xFFFF_FFFF → state`, torn words counted unhealthy). Writes **payload before header**, enforces `is_boot_healthy()`, single commit per boot, non-wrapping `u32` `seq` (`SequenceExhausted`), erases `FailedSectors` before clearing boot streak, rolls back at `>= 3`, and falls back to defaults at `>= 6` |
| **Move-Only Token-Fenced Claim Window** | `claim_window::{ClaimToken, ClaimWindow}` | `#[must_use]` non-`Clone`/`!Copy` generation tokens fence stale async crypto/TRNG completions after cancel/reset and prevent replay or forgery at compile time |
| **Silicon Hardware-Crypto Facade** | `crypto::BoardCrypto` | Binds TRNG, SHA-256, AES-128, and optional AES-256 silicon engines and executes zero-software-dep boot KATs |
| **Commit-After-Accept `RadioBridge`** | `radio_bridge::{RadioBridge, TxFrame, DriverCommand, DriverCommandBuf}` | Sole `OutputSink` owner with 1-slot `staged_tx` (compact `DriverCommand` ring), non-blocking control commands during TX, retry preservation, stale `TxDone` rejection, and atomic `reset()` |

---

## 4. Hardware-Accelerated Crypto Evaluation (`OD-193`)

`crates/meshanthrope-crypto` gates every software cipher crate behind explicit Cargo features (`default = ["sw-sha256", "sw-aes256", "sw-aes128", "sw-chacha", "pq-kem"]`), adds `Aes128BlockEngine`, and provides **zero-software-dep** NIST/FIPS KAT verifiers (`verify_sha256_engine_kat`, `verify_aes256_engine_kat`, `verify_aes128_engine_kat`) so hardware-only firmware validates silicon engines at boot without compiling `aes` or `sha2`.

| Silicon | Core / Clock | HW TRNG | HW SHA-256 | HW AES-128 | HW AES-256 | HW ECC / PQC | Recommended Meshanthrope Packet AEAD | Notes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **`ESP32-S3`** | Xtensa LX7 ×2 @ 240 MHz | Yes | Yes (`esp-hal`) | Yes (`esp-hal`) | Yes (`esp-hal`) | RSA bignum only (no Curve25519 ladder) | **`AES-256-GCM (0x02)`** + HW `SHA-256` | Omit `sw-sha256`/`sw-aes256`/`sw-aes128`/`sw-chacha` -> zero `sha2`/`aes` crates in flash. `Ed25519`/`X25519` remain on `dalek`. |
| **`ESP32-C6`** | RISC-V @ 160 MHz (BLE 5 + Wi-Fi 6 + 802.15.4 Thread) | Yes | Yes | Yes | Yes | HW `ECC` (`P-192`/`P-256`) | **`AES-256-GCM (0x02)`** + HW `SHA-256` | HW `P-256` accelerates BLE LESC and Thread SRP ECDSA; Curve25519 stays on `dalek`. |
| **`nRF52840`** | Cortex-M4F @ 64 MHz (BLE + 802.15.4 Thread) | Yes (`RNG` boot-seeded `ChaCha12Rng` before `nrf-sdc`) | No HW SHA-256 in `embassy-nrf` | **Yes (`ECB`, `nrf-mpsl` arbitrated)** | **No** | `CC310` `cryptocell_rng` only in `embassy-nrf` | **`ChaCha20-Poly1305 (0x01)`** (~60 µs/frame pure Rust) + HW `AES-128` (`ECB`) for BLE/Thread | **Critical silicon limit (`nRF52840 PS §6.6`):** neither `ECB` nor `CC310` provides hardware `AES-256`. Do **not** assume HW `AES-256-GCM` on `nRF52840`; enable `sw-chacha` + `sw-sha256` for LoRa and bind HW `AES-128` for BLE SMP (`trouble-host`) & OpenThread (`otPlatCryptoAes*`). |
| **`nRF54L15` / `nRF54H20`** | Cortex-M33 @ 128 MHz | Yes (`CRACEN`) | Yes (`CRACEN` + `SHA-3`) | Yes (`CRACEN`) | Yes (`CRACEN`) | Yes (`CRACEN`: `P-256`, `Ed25519`, `X25519`) | **`AES-256-GCM (0x02)`** or **`ChaCha20-Poly1305 (0x01)`** + HW `SHA-256`/`SHA-3` | `SHA-3` acceleration substantially speeds FIPS 203 `ML-KEM-768` (`0x10`) handshakes. |

### Companion Wireless Coexistence (`BLE` & `Thread`)
- **`nRF52840`:** Can run LoRa (`SX1262` SPI) + `BLE` (`nrf-sdc` / `trouble-host`) simultaneously; `Thread` (`802.15.4`) shares the 2.4 GHz radio via `nrf-mpsl` time-multiplexing and `ECB` AES-128 arbitration.
- **`ESP32-S3`:** LoRa + `BLE` + `Wi-Fi` (no 802.15.4 radio; Thread requires external RCP or `ESP32-C6`).
- **`ESP32-C6`:** LoRa + `BLE 5` + `Wi-Fi 6` + native `802.15.4` Thread (`PowerRail::Thread` + `ThreadSedCadence`).

---

## 5. Verification & Bring-Up Checklist
- Build checks: `--no-default-features`, `--features sw-chacha`, `--features pq-kem` on `meshanthrope-crypto`, and `cargo tree -p meshanthrope-device` asserting zero `aes` crates and zero direct `sha2 v0.10` crates (`ed25519-dalek v3` internally uses `sha2 v0.11` for SHA-512).
- Kani bounded proofs: 12 harnesses in `crates/meshanthrope-device/src/kani_proofs.rs` (`< 30 s` hard limit each), enforced by `formal/verify_formal_sync.py`.
- Architecture drift gate: `python3 tools/check_architecture_docs.py` verifies `AGENTS.md`, `ARCHITECTURE.md`, Mermaid diagrams, links, and 100% module coverage.
- Board bring-up steps: see `crates/meshanthrope-device/NEW_DEVICE_CHECKLIST.md`.
