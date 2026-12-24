# New Device Bring-Up Checklist (`Proto → Device → Family → Board`)

Follow this checklist whenever adding a new board crate under `devices/<board>`:

1. **Reuse Family Crate First:** Depend on `devices/meshanthrope-nrf` (`nRF52840` / `nRF54L15`) or `devices/meshanthrope-esp32` (`ESP32-S3` / `ESP32-C6`). Do **not** duplicate HAL crypto, TRNG, sleep entry, or SX1262 DMA drivers in the board crate.
2. **Zero Crypto Feature Flags in Board `Cargo.toml` (`OD-193`):** Crypto selection belongs exclusively in the family crate so software cipher crates (`aes v0.8`, `sha2 v0.10`) stay excluded from flash on hardware-accelerated silicon.
3. **Declare `"MHC1"` Config & Verify Pin Uniqueness:** Supply `BoardHardwareDefaults` or a `"MHC1"` TLV blob (`0x01`, `0x10`, `0x20`, `0x30`, `0x40`, `0x50`) and run `resolve_board_peripherals` so `PinReservationSet` rejects duplicate GPIOs before peripheral init.
4. **Wrap Leaky Peripherals (`OD-192`):** Place `Qspi`, `Spim`, `Saadc`, `Twim`, `Uarte`, and `Tsens` inside `DormantPeripheral` (`WAKE_ON_DROP = true` where HAL drop needs clocks), gate shared rails with `RailPowerGate`, and verify `audit_idle_peripherals()` reports `IdleLeakFlags::NONE` before sleep.
5. **Apply ESD-Park Sleep Pin Plan:** Execute `SleepPinPlan::from_resolved(&cfg)` on every sleep transition (RF switches low, TCXO disabled, `RadioNss`/`FlashCs` high, active-low `Vext` cut off, `AdcCtrl` low).
6. **Boot-Time Zero-SW-Dep KATs & Flash Config:** Run `BoardCrypto::run_boot_kats()` at boot; open `PersistentConfigStore` (3 sectors: Slot A, Slot B, `"MHB1"` `BootLog`), call `record_boot_start()` early, and call `mark_boot_healthy()` only after radio init + first healthy idle tick.
7. **Single Monomorphization & Stack Audit:** Instantiate `AnchorBeaconedAgent` once (avoid duplicating async task monomorphizations), keep large scratch buffers in `StaticCell`, and run `python3 tools/check_stack.py`.
8. **Bench Power & RF Gate:** Measure sleep current (target `< 10 µA` `nRF52840` WarmSleep / `< 2 µA` DeepSleep, `< 50 µA` `ESP32-S3` DeepSleep), verify `check_tx_legal` frequency/dwell/duty-cycle compliance on EU868 & US915, and create crate-root `AGENTS.md` + `ARCHITECTURE.md` (enforced by `python3 tools/check_architecture_docs.py`).
