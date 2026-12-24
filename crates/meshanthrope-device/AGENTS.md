# `meshanthrope-device` architecture

Follow the [repository architecture and anti-apotheosis rule](../../AGENTS.md#6-anti-apotheosis-covenant--self-maintaining-architecturemd-registry), [embedded firmware architecture rule](../../AGENTS.md#7-embedded-firmware-architecture-proto--device--family--board-power-hygiene--hardware-crypto), and [Rodie "One Thing · One Place · One Way" rule](../../AGENTS.md#8-rodie-one-thing--one-place--one-way-engineering-wire--proof-hygiene). Read [ARCHITECTURE.md](ARCHITECTURE.md) and [NEW_DEVICE_CHECKLIST.md](NEW_DEVICE_CHECKLIST.md) before editing this crate. Keep `meshanthrope-device` `#![no_std]`, zero-heap, `#![forbid(unsafe_code)]`, and free of direct `aes` (`0.8`) or `sha2` (`0.10`) software cipher dependencies (depend on `meshanthrope-core` and `meshanthrope-crypto` with `default-features = false`). Update [ARCHITECTURE.md](ARCHITECTURE.md) in the same change whenever modules, power-hygiene owners, `"MHC1"`/`"MHCF"`/`"MHB1"` formats, or Kani proofs change.

## Peripheral Dormancy (`DormantPeripheral`)

- Wrap every long-lived peripheral whose idle state or `Drop` leaks microamps (`Qspi`, `Spim`, `Saadc`, `Twim`, `Uarte`, `Tsens`) in `DormantPeripheral<P, H, WAKE_ON_DROP>` (`src/dormant.rs`).
- `DormantPeripheral::new` MUST call `hook.sleep(&mut peripheral)` immediately so peripherals start dormant.
- `wake(&mut self) -> ActivePeripheral` returns a `#[must_use]`, non-`Clone`, non-`Copy` RAII guard that re-sleeps the peripheral on drop.
- Use `inner_ref(&self) -> &P` for read-only inspection without waking the peripheral.
- Set `WAKE_ON_DROP = true` when the wrapped HAL driver's own `Drop` requires active peripheral clocks (so both `Drop` and `into_inner` wake before releasing).
