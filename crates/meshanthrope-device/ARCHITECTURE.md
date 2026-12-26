# `meshanthrope-device` Architecture & Ownership Registry

Board-agnostic `#![no_std]`, zero-heap, `#![forbid(unsafe_code)]` device runtime invariants crate in Meshanthrope's `Proto -> Device -> Family -> Board` hierarchy (see [docs/23-firmware-architecture-power-and-hw-crypto.md](../../docs/23-firmware-architecture-power-and-hw-crypto.md)). Depends only on [`miser`](https://github.com/mgranberry/miser/blob/main/ARCHITECTURE.md) (shared zero-dep `#![no_std]` power-hygiene kernel also consumed by `~/Play/rodie`), [`meshanthrope-core`](../meshanthrope-core/ARCHITECTURE.md), and [`meshanthrope-crypto`](../meshanthrope-crypto/ARCHITECTURE.md) with `default-features = false`, omitting direct `aes` (`0.8`) and `sha2` (`0.10`) software cipher crates from the device graph (`ed25519-dalek v3` retains `sha2 v0.11` internally for Ed25519 SHA-512).

Follows the [repository architecture rule](../../AGENTS.md#6-anti-apotheosis-covenant--self-maintaining-architecturemd-registry) and [Rodie "One Thing · One Place · One Way" rule](../../AGENTS.md#8-rodie-one-thing--one-place--one-way-engineering-wire--proof-hygiene).

**Single source of truth** — Generic zero-dependency power-hygiene primitives (`ExclusiveOwner`, `DormantPeripheral`, `RailPowerGate`, `SleepLock`, `BatterySamplerPolicy`, `ClaimWindow`, `WakeScheduler`, `RtcRetentionSlot`, `SleepClockState`, `TlvReader`/`TlvWriter`, `crc16_ccitt_false_update`, `PinReservationSet`, and `PersistentConfigStore`/`BootLog`) originate in [`miser`](https://github.com/mgranberry/miser/blob/main/ARCHITECTURE.md) and are re-exported here with thin `meshanthrope-core` bridge extensions (`SleepLockPowerExt`, `BoardClocksTargetExt`, `CpuClockBoardExt`, `SleepClockCoreExt`, `RtcMarginRetention`). Board electrical tables originate in [`meshanthrope-core::boards`](../meshanthrope-core/src/boards.rs) and `SleepLockTable` / `PowerState` originate in [`meshanthrope-core::power`](../meshanthrope-core/src/power.rs). Board peripheral capabilities originate solely in [`src/config.rs`](src/config.rs) (`BoardHardwareDefaults::for_board`); `RailCapabilities::for_board` delegates directly to it. `RadioBridge<CAP>` is the sole `OutputSink` owner in this crate.

## Ownership & Responsibility Registry

| Responsibility / Resource | Authoritative Module & Symbol | Owned State | Writers | Callers / Readers / External Effects |
| --- | --- | --- | --- | --- |
| Crate root & `#![no_std]` / `#![forbid(unsafe_code)]` boundary | [`src/lib.rs`](src/lib.rs) | Stateless module root | None | Re-exports all 12 public device modules to future `devices/*` family and board crates |
| RAII exclusive peripheral/bus ownership leases | [`src/lease.rs`](src/lease.rs) (`ExclusiveOwner`, `OwnerLease`, `LocalExclusiveOwner`, `LocalOwnerLease`, `PortableExclusiveOwner`, `PortableOwnerLease`) | `Cell<Option<T>>` (local) or `(value: T, leased: bool)` (portable) | `try_lease` & `Drop` on `#[must_use]` lease guards | Prevents concurrent bus/flash aliasing with zero `unsafe` |
| Dormant peripheral guards (`OD-192`), checked rail power gates & idle leak audit | [`src/dormant.rs`](src/dormant.rs) (`PeripheralDormancy`, `DormantPeripheral`, `ActivePeripheral`, `RailGateError`, `RailPowerGate`, `IdleLeakFlags`, `IdleAuditReport`, `audit_idle_peripherals`) | Wrapped `(P, H)` + `sleeping: bool`; non-`Clone` `RailPowerGate` `(active_users, active_high)`; `IdleLeakFlags(u16)` | `new`, `wake`, `ActivePeripheral::drop`, `RailPowerGate::{acquire, release, reset}` | `inner_ref()` reads without waking; `#[must_use]` `ActivePeripheral` re-sleeps on drop; `RailPowerGate` fails closed on overflow/underflow |
| Shared CRC-16/CCITT-FALSE & atomic checked TLV cursors | [`src/tlv.rs`](src/tlv.rs) (`TlvError`, `crc16_ccitt_false`, `TlvReader`, `TlvWriter`) | Stateless CRC helper & caller-borrowed slice cursor `(buf, pos)` | `TlvReader::next_tlv`, `TlvWriter::write_tlv` (preflight checked via `checked_add` before mutating) | Shared by [`src/config.rs`](src/config.rs) and [`src/storage.rs`](src/storage.rs); failed reads/writes leave cursor and buffer untouched |
| Config-driven `"MHC1"` TLV peripheral declarations & GPIO uniqueness | [`src/config.rs`](src/config.rs) (`PIN_UNUSED`, `ALL_KNOWN_CAPS`, `PinReservationSet`, `validate_mhc1_header`, `validate_mhc1_frame`, `BoardHardwareDefaults`, `BoardHardwareDefaults::decode_tlv_payload`, `ResolvedBoardPeripherals`, `resolve_board_peripherals`, `SleepPinPlan`) | Stateless codecs & value structs validated via O(1) `(lo: u128, hi: u128)` `PinReservationSet<32>` | Caller-owned encode/decode buffers | Rejects `(board_target, mcu_kind)` mismatch, zero divider num/den, unknown `caps_bits`, and duplicate pins; SSOT for `RailCapabilities::for_board` & `SleepPinPlan` |
| Idle-OCV battery sampling & flash-write chemistry safety | [`src/battery.rs`](src/battery.rs) (`BatteryChemistry`, `is_battery_safe_for_flash_write`, `BatterySamplerPolicy`) | Private clamped policy fields, holdoff timestamp, median-of-3 ring, integer EMA | `note_tx_end`, `record_sample`, `reset` | Gates NOR flash writes in [`src/storage.rs`](src/storage.rs) and rejects TX-droop ADC spikes |
| Budgeted forced-awake wake-hook packer & overrun suspension | [`src/wake_hooks.rs`](src/wake_hooks.rs) (`WakePhase`, `HookSpec`, `HookOutcome`, `HookStats`, `WakeQueue`, `HookList`, `WakePlan`, `WakeScheduler`) | `entries: [HookEntry; N]`, `per_wake_budget_us`, `radio_headroom_margin_us` | `register`, `plan_wake`, `plan_opportunistic`, `record_completion`, `record_completion_with_status`, `reset` | Packs `Overlap` and `PostWake` jobs into forced-awake radio slots with priority+aging (`< 255`), radio-slot headroom safety margin, and overrun suspension |
| Two-level cooperative RAII sleep lock (`Light` vs `Deep`) & active-window telemetry | [`src/sleep_lock.rs`](src/sleep_lock.rs) (`SleepLevel`, `SleepLock`, `SleepGuard`, `ActiveWindowTracker`) | `Cell<Counts>` (`no_light`, `no_deep`); `ActiveWindowTracker` `(active_since_ms, total_active_ms, max_session_ms)` | `acquire_no_deep_sleep`, `acquire_no_light_sleep`, `SleepGuard::drop`, `ActiveWindowTracker::{enter, exit, reset}` | `#[must_use]` non-`Clone` `SleepGuard`; `ActiveWindowTracker` tracks cumulative active-radio hold ms & longest single hold for zero-cost duty-cycle telemetry |
| Torn-write-safe RTC retention slot framing (`OD-195`) | [`src/retention.rs`](src/retention.rs) (`RTC_RETENTION_MAGIC`, `RtcBlockTag`, `RetentionError`, `encode_header`, `checksum_slot`, `RtcRetentionSlot`) | Stateless 4-phase commit (`invalidate -> payload -> checksum -> commit`) & validator | Caller-owned RTC word slices | Rejects torn resets (`words[0] == 0`), tag/version mismatches, and bit-flips |
| Sleep-clock discovery, RC-cal gating & active CPU clock tiers (`OD-195`) | [`src/clocks.rs`](src/clocks.rs) (`CpuClockProfile`, `LowFreqClockDiscovery`, `BoardClocks`, `XtalProbeOutcome`, `SleepClockPlan`, `SleepClockState`, `plan_sleep_clocks`, `RC_CAL_HOOK_ID`) | Tagged `Xtal32k` vs `InternalRc { last_cal_period_q19, cal_runs }` | `sync_rc_cal_hook`, `record_rc_cal`, `save_to_storage`, `load_from_storage`, `restore_retention` | Registers `Overlap` RC-cal hook in `WakeScheduler` strictly on `InternalRc` boards; drives `80 MHz` vs `240 MHz` active CPU current selection |
| Adaptive polling, OpenThread SED, Wi-Fi hysteresis & radio grace-window cadences | [`src/cadence.rs`](src/cadence.rs) (`AdaptivePollCadence`, `ThreadSedCadence`, `WifiPowerPolicy`, `RadioCadence`, `RadioCadenceConfig`, `RadioCadenceState`, `RadioEnergyController`) | Current poll backoff; private `WifiPowerPolicy` thresholds; `RadioCadence` (`Idle / Active / Grace { until_ms }`) | `on_activity`, `on_idle`, `evaluate`, `reset` | Never wakes Wi-Fi from `Off` or escalates from `ModemSleep` without `active_traffic`; `RadioCadence` provides Kani-proved `Idle / Active / Grace` grace-window FSM |
| Whole-board `SleepController` (relocated from `meshanthrope-core::power`) | [`src/sleep_controller.rs`](src/sleep_controller.rs) (`WifiPowerMode`, `BlePowerMode`, `ThreadPowerMode`, `FlashPowerMode`, `RailDemand`, `PowerRail`, `RailCapabilities`, `SleepControllerError`, `BoardPowerPlan`, `SleepController`) | `leases: [RailLease; 8]` + `caps: RailCapabilities` | `acquire_rail`, `release_rail`, `reap_expired`, `evaluate`, `reset` | Non-downgrading `acquire_rail`; coalesces shared `SleepLockKind` by max TTL & OR `active_override` in `project_sleep_locks` for exact `SleepLockTable<8>` parity |
| Rollback-safe `"MHCF"` A/B config store & `"MHB1"` boot-loop log | [`src/storage.rs`](src/storage.rs) (`SECTOR_SIZE`, `STORE_SECTORS`, `SLOT_HEADER_LEN`, `BOOT_LOG_ENTRIES`, `BOOT_LOOP_THRESHOLD`, `BOOT_LOOP_DEFAULTS_THRESHOLD`, `WordProgram`, `NorFlashRegion`, `InMemoryNorFlash`, `SlotHeader`, `step_boot_streak`, `compute_boot_streak_words`, `BootLog`, `FailedSectors`, `SlotSummary`, `SlotSelection`, `select_active_slot`, `plan_slot_commit`, `PersistentConfigStore`, `ConfigLoadChoice`) | `BootLog` `(sector, next_slot, streak)`, `failed_sectors: FailedSectors`, `committed_this_boot: bool` + NOR sectors `0..=2` | `BootLog::{record_boot_start, mark_boot_healthy}`, `PersistentConfigStore::{load_active, mark_boot_healthy, commit_config}` | Shared `step_boot_streak` (torn words unhealthy); rejects `seq == 0` in `SlotHeader::decode` and fails closed on equal non-zero `seq` (`CompiledDefaults` + `FailedSectors::BOTH` / `InvalidHeader`); erases `FailedSectors` before clearing streak; payload-before-header; `SequenceExhausted` at `u32::MAX` |
| Move-only `NonZeroU32` generation-token claim window | [`src/claim_window.rs`](src/claim_window.rs) (`ClaimToken`, `ClaimWindow`) | `generation: u32`, `active: Option<NonZeroU32>` | `begin`, `complete`, `cancel`, `reset` | Fences stale async crypto/TRNG completions; `#[must_use]` non-`Clone`/`!Copy` `NonZeroU32` `ClaimToken` (4-byte `Option<ClaimToken>`) prevents replay or forgery |
| Silicon hardware-crypto facade trait (`OD-193`) | [`src/crypto.rs`](src/crypto.rs) (`BoardCrypto`) | Stateless trait contract | None | Family crypto providers bind TRNG/SHA-256/AES-128/optional AES-256 and execute zero-SW-dep boot KATs (`run_boot_kats` tested w/ zero extra deps) |
| Sole `OutputSink` bridge, 1-slot staged TX & `TxDone` correlation | [`src/radio_bridge.rs`](src/radio_bridge.rs) (`TxFrame` incl. regulatory-admitted `tx_power_cb: i16`, `DriverCommand`, `DriverCommandBuf`, `RadioBridge`) | `DriverCommandBuf<CAP>` compact commands + single `staged_tx: Option<TxFrame>`, `in_flight_tx: Option<TxId>`, `tx_load_seq: u16`, `pending_retry: bool` | `submit_tx`, `submit_control`, `retry_pending`, `complete_tx`, `reset` | Avoids replicating 237 B payloads across queue slots; propagates regulatory-admitted `tx_power_cb` from `NodeOutput::RadioTx` into `TxFrame`; allows control while TX is in flight; preserves retry without clobber; rejects stale `TxDone` |
| Bounded CBMC formal proof suite | [`src/kani_proofs.rs`](src/kani_proofs.rs) | `cfg(kani)` proof harnesses (15 harnesses) | None | Verified via `cargo kani -Z unstable-options -p meshanthrope-device --output-format terse --harness-timeout 30s` and `formal/verify_formal_sync.py` |

## Architecture Diagram

```mermaid
flowchart TB
    Miser["miser (zero-dep #![no_std] power-hygiene kernel)"]
    Core["meshanthrope-core (boards, power::SleepLockTable, rtc_margin, agent::OutputSink)"]
    Crypto["meshanthrope-crypto (default-features = false: Sha256/Aes128/Aes256 traits + zero-SW KATs)"]

    subgraph DeviceCrate["crates/meshanthrope-device"]
        Lease["lease.rs + dormant.rs + claim_window.rs + sleep_lock.rs"]
        Tlv["tlv.rs + storage.rs + battery.rs"]
        Cfg["config.rs (MHC1 TLV / PinReservationSet / SleepPinPlan::from_resolved_for_mode)"]
        Wake["wake_hooks.rs + clocks.rs + retention.rs (RtcMarginRetention)"]
        Cad["cadence.rs (AdaptivePoll / ThreadSed / WifiPowerPolicy)"]
        Sleep["sleep_controller.rs (SleepController + apply_radio_holds)"]
        DevCrypto["crypto.rs (BoardCrypto)"]
        Bridge["radio_bridge.rs (sole OutputSink: RadioBridge<CAP> + staged TxFrame)"]
    end

    Family["mesh-sim::SimDevice + future devices/meshanthrope-{nrf,esp32} + board crates"]

    Lease --> Miser
    Tlv --> Miser
    Wake --> Miser
    Wake --> Core
    Cfg --> Miser
    Cfg --> Core
    Cfg --> Tlv
    Sleep --> Core
    Sleep --> Cfg
    Cad --> Sleep
    DevCrypto --> Crypto
    Bridge --> Core
    Family --> DeviceCrate
```

## Stateful Flow Lifecycles

### `SleepController`, `PersistentConfigStore`, `ClaimWindow` & `RadioBridge` Transitions

| Component | Transition / Event | Invariant & Failure / Rollback Behavior |
| --- | --- | --- |
| `DormantPeripheral` & `RailPowerGate` ([`src/dormant.rs`](src/dormant.rs)) | `new` -> `sleep()`; `inner_ref()` reads without waking; `wake()` -> `#[must_use]` `ActivePeripheral`; `acquire`/`release` -> `Result<bool, RailGateError>` | `WAKE_ON_DROP = true` wakes before container drop; non-`Clone` `RailPowerGate` fails closed on `u8::MAX` overflow or `0` underflow |
| `SleepController` ([`src/sleep_controller.rs`](src/sleep_controller.rs)) | `acquire_rail` -> `evaluate` / `project_sleep_locks` -> `reap_expired` / `reset` | Unsupported rail returns `Err(UnsupportedOnBoard)`; `acquire_rail` never downgrades demand or shortens TTL; `project_sleep_locks` coalesces per `SleepLockKind` so weaker rails never clobber `Active` overrides |
| `PersistentConfigStore` ([`src/storage.rs`](src/storage.rs)) | `record_boot_start` -> `load_active` -> `mark_boot_healthy` -> `commit_config` | Torn words count unhealthy via shared `step_boot_streak`; rollback (`streak >= 3`) / defaults (`>= 6`) mark crashing slots in `FailedSectors` and erase them before clearing boot streak; payload-before-header + `SequenceExhausted` at `u32::MAX` |
| `ClaimWindow` ([`src/claim_window.rs`](src/claim_window.rs)) | `begin` -> `ClaimToken` -> `complete(token)` / `cancel` / `reset` | Move-only `#[must_use]` `ClaimToken` prevents double-complete or forgery at compile time; stale tokens after `cancel()` return `false` without mutating state |
| `RadioBridge<CAP>` ([`src/radio_bridge.rs`](src/radio_bridge.rs)) | `OutputSink::push` -> `submit_tx` / `submit_control` -> `retry_pending` -> `complete_tx(tx_id)` / `reset` | Rejected TX leaves `in_flight_tx = None`, `tx_load_seq` unchanged, and stages frame in `staged_tx`; rejects second TX while `in_flight_tx` or `pending_retry` is active; control commands remain admitted while TX is in flight; stale `TxDone` returns `false` |

## Invariants & Verification Evidence

| Invariant | Enforcement Mechanism | Evidence | Gaps & Follow-Ups |
| --- | --- | --- | --- |
| `#![no_std]`, zero heap, `#![forbid(unsafe_code)]`, zero direct `aes`/`sha2 v0.10` crates | Crate attributes + `default-features = false` in [`Cargo.toml`](Cargo.toml) | `cargo tree -p meshanthrope-device`, `cargo test -p meshanthrope-crypto --no-default-features`, `cargo clippy --workspace --all-targets -- -D warnings` | `ed25519-dalek v3` still pulls `sha2 v0.11` internally for Ed25519 SHA-512 |
| Exclusive lease mutual exclusion, `#[must_use]` & `!Send` enforcement | `ExclusiveOwner`, `LocalExclusiveOwner`, `PortableExclusiveOwner` in [`src/lease.rs`](src/lease.rs) | 2 `compile_fail` + 2 twin doctests, unit tests, Kani Proof #1 | None |
| Dormant peripheral RAII sleep/wake, non-waking `inner_ref`, checked `RailPowerGate` & idle leak bitmask | [`src/dormant.rs`](src/dormant.rs) | `compile_fail` + twin doctest, unit tests (incl. `u8::MAX` overflow), Kani Proofs #2 and #12 | Concrete HAL `PeripheralDormancy` impls live in future `devices/meshanthrope-{nrf,esp32}` crates |
| Atomic TLV cursors & CRC-16/CCITT-FALSE | `crc16_ccitt_false`, `TlvReader`, `TlvWriter` in [`src/tlv.rs`](src/tlv.rs) | `0x29B1` KAT + preflight atomicity unit tests + Kani Proof #4a | CRC polynomial intentionally not bit-blasted in Kani (KAT-verified) |
| `"MHC1"` TLV framing, `PIN_UNUSED`, MCU/divider/caps validation & pin uniqueness fallback | [`src/config.rs`](src/config.rs) | All-6-board roundtrip + negative-path unit tests + Kani Proofs #3, #4a, #4b | Board-specific SPI/I2C/button pin numbers beyond `meshanthrope-core::boards` hold tables remain `PIN_UNUSED` until hardware schematics are entered in `devices/*` |
| Battery holdoff/median/EMA, wake headroom/suspension, Wi-Fi non-escalation & `SleepController` exact `SleepLockTable` parity | [`src/battery.rs`](src/battery.rs), [`src/wake_hooks.rs`](src/wake_hooks.rs), [`src/cadence.rs`](src/cadence.rs), [`src/sleep_controller.rs`](src/sleep_controller.rs) | Unit tests + Kani Proofs #5, #6, #7 (exact `evaluate_power_state == plan.mcu_state`), #12 | No silicon power-profiler (PPK2) measurements recorded yet (tracked by `MA-39`/`MA-28`) |
| NOR `1 -> 0`, shared `step_boot_streak`, `FailedSectors` reclaim, `SequenceExhausted`, move-only `ClaimToken`, `BoardCrypto::run_boot_kats` & `RadioBridge<CAP>` | [`src/storage.rs`](src/storage.rs), [`src/claim_window.rs`](src/claim_window.rs), [`src/crypto.rs`](src/crypto.rs), [`src/radio_bridge.rs`](src/radio_bridge.rs) | Unit tests (incl. torn word, `VerifyFailed` retry, `u32::MAX` exhaustion, `BoardCrypto::run_boot_kats` valid/faulted), `ClaimToken` `compile_fail` + twin doctest, Kani Proofs #8, #10, #11 | Flash driver binding & power-cut fault injection on real silicon tracked in `MA-36`/`MA-39` |
