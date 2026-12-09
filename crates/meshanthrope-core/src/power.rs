//! Power States, Bounded-TTL Sleep-State Locking (`minimum-needed-now`), and Deep-Sleep Amnesia.
//!
//! Spec: `docs/06-power-sleep-locks-amnesia-ulp-and-boards.md` §1.1–§1.3
//! Formal: `formal/alloy/lora_topology_and_bridge.als` (`SleepLockPreventsLowerPowerState`,
//!         `witness_sleep_lock_and_discovery_handoff`),
//!         `formal/quint/lora_reconcile.qnt` (`PowerState`, `SleepLockKind`, `acquireSleepLock`,
//!         `releaseSleepLock`, `advanceSleepTimers`, `enterDeepSleep`, `wakeFromDeepSleep`,
//!         `inv_sleep_lock_min_needed_now`, `inv_deep_sleep_amnesia_safe`),
//!         `kani_proofs.rs` (`proof_sleep_lock_minimum_needed_now_and_bounded_release`)

use crate::boards::BoardTarget;
use crate::persistence::WarmState;

pub const MAX_DEFAULT_SLEEP_LOCKS: usize = 8;

/// Hardware power hierarchy ordered strictly from lowest-power (`0`) to highest-power (`3`).
/// Synced 1-to-1 with Quint `PowerState`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum PowerState {
    /// Cold sleep; RTC off or minimal; all volatile SRAM lost; radio cold sleep (~0.4-1.5 uA).
    PowerDown = 0,
    /// RTC timer active; SRAM lost (ESP32-S3) or minimal retention; radio sleep; amnesia applies.
    DeepSleep = 1,
    /// System ON w/ SRAM retained + LFXO RTC + SX1262 RC64k/WoR CAD (nRF52840 ~5.66 uA).
    WarmSleep = 2,
    /// CPU + SPI/radio RX or TX active.
    Active = 3,
}

impl PowerState {
    pub const fn is_low_power(self) -> bool {
        matches!(self, Self::WarmSleep | Self::DeepSleep | Self::PowerDown)
    }
}

/// Sleep-state lock categories (synced 1-to-1 with Quint `SleepLockKind`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SleepLockKind {
    RadioTxActive = 0,
    RadioRxWindow = 1,
    DiscoveryDwell = 2,
    CryptoHandshake = 3,
    SramSessionRetention = 4,
    CadWorArmed = 5,
    PeripheralDisplayOrBle = 6,
}

impl SleepLockKind {
    pub const fn min_power_state(self) -> PowerState {
        match self {
            Self::RadioTxActive
            | Self::RadioRxWindow
            | Self::DiscoveryDwell
            | Self::CryptoHandshake => PowerState::Active,
            Self::SramSessionRetention | Self::CadWorArmed | Self::PeripheralDisplayOrBle => {
                PowerState::WarmSleep
            }
        }
    }

    pub const fn max_ttl_ms(self) -> u32 {
        match self {
            Self::RadioTxActive => 10_000,
            Self::RadioRxWindow => 5_000,
            Self::DiscoveryDwell => 2_000,
            Self::CryptoHandshake => 15_000,
            Self::SramSessionRetention => 3_600_000,
            Self::CadWorArmed => 120_000,
            Self::PeripheralDisplayOrBle => 60_000,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SleepLockEntry {
    pub active: bool,
    pub kind: SleepLockKind,
    pub requires_active_override: bool,
    pub expires_at_ms: u64,
}

impl SleepLockEntry {
    pub const EMPTY: Self = Self {
        active: false,
        kind: SleepLockKind::CadWorArmed,
        requires_active_override: false,
        expires_at_ms: 0,
    };

    pub const fn effective_min_state(&self) -> PowerState {
        if self.requires_active_override {
            PowerState::Active
        } else {
            self.kind.min_power_state()
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SleepLockError {
    TableFull,
    TtlExceedsBound,
    ZeroTtl,
    LockNotHeld,
}

/// Bounded leak-free sleep-state lock table enforcing the `minimum-needed-now` power invariant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SleepLockTable<const MAX_LOCKS: usize> {
    locks: [SleepLockEntry; MAX_LOCKS],
}

impl<const MAX_LOCKS: usize> SleepLockTable<MAX_LOCKS> {
    pub const fn new() -> Self {
        Self {
            locks: [SleepLockEntry::EMPTY; MAX_LOCKS],
        }
    }

    pub fn active_count(&self) -> usize {
        let mut c = 0;
        let mut i = 0;
        while i < MAX_LOCKS {
            if self.locks[i].active {
                c += 1;
            }
            i += 1;
        }
        c
    }

    pub fn has_lock(&self, kind: SleepLockKind) -> bool {
        let mut i = 0;
        while i < MAX_LOCKS {
            if self.locks[i].active && self.locks[i].kind == kind {
                return true;
            }
            i += 1;
        }
        false
    }

    /// Acquire or refresh a bounded-TTL sleep lock. Rejects `ttl_ms == 0` or `ttl_ms > kind.max_ttl_ms()`.
    pub fn acquire(
        &mut self,
        kind: SleepLockKind,
        now_ms: u64,
        ttl_ms: u32,
        active_override: bool,
    ) -> Result<(), SleepLockError> {
        if ttl_ms == 0 {
            return Err(SleepLockError::ZeroTtl);
        }
        if ttl_ms > kind.max_ttl_ms() {
            return Err(SleepLockError::TtlExceedsBound);
        }
        self.reap_expired(now_ms);
        let expires_at_ms = now_ms.saturating_add(ttl_ms as u64);

        let mut i = 0;
        while i < MAX_LOCKS {
            if self.locks[i].active && self.locks[i].kind == kind {
                self.locks[i].expires_at_ms = expires_at_ms;
                self.locks[i].requires_active_override = active_override;
                return Ok(());
            }
            i += 1;
        }

        let mut j = 0;
        while j < MAX_LOCKS {
            if !self.locks[j].active {
                self.locks[j] = SleepLockEntry {
                    active: true,
                    kind,
                    requires_active_override: active_override,
                    expires_at_ms,
                };
                return Ok(());
            }
            j += 1;
        }
        Err(SleepLockError::TableFull)
    }

    pub fn release(&mut self, kind: SleepLockKind) -> Result<(), SleepLockError> {
        let mut i = 0;
        while i < MAX_LOCKS {
            if self.locks[i].active && self.locks[i].kind == kind {
                self.locks[i] = SleepLockEntry::EMPTY;
                return Ok(());
            }
            i += 1;
        }
        Err(SleepLockError::LockNotHeld)
    }

    /// Deterministic leak-free reaping of expired locks (`now_ms >= lock.expires_at_ms`).
    pub fn reap_expired(&mut self, now_ms: u64) -> usize {
        let mut reaped = 0;
        let mut i = 0;
        while i < MAX_LOCKS {
            if self.locks[i].active && now_ms >= self.locks[i].expires_at_ms {
                self.locks[i] = SleepLockEntry::EMPTY;
                reaped += 1;
            }
            i += 1;
        }
        reaped
    }

    /// Minimum `PowerState` required by all currently active locks (`PowerDown` if none held).
    pub fn min_required_power_state(&self) -> PowerState {
        let mut min_req = PowerState::PowerDown;
        let mut i = 0;
        while i < MAX_LOCKS {
            if self.locks[i].active {
                let s = self.locks[i].effective_min_state();
                if s > min_req {
                    min_req = s;
                }
            }
            i += 1;
        }
        min_req
    }

    /// Evaluate the exact `minimum-needed-now` `PowerState` after reaping expired locks.
    /// Repeaters stay `Active`; leaves settle to `max(lock_min, floor)` where `floor` is
    /// `WarmSleep` when retaining valid warm state or `DeepSleep`/`PowerDown` otherwise.
    pub fn evaluate_power_state(
        &mut self,
        now_ms: u64,
        is_repeater: bool,
        warm_cache_retained: bool,
        rtc_armed: bool,
    ) -> PowerState {
        let _ = self.reap_expired(now_ms);
        if is_repeater {
            return PowerState::Active;
        }
        let lock_min = self.min_required_power_state();
        if self.active_count() > 0 {
            return lock_min;
        }
        if warm_cache_retained {
            PowerState::WarmSleep
        } else if rtc_armed {
            PowerState::DeepSleep
        } else {
            PowerState::PowerDown
        }
    }
}

impl<const MAX_LOCKS: usize> Default for SleepLockTable<MAX_LOCKS> {
    fn default() -> Self {
        Self::new()
    }
}

/// Apply deep-sleep amnesia: drops volatile `neighbor_snr_cache` and active `PhyLease`.
pub fn apply_deep_sleep_amnesia(warm: &mut WarmState) {
    warm.clear_volatile_on_deep_sleep();
}

// =========================================================================
// Board-Level SleepController (WiFi, BLE, Flash, GNSS, Display)
// Spec: `docs/06-power-sleep-locks-amnesia-ulp-and-boards.md` §1.2.2
// =========================================================================

/// Ordered WiFi radio power hierarchy (ESP32-S3 targets).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum WifiPowerMode {
    /// `esp_wifi_stop()`; compatible with `DeepSleep` / `PowerDown`.
    Off = 0,
    /// 802.11 DTIM power-save (`WIFI_PS_MIN/MAX_MODEM`); retains AP association in `WarmSleep`.
    ModemSleep = 1,
    /// Active WiFi TX/RX (MQTT backhaul, OTA, Web/HTTP companion); requires `Active`.
    Active = 2,
}

/// Ordered BLE radio power hierarchy (`nRF52840` and `ESP32-S3` targets).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum BlePowerMode {
    /// BLE stack stopped; compatible with `DeepSleep` / `PowerDown`.
    Off = 0,
    /// Low-duty advertising or connected idle; requires `>= WarmSleep`.
    LowPower = 1,
    /// Active GATT transfer / pairing / scan; requires `Active`.
    Active = 2,
}

/// Ordered Flash power hierarchy (external QSPI `0xB9` DPD / ESP32-S3 `VDD_SPI`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum FlashPowerMode {
    /// External flash JEDEC `0xB9` Deep Power-Down (`CS=High`) or ESP32-S3 `VDD_SPI` off.
    DeepPowerDown = 0,
    /// Powered and idle (no active write/erase; ready for fast XIP/read).
    Standby = 1,
    /// Active read/write/erase; requires `Active` and forbids `DeepPowerDown`.
    Active = 2,
}

/// Power demand level requested for a board peripheral rail.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum RailDemand {
    /// Low-power retention / modem-sleep / advertising mode (`WarmSleep` floor).
    LowPower = 0,
    /// Full active operation (`Active` floor).
    Active = 1,
}

/// Independently gateable non-LoRa board rails managed by `SleepController`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PowerRail {
    Wifi = 0,
    Ble = 1,
    Display = 2,
    Gnss = 3,
    ExtFlash = 4,
    Crypto = 5,
    SramRetention = 6,
}

impl PowerRail {
    pub const COUNT: usize = 7;

    pub const fn max_ttl_ms(self) -> u32 {
        match self {
            Self::Wifi | Self::Ble | Self::Display | Self::Gnss => {
                SleepLockKind::PeripheralDisplayOrBle.max_ttl_ms()
            }
            Self::ExtFlash => 10_000,
            Self::Crypto => SleepLockKind::CryptoHandshake.max_ttl_ms(),
            Self::SramRetention => SleepLockKind::SramSessionRetention.max_ttl_ms(),
        }
    }

    pub const fn min_power_state(self, demand: RailDemand) -> PowerState {
        match self {
            Self::ExtFlash | Self::Crypto => PowerState::Active,
            Self::SramRetention => PowerState::WarmSleep,
            Self::Wifi | Self::Ble | Self::Display | Self::Gnss => match demand {
                RailDemand::LowPower => PowerState::WarmSleep,
                RailDemand::Active => PowerState::Active,
            },
        }
    }

    pub const fn to_sleep_lock_kind(self) -> SleepLockKind {
        match self {
            Self::Wifi | Self::Ble | Self::Display | Self::Gnss | Self::ExtFlash => {
                SleepLockKind::PeripheralDisplayOrBle
            }
            Self::Crypto => SleepLockKind::CryptoHandshake,
            Self::SramRetention => SleepLockKind::SramSessionRetention,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SleepControllerError {
    UnsupportedOnBoard,
    ZeroTtl,
    TtlExceedsBound,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RailLease {
    active: bool,
    demand: RailDemand,
    expires_at_ms: u64,
}

impl RailLease {
    const EMPTY: Self = Self {
        active: false,
        demand: RailDemand::LowPower,
        expires_at_ms: 0,
    };
}

/// Deterministic whole-board power plan emitted by `SleepController::evaluate`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoardPowerPlan {
    pub mcu_state: PowerState,
    pub wifi: WifiPowerMode,
    pub ble: BlePowerMode,
    pub flash: FlashPowerMode,
    pub display_powered: bool,
    pub gnss_powered: bool,
    pub apply_gpio_holds: bool,
    pub apply_amnesia: bool,
}

/// Whole-board sleep and rail power controller (`docs/06` §1.2.2).
///
/// Composes with `RadioController`: `RadioController` supplies the LoRa transceiver's
/// `radio_floor: Option<PowerState>`, while `SleepController` manages bounded-TTL leases for
/// WiFi (`Off | ModemSleep | Active`), BLE (`Off | LowPower | Active`), Flash
/// (`DeepPowerDown | Standby | Active`), Display, GNSS, Crypto, and SRAM retention.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SleepController {
    board: BoardTarget,
    leases: [RailLease; PowerRail::COUNT],
}

impl SleepController {
    pub const fn new(board: BoardTarget) -> Self {
        Self {
            board,
            leases: [RailLease::EMPTY; PowerRail::COUNT],
        }
    }

    pub const fn board(&self) -> BoardTarget {
        self.board
    }

    pub fn supports_rail(&self, rail: PowerRail) -> bool {
        let p = self.board.profile();
        match rail {
            PowerRail::Wifi => p.has_wifi(),
            PowerRail::Ble => p.has_ble(),
            PowerRail::Display => p.has_display,
            PowerRail::Gnss => p.has_gnss(),
            PowerRail::ExtFlash | PowerRail::Crypto | PowerRail::SramRetention => true,
        }
    }

    /// Acquire or refresh a bounded-TTL lease on a board rail.
    /// Fails closed (`UnsupportedOnBoard`) if the target `BoardTarget` lacks that subsystem.
    pub fn acquire_rail(
        &mut self,
        rail: PowerRail,
        demand: RailDemand,
        now_ms: u64,
        ttl_ms: u32,
    ) -> Result<(), SleepControllerError> {
        if !self.supports_rail(rail) {
            return Err(SleepControllerError::UnsupportedOnBoard);
        }
        if ttl_ms == 0 {
            return Err(SleepControllerError::ZeroTtl);
        }
        if ttl_ms > rail.max_ttl_ms() {
            return Err(SleepControllerError::TtlExceedsBound);
        }
        self.leases[rail as usize] = RailLease {
            active: true,
            demand,
            expires_at_ms: now_ms.saturating_add(ttl_ms as u64),
        };
        Ok(())
    }

    /// Release a board rail lease immediately.
    pub fn release_rail(&mut self, rail: PowerRail) {
        self.leases[rail as usize] = RailLease::EMPTY;
    }

    /// Reap all expired rail leases (`now_ms >= expires_at_ms`).
    pub fn reap_expired(&mut self, now_ms: u64) -> usize {
        let mut reaped = 0;
        let mut i = 0;
        while i < PowerRail::COUNT {
            if self.leases[i].active && now_ms >= self.leases[i].expires_at_ms {
                self.leases[i] = RailLease::EMPTY;
                reaped += 1;
            }
            i += 1;
        }
        reaped
    }

    fn active_demand(&self, rail: PowerRail, now_ms: u64) -> Option<RailDemand> {
        let lease = self.leases[rail as usize];
        if lease.active && now_ms < lease.expires_at_ms {
            Some(lease.demand)
        } else {
            None
        }
    }

    /// Evaluate the deterministic `BoardPowerPlan` for the current instant.
    pub fn evaluate(
        &mut self,
        now_ms: u64,
        radio_floor: Option<PowerState>,
        is_always_on: bool,
        warm_cache_retained: bool,
        rtc_armed: bool,
    ) -> BoardPowerPlan {
        let _ = self.reap_expired(now_ms);

        let wifi = match self.active_demand(PowerRail::Wifi, now_ms) {
            None => WifiPowerMode::Off,
            Some(RailDemand::LowPower) => WifiPowerMode::ModemSleep,
            Some(RailDemand::Active) => WifiPowerMode::Active,
        };
        let ble = match self.active_demand(PowerRail::Ble, now_ms) {
            None => BlePowerMode::Off,
            Some(RailDemand::LowPower) => BlePowerMode::LowPower,
            Some(RailDemand::Active) => BlePowerMode::Active,
        };
        let display_powered = self.active_demand(PowerRail::Display, now_ms).is_some();
        let gnss_powered = self.active_demand(PowerRail::Gnss, now_ms).is_some();
        let ext_flash_active = self.active_demand(PowerRail::ExtFlash, now_ms).is_some();

        let mut rail_floor: Option<PowerState> = None;
        let rails = [
            PowerRail::Wifi,
            PowerRail::Ble,
            PowerRail::Display,
            PowerRail::Gnss,
            PowerRail::ExtFlash,
            PowerRail::Crypto,
            PowerRail::SramRetention,
        ];
        let mut i = 0;
        while i < rails.len() {
            let r = rails[i];
            if let Some(d) = self.active_demand(r, now_ms) {
                let s = r.min_power_state(d);
                rail_floor = Some(match rail_floor {
                    Some(cur) if cur >= s => cur,
                    _ => s,
                });
            }
            i += 1;
        }

        let mcu_state = if is_always_on {
            PowerState::Active
        } else {
            match (radio_floor, rail_floor) {
                (Some(r), Some(p)) => {
                    if r >= p {
                        r
                    } else {
                        p
                    }
                }
                (Some(r), None) => r,
                (None, Some(p)) => p,
                (None, None) => {
                    if warm_cache_retained {
                        PowerState::WarmSleep
                    } else if rtc_armed {
                        PowerState::DeepSleep
                    } else {
                        PowerState::PowerDown
                    }
                }
            }
        };

        let flash = if ext_flash_active {
            FlashPowerMode::Active
        } else if mcu_state.is_low_power() && self.board.profile().flash_dpd_supported() {
            FlashPowerMode::DeepPowerDown
        } else {
            FlashPowerMode::Standby
        };

        BoardPowerPlan {
            mcu_state,
            wifi,
            ble,
            flash,
            display_powered,
            gnss_powered,
            apply_gpio_holds: mcu_state.is_low_power(),
            apply_amnesia: matches!(mcu_state, PowerState::DeepSleep | PowerState::PowerDown),
        }
    }

    /// Project all active rail leases onto the formal 7-variant `SleepLockTable<8>`.
    pub fn project_sleep_locks(
        &self,
        now_ms: u64,
        mut table: SleepLockTable<8>,
    ) -> SleepLockTable<8> {
        let rails = [
            PowerRail::Wifi,
            PowerRail::Ble,
            PowerRail::Display,
            PowerRail::Gnss,
            PowerRail::ExtFlash,
            PowerRail::Crypto,
            PowerRail::SramRetention,
        ];
        let mut i = 0;
        while i < rails.len() {
            let r = rails[i];
            let lease = self.leases[r as usize];
            if lease.active && now_ms < lease.expires_at_ms {
                let kind = r.to_sleep_lock_kind();
                let rem = lease
                    .expires_at_ms
                    .saturating_sub(now_ms)
                    .min(kind.max_ttl_ms() as u64) as u32;
                let active_override = r.min_power_state(lease.demand) == PowerState::Active
                    && kind.min_power_state() != PowerState::Active;
                let _ = table.acquire(kind, now_ms, rem.max(1), active_override);
            }
            i += 1;
        }
        table
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sleep_lock_minimum_needed_now_and_bounded_ttl_reap() {
        let mut locks = SleepLockTable::<8>::new();
        assert_eq!(
            locks.evaluate_power_state(0, false, false, true),
            PowerState::DeepSleep
        );
        assert!(locks
            .evaluate_power_state(0, false, false, true)
            .is_low_power());

        // Acquiring CadWorArmed -> WarmSleep
        locks
            .acquire(SleepLockKind::CadWorArmed, 100, 5_000, false)
            .unwrap();
        assert_eq!(
            locks.evaluate_power_state(100, false, false, true),
            PowerState::WarmSleep
        );

        // Acquiring RadioTxActive -> escalates to Active
        locks
            .acquire(SleepLockKind::RadioTxActive, 100, 500, false)
            .unwrap();
        assert_eq!(
            locks.evaluate_power_state(100, false, false, true),
            PowerState::Active
        );
        assert!(!PowerState::Active.is_low_power());

        // Advance to 600 ms -> RadioTxActive reaped, drops smoothly back to WarmSleep
        assert_eq!(
            locks.evaluate_power_state(600, false, false, true),
            PowerState::WarmSleep
        );

        // Advance past 5100 ms -> all locks reaped, settles to DeepSleep
        assert_eq!(
            locks.evaluate_power_state(5_200, false, false, true),
            PowerState::DeepSleep
        );

        // Out-of-bounds TTL rejected
        assert_eq!(
            locks.acquire(SleepLockKind::DiscoveryDwell, 5_200, 99_999, false),
            Err(SleepLockError::TtlExceedsBound)
        );
    }

    #[test]
    fn sleep_controller_wifi_modem_sleep_ble_flash_dpd_and_board_gates() {
        // 1. nRF52840 fails closed on WiFi, Display, GNSS
        let mut nrf = SleepController::new(BoardTarget::XiaoNrf52840Sx1262);
        assert_eq!(
            nrf.acquire_rail(PowerRail::Wifi, RailDemand::LowPower, 0, 1_000),
            Err(SleepControllerError::UnsupportedOnBoard)
        );
        assert_eq!(
            nrf.acquire_rail(PowerRail::Display, RailDemand::Active, 0, 1_000),
            Err(SleepControllerError::UnsupportedOnBoard)
        );
        assert_eq!(
            nrf.acquire_rail(PowerRail::Gnss, RailDemand::LowPower, 0, 1_000),
            Err(SleepControllerError::UnsupportedOnBoard)
        );

        // Idle nRF52840 settles to DeepSleep + Flash DeepPowerDown + GPIO holds
        let p0 = nrf.evaluate(0, None, false, false, true);
        assert_eq!(p0.mcu_state, PowerState::DeepSleep);
        assert_eq!(p0.wifi, WifiPowerMode::Off);
        assert_eq!(p0.ble, BlePowerMode::Off);
        assert_eq!(p0.flash, FlashPowerMode::DeepPowerDown);
        assert!(p0.apply_gpio_holds);
        assert!(p0.apply_amnesia);

        // 2. ESP32-S3 with WiFi ModemSleep holds WarmSleep (no amnesia) and lets Flash DPD engage
        let mut s3 = SleepController::new(BoardTarget::HeltecV3);
        s3.acquire_rail(PowerRail::Wifi, RailDemand::LowPower, 100, 5_000)
            .unwrap();
        let p1 = s3.evaluate(100, None, false, false, true);
        assert_eq!(p1.mcu_state, PowerState::WarmSleep);
        assert_eq!(p1.wifi, WifiPowerMode::ModemSleep);
        assert_eq!(p1.flash, FlashPowerMode::DeepPowerDown);
        assert!(!p1.apply_amnesia);

        // 3. ExtFlash write lease blocks Flash DeepPowerDown and escalates MCU to Active
        s3.acquire_rail(PowerRail::ExtFlash, RailDemand::Active, 200, 500)
            .unwrap();
        let p2 = s3.evaluate(200, None, false, false, true);
        assert_eq!(p2.mcu_state, PowerState::Active);
        assert_eq!(p2.wifi, WifiPowerMode::ModemSleep);
        assert_eq!(p2.flash, FlashPowerMode::Active);
        assert!(!p2.apply_gpio_holds);

        // 4. After ExtFlash expires at 700 ms, drops smoothly back to WarmSleep + Flash DPD while WiFi stays ModemSleep
        let p3 = s3.evaluate(700, None, false, false, true);
        assert_eq!(p3.mcu_state, PowerState::WarmSleep);
        assert_eq!(p3.wifi, WifiPowerMode::ModemSleep);
        assert_eq!(p3.flash, FlashPowerMode::DeepPowerDown);

        // 5. After WiFi lease expires at 5_100 ms, WiFi powers Off and MCU drops to DeepSleep
        let p4 = s3.evaluate(5_100, None, false, false, true);
        assert_eq!(p4.mcu_state, PowerState::DeepSleep);
        assert_eq!(p4.wifi, WifiPowerMode::Off);
        assert_eq!(p4.flash, FlashPowerMode::DeepPowerDown);
        assert!(p4.apply_amnesia);
    }
}
