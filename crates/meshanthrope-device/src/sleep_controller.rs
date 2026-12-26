//! Whole-board `SleepController` relocated from `meshanthrope-core::power`.
//!
//! Manages bounded-TTL leases for WiFi (`Off | ModemSleep | Active`), BLE (`Off | LowPower | Active`),
//! Thread (`Off | SleepyEndDevice | Active`), Flash (`DeepPowerDown | Standby | Active`), Display,
//! GNSS, Crypto, and SRAM retention — driven either by [`BoardTarget`] defaults or resolved
//! `"MHC1"` TLV [`ResolvedBoardPeripherals`].

use meshanthrope_core::boards::{BoardTarget, McuSleepCapabilities};
use meshanthrope_core::mission_sleep::{
    power_state_triggers_amnesia, resolve_mission_power_state, MissionSleepInputs,
};
use meshanthrope_core::power::{PowerState, SleepLockKind, SleepLockTable};

use crate::clocks::CpuClockProfile;
use crate::config::ResolvedBoardPeripherals;

/// Ordered WiFi radio power hierarchy (`ESP32-S3` / `ESP32-C6` targets).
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

/// Ordered BLE radio power hierarchy (`nRF52840`, `ESP32-S3`, and `ESP32-C6` targets).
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

/// Ordered 802.15.4 Thread radio power hierarchy (`nRF52840`, `nRF54L15`, `ESP32-C6`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum ThreadPowerMode {
    /// Thread radio stopped; compatible with `DeepSleep` / `PowerDown`.
    Off = 0,
    /// Sleepy End Device (SED) periodic parent polling; requires `>= WarmSleep`.
    SleepyEndDevice = 1,
    /// Active Thread RX/TX (FTD/router or active child exchange); requires `Active`.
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
    /// Low-power retention / modem-sleep / advertising / SED mode (`WarmSleep` floor).
    LowPower = 0,
    /// Full active operation (`Active` floor).
    Active = 1,
}

/// Independently gateable non-LoRa board rails managed by [`SleepController`].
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
    Thread = 7,
}

impl PowerRail {
    pub const COUNT: usize = 8;

    pub const ALL: [Self; Self::COUNT] = [
        Self::Wifi,
        Self::Ble,
        Self::Display,
        Self::Gnss,
        Self::ExtFlash,
        Self::Crypto,
        Self::SramRetention,
        Self::Thread,
    ];

    pub const fn max_ttl_ms(self) -> u32 {
        match self {
            Self::Wifi | Self::Ble | Self::Display | Self::Gnss | Self::Thread => {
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
            Self::Wifi | Self::Ble | Self::Display | Self::Gnss | Self::Thread => match demand {
                RailDemand::LowPower => PowerState::WarmSleep,
                RailDemand::Active => PowerState::Active,
            },
        }
    }

    pub const fn to_sleep_lock_kind(self) -> SleepLockKind {
        match self {
            Self::Wifi | Self::Ble | Self::Display | Self::Gnss | Self::ExtFlash | Self::Thread => {
                SleepLockKind::PeripheralDisplayOrBle
            }
            Self::Crypto => SleepLockKind::CryptoHandshake,
            Self::SramRetention => SleepLockKind::SramSessionRetention,
        }
    }
}

/// Hardware subsystem capabilities used by [`SleepController`] to fail closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RailCapabilities {
    pub wifi: bool,
    pub ble: bool,
    pub thread: bool,
    pub display: bool,
    pub gnss: bool,
    pub flash_dpd: bool,
}

impl RailCapabilities {
    pub const fn for_board(board: BoardTarget) -> Self {
        Self::from_resolved(&crate::config::BoardHardwareDefaults::for_board(board))
    }

    pub const fn from_resolved(resolved: &ResolvedBoardPeripherals) -> Self {
        Self {
            wifi: resolved.wireless.has_wifi(),
            ble: resolved.wireless.has_ble(),
            thread: resolved.wireless.has_thread(),
            display: resolved.display.is_some(),
            gnss: resolved.wireless.has_gnss(),
            flash_dpd: resolved.power.has_flash_dpd,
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

/// Deterministic whole-board power plan emitted by [`SleepController::evaluate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoardPowerPlan {
    pub mcu_state: PowerState,
    pub cpu_clock: CpuClockProfile,
    pub radio_rx_autonomous: bool,
    pub wifi: WifiPowerMode,
    pub ble: BlePowerMode,
    pub thread: ThreadPowerMode,
    pub flash: FlashPowerMode,
    pub display_powered: bool,
    pub gnss_powered: bool,
    /// Park non-radio peripheral rails (`Vext`, `AdcCtrl`, `GnssPower`, `EinkPower`, `FlashCs`).
    pub apply_gpio_holds: bool,
    /// Park LoRa radio shutdown pins (`RfSwitchRxEn=Low`, `TcxoEnable=Low`, `RadioReset=HiZ`);
    /// always `false` when `radio_rx_autonomous == true` so `SX1262` stays powered in Light Sleep.
    pub apply_radio_holds: bool,
    pub apply_amnesia: bool,
}

/// Named input bundle for [`SleepController::evaluate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SleepEvalInput {
    pub now_ms: u64,
    pub radio_floor: Option<PowerState>,
    pub sleep_lock_floor: Option<PowerState>,
    pub is_always_on: bool,
    pub radio_rx_autonomous: bool,
    pub warm_cache_retained: bool,
    pub rtc_armed: bool,
}

/// Whole-board sleep and rail power controller (`docs/06` §1.2.2, `docs/23` §3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SleepController {
    board: BoardTarget,
    caps: RailCapabilities,
    sleep_caps: McuSleepCapabilities,
    leases: [RailLease; PowerRail::COUNT],
}

impl SleepController {
    pub const fn new(board: BoardTarget) -> Self {
        Self {
            board,
            caps: RailCapabilities::for_board(board),
            sleep_caps: McuSleepCapabilities::for_board(board),
            leases: [RailLease::EMPTY; PowerRail::COUNT],
        }
    }

    pub const fn with_capabilities(board: BoardTarget, caps: RailCapabilities) -> Self {
        Self {
            board,
            caps,
            sleep_caps: McuSleepCapabilities::for_board(board),
            leases: [RailLease::EMPTY; PowerRail::COUNT],
        }
    }

    pub const fn with_sleep_capabilities(
        board: BoardTarget,
        caps: RailCapabilities,
        sleep_caps: McuSleepCapabilities,
    ) -> Self {
        Self {
            board,
            caps,
            sleep_caps,
            leases: [RailLease::EMPTY; PowerRail::COUNT],
        }
    }

    pub const fn from_resolved(resolved: &ResolvedBoardPeripherals) -> Self {
        Self::with_sleep_capabilities(
            resolved.board_id.board_target,
            RailCapabilities::from_resolved(resolved),
            resolved.sleep_capabilities(),
        )
    }

    pub const fn board(&self) -> BoardTarget {
        self.board
    }

    pub const fn capabilities(&self) -> RailCapabilities {
        self.caps
    }

    pub const fn sleep_capabilities(&self) -> McuSleepCapabilities {
        self.sleep_caps
    }

    pub const fn supports_rail(&self, rail: PowerRail) -> bool {
        match rail {
            PowerRail::Wifi => self.caps.wifi,
            PowerRail::Ble => self.caps.ble,
            PowerRail::Thread => self.caps.thread,
            PowerRail::Display => self.caps.display,
            PowerRail::Gnss => self.caps.gnss,
            PowerRail::ExtFlash | PowerRail::Crypto | PowerRail::SramRetention => true,
        }
    }

    /// Acquires or refreshes a bounded-TTL lease on a board rail.
    /// Fails closed (`UnsupportedOnBoard`) if the target lacks that subsystem.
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
        let existing = self.leases[rail as usize];
        let new_deadline = now_ms.saturating_add(ttl_ms as u64);
        let (final_demand, final_deadline) = if existing.active && now_ms < existing.expires_at_ms {
            let stronger = if existing.demand >= demand {
                existing.demand
            } else {
                demand
            };
            let longer = if existing.expires_at_ms >= new_deadline {
                existing.expires_at_ms
            } else {
                new_deadline
            };
            (stronger, longer)
        } else {
            (demand, new_deadline)
        };
        self.leases[rail as usize] = RailLease {
            active: true,
            demand: final_demand,
            expires_at_ms: final_deadline,
        };
        Ok(())
    }

    pub fn release_rail(&mut self, rail: PowerRail) {
        self.leases[rail as usize] = RailLease::EMPTY;
    }

    /// Clears all volatile rail leases atomically on `cold_boot()` / `reset()`.
    pub fn reset(&mut self) {
        self.leases = [RailLease::EMPTY; PowerRail::COUNT];
    }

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

    /// Evaluates the deterministic [`BoardPowerPlan`] for the current instant via
    /// [`resolve_mission_power_state`].
    pub fn evaluate(&mut self, input: &SleepEvalInput) -> BoardPowerPlan {
        let now_ms = input.now_ms;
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
        let thread = match self.active_demand(PowerRail::Thread, now_ms) {
            None => ThreadPowerMode::Off,
            Some(RailDemand::LowPower) => ThreadPowerMode::SleepyEndDevice,
            Some(RailDemand::Active) => ThreadPowerMode::Active,
        };
        let display_powered = self.active_demand(PowerRail::Display, now_ms).is_some();
        let gnss_powered = self.active_demand(PowerRail::Gnss, now_ms).is_some();
        let ext_flash_active = self.active_demand(PowerRail::ExtFlash, now_ms).is_some();

        let mut rail_floor: Option<PowerState> = input.sleep_lock_floor;
        let mut i = 0;
        while i < PowerRail::ALL.len() {
            let r = PowerRail::ALL[i];
            if let Some(d) = self.active_demand(r, now_ms) {
                let s = r.min_power_state(d);
                rail_floor = Some(match rail_floor {
                    Some(cur) if cur >= s => cur,
                    _ => s,
                });
            }
            i += 1;
        }

        let mcu_state = resolve_mission_power_state(MissionSleepInputs {
            is_always_on: input.is_always_on,
            caps: self.sleep_caps,
            radio_floor: input.radio_floor,
            rail_or_aux_floor: rail_floor,
            radio_cad_or_autonomous_rx: input.radio_rx_autonomous,
            timer_armed: input.rtc_armed,
            unpersisted_work_pending: false,
            eu868_duty_cycle_debt_active: false,
            rtc_regulatory_ledger_retained: self.sleep_caps.deep_sleep_timer_wake,
            retain_warm_sram_session: input.warm_cache_retained,
        });

        let flash = if ext_flash_active {
            FlashPowerMode::Active
        } else if mcu_state.is_low_power() && self.caps.flash_dpd {
            FlashPowerMode::DeepPowerDown
        } else {
            FlashPowerMode::Standby
        };

        // BlePowerMode::LowPower keeps CpuClockProfile::LowMhz so 80 MHz TIMG0 RC cal is never starved.
        let cpu_clock =
            if self.active_demand(PowerRail::Crypto, now_ms).is_some() || display_powered {
                CpuClockProfile::HighMhz
            } else {
                CpuClockProfile::LowMhz
            };

        BoardPowerPlan {
            mcu_state,
            cpu_clock,
            radio_rx_autonomous: input.radio_rx_autonomous,
            wifi,
            ble,
            thread,
            flash,
            display_powered,
            gnss_powered,
            apply_gpio_holds: mcu_state.is_low_power(),
            apply_radio_holds: mcu_state.is_low_power() && !input.radio_rx_autonomous,
            apply_amnesia: power_state_triggers_amnesia(mcu_state),
        }
    }

    /// Projects all active rail leases onto the formal 7-variant `SleepLockTable<8>`,
    /// coalescing multiple rails sharing a `SleepLockKind` by max remaining TTL and
    /// logical OR of `active_override` so weaker rails never clobber stronger ones.
    pub fn project_sleep_locks(
        &self,
        now_ms: u64,
        mut table: SleepLockTable<8>,
    ) -> SleepLockTable<8> {
        const TARGET_KINDS: [SleepLockKind; 3] = [
            SleepLockKind::PeripheralDisplayOrBle,
            SleepLockKind::CryptoHandshake,
            SleepLockKind::SramSessionRetention,
        ];
        let mut active = [false; 3];
        let mut max_rem = [0u32; 3];
        let mut any_override = [false; 3];

        let mut i = 0;
        while i < PowerRail::ALL.len() {
            let r = PowerRail::ALL[i];
            let lease = self.leases[r as usize];
            if lease.active && now_ms < lease.expires_at_ms {
                let kind = r.to_sleep_lock_kind();
                let slot = match kind {
                    SleepLockKind::PeripheralDisplayOrBle => 0,
                    SleepLockKind::CryptoHandshake => 1,
                    SleepLockKind::SramSessionRetention => 2,
                    _ => unreachable!("PowerRail maps only to non-radio SleepLockKinds"),
                };
                let rem = lease
                    .expires_at_ms
                    .saturating_sub(now_ms)
                    .min(kind.max_ttl_ms() as u64) as u32;
                let rem_clamped = if rem == 0 { 1 } else { rem };
                let needs_override = r.min_power_state(lease.demand) == PowerState::Active
                    && kind.min_power_state() != PowerState::Active;
                active[slot] = true;
                if rem_clamped > max_rem[slot] {
                    max_rem[slot] = rem_clamped;
                }
                if needs_override {
                    any_override[slot] = true;
                }
            }
            i += 1;
        }

        if !self.sleep_caps.deep_sleep_timer_wake {
            active[2] = true;
            if max_rem[2] == 0 {
                max_rem[2] = SleepLockKind::SramSessionRetention.max_ttl_ms();
            }
        }

        let mut s = 0;
        while s < 3 {
            if active[s] {
                let _ = table.acquire(TARGET_KINDS[s], now_ms, max_rem[s], any_override[s]);
            }
            s += 1;
        }
        table
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::BoardHardwareDefaults;

    #[test]
    fn sleep_controller_wifi_ble_thread_sed_flash_dpd_and_resolved_caps() {
        let mut nrf = SleepController::from_resolved(&BoardHardwareDefaults::for_board(
            BoardTarget::XiaoNrf52840Sx1262,
        ));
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
        assert!(nrf
            .acquire_rail(PowerRail::Thread, RailDemand::LowPower, 100, 4_000)
            .is_ok());
        let p_thread = nrf.evaluate(&SleepEvalInput {
            now_ms: 100,
            radio_floor: None,
            sleep_lock_floor: None,
            is_always_on: false,
            radio_rx_autonomous: false,
            warm_cache_retained: false,
            rtc_armed: true,
        });
        assert_eq!(p_thread.mcu_state, PowerState::WarmSleep);
        assert_eq!(p_thread.thread, ThreadPowerMode::SleepyEndDevice);
        assert_eq!(p_thread.flash, FlashPowerMode::DeepPowerDown);
        assert!(!p_thread.apply_amnesia);

        // nRF52840 cannot timer-wake from System OFF (DeepSleep), so with rtc_armed=true
        // it settles to WarmSleep (~5.7 uA, 100% SRAM retained, zero amnesia).
        let p0 = nrf.evaluate(&SleepEvalInput {
            now_ms: 4_100,
            radio_floor: None,
            sleep_lock_floor: None,
            is_always_on: false,
            radio_rx_autonomous: false,
            warm_cache_retained: false,
            rtc_armed: true,
        });
        assert_eq!(p0.mcu_state, PowerState::WarmSleep);
        assert_eq!(p0.thread, ThreadPowerMode::Off);
        assert_eq!(p0.wifi, WifiPowerMode::Off);
        assert_eq!(p0.ble, BlePowerMode::Off);
        assert_eq!(p0.flash, FlashPowerMode::DeepPowerDown);
        assert!(p0.apply_gpio_holds);
        assert!(!p0.apply_amnesia);

        // Headless XiaoNrf52840 with rtc_armed=false also stays in WarmSleep (no external wake pin).
        let p0_unarmed = nrf.evaluate(&SleepEvalInput {
            now_ms: 4_100,
            radio_floor: None,
            sleep_lock_floor: None,
            is_always_on: false,
            radio_rx_autonomous: false,
            warm_cache_retained: false,
            rtc_armed: false,
        });
        assert_eq!(p0_unarmed.mcu_state, PowerState::WarmSleep);
        assert!(!p0_unarmed.apply_amnesia);

        // Button-equipped LilyGoTEcho with rtc_armed=false may enter PowerDown.
        let mut techo = SleepController::new(BoardTarget::LilyGoTEcho);
        let p_techo_pd = techo.evaluate(&SleepEvalInput {
            now_ms: 4_100,
            radio_floor: None,
            sleep_lock_floor: None,
            is_always_on: false,
            radio_rx_autonomous: false,
            warm_cache_retained: false,
            rtc_armed: false,
        });
        assert_eq!(p_techo_pd.mcu_state, PowerState::PowerDown);
        assert!(p_techo_pd.apply_amnesia);

        let mut s3 = SleepController::new(BoardTarget::HeltecV3);
        assert_eq!(
            s3.acquire_rail(PowerRail::Thread, RailDemand::LowPower, 0, 1_000),
            Err(SleepControllerError::UnsupportedOnBoard)
        );
        s3.acquire_rail(PowerRail::Wifi, RailDemand::LowPower, 100, 5_000)
            .unwrap();
        let p1 = s3.evaluate(&SleepEvalInput {
            now_ms: 100,
            radio_floor: None,
            sleep_lock_floor: None,
            is_always_on: false,
            radio_rx_autonomous: false,
            warm_cache_retained: false,
            rtc_armed: true,
        });
        assert_eq!(p1.mcu_state, PowerState::WarmSleep);
        assert_eq!(p1.wifi, WifiPowerMode::ModemSleep);
        assert_eq!(p1.flash, FlashPowerMode::DeepPowerDown);
        assert!(!p1.apply_amnesia);

        s3.acquire_rail(PowerRail::ExtFlash, RailDemand::Active, 200, 500)
            .unwrap();
        let p2 = s3.evaluate(&SleepEvalInput {
            now_ms: 200,
            radio_floor: None,
            sleep_lock_floor: None,
            is_always_on: false,
            radio_rx_autonomous: false,
            warm_cache_retained: false,
            rtc_armed: true,
        });
        assert_eq!(p2.mcu_state, PowerState::Active);
        assert_eq!(p2.wifi, WifiPowerMode::ModemSleep);
        assert_eq!(p2.flash, FlashPowerMode::Active);
        assert!(!p2.apply_gpio_holds);

        let p3 = s3.evaluate(&SleepEvalInput {
            now_ms: 700,
            radio_floor: None,
            sleep_lock_floor: None,
            is_always_on: false,
            radio_rx_autonomous: false,
            warm_cache_retained: false,
            rtc_armed: true,
        });
        assert_eq!(p3.mcu_state, PowerState::WarmSleep);
        assert_eq!(p3.flash, FlashPowerMode::DeepPowerDown);

        let p4 = s3.evaluate(&SleepEvalInput {
            now_ms: 5_100,
            radio_floor: None,
            sleep_lock_floor: None,
            is_always_on: false,
            radio_rx_autonomous: false,
            warm_cache_retained: false,
            rtc_armed: true,
        });
        assert_eq!(p4.mcu_state, PowerState::DeepSleep);
        assert_eq!(p4.wifi, WifiPowerMode::Off);
        assert!(p4.apply_amnesia);
    }

    #[test]
    fn sleep_controller_coalesces_shared_lock_kind_prevents_downgrade_and_resets() {
        let mut nrf = SleepController::new(BoardTarget::XiaoNrf52840Sx1262);
        // ExtFlash (Active, 500ms) + Thread (LowPower, 4000ms) share PeripheralDisplayOrBle.
        // Thread sits last in PowerRail::ALL and must NOT clobber ExtFlash's Active override.
        nrf.acquire_rail(PowerRail::ExtFlash, RailDemand::Active, 100, 500)
            .unwrap();
        nrf.acquire_rail(PowerRail::Thread, RailDemand::LowPower, 100, 4_000)
            .unwrap();
        let mut projected = nrf.project_sleep_locks(100, SleepLockTable::new());
        assert_eq!(
            projected.evaluate_power_state(100, false, false, true),
            PowerState::Active
        );
        // Once ExtFlash expires at 600ms, Thread LowPower keeps WarmSleep.
        let mut projected_after = nrf.project_sleep_locks(600, SleepLockTable::new());
        assert_eq!(
            projected_after.evaluate_power_state(600, false, false, true),
            PowerState::WarmSleep
        );

        // acquire_rail must not downgrade demand or shorten TTL of an active lease.
        nrf.acquire_rail(PowerRail::Ble, RailDemand::Active, 100, 5_000)
            .unwrap();
        nrf.acquire_rail(PowerRail::Ble, RailDemand::LowPower, 200, 1_000)
            .unwrap();
        let p_ble = nrf.evaluate(&SleepEvalInput {
            now_ms: 200,
            radio_floor: None,
            sleep_lock_floor: None,
            is_always_on: false,
            radio_rx_autonomous: false,
            warm_cache_retained: false,
            rtc_armed: true,
        });
        assert_eq!(p_ble.ble, BlePowerMode::Active);
        assert_eq!(p_ble.mcu_state, PowerState::Active);
        let p_ble_still = nrf.evaluate(&SleepEvalInput {
            now_ms: 2_000,
            radio_floor: None,
            sleep_lock_floor: None,
            is_always_on: false,
            radio_rx_autonomous: false,
            warm_cache_retained: false,
            rtc_armed: true,
        });
        assert_eq!(p_ble_still.ble, BlePowerMode::Active);

        // reset() clears all volatile leases immediately; nRF52840 with rtc_armed stays WarmSleep.
        nrf.reset();
        let p_reset = nrf.evaluate(&SleepEvalInput {
            now_ms: 2_000,
            radio_floor: None,
            sleep_lock_floor: None,
            is_always_on: false,
            radio_rx_autonomous: false,
            warm_cache_retained: false,
            rtc_armed: true,
        });
        assert_eq!(p_reset.mcu_state, PowerState::WarmSleep);
        assert!(!p_reset.apply_amnesia);
        assert_eq!(p_reset.ble, BlePowerMode::Off);
        assert_eq!(p_reset.thread, ThreadPowerMode::Off);
    }
}
