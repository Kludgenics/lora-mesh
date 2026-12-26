//! Adaptive polling, radio grace-window (`RadioCadence`), OpenThread Sleepy End Device (`SED`),
//! and Wi-Fi hysteresis cadences.

use meshanthrope_core::boards::BoardTarget;

use crate::sleep_controller::{BlePowerMode, WifiPowerMode};

pub use miser::cadence::{
    RadioCadence, RadioCadenceConfig, RadioCadenceState, RadioEnergyController,
};
pub use miser::clocks::{BleIdleAction, BleIdlePolicy};

/// Exponential backoff cadence controller for idle CAD / companion polling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdaptivePollCadence {
    min_ms: u32,
    max_ms: u32,
    current_ms: u32,
}

impl AdaptivePollCadence {
    pub const fn new(min_ms: u32, max_ms: u32) -> Self {
        let lo = if min_ms == 0 { 1 } else { min_ms };
        let hi = if max_ms < lo { lo } else { max_ms };
        Self {
            min_ms: lo,
            max_ms: hi,
            current_ms: lo,
        }
    }

    pub const fn min_ms(&self) -> u32 {
        self.min_ms
    }

    pub const fn max_ms(&self) -> u32 {
        self.max_ms
    }

    pub const fn current_ms(&self) -> u32 {
        self.current_ms
    }

    pub fn on_activity(&mut self) -> u32 {
        self.current_ms = self.min_ms;
        self.current_ms
    }

    pub fn on_idle(&mut self) -> u32 {
        let doubled = self.current_ms.saturating_mul(2);
        self.current_ms = if doubled > self.max_ms {
            self.max_ms
        } else {
            doubled
        };
        self.current_ms
    }

    pub fn reset(&mut self) {
        self.current_ms = self.min_ms;
    }
}

/// OpenThread Sleepy End Device (`SED`) polling cadence coordinated with LoRa sleep.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadSedCadence {
    pub idle_poll_ms: u32,
    pub active_poll_ms: u32,
    pub max_lora_guard_ms: u32,
}

impl ThreadSedCadence {
    pub const fn new(idle_poll_ms: u32, active_poll_ms: u32, max_lora_guard_ms: u32) -> Self {
        Self {
            idle_poll_ms,
            active_poll_ms,
            max_lora_guard_ms,
        }
    }

    /// Returns the recommended Thread SED poll period (ms), stretching during pending LoRa TX.
    pub const fn recommended_poll_ms(&self, lora_tx_pending: bool, active_session: bool) -> u32 {
        if lora_tx_pending {
            if self.idle_poll_ms >= self.max_lora_guard_ms {
                self.idle_poll_ms
            } else {
                self.max_lora_guard_ms
            }
        } else if active_session {
            self.active_poll_ms
        } else {
            self.idle_poll_ms
        }
    }
}

/// Wi-Fi power hysteresis (`Active -> ModemSleep -> Off`) preventing reconnect thrashing
/// and never spontaneously waking to `Active` without `active_traffic`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WifiPowerPolicy {
    idle_to_modem_sleep_ms: u64,
    modem_to_off_ms: u64,
    min_dwell_ms: u64,
    mode: WifiPowerMode,
    last_activity_ms: Option<u64>,
    last_transition_ms: Option<u64>,
}

impl WifiPowerPolicy {
    /// Creates a policy starting in `WifiPowerMode::Off`, enforcing `modem_to_off_ms >= idle_to_modem_sleep_ms`.
    pub const fn new(idle_to_modem_sleep_ms: u64, modem_to_off_ms: u64, min_dwell_ms: u64) -> Self {
        let clamped_off = if modem_to_off_ms < idle_to_modem_sleep_ms {
            idle_to_modem_sleep_ms
        } else {
            modem_to_off_ms
        };
        Self {
            idle_to_modem_sleep_ms,
            modem_to_off_ms: clamped_off,
            min_dwell_ms,
            mode: WifiPowerMode::Off,
            last_activity_ms: None,
            last_transition_ms: None,
        }
    }

    pub const fn idle_to_modem_sleep_ms(&self) -> u64 {
        self.idle_to_modem_sleep_ms
    }

    pub const fn modem_to_off_ms(&self) -> u64 {
        self.modem_to_off_ms
    }

    pub const fn min_dwell_ms(&self) -> u64 {
        self.min_dwell_ms
    }

    pub const fn mode(&self) -> WifiPowerMode {
        self.mode
    }

    pub fn evaluate(
        &mut self,
        now_ms: u64,
        active_traffic: bool,
        keep_associated: bool,
    ) -> WifiPowerMode {
        if active_traffic {
            self.last_activity_ms = Some(now_ms);
            if self.mode != WifiPowerMode::Active {
                self.mode = WifiPowerMode::Active;
                self.last_transition_ms = Some(now_ms);
            }
            return self.mode;
        }

        if let Some(last_t) = self.last_transition_ms {
            if now_ms < last_t.saturating_add(self.min_dwell_ms) {
                return self.mode;
            }
        }

        let desired = match self.last_activity_ms {
            Some(last_act) => {
                let idle_ms = now_ms.saturating_sub(last_act);
                if idle_ms >= self.modem_to_off_ms && !keep_associated {
                    WifiPowerMode::Off
                } else if idle_ms >= self.idle_to_modem_sleep_ms {
                    WifiPowerMode::ModemSleep
                } else if self.mode == WifiPowerMode::Off {
                    if keep_associated {
                        WifiPowerMode::ModemSleep
                    } else {
                        WifiPowerMode::Off
                    }
                } else {
                    self.mode
                }
            }
            None => {
                if keep_associated {
                    WifiPowerMode::ModemSleep
                } else {
                    WifiPowerMode::Off
                }
            }
        };

        if desired != self.mode {
            self.mode = desired;
            self.last_transition_ms = Some(now_ms);
        }
        self.mode
    }

    pub fn reset(&mut self) {
        self.mode = WifiPowerMode::Off;
        self.last_activity_ms = None;
        self.last_transition_ms = None;
    }
}

/// Default idle disconnect timeout (ms) for RC-only battery ESP32 boards where `RC_SLOW` drift
/// exceeds the BLE 500 ppm SCA limit and forces `LPCLK_SEL_MAIN_XTAL` (~3.7-3.9 mA idle).
pub const DEFAULT_RC_BLE_IDLE_TIMEOUT_MS: u32 = 180_000;

/// Board-derived SSOT helper extension on [`BleIdlePolicy`] (re-exported from `miser::clocks`).
pub trait BleIdlePolicyBoardExt {
    fn default_for_board(board: BoardTarget, is_mains: bool) -> Self;
}

impl BleIdlePolicyBoardExt for BleIdlePolicy {
    fn default_for_board(board: BoardTarget, is_mains: bool) -> Self {
        if is_mains || board.profile().has_ext_xtal32k {
            Self::StayConnected
        } else {
            Self::DisconnectAfterIdle {
                idle_timeout_ms: DEFAULT_RC_BLE_IDLE_TIMEOUT_MS,
            }
        }
    }
}

/// Companion BLE session power controller wrapping [`miser::clocks::BleCompanionController`]
/// and projecting onto Meshanthrope's [`BlePowerMode`].
///
/// While connected (`BlePowerMode::LowPower` or `BlePowerMode::Active`), `DeepSleep` is strictly
/// forbidden (`>= WarmSleep`) and idle `BlePowerMode::LowPower` stays on `CpuClockProfile::LowMhz`
/// so 80 MHz TIMG0 RC calibration is never starved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BleCompanionController {
    inner: miser::clocks::BleCompanionController,
    gatt_active: bool,
}

impl BleCompanionController {
    pub const fn new(policy: BleIdlePolicy) -> Self {
        Self {
            inner: miser::clocks::BleCompanionController::new(policy),
            gatt_active: false,
        }
    }

    pub fn for_board(board: BoardTarget, is_mains: bool) -> Self {
        Self::new(BleIdlePolicy::default_for_board(board, is_mains))
    }

    pub const fn policy(&self) -> BleIdlePolicy {
        self.inner.policy()
    }

    pub const fn mode(&self) -> BlePowerMode {
        if !self.inner.is_connected() {
            BlePowerMode::Off
        } else if self.gatt_active {
            BlePowerMode::Active
        } else {
            BlePowerMode::LowPower
        }
    }

    pub const fn is_connected(&self) -> bool {
        self.inner.is_connected()
    }

    pub const fn forbids_deep_sleep(&self) -> bool {
        self.is_connected()
    }

    /// Record a new companion connection (or button/VBUS re-enable) entering `BlePowerMode::LowPower`.
    pub fn on_connect(&mut self, now_ms: u64) {
        self.inner.on_connect(now_ms);
        self.gatt_active = false;
    }

    /// Record active GATT transfer / pairing, escalating to `BlePowerMode::Active`.
    pub fn on_gatt_activity(&mut self, now_ms: u64) {
        if !self.inner.is_connected() {
            self.inner.on_connect(now_ms);
        } else {
            self.inner.on_activity(now_ms);
        }
        self.gatt_active = true;
    }

    /// Drop from active GATT transfer back to connected idle `BlePowerMode::LowPower`.
    pub fn on_gatt_idle(&mut self, now_ms: u64) {
        if self.inner.is_connected() {
            self.inner.on_activity(now_ms);
            self.gatt_active = false;
        }
    }

    /// Explicit peer/user disconnect returning BLE to `BlePowerMode::Off`.
    pub fn on_disconnect(&mut self) {
        self.inner.on_disconnect();
        self.gatt_active = false;
    }

    /// Evaluate idle timeout policy at `now_ms`. Under `DisconnectAfterIdle`, transitions
    /// `LowPower -> Off` once `idle_ms >= idle_timeout_ms`; `StayConnected` never disconnects.
    pub fn evaluate(&mut self, now_ms: u64) -> BlePowerMode {
        if self.inner.is_connected()
            && !self.gatt_active
            && matches!(self.inner.evaluate(now_ms), BleIdleAction::Disconnect)
        {
            self.inner.on_disconnect();
        }
        self.mode()
    }

    pub fn reset(&mut self) {
        self.inner.on_disconnect();
        self.gatt_active = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adaptive_poll_thread_sed_and_wifi_hysteresis() {
        let mut poll = AdaptivePollCadence::new(100, 500);
        assert_eq!(poll.on_idle(), 200);
        assert_eq!(poll.on_idle(), 400);
        assert_eq!(poll.on_idle(), 500);
        assert_eq!(poll.on_activity(), 100);
        assert_eq!(poll.on_idle(), 200);
        poll.reset();
        assert_eq!(poll.current_ms(), 100);

        let sed = ThreadSedCadence::new(5_000, 250, 8_000);
        assert_eq!(sed.recommended_poll_ms(false, false), 5_000);
        assert_eq!(sed.recommended_poll_ms(false, true), 250);
        assert_eq!(sed.recommended_poll_ms(true, true), 8_000);

        // Fresh policy with no traffic ever seen stays Off (never wakes spontaneously).
        let mut fresh = WifiPowerPolicy::new(1_000, 5_000, 500);
        assert_eq!(fresh.evaluate(600, false, false), WifiPowerMode::Off);
        assert_eq!(fresh.evaluate(600, false, true), WifiPowerMode::ModemSleep);

        // modem_to_off_ms < idle_to_modem_sleep_ms clamps safely.
        let clamped = WifiPowerPolicy::new(2_000, 500, 100);
        assert_eq!(clamped.modem_to_off_ms(), 2_000);

        let mut wifi = WifiPowerPolicy::new(1_000, 5_000, 500);
        assert_eq!(wifi.evaluate(100, true, false), WifiPowerMode::Active);
        assert_eq!(
            wifi.evaluate(1_200, false, false),
            WifiPowerMode::ModemSleep
        );
        assert_eq!(
            wifi.evaluate(1_500, false, false),
            WifiPowerMode::ModemSleep
        ); // min dwell
           // Backward timestamp while in ModemSleep never escalates to Active without traffic.
        assert_eq!(
            wifi.evaluate(2_000, false, false),
            WifiPowerMode::ModemSleep
        );
        assert_eq!(wifi.evaluate(6_000, false, false), WifiPowerMode::Off);
        assert_eq!(wifi.evaluate(6_600, false, false), WifiPowerMode::Off);
        wifi.reset();
        assert_eq!(wifi.mode(), WifiPowerMode::Off);
        assert_eq!(wifi.evaluate(100, false, false), WifiPowerMode::Off);
    }

    #[test]
    fn ble_idle_policy_and_companion_controller() {
        assert_eq!(
            BleIdlePolicy::default_for_board(BoardTarget::XiaoNrf52840Sx1262, false),
            BleIdlePolicy::StayConnected
        );
        assert_eq!(
            BleIdlePolicy::default_for_board(BoardTarget::LilyGoTBeam, false),
            BleIdlePolicy::StayConnected
        );
        assert_eq!(
            BleIdlePolicy::default_for_board(BoardTarget::XiaoEsp32S3WioSx1262, false),
            BleIdlePolicy::DisconnectAfterIdle {
                idle_timeout_ms: DEFAULT_RC_BLE_IDLE_TIMEOUT_MS
            }
        );
        assert_eq!(
            BleIdlePolicy::default_for_board(BoardTarget::HeltecV3, false),
            BleIdlePolicy::DisconnectAfterIdle {
                idle_timeout_ms: DEFAULT_RC_BLE_IDLE_TIMEOUT_MS
            }
        );
        assert_eq!(
            BleIdlePolicy::default_for_board(BoardTarget::HeltecV3, true),
            BleIdlePolicy::StayConnected
        );

        let mut rc_ble = BleCompanionController::for_board(BoardTarget::HeltecV3, false);
        assert!(!rc_ble.forbids_deep_sleep());
        rc_ble.on_connect(1_000);
        assert_eq!(rc_ble.mode(), BlePowerMode::LowPower);
        assert!(rc_ble.forbids_deep_sleep());
        rc_ble.on_gatt_activity(2_000);
        assert_eq!(rc_ble.mode(), BlePowerMode::Active);
        rc_ble.on_gatt_idle(3_000);
        assert_eq!(rc_ble.mode(), BlePowerMode::LowPower);
        assert_eq!(
            rc_ble.evaluate(3_000 + DEFAULT_RC_BLE_IDLE_TIMEOUT_MS as u64 - 1),
            BlePowerMode::LowPower
        );
        assert_eq!(
            rc_ble.evaluate(3_000 + DEFAULT_RC_BLE_IDLE_TIMEOUT_MS as u64),
            BlePowerMode::Off
        );
        assert!(!rc_ble.forbids_deep_sleep());

        let mut nrf_ble = BleCompanionController::for_board(BoardTarget::XiaoNrf52840Sx1262, false);
        nrf_ble.on_connect(1_000);
        assert_eq!(nrf_ble.evaluate(10_000_000), BlePowerMode::LowPower);
        assert!(nrf_ble.forbids_deep_sleep());
        nrf_ble.on_disconnect();
        assert_eq!(nrf_ble.mode(), BlePowerMode::Off);
    }
}
