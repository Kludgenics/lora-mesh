//! Adaptive polling, radio grace-window (`RadioCadence`), OpenThread Sleepy End Device (`SED`),
//! and Wi-Fi hysteresis cadences.

use crate::sleep_controller::WifiPowerMode;

pub use miser::cadence::{
    RadioCadence, RadioCadenceConfig, RadioCadenceState, RadioEnergyController,
};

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
}
