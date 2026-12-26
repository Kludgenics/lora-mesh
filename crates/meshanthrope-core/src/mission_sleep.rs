//! Single-owner Device Mission-Sleep & Wake-Capability Power Resolver (`#![no_std]`, zero heap).
//!
//! Shared identically between [`crate::agent::radio_power::RadioController`] /
//! [`crate::agent::AnchorBeaconedAgent`] and `meshanthrope_device::sleep_controller::SleepController`
//! so zero sleep-gating policy is duplicated across crates.
//!
//! Spec: `docs/06-power-sleep-locks-amnesia-ulp-and-boards.md`
//! Formal: `formal/quint/mission_sleep.qnt`, `tests/mission_sleep_itf_conformance.rs`,
//!         `kani_proofs.rs` (`proof_mission_sleep_wake_capabilities_and_duty_debt_bounds`)

use crate::boards::{McuSleepCapabilities, WakePinSource};
use crate::power::PowerState;

/// Policy controlling whether a joined battery node retains warm SRAM across idle periods
/// or drops to the lowest wake-capable sleep state (`DeepSleep` on timer-wake MCUs like ESP32-S3,
/// `WarmSleep` on `nRF52840`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum IdleSleepPolicy {
    /// Settle to the lowest hardware-wakeable, mission-safe sleep state (`WarmSleep` on `nRF52840`
    /// when any schedule timer is armed; `DeepSleep` on `ESP32-S3` once volatile work drains,
    /// retaining `WorkingCellLease` and `RtcRegulatoryLedger` in `RtcRetainedState`).
    #[default]
    LowestWakeCapable = 0,
    /// Hold `WarmSleep` while a valid joined `WorkingCellLease` is active in SRAM (preserves
    /// legacy `node_agent.qnt` warm-cache retention semantics).
    RetainWarmSramWhileJoined = 1,
}

/// Complete, pure input snapshot for [`resolve_mission_power_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MissionSleepInputs {
    /// Infrastructure / mains-powered always-on mode (always resolves to `PowerState::Active`).
    pub is_always_on: bool,
    /// Hardware sleep & wake capabilities derived from `BoardProfile` or `"MHC1"` TLV.
    pub caps: McuSleepCapabilities,
    /// Minimum power state demanded by active radio operations (`Tx` / non-CAD `Rx` / `CadArmed`).
    pub radio_floor: Option<PowerState>,
    /// Minimum power state demanded by non-LoRa mission rails or auxiliary sleep locks
    /// (`BlePowerMode::LowPower`/`Active`, `ThreadPowerMode::SleepyEndDevice`/`Active`,
    /// `WifiPowerMode::ModemSleep`/`Active`, `ExtFlash`, `Crypto`, `Display`, `Gnss`).
    pub rail_or_aux_floor: Option<PowerState>,
    /// True when LoRa radio CAD/WoR or autonomous continuous RX is armed and relies on `DIO1` wake.
    pub radio_cad_or_autonomous_rx: bool,
    /// True when any protocol / RTC wake timer is armed.
    pub timer_armed: bool,
    /// True when volatile SRAM holds unpersisted work (`UplinkAttemptTable`, `DeferredRecordTable`,
    /// `DtnPriorityQueue`, `CtrlTxQueue`, `PendingBurst`, `CoalesceWindow`, `PendingBodyFetch`,
    /// active `DataBundleReassembler`, `MobileFerry` DTN bag, or `RadioBridge` TX/retry/commands).
    pub unpersisted_work_pending: bool,
    /// True when any EU868 1-hour duty-cycle sub-band carries non-zero debt (`used_airtime_us > 0`).
    pub eu868_duty_cycle_debt_active: bool,
    /// True when `RtcRegulatoryLedger` is persisted and valid in RTC RAM across `DeepSleep`.
    pub rtc_regulatory_ledger_retained: bool,
    /// True when `IdleSleepPolicy::RetainWarmSramWhileJoined` holds warm SRAM retention.
    pub retain_warm_sram_session: bool,
}

#[inline]
const fn max_opt_power(a: Option<PowerState>, b: Option<PowerState>) -> Option<PowerState> {
    match (a, b) {
        (Some(x), Some(y)) => {
            if (x as u8) >= (y as u8) {
                Some(x)
            } else {
                Some(y)
            }
        }
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

/// Authoritative single-owner mission-sleep resolver (synced 1-to-1 with
/// `formal/quint/mission_sleep.qnt::resolveMissionPowerState`).
///
/// Guarantees:
/// - `is_always_on` or `demand == Active` or `(radio_cad_or_autonomous_rx && !DIO1)` => `Active`.
/// - `DeepSleep` & `PowerDown` are strictly forbidden (enforced floor `>= WarmSleep`) whenever:
///   1. `timer_armed && !caps.deep_sleep_timer_wake` (`nRF52840` System OFF cannot timer-wake),
///   2. `!timer_armed && !caps.configured_wake_pins.has_external_wake()` (prevents bricking headless nodes),
///   3. `demand >= WarmSleep` (BLE `LowPower`, Thread SED, Wi-Fi ModemSleep, CAD/autonomous RX w/ DIO1),
///   4. `unpersisted_work_pending`,
///   5. `eu868_duty_cycle_debt_active && (!rtc_regulatory_ledger_retained || !timer_armed)`,
///   6. `retain_warm_sram_session`.
/// - Otherwise: `timer_armed` => `DeepSleep`; `!timer_armed` => `PowerDown`.
pub const fn resolve_mission_power_state(inp: MissionSleepInputs) -> PowerState {
    let effective_radio_floor = if inp.radio_cad_or_autonomous_rx {
        if inp
            .caps
            .configured_wake_pins
            .contains(WakePinSource::Dio1Radio)
        {
            max_opt_power(inp.radio_floor, Some(PowerState::WarmSleep))
        } else {
            Some(PowerState::Active)
        }
    } else {
        inp.radio_floor
    };

    let demand = max_opt_power(effective_radio_floor, inp.rail_or_aux_floor);

    if inp.is_always_on || matches!(demand, Some(PowerState::Active)) {
        return PowerState::Active;
    }

    let forbid_amnesia_sleep = (inp.timer_armed && !inp.caps.deep_sleep_timer_wake)
        || (!inp.timer_armed && !inp.caps.configured_wake_pins.has_external_wake())
        || matches!(demand, Some(PowerState::WarmSleep))
        || inp.unpersisted_work_pending
        || (inp.eu868_duty_cycle_debt_active && !inp.rtc_regulatory_ledger_retained)
        || (inp.eu868_duty_cycle_debt_active && !inp.timer_armed)
        || inp.retain_warm_sram_session;

    if forbid_amnesia_sleep {
        PowerState::WarmSleep
    } else if inp.timer_armed {
        PowerState::DeepSleep
    } else {
        PowerState::PowerDown
    }
}

/// Returns `true` iff settling into `state` wipes volatile main SRAM (`DeepSleep` or `PowerDown`).
#[inline]
pub const fn power_state_triggers_amnesia(state: PowerState) -> bool {
    matches!(state, PowerState::DeepSleep | PowerState::PowerDown)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boards::{BoardTarget, WakePinMask};

    fn base_inputs(board: BoardTarget) -> MissionSleepInputs {
        MissionSleepInputs {
            is_always_on: false,
            caps: McuSleepCapabilities::for_board(board),
            radio_floor: None,
            rail_or_aux_floor: None,
            radio_cad_or_autonomous_rx: false,
            timer_armed: true,
            unpersisted_work_pending: false,
            eu868_duty_cycle_debt_active: false,
            rtc_regulatory_ledger_retained: McuSleepCapabilities::for_board(board)
                .deep_sleep_timer_wake,
            retain_warm_sram_session: false,
        }
    }

    #[test]
    fn nrf52840_stays_in_warm_sleep_with_timer_and_headless_never_bricks() {
        let mut inp = base_inputs(BoardTarget::XiaoNrf52840Sx1262);
        assert_eq!(resolve_mission_power_state(inp), PowerState::WarmSleep);
        assert!(!power_state_triggers_amnesia(PowerState::WarmSleep));

        // Headless nRF52840 with timer cleared still cannot enter un-wakeable PowerDown
        inp.timer_armed = false;
        assert_eq!(resolve_mission_power_state(inp), PowerState::WarmSleep);

        // Button-equipped T-Echo with timer cleared may enter PowerDown
        let mut techo = base_inputs(BoardTarget::LilyGoTEcho);
        techo.timer_armed = false;
        assert_eq!(resolve_mission_power_state(techo), PowerState::PowerDown);
        assert!(power_state_triggers_amnesia(PowerState::PowerDown));
    }

    #[test]
    fn esp32_deep_sleep_respects_duty_debt_volatile_work_ble_and_missing_dio1() {
        let mut inp = base_inputs(BoardTarget::LilyGoTBeam);
        assert_eq!(resolve_mission_power_state(inp), PowerState::DeepSleep);

        // Unretained EU868 duty-cycle debt holds WarmSleep
        inp.eu868_duty_cycle_debt_active = true;
        inp.rtc_regulatory_ledger_retained = false;
        assert_eq!(resolve_mission_power_state(inp), PowerState::WarmSleep);

        // Retained RTC ledger allows DeepSleep with timer armed, but forbids PowerDown
        inp.rtc_regulatory_ledger_retained = true;
        assert_eq!(resolve_mission_power_state(inp), PowerState::DeepSleep);
        inp.timer_armed = false;
        assert_eq!(resolve_mission_power_state(inp), PowerState::WarmSleep);

        // Missing DIO1 with CAD/autonomous RX stays Active
        inp.timer_armed = true;
        inp.eu868_duty_cycle_debt_active = false;
        inp.radio_cad_or_autonomous_rx = true;
        inp.caps.configured_wake_pins = WakePinMask::EMPTY.with(WakePinSource::UserButton0);
        assert_eq!(resolve_mission_power_state(inp), PowerState::Active);
    }
}
