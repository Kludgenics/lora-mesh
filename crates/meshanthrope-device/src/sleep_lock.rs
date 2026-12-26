//! Cooperative two-level RAII sleep lock (`SleepLock` / `SleepGuard`) re-exported from
//! [`miser::sleep_lock`], bridged to `meshanthrope_core::power::PowerState`.
//!
//! ```compile_fail
//! use meshanthrope_device::sleep_lock::{SleepGuard, SleepLock};
//! fn require_clone<T: Clone>(_: T) {}
//! let lock = SleepLock::new();
//! let g: SleepGuard<'_> = lock.acquire_no_deep_sleep();
//! require_clone(g);
//! ```
//!
//! ```
//! use meshanthrope_device::sleep_lock::SleepLock;
//! let lock = SleepLock::new();
//! {
//!     let _g = lock.acquire_no_deep_sleep();
//!     assert!(lock.can_light_sleep());
//!     assert!(!lock.can_deep_sleep());
//! }
//! assert!(lock.can_deep_sleep());
//! ```

use meshanthrope_core::power::PowerState;

pub use miser::sleep_lock::{
    ActiveWindowTracker, DeepSleepDenyReason, DeepSleepPermit, DeepSleepWakeContext, SleepGuard,
    SleepLevel, SleepLock,
};

/// Projects [`SleepLock`] guard counts onto `meshanthrope_core::power::PowerState`.
pub trait SleepLockPowerExt {
    fn min_power_state(&self) -> Option<PowerState>;
}

impl SleepLockPowerExt for SleepLock {
    fn min_power_state(&self) -> Option<PowerState> {
        if self.active_light_guards() > 0 {
            Some(PowerState::Active)
        } else if self.active_deep_guards() > 0 {
            Some(PowerState::WarmSleep)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_light_and_deep_guards_restore_cleanly() {
        let lock = SleepLock::new();
        assert!(lock.can_deep_sleep());
        assert_eq!(lock.min_power_state(), None);

        let g_deep = lock.acquire_no_deep_sleep();
        assert!(lock.can_light_sleep());
        assert!(!lock.can_deep_sleep());
        assert_eq!(lock.min_power_state(), Some(PowerState::WarmSleep));

        {
            let g_light = lock.acquire_no_light_sleep();
            assert!(!lock.can_light_sleep());
            assert!(!lock.can_deep_sleep());
            assert_eq!(lock.min_power_state(), Some(PowerState::Active));
            assert_eq!(g_light.level(), SleepLevel::Light);
        }

        assert!(lock.can_light_sleep());
        assert!(!lock.can_deep_sleep());
        assert_eq!(lock.min_power_state(), Some(PowerState::WarmSleep));
        drop(g_deep);

        assert!(lock.can_deep_sleep());
        assert_eq!(lock.min_power_state(), None);
    }
}
