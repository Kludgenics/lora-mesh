//! Dormant peripheral guards (`OD-192`), rail power gates, and idle-leak auditing
//! re-exported from [`miser::dormant`].
//!
//! ```compile_fail
//! use meshanthrope_device::dormant::{ActivePeripheral, PeripheralDormancy};
//! struct MockDev;
//! struct Hook;
//! impl PeripheralDormancy<MockDev> for Hook {
//!     fn sleep(&mut self, _: &mut MockDev) {}
//!     fn wake(&mut self, _: &mut MockDev) {}
//! }
//! fn require_clone<T: Clone>(_: T) {}
//! fn dup<'a>(g: ActivePeripheral<'a, MockDev, Hook, false>) {
//!     require_clone(g);
//! }
//! ```
//!
//! ```
//! use meshanthrope_device::dormant::{DormantPeripheral, PeripheralDormancy};
//! struct MockDev(u8);
//! struct Hook;
//! impl PeripheralDormancy<MockDev> for Hook {
//!     fn sleep(&mut self, _: &mut MockDev) {}
//!     fn wake(&mut self, _: &mut MockDev) {}
//! }
//! let mut dp = DormantPeripheral::<MockDev, Hook, false>::new(MockDev(0), Hook);
//! {
//!     let mut active = dp.wake();
//!     active.0 = 1;
//! }
//! assert!(dp.is_sleeping());
//! ```

pub use miser::dormant::{
    audit_idle_peripherals, ActivePeripheral, DormantPeripheral, IdleAuditReport, IdleLeakFlags,
    PeripheralDormancy, RailGateError, RailPowerGate,
};

#[cfg(test)]
mod tests {
    use super::*;

    struct CountHook {
        sleeps: u8,
        wakes: u8,
    }

    impl PeripheralDormancy<u8> for CountHook {
        fn sleep(&mut self, p: &mut u8) {
            self.sleeps += 1;
            *p = 0;
        }
        fn wake(&mut self, p: &mut u8) {
            self.wakes += 1;
            *p = 1;
        }
    }

    #[test]
    fn dormant_peripheral_sleeps_on_init_and_drop_and_supports_wake_on_drop() {
        let mut dp = DormantPeripheral::<u8, CountHook, false>::new(
            9,
            CountHook {
                sleeps: 0,
                wakes: 0,
            },
        );
        assert!(dp.is_sleeping());
        assert_eq!(*dp.inner_ref(), 0);
        assert!(dp.is_sleeping());
        {
            let mut active = dp.wake();
            assert_eq!(*active, 1);
            *active = 42;
        }
        assert!(dp.is_sleeping());
        assert_eq!(*dp.inner_ref(), 0);
        let (val, hook) = dp.into_inner();
        assert_eq!(val, 0);
        assert_eq!(hook.sleeps, 2);
        assert_eq!(hook.wakes, 1);

        let dp_wake = DormantPeripheral::<u8, CountHook, true>::new(
            0,
            CountHook {
                sleeps: 0,
                wakes: 0,
            },
        );
        let (val2, hook2) = dp_wake.into_inner();
        assert_eq!(val2, 1);
        assert_eq!(hook2.sleeps, 1);
        assert_eq!(hook2.wakes, 1);
    }

    #[test]
    fn rail_gate_and_idle_audit() {
        let mut gate = RailPowerGate::new(false);
        assert!(!gate.is_energized());
        assert!(gate.pin_level());
        assert_eq!(gate.release(), Err(RailGateError::AlreadyReleased));
        assert_eq!(gate.acquire(), Ok(false));
        assert_eq!(gate.acquire(), Ok(false));
        assert!(gate.is_energized());
        assert_eq!(gate.release(), Ok(false));
        assert!(gate.is_energized());
        assert_eq!(gate.release(), Ok(true));
        assert!(!gate.is_energized());
        assert_eq!(gate.release(), Err(RailGateError::AlreadyReleased));
        gate.reset();
        assert_eq!(gate.active_users(), 0);

        for _ in 0..u8::MAX {
            assert!(gate.acquire().is_ok());
        }
        assert_eq!(gate.acquire(), Err(RailGateError::RefCountOverflow));
        assert_eq!(gate.active_users(), u8::MAX);
        gate.reset();
        assert_eq!(gate.active_users(), 0);

        let mut flags = IdleLeakFlags::NONE;
        assert!(audit_idle_peripherals(flags).is_clean());
        flags.set(IdleLeakFlags::QSPI);
        flags.set(IdleLeakFlags::ADC_DIVIDER);
        assert!(!audit_idle_peripherals(flags).is_clean());
        assert!(flags.contains(IdleLeakFlags::QSPI));
        flags.clear(IdleLeakFlags::QSPI);
        assert!(!flags.contains(IdleLeakFlags::QSPI));
    }
}
