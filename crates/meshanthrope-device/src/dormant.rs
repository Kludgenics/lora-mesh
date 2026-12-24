//! Dormant peripheral guards (`OD-192`), rail power gates, and idle-leak auditing.
//!
//! Long-lived MCU peripherals whose `Drop` or idle state leaks microamps (`Qspi`, `Spim`,
//! `Saadc`, `Twim`, `Uarte`, `Tsens`) stay parked in [`PeripheralDormancy::sleep`] inside
//! [`DormantPeripheral`]. Calling [`DormantPeripheral::wake`] yields an [`ActivePeripheral`]
//! RAII guard that automatically returns the peripheral to sleep on drop.

use core::ops::{Deref, DerefMut};

/// Sleep/wake hook contract implemented by family HAL adapters (`Qspi`, `Spim`, `Saadc`,
/// `Twim`, `Uarte`, `Tsens`).
pub trait PeripheralDormancy<P> {
    /// Parks `peripheral` in its lowest-power dormant state.
    fn sleep(&mut self, peripheral: &mut P);
    /// Restores `peripheral` for active transactions.
    fn wake(&mut self, peripheral: &mut P);
}

/// Keeps a peripheral asleep at rest and automatically returns it to sleep when
/// [`ActivePeripheral`] drops.
///
/// When `WAKE_ON_DROP` is `true`, dropping `DormantPeripheral` wakes the peripheral first
/// (for HAL wrappers whose own `Drop` requires the peripheral clock to be enabled).
///
/// ```compile_fail
/// use meshanthrope_device::dormant::{DormantPeripheral, PeripheralDormancy};
/// struct MockDev(u8);
/// struct Hook;
/// impl PeripheralDormancy<MockDev> for Hook {
///     fn sleep(&mut self, _: &mut MockDev) {}
///     fn wake(&mut self, _: &mut MockDev) {}
/// }
/// let mut dp = DormantPeripheral::<MockDev, Hook, false>::new(MockDev(0), Hook);
/// let mut active = dp.wake();
/// assert!(!dp.is_sleeping());
/// active.0 = 1;
/// ```
///
/// Twin runnable example (drop `ActivePeripheral` before inspecting `is_sleeping`):
/// ```
/// use meshanthrope_device::dormant::{DormantPeripheral, PeripheralDormancy};
/// struct MockDev(u8);
/// struct Hook;
/// impl PeripheralDormancy<MockDev> for Hook {
///     fn sleep(&mut self, _: &mut MockDev) {}
///     fn wake(&mut self, _: &mut MockDev) {}
/// }
/// let mut dp = DormantPeripheral::<MockDev, Hook, false>::new(MockDev(0), Hook);
/// assert!(dp.is_sleeping());
/// {
///     let mut active = dp.wake();
///     active.0 = 1;
/// }
/// assert!(dp.is_sleeping());
/// ```
pub struct DormantPeripheral<P, H: PeripheralDormancy<P>, const WAKE_ON_DROP: bool = false> {
    inner: Option<(P, H)>,
    sleeping: bool,
}

impl<P, H: PeripheralDormancy<P>, const WAKE_ON_DROP: bool> DormantPeripheral<P, H, WAKE_ON_DROP> {
    /// Wraps `peripheral` and immediately invokes `hook.sleep` so it starts dormant.
    pub fn new(mut peripheral: P, mut hook: H) -> Self {
        hook.sleep(&mut peripheral);
        Self {
            inner: Some((peripheral, hook)),
            sleeping: true,
        }
    }

    /// Returns `true` when the wrapped peripheral is currently parked in sleep.
    pub const fn is_sleeping(&self) -> bool {
        self.sleeping
    }

    /// Returns a shared reference to the wrapped peripheral without waking it.
    pub fn inner_ref(&self) -> &P {
        match self.inner.as_ref() {
            Some((peripheral, _)) => peripheral,
            None => unreachable!("DormantPeripheral owns inner until drop or into_inner"),
        }
    }

    /// Wakes the peripheral for active use and returns an RAII guard that re-sleeps on drop.
    pub fn wake(&mut self) -> ActivePeripheral<'_, P, H, WAKE_ON_DROP> {
        if let Some((peripheral, hook)) = self.inner.as_mut() {
            if self.sleeping {
                hook.wake(peripheral);
                self.sleeping = false;
            }
        }
        ActivePeripheral { parent: self }
    }

    /// Consumes the wrapper and returns `(peripheral, hook)`.
    ///
    /// If `WAKE_ON_DROP` is `true` and the peripheral is sleeping, wakes it before returning.
    pub fn into_inner(mut self) -> (P, H) {
        let Some((mut peripheral, mut hook)) = self.inner.take() else {
            unreachable!("DormantPeripheral owns inner until drop or into_inner");
        };
        if WAKE_ON_DROP && self.sleeping {
            hook.wake(&mut peripheral);
            self.sleeping = false;
        }
        (peripheral, hook)
    }
}

impl<P, H: PeripheralDormancy<P>, const WAKE_ON_DROP: bool> Drop
    for DormantPeripheral<P, H, WAKE_ON_DROP>
{
    fn drop(&mut self) {
        if WAKE_ON_DROP && self.sleeping {
            if let Some((peripheral, hook)) = self.inner.as_mut() {
                hook.wake(peripheral);
                self.sleeping = false;
            }
        }
    }
}

/// RAII active guard returned by [`DormantPeripheral::wake`]; re-sleeps on drop.
#[must_use = "dropping ActivePeripheral immediately returns the peripheral to sleep"]
pub struct ActivePeripheral<'a, P, H: PeripheralDormancy<P>, const WAKE_ON_DROP: bool = false> {
    parent: &'a mut DormantPeripheral<P, H, WAKE_ON_DROP>,
}

impl<P, H: PeripheralDormancy<P>, const WAKE_ON_DROP: bool> Deref
    for ActivePeripheral<'_, P, H, WAKE_ON_DROP>
{
    type Target = P;

    fn deref(&self) -> &Self::Target {
        match self.parent.inner.as_ref() {
            Some((peripheral, _)) => peripheral,
            None => unreachable!("ActivePeripheral requires live inner"),
        }
    }
}

impl<P, H: PeripheralDormancy<P>, const WAKE_ON_DROP: bool> DerefMut
    for ActivePeripheral<'_, P, H, WAKE_ON_DROP>
{
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self.parent.inner.as_mut() {
            Some((peripheral, _)) => peripheral,
            None => unreachable!("ActivePeripheral requires live inner"),
        }
    }
}

impl<P, H: PeripheralDormancy<P>, const WAKE_ON_DROP: bool> Drop
    for ActivePeripheral<'_, P, H, WAKE_ON_DROP>
{
    fn drop(&mut self) {
        if let Some((peripheral, hook)) = self.parent.inner.as_mut() {
            if !self.parent.sleeping {
                hook.sleep(peripheral);
                self.parent.sleeping = true;
            }
        }
    }
}

/// Errors returned by [`RailPowerGate::acquire`] and [`RailPowerGate::release`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RailGateError {
    RefCountOverflow,
    AlreadyReleased,
}

/// Reference-counted gate for shared external peripheral rails (e.g., `Vext`, `3V3_S`, EPD rail).
///
/// Intentionally neither `Clone` nor `Copy` so refcounts cannot be forked silently.
#[derive(Debug, PartialEq, Eq)]
pub struct RailPowerGate {
    active_users: u8,
    active_high: bool,
}

impl RailPowerGate {
    /// Creates an off rail power gate.
    pub const fn new(active_high: bool) -> Self {
        Self {
            active_users: 0,
            active_high,
        }
    }

    /// Increments active user count and energizes the rail. Returns the pin logic level.
    pub fn acquire(&mut self) -> Result<bool, RailGateError> {
        let Some(next) = self.active_users.checked_add(1) else {
            return Err(RailGateError::RefCountOverflow);
        };
        self.active_users = next;
        Ok(self.pin_level())
    }

    /// Decrements active user count and cuts power only when it reaches `0`. Returns the pin logic level.
    pub fn release(&mut self) -> Result<bool, RailGateError> {
        let Some(next) = self.active_users.checked_sub(1) else {
            return Err(RailGateError::AlreadyReleased);
        };
        self.active_users = next;
        Ok(self.pin_level())
    }

    pub const fn active_users(&self) -> u8 {
        self.active_users
    }

    pub const fn is_energized(&self) -> bool {
        self.active_users > 0
    }

    /// Physical GPIO drive level corresponding to the current energized state.
    pub const fn pin_level(&self) -> bool {
        if self.active_high {
            self.is_energized()
        } else {
            !self.is_energized()
        }
    }

    /// Resets user count to `0` (cold boot / rail teardown).
    pub fn reset(&mut self) {
        self.active_users = 0;
    }
}

/// Bitmask of peripherals or rails still leaking current at sleep entry (`OD-192`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IdleLeakFlags(pub u16);

impl IdleLeakFlags {
    pub const NONE: Self = Self(0);
    pub const QSPI: u16 = 1 << 0;
    pub const SPIM: u16 = 1 << 1;
    pub const SAADC: u16 = 1 << 2;
    pub const TWIM: u16 = 1 << 3;
    pub const UARTE: u16 = 1 << 4;
    pub const TSENS: u16 = 1 << 5;
    pub const EXT_FLASH: u16 = 1 << 6;
    pub const RAIL_VEXT: u16 = 1 << 7;
    pub const DISPLAY: u16 = 1 << 8;
    pub const GNSS: u16 = 1 << 9;
    pub const WIFI: u16 = 1 << 10;
    pub const BLE: u16 = 1 << 11;
    pub const THREAD: u16 = 1 << 12;
    pub const ADC_DIVIDER: u16 = 1 << 13;

    pub const fn bits(self) -> u16 {
        self.0
    }

    pub const fn is_clean(self) -> bool {
        self.0 == 0
    }

    pub const fn contains(self, flag: u16) -> bool {
        (self.0 & flag) == flag
    }

    pub fn set(&mut self, flag: u16) {
        self.0 |= flag;
    }

    pub fn clear(&mut self, flag: u16) {
        self.0 &= !flag;
    }
}

/// Result of a one-shot pre-sleep idle-peripheral audit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdleAuditReport {
    pub leaks: IdleLeakFlags,
}

impl IdleAuditReport {
    pub const fn is_clean(&self) -> bool {
        self.leaks.is_clean()
    }
}

/// One-shot sleep-entry leak audit returning [`IdleAuditReport`].
pub const fn audit_idle_peripherals(leaks: IdleLeakFlags) -> IdleAuditReport {
    IdleAuditReport { leaks }
}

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
        let mut gate = RailPowerGate::new(false); // active-low Vext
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

        // Refcount overflow fails closed at u8::MAX.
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
