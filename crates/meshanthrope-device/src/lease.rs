//! RAII exclusive ownership leases with `#![forbid(unsafe_code)]`.
//!
//! Prevents concurrent peripheral, bus, or flash consumers from aliasing hardware resources
//! or leaving chip-selects / power rails energized across early returns.
//!
//! - [`ExclusiveOwner`] / [`OwnerLease`]: interior-mutable single-task owner (`Cell<Option<T>>`,
//!   `!Send + !Sync`). Returns `None` while leased and restores `T` automatically on drop.
//! - [`LocalExclusiveOwner`] / [`LocalOwnerLease`]: explicit single-executor alias enforcing
//!   `!Send` at compile time.
//! - [`PortableExclusiveOwner`] / [`PortableOwnerLease`]: `Send + Sync`-compatible owner
//!   enforcing exclusive `&mut` access at compile time via borrow lifetimes.

use core::cell::Cell;
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};

/// Single-task interior-mutable exclusive owner backed by `Cell<Option<T>>` (zero `unsafe`).
///
/// Always `!Sync` (and `!Send` when paired with [`LocalOwnerLease`]).
pub struct ExclusiveOwner<T> {
    slot: Cell<Option<T>>,
}

impl<T> ExclusiveOwner<T> {
    /// Wraps `value` in an unleased owner.
    pub const fn new(value: T) -> Self {
        Self {
            slot: Cell::new(Some(value)),
        }
    }

    /// Returns `true` if a lease is currently active.
    pub fn is_leased(&self) -> bool {
        let taken = self.slot.take();
        let leased = taken.is_none();
        self.slot.set(taken);
        leased
    }

    /// Attempts to acquire exclusive ownership until the returned [`OwnerLease`] drops.
    ///
    /// Returns `None` if already leased.
    pub fn try_lease(&self) -> Option<OwnerLease<'_, T>> {
        let value = self.slot.take()?;
        Some(OwnerLease {
            owner: self,
            value: Some(value),
        })
    }
}

/// RAII lease guard returned by [`ExclusiveOwner::try_lease`].
///
/// Restores the owned value back into [`ExclusiveOwner`] on drop.
#[must_use = "dropping an OwnerLease immediately releases exclusive ownership"]
pub struct OwnerLease<'a, T> {
    owner: &'a ExclusiveOwner<T>,
    value: Option<T>,
}

impl<T> Deref for OwnerLease<'_, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        match self.value.as_ref() {
            Some(v) => v,
            None => unreachable!("OwnerLease holds value until Drop"),
        }
    }
}

impl<T> DerefMut for OwnerLease<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self.value.as_mut() {
            Some(v) => v,
            None => unreachable!("OwnerLease holds value until Drop"),
        }
    }
}

impl<T> Drop for OwnerLease<'_, T> {
    fn drop(&mut self) {
        if let Some(value) = self.value.take() {
            self.owner.slot.set(Some(value));
        }
    }
}

/// Explicit single-executor exclusive owner whose lease is statically `!Send` and `!Sync`.
///
/// ```compile_fail
/// use meshanthrope_device::lease::LocalExclusiveOwner;
/// fn require_send<T: Send>(_: T) {}
/// let owner = LocalExclusiveOwner::new(7u8);
/// let lease = owner.try_lease().unwrap();
/// require_send(lease);
/// ```
///
/// Twin runnable example (single-executor usage; restores availability on drop):
/// ```
/// use meshanthrope_device::lease::LocalExclusiveOwner;
/// let owner = LocalExclusiveOwner::new(7u8);
/// {
///     let mut lease = owner.try_lease().unwrap();
///     assert!(owner.is_leased());
///     assert!(owner.try_lease().is_none());
///     *lease = 9;
/// }
/// assert!(!owner.is_leased());
/// assert_eq!(*owner.try_lease().unwrap(), 9);
/// ```
pub struct LocalExclusiveOwner<T> {
    inner: ExclusiveOwner<T>,
    _not_send_sync: PhantomData<*mut ()>,
}

impl<T> LocalExclusiveOwner<T> {
    pub const fn new(value: T) -> Self {
        Self {
            inner: ExclusiveOwner::new(value),
            _not_send_sync: PhantomData,
        }
    }

    pub fn is_leased(&self) -> bool {
        self.inner.is_leased()
    }

    pub fn try_lease(&self) -> Option<LocalOwnerLease<'_, T>> {
        let lease = self.inner.try_lease()?;
        Some(LocalOwnerLease {
            lease,
            _not_send_sync: PhantomData,
        })
    }
}

/// `!Send + !Sync` RAII lease guard from [`LocalExclusiveOwner::try_lease`].
#[must_use = "dropping an OwnerLease immediately releases exclusive ownership"]
pub struct LocalOwnerLease<'a, T> {
    lease: OwnerLease<'a, T>,
    _not_send_sync: PhantomData<*mut ()>,
}

impl<T> Deref for LocalOwnerLease<'_, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.lease
    }
}

impl<T> DerefMut for LocalOwnerLease<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.lease
    }
}

/// `Send + Sync`-compatible exclusive owner enforced by Rust `&mut` borrow lifetimes.
///
/// ```compile_fail
/// use meshanthrope_device::lease::PortableExclusiveOwner;
/// let mut owner = PortableExclusiveOwner::new(42u32);
/// let mut first = owner.try_lease().unwrap();
/// let second = owner.try_lease();
/// *first = 99;
/// assert!(second.is_none());
/// ```
///
/// Twin runnable example (drop first lease before acquiring the next):
/// ```
/// use meshanthrope_device::lease::PortableExclusiveOwner;
/// let mut owner = PortableExclusiveOwner::new(42u32);
/// {
///     let mut first = owner.try_lease().unwrap();
///     *first = 99;
/// }
/// assert!(!owner.is_leased());
/// assert_eq!(*owner.try_lease().unwrap(), 99);
/// ```
pub struct PortableExclusiveOwner<T> {
    value: T,
    leased: bool,
}

impl<T> PortableExclusiveOwner<T> {
    pub const fn new(value: T) -> Self {
        Self {
            value,
            leased: false,
        }
    }

    pub const fn is_leased(&self) -> bool {
        self.leased
    }

    pub fn try_lease(&mut self) -> Option<PortableOwnerLease<'_, T>> {
        if self.leased {
            return None;
        }
        self.leased = true;
        Some(PortableOwnerLease { owner: self })
    }
}

/// RAII lease guard from [`PortableExclusiveOwner::try_lease`].
#[must_use = "dropping an OwnerLease immediately releases exclusive ownership"]
pub struct PortableOwnerLease<'a, T> {
    owner: &'a mut PortableExclusiveOwner<T>,
}

impl<T> Deref for PortableOwnerLease<'_, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.owner.value
    }
}

impl<T> DerefMut for PortableOwnerLease<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.owner.value
    }
}

impl<T> Drop for PortableOwnerLease<'_, T> {
    fn drop(&mut self) {
        self.owner.leased = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclusive_owner_blocks_aliasing_and_restores_on_drop() {
        let owner = ExclusiveOwner::new(10u32);
        assert!(!owner.is_leased());
        {
            let mut l1 = owner.try_lease().unwrap();
            assert!(owner.is_leased());
            assert!(owner.try_lease().is_none());
            *l1 += 5;
        }
        assert!(!owner.is_leased());
        assert_eq!(*owner.try_lease().unwrap(), 15);
    }

    #[test]
    fn portable_owner_is_send_and_restores_on_drop() {
        fn assert_send<T: Send>(_: &T) {}
        let mut owner = PortableExclusiveOwner::new(1u16);
        assert_send(&owner);
        {
            let mut lease = owner.try_lease().unwrap();
            *lease = 2;
        }
        assert!(!owner.is_leased());
        assert_eq!(*owner.try_lease().unwrap(), 2);
    }
}
