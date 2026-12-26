//! RAII exclusive ownership leases re-exported from [`miser::lease`].
//!
//! ```compile_fail
//! use meshanthrope_device::lease::OwnerLease;
//! fn require_clone<T: Clone>(_: T) {}
//! fn dup<'a>(g: OwnerLease<'a, u8>) {
//!     require_clone(g);
//! }
//! ```
//!
//! ```
//! use meshanthrope_device::lease::ExclusiveOwner;
//! let owner = ExclusiveOwner::new(5u8);
//! {
//!     let mut g = owner.try_lease().unwrap();
//!     *g = 9;
//! }
//! assert_eq!(*owner.try_lease().unwrap(), 9);
//! ```

pub use miser::lease::{
    ExclusiveOwner, LocalExclusiveOwner, LocalOwnerLease, OwnerLease, PortableExclusiveOwner,
    PortableOwnerLease,
};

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
