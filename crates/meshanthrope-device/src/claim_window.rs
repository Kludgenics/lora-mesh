//! Move-only `NonZeroU32` generation-token claim window re-exported from [`miser::claim_window`].
//!
//! ```compile_fail
//! use meshanthrope_device::claim_window::ClaimWindow;
//! let mut win = ClaimWindow::new();
//! let token = win.begin().unwrap();
//! assert!(win.complete(token));
//! let _ = win.complete(token);
//! ```
//!
//! ```
//! use meshanthrope_device::claim_window::ClaimWindow;
//! let mut win = ClaimWindow::new();
//! let token = win.begin().unwrap();
//! assert!(win.is_current(&token));
//! assert!(win.complete(token));
//! assert!(!win.is_active());
//! ```

pub use miser::claim_window::{ClaimToken, ClaimWindow};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claim_window_fences_stale_completions_and_uses_niche_option() {
        assert_eq!(core::mem::size_of::<Option<ClaimToken>>(), 4);

        let mut w = ClaimWindow::new();
        let t1 = w.begin().unwrap();
        assert!(w.begin().is_none());
        assert!(w.is_current(&t1));
        w.cancel();
        assert!(!w.is_current(&t1));

        let t2 = w.begin().unwrap();
        assert_ne!(t1.raw(), t2.raw());
        assert!(!w.complete(t1));
        assert!(w.is_current(&t2));
        assert!(w.complete(t2));
        assert!(!w.is_active());
    }
}
