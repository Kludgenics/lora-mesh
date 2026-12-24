//! Move-only generation-token claim window fencing stale async completions.

/// Single-use, move-only generation token issued by [`ClaimWindow::begin`].
///
/// Intentionally neither `Clone` nor `Copy` with a private inner counter so a token cannot
/// be forged, duplicated, or passed to [`ClaimWindow::complete`] twice.
#[must_use = "ClaimToken must be passed to ClaimWindow::complete or dropped after cancel"]
#[derive(Debug, PartialEq, Eq)]
pub struct ClaimToken(u32);

impl ClaimToken {
    /// Returns the non-zero generation counter value for diagnostics or equality checks.
    pub const fn raw(&self) -> u32 {
        self.0
    }
}

/// Generation-token-fenced claim window preventing stale async completions from mutating
/// active cryptographic or TRNG operations after cancel/reset.
///
/// ```compile_fail
/// use meshanthrope_device::claim_window::ClaimWindow;
/// let mut win = ClaimWindow::new();
/// let token = win.begin().unwrap();
/// assert!(win.complete(token));
/// // Move-only ClaimToken cannot be passed twice:
/// let _ = win.complete(token);
/// ```
///
/// Twin runnable example (single completion consumes `ClaimToken`):
/// ```
/// use meshanthrope_device::claim_window::ClaimWindow;
/// let mut win = ClaimWindow::new();
/// let token = win.begin().unwrap();
/// assert!(win.is_current(&token));
/// assert!(win.complete(token));
/// assert!(!win.is_active());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClaimWindow {
    generation: u32,
    active: Option<u32>,
}

impl Default for ClaimWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl ClaimWindow {
    pub const fn new() -> Self {
        Self {
            generation: 0,
            active: None,
        }
    }

    pub const fn active_token(&self) -> Option<u32> {
        self.active
    }

    pub const fn is_active(&self) -> bool {
        self.active.is_some()
    }

    /// Starts a new exclusive claim if idle; returns `None` if another claim is in flight.
    pub fn begin(&mut self) -> Option<ClaimToken> {
        if self.active.is_some() {
            return None;
        }
        self.generation = self.generation.wrapping_add(1);
        if self.generation == 0 {
            self.generation = 1;
        }
        self.active = Some(self.generation);
        Some(ClaimToken(self.generation))
    }

    pub const fn is_current(&self, token: &ClaimToken) -> bool {
        match self.active {
            Some(cur) => cur == token.0,
            None => false,
        }
    }

    /// Consumes `token` and completes the active claim only if it matches the active generation.
    pub fn complete(&mut self, token: ClaimToken) -> bool {
        if self.is_current(&token) {
            self.active = None;
            true
        } else {
            false
        }
    }

    /// Cancels any in-flight claim so late completions referencing its token are rejected.
    pub fn cancel(&mut self) {
        self.active = None;
    }

    /// Resets the window completely (cold boot).
    pub fn reset(&mut self) {
        self.active = None;
        self.generation = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claim_window_fences_stale_completions() {
        let mut w = ClaimWindow::new();
        let t1 = w.begin().unwrap();
        assert!(w.begin().is_none());
        assert!(w.is_current(&t1));
        w.cancel();
        assert!(!w.is_current(&t1));

        let t2 = w.begin().unwrap();
        assert_ne!(t1.raw(), t2.raw());
        assert!(!w.complete(t1)); // stale rejected
        assert!(w.is_current(&t2));
        assert!(w.complete(t2));
        assert!(!w.is_active());
    }
}
