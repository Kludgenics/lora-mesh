//! Authoritative single-owner leaf synchronization, beacon/micro-anchor wake scheduling,
//! and anti-churn failover state machine (`LeafSyncFsm`).
//!
//! Encapsulates the 6 previously uncoupled leaf sync fields (`best_anchor_cell_id`,
//! `best_micro_cell_id`, `scheduled_beacon_wake_ms`, `scheduled_micro_pull`,
//! `last_bcn_wake_ms`, `disc_attempts`) behind private fields so:
//! - Micro-anchor selection always flows through [`should_replace_micro_anchor`] (no `JoinAck` churn).
//! - Beacon wake consumption atomically updates `last_bcn_wake_ms` and clears `scheduled_beacon_wake_ms`.
//! - `cold_boot()` / `reset()` atomically clears every volatile wake/peer field in one place.

use crate::discovery::{should_replace_micro_anchor, ScheduledMicroPull};

/// Authoritative high-level synchronization mode derived from [`LeafSyncFsm`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeafSyncMode {
    /// No healthy hilltop or armed micro-anchor pull; leaf is scanning discovery.
    UnkeyedDiscovery { attempts: u8 },
    /// Synchronized to a hilltop anchor with an armed beacon wake timestamp.
    HilltopSynced {
        cell_id: u32,
        scheduled_beacon_wake_ms: u64,
    },
    /// Operating via a 1-hop `MicroAnchor` periodic pull timer.
    MicroAnchorFallback {
        cell_id: u32,
        scheduled_pull: ScheduledMicroPull,
    },
    /// Neither beacon wake nor micro-anchor pull is armed; caller must immediately recover.
    NeedsRecovery,
}

/// Single authoritative owner of sleepy-leaf anchor/micro-anchor bindings and wake timers.
///
/// ```compile_fail
/// use meshanthrope_core::agent::leaf_sync::LeafSyncFsm;
///
/// fn bypass_anti_churn(fsm: &mut LeafSyncFsm) {
///     fsm.best_micro_cell_id = Some(42);
/// }
/// ```
///
/// ```
/// use meshanthrope_core::agent::leaf_sync::{LeafSyncFsm, LeafSyncMode};
///
/// let mut fsm = LeafSyncFsm::new();
/// assert_eq!(
///     fsm.mode(1_000, false),
///     LeafSyncMode::UnkeyedDiscovery { attempts: 0 }
/// );
/// let active = fsm.consider_micro_anchor(0xB001, None, 1_000);
/// assert_eq!(active, 0xB001);
/// assert!(fsm.arm_micro_pull(1_000, active, 11_000));
/// assert!(matches!(
///     fsm.mode(1_000, false),
///     LeafSyncMode::MicroAnchorFallback { cell_id: 0xB001, .. }
/// ));
/// // Simultaneous JoinAck from a second MicroAnchor while current is fresh must NOT churn:
/// let after = fsm.consider_micro_anchor(0xB002, Some(1_000), 1_050);
/// assert_eq!(after, 0xB001);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeafSyncFsm {
    best_anchor_cell_id: Option<u32>,
    best_micro_cell_id: Option<u32>,
    scheduled_beacon_wake_ms: u64,
    scheduled_micro_pull: Option<ScheduledMicroPull>,
    last_bcn_wake_ms: u64,
    disc_attempts: u8,
}

impl LeafSyncFsm {
    pub const fn new() -> Self {
        Self {
            best_anchor_cell_id: None,
            best_micro_cell_id: None,
            scheduled_beacon_wake_ms: 0,
            scheduled_micro_pull: None,
            last_bcn_wake_ms: 0,
            disc_attempts: 0,
        }
    }

    /// Atomically clear all volatile leaf sync bindings and wake timers (`reset` / `cold_boot`).
    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// Clear wake timers and discovery counter while preserving cached cell IDs (e.g., bootstrap).
    pub fn reset_wake_timers(&mut self) {
        self.scheduled_beacon_wake_ms = 0;
        self.scheduled_micro_pull = None;
        self.last_bcn_wake_ms = 0;
        self.disc_attempts = 0;
    }

    #[inline]
    pub const fn best_anchor_cell_id(&self) -> Option<u32> {
        self.best_anchor_cell_id
    }

    #[inline]
    pub const fn best_micro_cell_id(&self) -> Option<u32> {
        self.best_micro_cell_id
    }

    #[inline]
    pub const fn primary_cell_id(&self) -> Option<u32> {
        match self.best_anchor_cell_id {
            Some(cid) => Some(cid),
            None => self.best_micro_cell_id,
        }
    }

    #[inline]
    pub const fn scheduled_beacon_wake_ms(&self) -> u64 {
        self.scheduled_beacon_wake_ms
    }

    #[inline]
    pub const fn scheduled_micro_pull(&self) -> Option<ScheduledMicroPull> {
        self.scheduled_micro_pull
    }

    #[inline]
    pub const fn last_bcn_wake_ms(&self) -> u64 {
        self.last_bcn_wake_ms
    }

    #[inline]
    pub const fn disc_attempts(&self) -> u8 {
        self.disc_attempts
    }

    #[inline]
    pub const fn is_beacon_wake_armed(&self, now_ms: u64) -> bool {
        self.scheduled_beacon_wake_ms > now_ms
    }

    #[inline]
    pub const fn has_active_sync_path(&self, now_ms: u64, hilltop_healthy: bool) -> bool {
        matches!(
            self.mode(now_ms, hilltop_healthy),
            LeafSyncMode::HilltopSynced { .. } | LeafSyncMode::MicroAnchorFallback { .. }
        )
    }

    /// Derive the authoritative [`LeafSyncMode`] at `now_ms`.
    pub const fn mode(&self, now_ms: u64, hilltop_healthy: bool) -> LeafSyncMode {
        if hilltop_healthy {
            if let Some(cell_id) = self.best_anchor_cell_id {
                if self.scheduled_beacon_wake_ms > now_ms {
                    return LeafSyncMode::HilltopSynced {
                        cell_id,
                        scheduled_beacon_wake_ms: self.scheduled_beacon_wake_ms,
                    };
                }
            }
        }
        if let (Some(cell_id), Some(pull)) = (self.best_micro_cell_id, self.scheduled_micro_pull) {
            if pull.cell_id == cell_id && pull.at_ms > now_ms {
                return LeafSyncMode::MicroAnchorFallback {
                    cell_id,
                    scheduled_pull: pull,
                };
            }
        }
        if self.best_anchor_cell_id.is_none() && self.best_micro_cell_id.is_none() {
            LeafSyncMode::UnkeyedDiscovery {
                attempts: self.disc_attempts,
            }
        } else {
            LeafSyncMode::NeedsRecovery
        }
    }

    #[inline]
    pub fn reset_disc_attempts(&mut self) {
        self.disc_attempts = 0;
    }

    #[inline]
    pub fn set_best_anchor(&mut self, cell_id: Option<u32>) {
        self.best_anchor_cell_id = cell_id;
    }

    #[inline]
    pub fn set_best_anchor_if_none(&mut self, cell_id: u32) {
        self.best_anchor_cell_id.get_or_insert(cell_id);
    }

    /// Evaluate a candidate `MicroAnchor` through [`should_replace_micro_anchor`] so
    /// simultaneous `JoinAck`s from equidistant micro-anchors cannot churn the active binding.
    /// Returns the resulting active `best_micro_cell_id`.
    pub fn consider_micro_anchor(
        &mut self,
        candidate_cell_id: u32,
        current_last_heard_ms: Option<u64>,
        now_ms: u64,
    ) -> u32 {
        let cur = match (self.best_micro_cell_id, current_last_heard_ms) {
            (Some(cid), Some(heard)) => Some((cid, heard)),
            _ => None,
        };
        if should_replace_micro_anchor(cur, candidate_cell_id, now_ms) {
            self.best_micro_cell_id = Some(candidate_cell_id);
        }
        self.best_micro_cell_id.unwrap_or(candidate_cell_id)
    }

    /// Arm a beacon wake timestamp if no future beacon wake is currently armed.
    pub fn arm_beacon_wake(&mut self, now_ms: u64, wake_at_ms: u64) -> bool {
        if self.scheduled_beacon_wake_ms > now_ms {
            return false;
        }
        self.scheduled_beacon_wake_ms = wake_at_ms;
        true
    }

    /// Consume a firing beacon wake: records `last_bcn_wake_ms = now_ms`, clears
    /// `scheduled_beacon_wake_ms = 0`, and returns the previous `last_bcn_wake_ms`.
    pub fn consume_beacon_wake(&mut self, now_ms: u64) -> u64 {
        let prev = self.last_bcn_wake_ms;
        self.last_bcn_wake_ms = now_ms;
        self.scheduled_beacon_wake_ms = 0;
        prev
    }

    /// Clear any armed beacon wake (e.g., on failover to discovery).
    #[inline]
    pub fn clear_beacon_wake(&mut self) {
        self.scheduled_beacon_wake_ms = 0;
    }

    /// Arm a periodic `MicroAnchorPull` for `cell_id` at `at_ms` unless an identical
    /// future pull is already armed.
    pub fn arm_micro_pull(&mut self, now_ms: u64, cell_id: u32, at_ms: u64) -> bool {
        if self
            .scheduled_micro_pull
            .is_some_and(|s| s.cell_id == cell_id && s.at_ms > now_ms)
        {
            return false;
        }
        self.scheduled_micro_pull = Some(ScheduledMicroPull { cell_id, at_ms });
        true
    }

    /// Record a periodic `MicroAnchorPull` timer firing for `peer_cell_id`.
    /// Clears `scheduled_micro_pull` if it matches `peer_cell_id`, and returns `true`
    /// iff `peer_cell_id` is still the active `best_micro_cell_id`.
    pub fn on_micro_pull_fired(&mut self, peer_cell_id: u32) -> bool {
        if self
            .scheduled_micro_pull
            .is_some_and(|s| s.cell_id == peer_cell_id)
        {
            self.scheduled_micro_pull = None;
        }
        self.best_micro_cell_id == Some(peer_cell_id)
    }

    /// Record a scheduled next periodic `MicroAnchorPull` after firing.
    #[inline]
    pub fn set_scheduled_micro_pull(&mut self, pull: Option<ScheduledMicroPull>) {
        self.scheduled_micro_pull = pull;
    }

    /// Enter a discovery scan: clears any stale `scheduled_micro_pull`, increments
    /// `disc_attempts`, and returns `(attempts_after, is_odd_attempt)`.
    pub fn begin_discovery_scan(&mut self) -> (u8, bool) {
        self.scheduled_micro_pull = None;
        let is_odd = (self.disc_attempts % 2) == 1;
        self.disc_attempts = self.disc_attempts.saturating_add(1);
        (self.disc_attempts, is_odd)
    }

    #[cfg(test)]
    pub fn set_best_micro_for_test(&mut self, cell_id: Option<u32>) {
        self.best_micro_cell_id = cell_id;
    }
}

impl Default for LeafSyncFsm {
    fn default() -> Self {
        Self::new()
    }
}
