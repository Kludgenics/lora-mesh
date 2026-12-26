//! Authoritative single-owner leaf synchronization, beacon/micro-anchor wake scheduling,
//! and anti-churn failover state machine (`LeafSyncFsm`).
//!
//! Encapsulates the 6 previously uncoupled leaf sync fields (`best_anchor_cell_id`,
//! `best_micro_cell_id`, `scheduled_beacon_wake_ms`, `scheduled_micro_pull`,
//! `last_bcn_wake_ms`, `disc_attempts`) behind private fields so:
//! - Micro-anchor selection always flows through [`should_replace_micro_anchor`] (no `JoinAck` churn).
//! - Beacon wake consumption atomically updates `last_bcn_wake_ms` and clears `scheduled_beacon_wake_ms`.
//! - `cold_boot()` / `reset()` atomically clears every volatile wake/peer field in one place.

use super::{NodeOutput, OutputSink, TimerId};
use crate::agent::sync_schedule::SingleFlightTimer;
use crate::discovery::{
    should_replace_micro_anchor, RendezvousPhase, RendezvousState, ScheduledMicroPull,
};
use crate::persistence::{TtlLeaseMeta, WarmState, WorkingCellLease, MAX_WORKING_CELL_TTL_S};
use crate::ulp::RtcBeaconCache;

// A rejected timer is still owed to the driver, never logically armed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScanTimer {
    Flight(SingleFlightTimer),
    RetryAt(u64),
}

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
    beacon_wake: SingleFlightTimer,
    discovery_scan: ScanTimer,
    scheduled_micro_pull: Option<ScheduledMicroPull>,
    last_bcn_wake_ms: u64,
    mesh_sync_watermark_ms: u32,
    disc_attempts: u8,
}

impl LeafSyncFsm {
    pub const fn new() -> Self {
        Self {
            best_anchor_cell_id: None,
            best_micro_cell_id: None,
            beacon_wake: SingleFlightTimer::new(),
            discovery_scan: ScanTimer::Flight(SingleFlightTimer::new()),
            scheduled_micro_pull: None,
            last_bcn_wake_ms: 0,
            mesh_sync_watermark_ms: 0,
            disc_attempts: 0,
        }
    }

    /// Atomically clear all volatile leaf sync bindings and wake timers (`reset` / `cold_boot`).
    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// Atomically clear `LeafSyncFsm` AND all companion active-cell views
    /// (`RendezvousState::working_cell_id`, `WarmState::cached_working_cell`, `RtcBeaconCache`).
    pub fn reset_with_views(
        &mut self,
        rendezvous: &mut RendezvousState,
        warm: &mut WarmState,
        ulp_cache: &mut RtcBeaconCache,
    ) {
        self.reset();
        rendezvous.force_discovery_reset();
        warm.cached_working_cell = None;
        *ulp_cache = RtcBeaconCache::EMPTY;
    }

    /// Synchronize `RendezvousState::working_cell_id`, `WarmState::cached_working_cell`,
    /// and `RtcBeaconCache::cell_id` from this FSM's authoritative `primary_cell_id()`.
    #[allow(clippy::too_many_arguments)]
    pub fn sync_active_cell_views(
        &self,
        working_freq_hz: u32,
        epoch: u16,
        now_s: u64,
        ttl_s: u32,
        lock_rendezvous: bool,
        mint_warm_lease: bool,
        rendezvous: &mut RendezvousState,
        warm: &mut WarmState,
        ulp_cache: &mut RtcBeaconCache,
    ) {
        match self.primary_cell_id() {
            Some(primary_cid) => {
                if lock_rendezvous {
                    rendezvous.record_beacon_lock(primary_cid, epoch);
                } else if rendezvous.phase == RendezvousPhase::LocalWorkingSlot {
                    rendezvous.working_cell_id = primary_cid;
                }
                if mint_warm_lease || warm.cached_working_cell.is_some() {
                    warm.cached_working_cell = Some(WorkingCellLease {
                        cell_id: primary_cid,
                        working_freq_hz,
                        epoch,
                        meta: TtlLeaseMeta {
                            issued_at_s: now_s,
                            ttl_s,
                        },
                    });
                }
                if ulp_cache.cell_id != primary_cid {
                    ulp_cache.cell_id = primary_cid;
                    ulp_cache.cached_state_fp = 0;
                }
            }
            None => {
                rendezvous.working_cell_id = 0;
                warm.cached_working_cell = None;
                ulp_cache.cell_id = 0;
                ulp_cache.cached_state_fp = 0;
            }
        }
    }

    /// Authoritative active-cell invariant check across all four leaf copies.
    pub const fn active_cell_views_consistent(
        &self,
        rendezvous: &RendezvousState,
        warm: &WarmState,
        ulp_cache: &RtcBeaconCache,
    ) -> bool {
        match self.primary_cell_id() {
            Some(cid) => {
                let rv_ok = !matches!(rendezvous.phase, RendezvousPhase::LocalWorkingSlot)
                    || rendezvous.working_cell_id == cid;
                let warm_ok = match warm.cached_working_cell {
                    Some(w) => w.cell_id == cid,
                    None => true,
                };
                let ulp_ok = ulp_cache.cell_id == cid;
                rv_ok && warm_ok && ulp_ok
            }
            None => {
                rendezvous.working_cell_id == 0
                    && warm.cached_working_cell.is_none()
                    && ulp_cache.cell_id == 0
            }
        }
    }

    /// Clear wake timers and discovery counter while preserving cached cell IDs (e.g., bootstrap).
    pub fn reset_wake_timers(&mut self) {
        self.beacon_wake.disarm();
        self.discovery_scan = ScanTimer::Flight(SingleFlightTimer::new());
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
        match self.beacon_wake.armed_at_ms() {
            Some(t) => t,
            None => 0,
        }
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
    pub const fn mesh_sync_watermark_ms(&self) -> u32 {
        self.mesh_sync_watermark_ms
    }

    /// Monotonically advance the cross-anchor mesh-sync watermark after catching up to
    /// an anchor's head (`at_head`). Cleared on `reset()` / `cold_boot()`.
    #[inline]
    pub fn advance_mesh_sync_watermark(&mut self, now_ms: u64) {
        let clamped = if now_ms > crate::reconcile::MAX_EPOCH_TS_DELTA_MS as u64 {
            crate::reconcile::MAX_EPOCH_TS_DELTA_MS
        } else {
            now_ms as u32
        };
        if clamped > self.mesh_sync_watermark_ms {
            self.mesh_sync_watermark_ms = clamped;
        }
    }

    /// Cross-anchor `since_ts_ms` handoff floor (`watermark - overlap_ms`, or `0` if this
    /// leaf has not yet synced past `overlap_ms`, preserving full history for new/cold nodes).
    #[inline]
    pub const fn handoff_since_ts_ms(&self, overlap_ms: u32) -> u32 {
        self.mesh_sync_watermark_ms.saturating_sub(overlap_ms)
    }

    #[inline]
    pub const fn is_beacon_wake_armed(&self, now_ms: u64) -> bool {
        self.beacon_wake.is_armed_after(now_ms)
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
            if let (Some(cell_id), Some(wake_ms)) =
                (self.best_anchor_cell_id, self.beacon_wake.armed_at_ms())
            {
                if wake_ms > now_ms {
                    return LeafSyncMode::HilltopSynced {
                        cell_id,
                        scheduled_beacon_wake_ms: wake_ms,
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

    pub(crate) fn schedule_scan(
        &mut self,
        now_ms: u64,
        at_ms: u64,
        out: &mut dyn OutputSink,
    ) -> bool {
        if let ScanTimer::Flight(timer) = self.discovery_scan {
            if timer.is_armed_after(now_ms) {
                return true;
            }
        }
        self.discovery_scan = ScanTimer::RetryAt(at_ms);
        self.flush_scan(now_ms, out)
    }

    #[must_use]
    pub(crate) fn flush_scan(&mut self, now_ms: u64, out: &mut dyn OutputSink) -> bool {
        let ScanTimer::RetryAt(deadline) = self.discovery_scan else {
            return true;
        };
        let at_ms = deadline.max(now_ms);
        if !out.push(NodeOutput::SetTimer {
            at_ms,
            timer_id: TimerId::DiscoveryScan,
        }) {
            return false;
        }
        let mut timer = SingleFlightTimer::new();
        timer.replace_arm(at_ms);
        self.discovery_scan = ScanTimer::Flight(timer);
        true
    }

    #[must_use]
    pub fn on_discovery_scan_fired(&mut self, now_ms: u64) -> bool {
        match &mut self.discovery_scan {
            ScanTimer::Flight(timer) => timer.try_fire_or_unarmed(now_ms),
            ScanTimer::RetryAt(_) => false,
        }
    }

    /// Authoritative hilltop beacon lock transition: updates `best_anchor_cell_id` ONLY when
    /// `switch_to_candidate || self.best_anchor_cell_id.is_none()`, then atomically synchronizes
    /// `RendezvousState::working_cell_id`, `WarmState::cached_working_cell`, and `ulp_cache.cell_id`
    /// to `primary_cell_id()` (preventing secondary beacons from splitting `working_cell_id`).
    #[allow(clippy::too_many_arguments)]
    pub fn lock_hilltop_on_beacon(
        &mut self,
        beacon_cell_id: u32,
        switch_to_candidate: bool,
        working_freq_hz: u32,
        epoch: u16,
        now_s: u64,
        rendezvous: &mut RendezvousState,
        warm: &mut WarmState,
        ulp_cache: &mut RtcBeaconCache,
    ) {
        if switch_to_candidate || self.best_anchor_cell_id.is_none() {
            self.best_anchor_cell_id = Some(beacon_cell_id);
        }
        self.sync_active_cell_views(
            working_freq_hz,
            epoch,
            now_s,
            MAX_WORKING_CELL_TTL_S,
            true,
            true,
            rendezvous,
            warm,
            ulp_cache,
        );
    }

    /// Authoritative hilltop lock transition on `SignedDiscoveryAdvert` or `JoinAck`:
    /// overwrites `best_anchor_cell_id` during unkeyed/fallback recovery (`lock_rendezvous == true`)
    /// or binds if unset (`get_or_insert`) during local-slot overhear, then synchronizes all 4 views
    /// to `primary_cell_id()`.
    #[allow(clippy::too_many_arguments)]
    pub fn lock_hilltop_on_advert_or_join_ack(
        &mut self,
        cell_id: u32,
        working_freq_hz: u32,
        epoch: u16,
        now_s: u64,
        lock_rendezvous: bool,
        rendezvous: &mut RendezvousState,
        warm: &mut WarmState,
        ulp_cache: &mut RtcBeaconCache,
    ) {
        if lock_rendezvous {
            self.best_anchor_cell_id = Some(cell_id);
        } else {
            self.best_anchor_cell_id.get_or_insert(cell_id);
        }
        self.sync_active_cell_views(
            working_freq_hz,
            epoch,
            now_s,
            MAX_WORKING_CELL_TTL_S,
            lock_rendezvous,
            lock_rendezvous,
            rendezvous,
            warm,
            ulp_cache,
        );
    }

    /// Authoritative `MicroAnchor` lock transition on `SignedDiscoveryAdvert` or `JoinAck`:
    /// evaluates `consider_micro_anchor` anti-churn and, when `lock_if_allowed && active_ma == cand_cell_id`,
    /// clears any stale dead hilltop primary lock and synchronizes all 4 views to `primary_cell_id()`
    /// (never clobbering an active `MicroAnchor` lease with a rejected candidate's freq/epoch).
    #[allow(clippy::too_many_arguments)]
    pub fn lock_micro_on_advert_or_join_ack(
        &mut self,
        cand_cell_id: u32,
        current_last_heard_ms: Option<u64>,
        now_ms: u64,
        working_freq_hz: u32,
        epoch: u16,
        lock_if_allowed: bool,
        rendezvous: &mut RendezvousState,
        warm: &mut WarmState,
        ulp_cache: &mut RtcBeaconCache,
    ) -> u32 {
        let active_ma = self.consider_micro_anchor(cand_cell_id, current_last_heard_ms, now_ms);
        if lock_if_allowed && active_ma == cand_cell_id {
            self.best_anchor_cell_id = None;
            self.sync_active_cell_views(
                working_freq_hz,
                epoch,
                now_ms / 1_000,
                MAX_WORKING_CELL_TTL_S,
                true,
                true,
                rendezvous,
                warm,
                ulp_cache,
            );
        }
        active_ma
    }

    /// Authoritative alligator failover setter: transitions `best_anchor_cell_id` to
    /// `next_hilltop_cell_id` (or `None`, falling back to `best_micro_cell_id`) and
    /// synchronizes all 4 active-cell copies atomically.
    #[allow(clippy::too_many_arguments)]
    pub fn failover_hilltop_anchor(
        &mut self,
        next_hilltop_cell_id: Option<u32>,
        working_freq_hz: u32,
        epoch: u16,
        now_s: u64,
        rendezvous: &mut RendezvousState,
        warm: &mut WarmState,
        ulp_cache: &mut RtcBeaconCache,
    ) {
        self.best_anchor_cell_id = next_hilltop_cell_id;
        self.sync_active_cell_views(
            working_freq_hz,
            epoch,
            now_s,
            MAX_WORKING_CELL_TTL_S,
            false,
            false,
            rendezvous,
            warm,
            ulp_cache,
        );
    }

    /// Synchronize all 4 active-cell views when explicitly setting a warm working lease.
    #[allow(clippy::too_many_arguments)]
    pub fn set_warm_working_lease_with_views(
        &mut self,
        cell_id: u32,
        working_freq_hz: u32,
        epoch: u16,
        issued_at_s: u64,
        ttl_s: u32,
        rendezvous: &mut RendezvousState,
        warm: &mut WarmState,
        ulp_cache: &mut RtcBeaconCache,
    ) {
        self.best_anchor_cell_id = Some(cell_id);
        self.sync_active_cell_views(
            working_freq_hz,
            epoch,
            issued_at_s,
            ttl_s,
            false,
            true,
            rendezvous,
            warm,
            ulp_cache,
        );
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
        self.beacon_wake.try_arm_if_idle(now_ms, wake_at_ms)
    }

    /// Strictly validate and consume a firing beacon wake via [`SingleFlightTimer`].
    /// Returns `Some(prev_bcn_wake_ms)` iff `beacon_wake` was armed for `t <= now_ms`
    /// (fencing stale in-flight `BeaconTick` timers after failover or phase change).
    #[must_use]
    pub fn try_consume_beacon_wake(&mut self, now_ms: u64) -> Option<u64> {
        if !self.beacon_wake.try_fire(now_ms) {
            return None;
        }
        let prev = self.last_bcn_wake_ms;
        self.last_bcn_wake_ms = now_ms;
        Some(prev)
    }

    /// Clear any armed beacon wake (e.g., on failover to discovery).
    #[inline]
    pub fn clear_beacon_wake(&mut self) {
        self.beacon_wake.disarm();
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

    /// Validate a firing `MicroAnchorPull` timer for `peer_cell_id` at `now_ms`.
    ///
    /// - When `periodic == true`, strictly requires `scheduled_micro_pull` to match
    ///   `peer_cell_id` with `now_ms >= s.at_ms` (and atomically clears it), fencing all
    ///   stale in-flight periodic timer chains left behind across re-discovery or peer changes.
    /// - When `periodic == false` (explicit one-shot pull), checks `best_micro_cell_id` without
    ///   disturbing the periodic schedule.
    #[must_use]
    pub fn try_consume_micro_pull(
        &mut self,
        now_ms: u64,
        peer_cell_id: u32,
        periodic: bool,
    ) -> bool {
        if self.best_micro_cell_id != Some(peer_cell_id) {
            return false;
        }
        if periodic {
            let Some(s) = self.scheduled_micro_pull else {
                return false;
            };
            if s.cell_id != peer_cell_id || now_ms < s.at_ms {
                return false;
            }
            self.scheduled_micro_pull = None;
        }
        true
    }

    /// Record a scheduled next periodic `MicroAnchorPull` after firing.
    #[inline]
    pub fn set_scheduled_micro_pull(&mut self, pull: Option<ScheduledMicroPull>) {
        self.scheduled_micro_pull = pull;
    }

    // Both 254 and 255 are past all escalation and backoff thresholds. Fold
    // subsequent attempts onto those two phases so parity never freezes.
    pub(crate) const fn next_attempt(previous: u8) -> u8 {
        if previous == u8::MAX {
            previous - 1
        } else {
            previous + 1
        }
    }

    /// Enter a discovery scan: disarms any stale `scheduled_micro_pull` and `beacon_wake`,
    /// increments `disc_attempts`, and returns `(attempts_after, is_odd_attempt)`.
    pub fn begin_discovery_scan(&mut self) -> (u8, bool) {
        self.scheduled_micro_pull = None;
        self.beacon_wake.disarm();
        let is_odd = (self.disc_attempts % 2) == 1;
        self.disc_attempts = Self::next_attempt(self.disc_attempts);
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
