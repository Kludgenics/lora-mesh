//! Authoritative single-owner leaf synchronization, wake scheduling, anti-churn failover,
//! and atomic [`ActiveUplinkState`] (`UnkeyedDiscovery | Locked(WorkingCellLease)`) FSM.
//!
//! Collapses `RendezvousPhase`, `best_anchor_cell_id`, and `WarmState::cached_working_cell`
//! into a single sum-type binding so Chimera leases (`best_anchor != working_cell_id != lease`)
//! are unrepresentable at compile time and `hypnos` (`meshanthrope-device`) reads/restores one
//! atomic `Option<WorkingCellLease>` boundary.

use super::{NodeOutput, OutputSink, TimerId};
use crate::agent::sync_schedule::SingleFlightTimer;
use crate::discovery::{
    drift_guard_ms, should_replace_micro_anchor, LeafBeaconWakeDecision, RendezvousPhase,
    ScheduledMicroPull, DEFAULT_MAX_GUARD_MS, MAX_MISSED_BEACONS_BEFORE_FALLBACK,
};
use crate::persistence::{
    restore_uplink_after_wake, ActiveUplinkState, TtlLeaseMeta, WakeKind, WorkingCellLease,
    MAX_WORKING_CELL_TTL_S,
};
use crate::ulp::RtcBeaconCache;

// A rejected timer is still owed to the driver, never logically armed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScanTimer {
    Flight(SingleFlightTimer),
    RetryAt(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DriftState {
    drift_accum_ms: u32,
    max_guard_ms: u32,
    missed_beacons: u8,
}

impl DriftState {
    const ZERO: Self = Self {
        drift_accum_ms: 0,
        max_guard_ms: DEFAULT_MAX_GUARD_MS,
        missed_beacons: 0,
    };
}

/// Private sum-type binding making Chimera `(best_anchor, working_cell_id, cached_working_cell)`
/// leases unrepresentable at compile time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PrimaryBinding {
    Unkeyed {
        backup_micro_cell_id: Option<u32>,
    },
    AlwaysOnInfra(WorkingCellLease),
    Hilltop {
        lease: WorkingCellLease,
        backup_micro_cell_id: Option<u32>,
        drift: DriftState,
    },
    MicroOnly {
        lease: WorkingCellLease,
        drift: DriftState,
    },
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

/// Single authoritative owner of sleepy-leaf anchor/micro-anchor bindings, atomic
/// [`ActiveUplinkState`], and wake timers.
///
/// ```compile_fail
/// use meshanthrope_core::agent::leaf_sync::LeafSyncFsm;
///
/// fn bypass_anti_churn(fsm: &mut LeafSyncFsm) {
///     fsm.binding = PrimaryBinding::Unkeyed;
/// }
/// ```
///
/// ```
/// use meshanthrope_core::agent::leaf_sync::{LeafSyncFsm, LeafSyncMode};
/// use meshanthrope_core::persistence::ActiveUplinkState;
/// use meshanthrope_core::ulp::RtcBeaconCache;
///
/// let mut fsm = LeafSyncFsm::new();
/// let mut ulp = RtcBeaconCache::EMPTY;
/// assert_eq!(fsm.active_uplink_state(), ActiveUplinkState::UnkeyedDiscovery);
/// assert_eq!(
///     fsm.mode(1_000, false),
///     LeafSyncMode::UnkeyedDiscovery { attempts: 0 }
/// );
/// let active = fsm.lock_micro_on_advert_or_join_ack(
///     0xB001, None, 1_000, 906_875_000, 1, true, &mut ulp,
/// );
/// assert_eq!(active, 0xB001);
/// assert!(matches!(fsm.active_uplink_state(), ActiveUplinkState::Locked(_)));
/// assert!(fsm.arm_micro_pull(1_000, active, 11_000));
/// assert!(matches!(
///     fsm.mode(1_000, false),
///     LeafSyncMode::MicroAnchorFallback { cell_id: 0xB001, .. }
/// ));
/// // Simultaneous JoinAck from a second MicroAnchor while current is fresh must NOT churn:
/// let after = fsm.lock_micro_on_advert_or_join_ack(
///     0xB002, Some(1_000), 1_050, 906_875_000, 2, true, &mut ulp,
/// );
/// assert_eq!(after, 0xB001);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeafSyncFsm {
    binding: PrimaryBinding,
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
            binding: PrimaryBinding::Unkeyed {
                backup_micro_cell_id: None,
            },
            beacon_wake: SingleFlightTimer::new(),
            discovery_scan: ScanTimer::Flight(SingleFlightTimer::new()),
            scheduled_micro_pull: None,
            last_bcn_wake_ms: 0,
            mesh_sync_watermark_ms: 0,
            disc_attempts: 0,
        }
    }

    /// Construct a new [`LeafSyncFsm`] initialized for `is_always_on` (`Mains`) vs `Battery`.
    pub const fn new_for_role(
        is_always_on: bool,
        cell_id: u32,
        working_freq_hz: u32,
        epoch: u16,
    ) -> Self {
        let mut fsm = Self::new();
        if is_always_on {
            fsm.binding = PrimaryBinding::AlwaysOnInfra(WorkingCellLease {
                cell_id,
                working_freq_hz,
                epoch,
                meta: TtlLeaseMeta {
                    issued_at_s: 0,
                    ttl_s: MAX_WORKING_CELL_TTL_S,
                },
            });
        }
        fsm
    }

    /// Atomically clear all volatile leaf sync bindings and wake timers (`reset` / `cold_boot`).
    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// Atomically clear `LeafSyncFsm` AND `RtcBeaconCache`.
    pub fn reset_with_views(&mut self, ulp_cache: &mut RtcBeaconCache) {
        self.reset();
        *ulp_cache = RtcBeaconCache::EMPTY;
    }

    /// Force transition back to `ActiveUplinkState::UnkeyedDiscovery` (dropping stale hilltop
    /// working lease while preserving any learned `backup_micro_cell_id` fallback).
    pub fn force_discovery_reset(&mut self, ulp_cache: &mut RtcBeaconCache) {
        let backup_micro_cell_id = self.best_micro_cell_id();
        self.binding = PrimaryBinding::Unkeyed {
            backup_micro_cell_id,
        };
        self.sync_ulp_cache(ulp_cache);
    }

    #[inline]
    fn sync_ulp_cache(&self, ulp_cache: &mut RtcBeaconCache) {
        match self.primary_cell_id() {
            Some(cid) => {
                if ulp_cache.cell_id != cid {
                    ulp_cache.cell_id = cid;
                    ulp_cache.cached_state_fp = 0;
                }
            }
            None => {
                ulp_cache.cell_id = 0;
                ulp_cache.cached_state_fp = 0;
            }
        }
    }

    /// Authoritative single sum-type view (`UnkeyedDiscovery | Locked(WorkingCellLease)`).
    #[inline]
    pub const fn active_uplink_state(&self) -> ActiveUplinkState {
        match self.binding {
            PrimaryBinding::Unkeyed { .. } => ActiveUplinkState::UnkeyedDiscovery,
            PrimaryBinding::AlwaysOnInfra(lease)
            | PrimaryBinding::Hilltop { lease, .. }
            | PrimaryBinding::MicroOnly { lease, .. } => ActiveUplinkState::Locked(lease),
        }
    }

    /// Single atomic `Option<WorkingCellLease>` boundary ready for `hypnos` RTC storage.
    #[inline]
    pub const fn working_lease(&self) -> Option<WorkingCellLease> {
        self.active_uplink_state().working_lease()
    }

    #[inline]
    pub const fn phase(&self) -> RendezvousPhase {
        self.active_uplink_state().phase()
    }

    #[inline]
    pub const fn drift_accum_ms(&self) -> u32 {
        match self.binding {
            PrimaryBinding::Unkeyed { .. } | PrimaryBinding::AlwaysOnInfra(_) => 0,
            PrimaryBinding::Hilltop { drift, .. } | PrimaryBinding::MicroOnly { drift, .. } => {
                drift.drift_accum_ms
            }
        }
    }

    #[inline]
    pub const fn max_guard_ms(&self) -> u32 {
        match self.binding {
            PrimaryBinding::Unkeyed { .. } | PrimaryBinding::AlwaysOnInfra(_) => {
                DEFAULT_MAX_GUARD_MS
            }
            PrimaryBinding::Hilltop { drift, .. } | PrimaryBinding::MicroOnly { drift, .. } => {
                drift.max_guard_ms
            }
        }
    }

    #[inline]
    pub const fn missed_beacons(&self) -> u8 {
        match self.binding {
            PrimaryBinding::Unkeyed { .. } | PrimaryBinding::AlwaysOnInfra(_) => 0,
            PrimaryBinding::Hilltop { drift, .. } | PrimaryBinding::MicroOnly { drift, .. } => {
                drift.missed_beacons
            }
        }
    }

    #[cfg(any(test, kani))]
    pub(crate) fn set_drift_for_test(&mut self, drift_accum_ms: u32, missed_beacons: u8) {
        match &mut self.binding {
            PrimaryBinding::Unkeyed { .. } | PrimaryBinding::AlwaysOnInfra(_) => {}
            PrimaryBinding::Hilltop { drift, .. } | PrimaryBinding::MicroOnly { drift, .. } => {
                drift.drift_accum_ms = drift_accum_ms;
                drift.missed_beacons = missed_beacons;
            }
        }
    }

    #[inline]
    pub fn set_max_guard_ms(&mut self, max_guard_ms: u32) {
        match &mut self.binding {
            PrimaryBinding::Unkeyed { .. } | PrimaryBinding::AlwaysOnInfra(_) => {}
            PrimaryBinding::Hilltop { drift, .. } | PrimaryBinding::MicroOnly { drift, .. } => {
                drift.max_guard_ms = max_guard_ms;
            }
        }
    }

    /// Authoritative production transition for a `BatteryLeaf` / `MobileFerry` receiving a
    /// `HilltopAnchor` beacon (`on_rx_beacon`): evaluates ULP beacon offload against the
    /// single-evaluated drift state (never re-charging crystal drift) and atomically relocks
    /// `PrimaryBinding::Hilltop` (`drift_accum_ms = 0`, `missed_beacons = 0`).
    pub fn evaluate_leaf_rx_beacon_and_relock(
        &mut self,
        ulp_cache: &mut RtcBeaconCache,
        beacon: &crate::codec::BeaconFrame,
        active_epoch: u16,
        node_uid: Option<u64>,
        working_freq_hz: u32,
        now_s: u64,
    ) -> crate::ulp::UlpWakeDecision {
        let decision = crate::ulp::evaluate_ulp_beacon_check(
            ulp_cache,
            beacon,
            active_epoch,
            node_uid,
            self.drift_accum_ms(),
            self.max_guard_ms(),
        );
        self.lock_hilltop_on_beacon(
            beacon.cell_id,
            false,
            working_freq_hz,
            beacon.epoch.max(1),
            now_s,
            ulp_cache,
        );
        decision
    }

    /// Authoritative active-cell consistency check across [`LeafSyncFsm`] and [`RtcBeaconCache`].
    pub const fn active_cell_views_consistent(&self, ulp_cache: &RtcBeaconCache) -> bool {
        match self.primary_cell_id() {
            Some(cid) => ulp_cache.cell_id == cid,
            None => ulp_cache.cell_id == 0,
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
        match self.binding {
            PrimaryBinding::Hilltop { lease, .. } => Some(lease.cell_id),
            PrimaryBinding::Unkeyed { .. }
            | PrimaryBinding::AlwaysOnInfra(_)
            | PrimaryBinding::MicroOnly { .. } => None,
        }
    }

    #[inline]
    pub const fn best_micro_cell_id(&self) -> Option<u32> {
        match self.binding {
            PrimaryBinding::Unkeyed {
                backup_micro_cell_id,
            }
            | PrimaryBinding::Hilltop {
                backup_micro_cell_id,
                ..
            } => backup_micro_cell_id,
            PrimaryBinding::MicroOnly { lease, .. } => Some(lease.cell_id),
            PrimaryBinding::AlwaysOnInfra(_) => None,
        }
    }

    #[inline]
    pub const fn primary_cell_id(&self) -> Option<u32> {
        match self.binding {
            PrimaryBinding::AlwaysOnInfra(lease)
            | PrimaryBinding::Hilltop { lease, .. }
            | PrimaryBinding::MicroOnly { lease, .. } => Some(lease.cell_id),
            PrimaryBinding::Unkeyed { .. } => None,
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
                (self.best_anchor_cell_id(), self.beacon_wake.armed_at_ms())
            {
                if wake_ms > now_ms {
                    return LeafSyncMode::HilltopSynced {
                        cell_id,
                        scheduled_beacon_wake_ms: wake_ms,
                    };
                }
            }
        }
        if let (Some(cell_id), Some(pull)) = (self.best_micro_cell_id(), self.scheduled_micro_pull)
        {
            if pull.cell_id == cell_id && pull.at_ms > now_ms {
                return LeafSyncMode::MicroAnchorFallback {
                    cell_id,
                    scheduled_pull: pull,
                };
            }
        }
        if matches!(self.binding, PrimaryBinding::Unkeyed { .. }) {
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

    /// Authoritative hilltop beacon lock transition: updates primary `WorkingCellLease` when
    /// `switch_to_candidate || self.best_anchor_cell_id().is_none()`, resets drift/miss counters,
    /// and synchronizes `RtcBeaconCache`.
    #[allow(clippy::too_many_arguments)]
    pub fn lock_hilltop_on_beacon(
        &mut self,
        beacon_cell_id: u32,
        switch_to_candidate: bool,
        working_freq_hz: u32,
        epoch: u16,
        now_s: u64,
        ulp_cache: &mut RtcBeaconCache,
    ) {
        let backup_micro = self.best_micro_cell_id();
        let target_cid = match self.binding {
            PrimaryBinding::Hilltop { lease, .. } if !switch_to_candidate => lease.cell_id,
            _ => beacon_cell_id,
        };
        self.binding = PrimaryBinding::Hilltop {
            lease: WorkingCellLease {
                cell_id: target_cid,
                working_freq_hz,
                epoch,
                meta: TtlLeaseMeta {
                    issued_at_s: now_s,
                    ttl_s: MAX_WORKING_CELL_TTL_S,
                },
            },
            backup_micro_cell_id: backup_micro,
            drift: DriftState::ZERO,
        };
        self.sync_ulp_cache(ulp_cache);
    }

    /// Authoritative hilltop lock transition on `SignedDiscoveryAdvert` or `JoinAck`:
    /// overwrites primary `WorkingCellLease` during unkeyed/fallback recovery (`lock_rendezvous == true`)
    /// or binds if no hilltop is locked (`best_anchor_cell_id().is_none()`) while preserving drift
    /// state during local-slot overhear, then synchronizes `RtcBeaconCache`.
    #[allow(clippy::too_many_arguments)]
    pub fn lock_hilltop_on_advert_or_join_ack(
        &mut self,
        cell_id: u32,
        working_freq_hz: u32,
        epoch: u16,
        now_s: u64,
        lock_rendezvous: bool,
        ulp_cache: &mut RtcBeaconCache,
    ) {
        let backup_micro = self.best_micro_cell_id();
        match self.binding {
            PrimaryBinding::Hilltop {
                mut lease,
                backup_micro_cell_id,
                drift,
            } => {
                if lock_rendezvous {
                    lease = WorkingCellLease {
                        cell_id,
                        working_freq_hz,
                        epoch,
                        meta: TtlLeaseMeta {
                            issued_at_s: now_s,
                            ttl_s: MAX_WORKING_CELL_TTL_S,
                        },
                    };
                    self.binding = PrimaryBinding::Hilltop {
                        lease,
                        backup_micro_cell_id,
                        drift: DriftState::ZERO,
                    };
                } else {
                    self.binding = PrimaryBinding::Hilltop {
                        lease,
                        backup_micro_cell_id,
                        drift,
                    };
                }
            }
            PrimaryBinding::MicroOnly { drift, .. } if !lock_rendezvous => {
                self.binding = PrimaryBinding::Hilltop {
                    lease: WorkingCellLease {
                        cell_id,
                        working_freq_hz,
                        epoch,
                        meta: TtlLeaseMeta {
                            issued_at_s: now_s,
                            ttl_s: MAX_WORKING_CELL_TTL_S,
                        },
                    },
                    backup_micro_cell_id: backup_micro,
                    drift,
                };
            }
            PrimaryBinding::Unkeyed { .. }
            | PrimaryBinding::AlwaysOnInfra(_)
            | PrimaryBinding::MicroOnly { .. } => {
                self.binding = PrimaryBinding::Hilltop {
                    lease: WorkingCellLease {
                        cell_id,
                        working_freq_hz,
                        epoch,
                        meta: TtlLeaseMeta {
                            issued_at_s: now_s,
                            ttl_s: MAX_WORKING_CELL_TTL_S,
                        },
                    },
                    backup_micro_cell_id: backup_micro,
                    drift: DriftState::ZERO,
                };
            }
        }
        self.sync_ulp_cache(ulp_cache);
    }

    /// Authoritative `MicroAnchor` lock transition on `SignedDiscoveryAdvert` or `JoinAck`:
    /// evaluates `should_replace_micro_anchor` anti-churn and, when `lock_if_allowed && active_ma == cand_cell_id`,
    /// binds `PrimaryBinding::MicroOnly` atomically (never clobbering an active lease with a rejected candidate).
    #[allow(clippy::too_many_arguments)]
    pub fn lock_micro_on_advert_or_join_ack(
        &mut self,
        cand_cell_id: u32,
        current_last_heard_ms: Option<u64>,
        now_ms: u64,
        working_freq_hz: u32,
        epoch: u16,
        lock_if_allowed: bool,
        ulp_cache: &mut RtcBeaconCache,
    ) -> u32 {
        let cur = match (self.best_micro_cell_id(), current_last_heard_ms) {
            (Some(cid), Some(heard)) => Some((cid, heard)),
            _ => None,
        };
        let replace = should_replace_micro_anchor(cur, cand_cell_id, now_ms);
        let active_ma = if replace {
            cand_cell_id
        } else {
            self.best_micro_cell_id().unwrap_or(cand_cell_id)
        };
        if lock_if_allowed && active_ma == cand_cell_id {
            self.binding = PrimaryBinding::MicroOnly {
                lease: WorkingCellLease {
                    cell_id: cand_cell_id,
                    working_freq_hz,
                    epoch,
                    meta: TtlLeaseMeta {
                        issued_at_s: now_ms / 1_000,
                        ttl_s: MAX_WORKING_CELL_TTL_S,
                    },
                },
                drift: DriftState::ZERO,
            };
            self.sync_ulp_cache(ulp_cache);
        } else if replace {
            if let PrimaryBinding::Unkeyed {
                ref mut backup_micro_cell_id,
            }
            | PrimaryBinding::Hilltop {
                ref mut backup_micro_cell_id,
                ..
            } = self.binding
            {
                *backup_micro_cell_id = Some(cand_cell_id);
            }
        }
        active_ma
    }

    /// Authoritative alligator failover setter: transitions to `next_hilltop_cell_id`,
    /// or falls back to `MicroOnly` if a backup micro-anchor exists, or `Unkeyed` otherwise.
    #[allow(clippy::too_many_arguments)]
    pub fn failover_hilltop_anchor(
        &mut self,
        next_hilltop_cell_id: Option<u32>,
        working_freq_hz: u32,
        epoch: u16,
        now_s: u64,
        ulp_cache: &mut RtcBeaconCache,
    ) {
        let backup_micro = self.best_micro_cell_id();
        self.binding = match (next_hilltop_cell_id, backup_micro) {
            (Some(cid), _) => PrimaryBinding::Hilltop {
                lease: WorkingCellLease {
                    cell_id: cid,
                    working_freq_hz,
                    epoch,
                    meta: TtlLeaseMeta {
                        issued_at_s: now_s,
                        ttl_s: MAX_WORKING_CELL_TTL_S,
                    },
                },
                backup_micro_cell_id: backup_micro,
                drift: DriftState::ZERO,
            },
            (None, Some(ma_cid)) => PrimaryBinding::MicroOnly {
                lease: WorkingCellLease {
                    cell_id: ma_cid,
                    working_freq_hz,
                    epoch,
                    meta: TtlLeaseMeta {
                        issued_at_s: now_s,
                        ttl_s: MAX_WORKING_CELL_TTL_S,
                    },
                },
                drift: DriftState::ZERO,
            },
            (None, None) => PrimaryBinding::Unkeyed {
                backup_micro_cell_id: None,
            },
        };
        self.sync_ulp_cache(ulp_cache);
    }

    /// Set an explicit [`WorkingCellLease`] and synchronize [`RtcBeaconCache`].
    #[allow(clippy::too_many_arguments)]
    pub fn set_warm_working_lease_with_views(
        &mut self,
        cell_id: u32,
        working_freq_hz: u32,
        epoch: u16,
        issued_at_s: u64,
        ttl_s: u32,
        ulp_cache: &mut RtcBeaconCache,
    ) {
        let backup_micro = self.best_micro_cell_id();
        self.binding = PrimaryBinding::Hilltop {
            lease: WorkingCellLease {
                cell_id,
                working_freq_hz,
                epoch,
                meta: TtlLeaseMeta { issued_at_s, ttl_s },
            },
            backup_micro_cell_id: backup_micro,
            drift: DriftState::ZERO,
        };
        self.sync_ulp_cache(ulp_cache);
    }

    /// Restore atomic [`WorkingCellLease`] from external RTC retention (e.g. `hypnos` HYP-01..06).
    pub fn restore_from_working_lease(
        &mut self,
        lease: WorkingCellLease,
        is_micro: bool,
        ulp_cache: &mut RtcBeaconCache,
    ) {
        let backup_micro = self.best_micro_cell_id();
        self.binding = if is_micro {
            PrimaryBinding::MicroOnly {
                lease,
                drift: DriftState::ZERO,
            }
        } else {
            PrimaryBinding::Hilltop {
                lease,
                backup_micro_cell_id: backup_micro,
                drift: DriftState::ZERO,
            }
        };
        self.sync_ulp_cache(ulp_cache);
    }

    /// Expire the active lease if `!rtc_valid` or TTL elapsed on battery nodes.
    /// Mains (`is_always_on`) nodes stay locked across long uptimes.
    pub fn reap_expired_lease(
        &mut self,
        rtc_valid: bool,
        now_s: u64,
        is_always_on: bool,
        ulp_cache: &mut RtcBeaconCache,
    ) -> bool {
        if is_always_on {
            return false;
        }
        let mut uplink = self.active_uplink_state();
        if uplink.reap_expired(rtc_valid, now_s) {
            let backup_micro_cell_id = self.best_micro_cell_id();
            self.binding = PrimaryBinding::Unkeyed {
                backup_micro_cell_id,
            };
            self.sync_ulp_cache(ulp_cache);
            return true;
        }
        false
    }

    /// Restore atomic [`ActiveUplinkState`], bump `monotonic_reboot_epoch`, and synchronize
    /// `nonce_guard` after MCU wakeup (`AGENTS.md` §5.6 / §5.9.3).
    #[allow(clippy::too_many_arguments)]
    pub fn restore_after_wake(
        &mut self,
        monotonic_reboot_epoch: &mut u32,
        nonce_guard: &mut crate::crypto::RebootNonceGuard,
        wake_kind: WakeKind,
        rtc_valid: bool,
        now_s: u64,
        is_always_on: bool,
        ulp_cache: &mut RtcBeaconCache,
    ) -> ActiveUplinkState {
        let mut uplink = self.active_uplink_state();
        let (next_uplink, fresh_guard) = restore_uplink_after_wake(
            monotonic_reboot_epoch,
            &mut uplink,
            wake_kind,
            if is_always_on { true } else { rtc_valid },
            now_s,
        );
        if !matches!(wake_kind, WakeKind::WarmSleepWake) {
            *nonce_guard = fresh_guard;
        }
        if matches!(next_uplink, ActiveUplinkState::UnkeyedDiscovery) && !is_always_on {
            let backup_micro_cell_id = self.best_micro_cell_id();
            self.binding = PrimaryBinding::Unkeyed {
                backup_micro_cell_id,
            };
            self.sync_ulp_cache(ulp_cache);
        }
        self.active_uplink_state()
    }

    /// Advance crystal drift on an active working slot; returns `true` iff drift exceeded `max_guard_ms`.
    pub fn advance_crystal_drift(
        &mut self,
        elapsed_s: u32,
        ppm: u32,
        beacon_interval_s: u64,
    ) -> bool {
        let interval_s = beacon_interval_s.clamp(1, 600) as u32;
        let guard_ms = drift_guard_ms(ppm, interval_s).max(DEFAULT_MAX_GUARD_MS);
        let added = drift_guard_ms(ppm, elapsed_s);
        match &mut self.binding {
            PrimaryBinding::Unkeyed { .. } | PrimaryBinding::AlwaysOnInfra(_) => false,
            PrimaryBinding::Hilltop { drift, .. } | PrimaryBinding::MicroOnly { drift, .. } => {
                drift.max_guard_ms = guard_ms;
                drift.drift_accum_ms = drift.drift_accum_ms.saturating_add(added);
                drift.drift_accum_ms > drift.max_guard_ms
            }
        }
    }

    /// Authoritative sleepy-leaf `TimerId::BeaconTick` drift/miss evaluator.
    pub fn evaluate_leaf_beacon_wake(
        &mut self,
        now_ms: u64,
        last_sync_ms: u64,
        last_bcn_wake_ms: u64,
        beacon_interval_s: u64,
        xtal_ppm: u32,
    ) -> LeafBeaconWakeDecision {
        let interval_s = beacon_interval_s.clamp(30, 600);
        let interval_ms = interval_s.saturating_mul(1_000);
        let prev_wake_ms = if last_bcn_wake_ms > last_sync_ms {
            last_bcn_wake_ms
        } else {
            last_sync_ms
        };
        let delta_s = (now_ms.saturating_sub(prev_wake_ms) / 1_000) as u32;
        let is_locked = !matches!(self.binding, PrimaryBinding::Unkeyed { .. });
        if is_locked && delta_s > 0 && self.advance_crystal_drift(delta_s, xtal_ppm, interval_s) {
            return LeafBeaconWakeDecision::FailoverToDiscovery;
        }
        let missed_since_sync =
            is_locked && last_sync_ms > 0 && now_ms.saturating_sub(last_sync_ms) >= interval_ms;
        let misses = match &mut self.binding {
            PrimaryBinding::Unkeyed { .. } | PrimaryBinding::AlwaysOnInfra(_) => 0,
            PrimaryBinding::Hilltop { drift, .. } | PrimaryBinding::MicroOnly { drift, .. } => {
                if missed_since_sync {
                    drift.missed_beacons = drift.missed_beacons.saturating_add(1);
                    if drift.missed_beacons >= MAX_MISSED_BEACONS_BEFORE_FALLBACK {
                        return LeafBeaconWakeDecision::FailoverToDiscovery;
                    }
                }
                drift.missed_beacons
            }
        };
        let capped_misses = (misses as u64).min(4);
        LeafBeaconWakeDecision::Listen {
            extra_window_ms: capped_misses.saturating_mul(150),
            proactive_cursor_sync: missed_since_sync,
        }
    }

    /// Evaluate a candidate `MicroAnchor` against `should_replace_micro_anchor`.
    pub fn consider_micro_anchor(
        &mut self,
        candidate_cell_id: u32,
        current_last_heard_ms: Option<u64>,
        now_ms: u64,
    ) -> u32 {
        let mut dummy_ulp = RtcBeaconCache::EMPTY;
        self.lock_micro_on_advert_or_join_ack(
            candidate_cell_id,
            current_last_heard_ms,
            now_ms,
            0,
            1,
            matches!(
                self.binding,
                PrimaryBinding::Unkeyed { .. } | PrimaryBinding::MicroOnly { .. }
            ),
            &mut dummy_ulp,
        )
    }

    /// Arm a beacon wake timestamp if no future beacon wake is currently armed.
    pub fn arm_beacon_wake(&mut self, now_ms: u64, wake_at_ms: u64) -> bool {
        self.beacon_wake.try_arm_if_idle(now_ms, wake_at_ms)
    }

    /// Strictly validate and consume a firing beacon wake via [`SingleFlightTimer`].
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
    #[must_use]
    pub fn try_consume_micro_pull(
        &mut self,
        now_ms: u64,
        peer_cell_id: u32,
        periodic: bool,
    ) -> bool {
        if self.best_micro_cell_id() != Some(peer_cell_id) {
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

    /// Enter a discovery scan: resets active binding to `UnkeyedDiscovery` (preserving any
    /// learned `backup_micro_cell_id` fallback), disarms any stale `scheduled_micro_pull` and
    /// `beacon_wake`, increments `disc_attempts`, and returns `(attempts_after, is_odd_attempt)`.
    pub fn begin_discovery_scan(&mut self, ulp_cache: &mut RtcBeaconCache) -> (u8, bool) {
        let backup_micro_cell_id = self.best_micro_cell_id();
        self.binding = PrimaryBinding::Unkeyed {
            backup_micro_cell_id,
        };
        self.sync_ulp_cache(ulp_cache);
        self.scheduled_micro_pull = None;
        self.beacon_wake.disarm();
        let is_odd = (self.disc_attempts % 2) == 1;
        self.disc_attempts = Self::next_attempt(self.disc_attempts);
        (self.disc_attempts, is_odd)
    }

    #[cfg(test)]
    pub fn set_best_micro_for_test(&mut self, cell_id: Option<u32>) {
        match (&mut self.binding, cell_id) {
            (
                PrimaryBinding::Unkeyed {
                    backup_micro_cell_id,
                }
                | PrimaryBinding::Hilltop {
                    backup_micro_cell_id,
                    ..
                },
                cid,
            ) => {
                *backup_micro_cell_id = cid;
            }
            (_, Some(cid)) => {
                self.binding = PrimaryBinding::MicroOnly {
                    lease: WorkingCellLease {
                        cell_id: cid,
                        working_freq_hz: 906_875_000,
                        epoch: 1,
                        meta: TtlLeaseMeta {
                            issued_at_s: 0,
                            ttl_s: MAX_WORKING_CELL_TTL_S,
                        },
                    },
                    drift: DriftState::ZERO,
                };
            }
            (PrimaryBinding::MicroOnly { .. }, None) => {
                self.binding = PrimaryBinding::Unkeyed {
                    backup_micro_cell_id: None,
                };
            }
            (PrimaryBinding::AlwaysOnInfra(_), None) => {}
        }
    }
}

impl Default for LeafSyncFsm {
    fn default() -> Self {
        Self::new()
    }
}
