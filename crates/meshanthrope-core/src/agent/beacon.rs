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
/// use meshanthrope_core::agent::beacon::LeafSyncFsm;
///
/// fn bypass_anti_churn(fsm: &mut LeafSyncFsm) {
///     fsm.binding = PrimaryBinding::Unkeyed;
/// }
/// ```
///
/// ```
/// use meshanthrope_core::agent::beacon::{LeafSyncFsm, LeafSyncMode};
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

    /// Atomically clear `LeafSyncFsm` AND `RtcBeaconCache` (`reset` / `cold_boot`).
    pub fn reset(&mut self, ulp_cache: &mut RtcBeaconCache) {
        *self = Self::new();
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
    pub fn set_warm_working_lease(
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

// ---------------------------------------------------------------------------
// Layer-2 Vertical Protocol-Action Handlers (narrow borrows + `ActionSink`)
// Zero `&mut AnchorBeaconedAgent`, zero `.slot(...)` / `find_anchor_idx` reach-ins.
// ---------------------------------------------------------------------------

use crate::agent::cursor_handoff::CursorHandoffOwner;
use crate::agent::radio_session::{ActionSink, TxAdmissionMode, TxRequest};
use crate::agent::sync_schedule::CoalesceSchedule;
use crate::agent::{
    CellId, PhyLeaseToken, PostTxRxIntent, ReadyTxFrame, TxPurpose, TxTrafficClass,
    FLAG_BEACON_CONCENTRATOR, FLAG_BEACON_POST_BCAST, MAX_SLOTTED_BEACON_GUARD_MS,
};
use crate::codec::{BeaconFrame, BEACON_EXT_LEN};
use crate::regulatory::SimRegime;
use crate::toa::{phy_toa_ms_ceil, PhyModulation};

/// Encode and submit an anchor `BeaconFrame` via `ActionSink`.
pub(crate) fn send_beacon_frame(
    bytes: &[u8],
    broadcast_base_seq: Option<u32>,
    sink: &mut impl ActionSink,
) {
    let Ok(frame) = ReadyTxFrame::new(
        PhyLeaseToken::Base,
        TxTrafficClass::Beacon,
        None,
        PostTxRxIntent::PreservePrior,
        bytes,
    ) else {
        return;
    };
    let req = TxRequest::new(
        TxPurpose::Beacon { broadcast_base_seq },
        frame,
        TxAdmissionMode::QueueIfBusy,
    );
    let _ = sink.submit_tx(req, sink.now_ms());
}

/// Read-only snapshot for periodic `HilltopAnchor` beacon generation.
#[derive(Clone, Copy, Debug)]
pub(crate) struct AnchorBeaconCtx {
    pub region: SimRegime,
    pub cell_id: u32,
    pub next_beacon_seq: u16,
    pub active_epoch: u16,
    pub util_pct: u8,
    pub is_concentrator: bool,
    pub enable_cell_tdma: bool,
    pub enable_sync_circuit: bool,
    pub tdma_overlap_beacons: u8,
    pub bundle_burst_cap: usize,
    pub coalesce_schedule: CoalesceSchedule,
    pub head_seq: u32,
    pub mmr_state_fp: u64,
    pub state_plane_fp: u64,
    pub state_plane_empty: bool,
    pub coalesce_empty: bool,
    pub bcast_hist: [u32; 4],
    pub mailbox_bloom: u64,
    pub cell_interest_bloom: u64,
}

/// Encoded anchor beacon frame ready for `send_beacon_frame`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct EncodedAnchorBeacon {
    pub buf: [u8; BEACON_EXT_LEN],
    pub len: usize,
    pub bcast_base_seq: Option<u32>,
}

/// Compute whether this beacon carries a `PostBeaconBroadcast` base sequence and encode it.
pub(crate) fn encode_anchor_beacon(ctx: &AnchorBeaconCtx) -> EncodedAnchorBeacon {
    let allow_overlap = match ctx.region {
        SimRegime::Us915 => true,
        SimRegime::Eu868 => ctx.util_pct < 25,
        SimRegime::Unknown => false,
    };
    let overlap_idx = if allow_overlap {
        (ctx.tdma_overlap_beacons.clamp(1, 3) - 1) as usize
    } else {
        0
    };
    let latest_bcast = ctx.bcast_hist[0];
    let raw_base = ctx.bcast_hist[overlap_idx];
    let has_deferred_coalesce =
        !ctx.coalesce_empty && ctx.coalesce_schedule.flushes_on_next_beacon();
    let bcast_base_seq = if ctx.enable_cell_tdma
        && (ctx.head_seq > latest_bcast
            || (allow_overlap && latest_bcast > raw_base)
            || has_deferred_coalesce)
    {
        Some(raw_base.max(ctx.head_seq.saturating_sub(ctx.bundle_burst_cap as u32)))
    } else if !ctx.state_plane_empty {
        Some(ctx.head_seq)
    } else {
        None
    };

    let mut ver_flags = if bcast_base_seq.is_some() {
        0x10 | FLAG_BEACON_POST_BCAST
    } else {
        0x10
    };
    if ctx.is_concentrator {
        ver_flags |= FLAG_BEACON_CONCENTRATOR;
    }
    let bm = if ctx.enable_sync_circuit {
        ctx.mailbox_bloom | ctx.cell_interest_bloom
    } else {
        ctx.mailbox_bloom
    };
    let beacon = BeaconFrame {
        ver_flags,
        cell_id: ctx.cell_id,
        beacon_seq: ctx.next_beacon_seq,
        epoch: ctx.active_epoch,
        util_pct: ctx.util_pct,
        active_cnt: (ctx.head_seq & 0xFFFF) as u16,
        cell_state_fp: ctx.mmr_state_fp ^ ctx.state_plane_fp,
        mac_trunc: 0xA5A5_5A5A,
        ext_mailbox_bloom: (bm != 0).then_some(bm),
    };
    let mut buf = [0u8; BEACON_EXT_LEN];
    let len = beacon.encode(&mut buf);
    EncodedAnchorBeacon {
        buf,
        len,
        bcast_base_seq,
    }
}

/// Outcome of a sleepy-leaf `TimerId::BeaconTick` wake evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LeafBeaconTickOutcome {
    Ignored,
    FailoverToDiscovery,
    Listen {
        win_ms: u64,
        proactive_sync_timer: Option<(u32, u64)>,
    },
}

/// Read-only context for sleepy-leaf `TimerId::BeaconTick` handling.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LeafBeaconTickCtx {
    pub now_ms: u64,
    pub last_sync_ms: u64,
    pub beacon_interval_s: u64,
    pub base_phy: PhyModulation,
    pub node_idx: u16,
    pub sleep_clock_ppm: u32,
}

/// Evaluate a sleepy leaf's scheduled beacon wake, arming proactive cursor sync via
/// `CursorHandoffOwner::proactive_sync_target` without `.slot(...)` reach-ins.
pub(crate) fn on_timer_leaf_beacon_tick(
    ctx: &LeafBeaconTickCtx,
    leaf_sync: &mut LeafSyncFsm,
    cursor_handoff: &mut CursorHandoffOwner,
) -> LeafBeaconTickOutcome {
    let Some(prev_bcn_wake_ms) = leaf_sync.try_consume_beacon_wake(ctx.now_ms) else {
        return LeafBeaconTickOutcome::Ignored;
    };
    let decision = leaf_sync.evaluate_leaf_beacon_wake(
        ctx.now_ms,
        ctx.last_sync_ms,
        prev_bcn_wake_ms,
        ctx.beacon_interval_s,
        ctx.sleep_clock_ppm,
    );
    let (miss_expand_ms, proactive_sync) = match decision {
        LeafBeaconWakeDecision::FailoverToDiscovery => {
            return LeafBeaconTickOutcome::FailoverToDiscovery;
        }
        LeafBeaconWakeDecision::Listen {
            extra_window_ms,
            proactive_cursor_sync,
        } => (extra_window_ms, proactive_cursor_sync),
    };
    let guard = (leaf_sync.max_guard_ms() as u64).min(MAX_SLOTTED_BEACON_GUARD_MS);
    let bcn_toa = phy_toa_ms_ceil(ctx.base_phy, BEACON_EXT_LEN) as u64;
    let win_ms = bcn_toa
        .saturating_add(guard * 2)
        .saturating_add(120)
        .saturating_add(miss_expand_ms);
    let proactive_sync_timer = if proactive_sync {
        leaf_sync.best_anchor_cell_id().and_then(|best_cid| {
            let _target = cursor_handoff.proactive_sync_target(best_cid, ctx.now_ms)?;
            let jitter = 80 + ((ctx.node_idx as u64 * 97) % 350);
            Some((
                best_cid,
                ctx.now_ms.saturating_add(win_ms).saturating_add(jitter),
            ))
        })
    } else {
        None
    };
    LeafBeaconTickOutcome::Listen {
        win_ms,
        proactive_sync_timer,
    }
}

/// Emit any deferred proactive cursor-sync timer via `ActionSink`.
#[inline]
pub(crate) fn arm_proactive_sync_timer(cell_id: u32, at_ms: u64, sink: &mut impl ActionSink) {
    let _ = sink.set_timer(
        at_ms,
        TimerId::LeafCursorSync {
            peer_cell: CellId(cell_id),
            attempt: 0,
        },
    );
}

/// Outcome of a `MicroAnchor` receiving a `HilltopAnchor` beacon.
#[derive(Clone, Copy, Default)]
pub(crate) struct MicroBeaconOutcome {
    pub new_upstream: Option<(u32, u32)>,
    pub schedule_upstream_sync_at: Option<u64>,
}

/// Bundled beacon RX metadata shared by `on_rx_beacon_micro_anchor` and `on_rx_beacon_leaf`.
#[derive(Clone, Copy)]
pub(crate) struct BeaconRxMeta {
    pub now_ms: u64,
    pub snr_db_x4: i16,
    pub snap: crate::agent::cursor_handoff::BeaconAnchorSnapshot,
}

/// Narrow-borrow `MicroAnchor` beacon RX handler (zero `&mut AnchorBeaconedAgent`, zero `.slot`).
pub(crate) fn on_rx_beacon_micro_anchor(
    cfg: &crate::agent::AnchorAgentConfig,
    meta: BeaconRxMeta,
    beacon: &BeaconFrame,
    micro_upstream_cell_id: Option<u32>,
    last_ma_sync_sched_ms: u64,
    cursor_handoff: &CursorHandoffOwner,
    ulp_cache: &mut RtcBeaconCache,
) -> MicroBeaconOutcome {
    let mut outcome = MicroBeaconOutcome::default();
    let update_up = match micro_upstream_cell_id {
        None => true,
        Some(cur_cid) if cur_cid == beacon.cell_id => false,
        Some(cur_cid) => cursor_handoff.should_switch_anchor(
            cur_cid,
            meta.snr_db_x4,
            meta.snap,
            meta.now_ms,
            cfg.anchor_hyst_db_x4,
            super::cursor_handoff::AnchorSwitchPolicy::MicroUpstream,
        ),
    };
    let effective_up = if update_up {
        outcome.new_upstream = Some((beacon.cell_id, meta.snap.peer_uid));
        Some(beacon.cell_id)
    } else {
        micro_upstream_cell_id
    };
    if effective_up != Some(beacon.cell_id) {
        return outcome;
    }
    if (beacon.active_cnt as u32) > meta.snap.known_seq {
        if meta.now_ms.saturating_sub(last_ma_sync_sched_ms) >= 15_000 {
            let delay = 3_500 + ((cfg.node_idx as u64 * 271) % 6_000);
            outcome.schedule_upstream_sync_at = Some(meta.now_ms.saturating_add(delay));
        }
    } else if beacon.cell_state_fp != 0 {
        ulp_cache.cached_state_fp = beacon.cell_state_fp;
    }
    outcome
}

/// Compute `(snoop_ms, jitter_ms)` for a leaf reacting to its primary hilltop beacon.
pub(crate) fn plan_leaf_beacon_sync_window(
    cfg: &crate::agent::AnchorAgentConfig,
    snr_db_x4: i16,
    beacon: &BeaconFrame,
    has_post_bcast: bool,
) -> (u64, u64) {
    if cfg.enable_cell_tdma {
        let slot_hash = (cfg.node_uid as u64).wrapping_mul(2_654_435_761)
            ^ (beacon.beacon_seq as u64).wrapping_mul(40_503);
        let slot_idx = slot_hash % 32;
        if has_post_bcast {
            let bcast_snoop = if cfg.region == SimRegime::Eu868 {
                3_400u64
            } else {
                2_200u64
            };
            return (bcast_snoop, bcast_snoop + slot_idx * 60);
        }
        return (1_500u64, 100 + slot_idx * 60);
    }
    let excess = snr_db_x4
        .saturating_sub(crate::agent::demod_snr_x4(cfg.base_phy))
        .clamp(0, 220) as u64;
    let delay = cfg.cursor_backoff_base_ms
        + ((220 - excess) * cfg.cursor_backoff_snr_scale_ms) / 4
        + ((cfg.node_idx as u64 * 173 + beacon.beacon_seq as u64 * 43) % 700);
    (1_200u64, delay)
}

/// Outcome of a `BatteryLeaf` / `MobileFerry` processing a hilltop beacon after ULP wake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LeafBeaconRxPlan {
    SecondaryPostBcastSnoop,
    SecondaryDone,
    PrimarySync {
        snoop_ms: u64,
        has_post_bcast: bool,
        cursor_sync_at_ms: Option<u64>,
    },
    PrimaryCaughtUp,
}

/// Narrow-borrow leaf beacon anchor-selection and sync-window planner.
pub(crate) fn on_rx_beacon_leaf(
    cfg: &crate::agent::AnchorAgentConfig,
    meta: BeaconRxMeta,
    beacon: &BeaconFrame,
    cursor_handoff: &mut CursorHandoffOwner,
    leaf_sync: &mut LeafSyncFsm,
    ulp_cache: &mut RtcBeaconCache,
    anchor_switches: &mut u64,
) -> LeafBeaconRxPlan {
    leaf_sync.reset_disc_attempts();
    let prev_anchor = leaf_sync.best_anchor_cell_id();
    let update_anchor = match prev_anchor {
        None => true,
        Some(cur_cid) if cur_cid == beacon.cell_id => true,
        Some(cur_cid) => cursor_handoff.should_switch_anchor(
            cur_cid,
            meta.snr_db_x4,
            meta.snap,
            meta.now_ms,
            cfg.anchor_hyst_db_x4,
            super::cursor_handoff::AnchorSwitchPolicy::LeafPrimary,
        ),
    };
    if update_anchor && prev_anchor.is_some_and(|prev| prev != beacon.cell_id) {
        *anchor_switches = anchor_switches.saturating_add(1);
    }
    leaf_sync.lock_hilltop_on_beacon(
        beacon.cell_id,
        update_anchor,
        cfg.working_freq_hz,
        beacon.epoch.max(1),
        meta.now_ms / 1_000,
        ulp_cache,
    );
    let has_post_bcast = (beacon.ver_flags & FLAG_BEACON_POST_BCAST) != 0;
    if leaf_sync.best_anchor_cell_id() != Some(beacon.cell_id) {
        cursor_handoff.mark_beacon_post_bcast_and_sync_target(beacon.cell_id, has_post_bcast, None);
        return if has_post_bcast {
            LeafBeaconRxPlan::SecondaryPostBcastSnoop
        } else {
            LeafBeaconRxPlan::SecondaryDone
        };
    }
    let need_sync = (beacon.active_cnt as u32) > meta.snap.known_seq;
    let sync_target = need_sync.then_some(beacon.active_cnt as u32);
    cursor_handoff.mark_beacon_post_bcast_and_sync_target(
        beacon.cell_id,
        has_post_bcast,
        sync_target,
    );
    if !need_sync && beacon.cell_state_fp != 0 {
        ulp_cache.cached_state_fp = beacon.cell_state_fp;
    }
    if !(need_sync || has_post_bcast) {
        return LeafBeaconRxPlan::PrimaryCaughtUp;
    }
    let (snoop_ms, jitter_ms) =
        plan_leaf_beacon_sync_window(cfg, meta.snr_db_x4, beacon, has_post_bcast);
    let cursor_sync_at_ms = (meta.snap.cd_until_ms <= meta.now_ms && need_sync)
        .then(|| meta.now_ms.saturating_add(jitter_ms));
    LeafBeaconRxPlan::PrimarySync {
        snoop_ms,
        has_post_bcast,
        cursor_sync_at_ms,
    }
}

/// Evaluate leaf ULP silent-skip decision on beacon RX and relock hilltop cache
/// if staying in low power. Returns `true` if the leaf stays in low power.
pub(crate) fn on_rx_beacon_leaf_ulp_skip(
    cfg: &crate::agent::AnchorAgentConfig,
    beacon: &BeaconFrame,
    active_epoch: u16,
    now_ms: u64,
    is_infra_role: bool,
    leaf_sync: &mut LeafSyncFsm,
    ulp_cache: &mut RtcBeaconCache,
) -> bool {
    let ulp_decision = leaf_sync.evaluate_leaf_rx_beacon_and_relock(
        ulp_cache,
        beacon,
        active_epoch,
        Some(cfg.node_uid as u64),
        cfg.working_freq_hz,
        now_ms / 1_000,
    );
    if !matches!(ulp_decision, crate::ulp::UlpWakeDecision::StayInLowPower) {
        return false;
    }
    if !is_infra_role || leaf_sync.best_anchor_cell_id().is_some() {
        let is_primary = leaf_sync.best_anchor_cell_id() == Some(beacon.cell_id);
        leaf_sync.lock_hilltop_on_beacon(
            beacon.cell_id,
            is_primary,
            cfg.working_freq_hz,
            beacon.epoch.max(1),
            now_ms / 1_000,
            ulp_cache,
        );
    }
    true
}

/// Narrow-borrow periodic micro-anchor pull timer scheduler.
pub(crate) fn ensure_periodic_micro_anchor_pull(
    cfg: &crate::agent::AnchorAgentConfig,
    is_infra_role: bool,
    now_ms: u64,
    peer_cell: crate::agent::CellId,
    leaf_sync: &mut LeafSyncFsm,
    out: &mut dyn crate::agent::OutputSink,
) {
    if is_infra_role
        || leaf_sync
            .scheduled_micro_pull()
            .is_some_and(|s| s.cell_id == peer_cell.0 && s.at_ms > now_ms)
    {
        return;
    }
    let grace = if leaf_sync.best_anchor_cell_id().is_none() {
        22_000 + ((cfg.node_idx as u64 * 173) % 5_000)
    } else {
        (cfg.upstream_sync_interval_s.clamp(5, 60) * 1_000).max(20_000)
    };
    let at_ms = now_ms.saturating_add(grace);
    if cfg.sim.sim_duration_ms != 0 && at_ms >= cfg.sim.sim_duration_ms {
        return;
    }
    let timer = crate::agent::NodeOutput::SetTimer {
        at_ms,
        timer_id: crate::agent::TimerId::MicroAnchorPull {
            peer_cell,
            attempt: 0,
            periodic: true,
        },
    };
    if out.push(timer) {
        let _ = leaf_sync.arm_micro_pull(now_ms, peer_cell.0, at_ms);
    }
}

/// Narrow-borrow slotted beacon wake scheduler for battery leaves.
pub(crate) fn schedule_next_slotted_beacon_wake(
    cfg: &crate::agent::AnchorAgentConfig,
    is_infra_role: bool,
    now_ms: u64,
    leaf_sync: &mut LeafSyncFsm,
    cursor_handoff: &CursorHandoffOwner,
    out: &mut dyn crate::agent::OutputSink,
) {
    if is_infra_role || leaf_sync.is_beacon_wake_armed(now_ms) {
        return;
    }
    let interval_ms = cfg.beacon_interval_s.clamp(30, 600) * 1_000;
    let guard =
        (leaf_sync.max_guard_ms() as u64).clamp(40, crate::agent::MAX_SLOTTED_BEACON_GUARD_MS);
    let min_t = now_ms.saturating_add(guard).saturating_add(60);
    let min_gap_ms = (interval_ms / 3).max(16_000);
    let spaced_floor = leaf_sync
        .last_bcn_wake_ms()
        .saturating_add(min_gap_ms)
        .max(min_t);
    let (best_anchor_next, earliest_spaced) = cursor_handoff.next_slotted_beacon_target(
        leaf_sync.best_anchor_cell_id(),
        min_t,
        spaced_floor,
        interval_ms,
    );
    let target_bcn = match (best_anchor_next, earliest_spaced) {
        (Some(b), Some(e)) => b.min(e),
        (Some(b), None) => b,
        (None, Some(e)) => e,
        (None, None) => now_ms.saturating_add(interval_ms),
    };
    let wake_at = target_bcn
        .saturating_sub(guard)
        .saturating_sub(20)
        .max(now_ms.saturating_add(50));
    if cfg.sim.sim_duration_ms != 0 && wake_at >= cfg.sim.sim_duration_ms {
        return;
    }
    if leaf_sync.arm_beacon_wake(now_ms, wake_at) {
        let _ = out.push(crate::agent::NodeOutput::SetTimer {
            at_ms: wake_at,
            timer_id: crate::agent::TimerId::BeaconTick,
        });
    }
}

/// Narrow-borrow micro-anchor pull suppression check (zero `.slot` reach-ins).
pub(crate) fn should_suppress_micro_pull_now(
    cfg: &crate::agent::AnchorAgentConfig,
    now_ms: u64,
    leaf_sync: &LeafSyncFsm,
    cursor_handoff: &CursorHandoffOwner,
) -> bool {
    let bcn_interval_ms = cfg.beacon_interval_s.clamp(30, 600) * 1_000;
    let has_active_or_terminal_wake = leaf_sync.is_beacon_wake_armed(now_ms)
        || (cfg.sim.sim_duration_ms > 0
            && now_ms.saturating_add(bcn_interval_ms) >= cfg.sim.sim_duration_ms);
    let health = cursor_handoff.hilltop_health_for_suppression(
        leaf_sync.best_anchor_cell_id(),
        has_active_or_terminal_wake,
        now_ms,
        bcn_interval_ms,
    );
    crate::agent::should_suppress_micro_pull(
        cfg.ma_suppress_when_hilltop_heard,
        health.has_healthy_hilltop,
        health.has_recent_hilltop_beacon,
    )
}

/// Narrow-borrow `TimerId::MicroAnchorPull` handler (zero `.slot` reach-ins).
/// Returns `Some((anchor_idx, target_seq))` when the caller should transmit a cursor sync request.
pub(crate) fn on_timer_micro_anchor_pull(
    cfg: &crate::agent::AnchorAgentConfig,
    now_ms: u64,
    peer_cell: crate::agent::CellId,
    periodic: bool,
    leaf_sync: &mut LeafSyncFsm,
    cursor_handoff: &CursorHandoffOwner,
    out: &mut dyn crate::agent::OutputSink,
) -> Option<(usize, u32)> {
    if !leaf_sync.try_consume_micro_pull(now_ms, peer_cell.0, periodic) {
        return None;
    }
    if periodic {
        let ma_ms = crate::agent::sync_schedule::micro_anchor_pull_interval_ms(
            cfg.upstream_sync_interval_s,
            cfg.region,
            cfg.enable_ma_coalesce,
            cfg.sync_schedule_tuning(),
        );
        let at_ms = now_ms.saturating_add(ma_ms);
        if (cfg.sim.sim_duration_ms == 0 || at_ms < cfg.sim.sim_duration_ms)
            && out.push(crate::agent::NodeOutput::SetTimer {
                at_ms,
                timer_id: crate::agent::TimerId::MicroAnchorPull {
                    peer_cell,
                    attempt: 0,
                    periodic: true,
                },
            })
        {
            leaf_sync.set_scheduled_micro_pull(Some(ScheduledMicroPull {
                cell_id: peer_cell.0,
                at_ms,
            }));
        }
    }
    if should_suppress_micro_pull_now(cfg, now_ms, leaf_sync, cursor_handoff) {
        return None;
    }
    cursor_handoff.micro_pull_target_by_cell(peer_cell.0)
}
