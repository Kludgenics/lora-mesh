//! Single-owner EU868/US915 discovery scan, `PendingJoinAck[4]` tier isolation,
//! hilltop-overhear suppression, and `TrackedAnchor` active-uplink protection (`MA-61` Slice 4).
//!
//! Pure `#![no_std]`, zero heap, zero floats, `#![forbid(unsafe_code)]`, zero `_ =>` wildcards.
//! Synchronized with `formal/quint/eu868_discovery.qnt` and `crates/meshanthrope-core/src/discovery.rs`.

use crate::agent::sync_schedule::SingleFlightTimer;
use crate::agent::{NodeOutput, OutputSink, TimerId};
use crate::discovery::{
    discovery_beacon_interval_ms, plan_discovery_scan_freq, plan_join_ack_delay_ms,
    should_solicit_micro_anchor, EU868_MIN_DISC_DWELL_MS, HILLTOP_JOIN_ACK_MAX_DELAY_MS,
    MICRO_JOIN_ACK_MIN_DELAY_MS,
};
use crate::mailbox::RepTier;
use crate::power::SleepLockKind;
use crate::reconcile::NodeRoleKind;
use crate::regulatory::SimRegime;
use crate::toa::PhyModulation;

pub const MAX_PENDING_JOIN_ACKS: usize = 4;
pub const JOIN_ACK_TIMER_TAG: u16 = 7;

const _: () = assert!(MAX_PENDING_JOIN_ACKS == 4);
const _: () = assert!(HILLTOP_JOIN_ACK_MAX_DELAY_MS < MICRO_JOIN_ACK_MIN_DELAY_MS);
const _: () = assert!(EU868_MIN_DISC_DWELL_MS as u64 >= MICRO_JOIN_ACK_MIN_DELAY_MS + 3 * 80 + 400);
const _: () = assert!(EU868_MIN_DISC_DWELL_MS <= SleepLockKind::DiscoveryDwell.max_ttl_ms());

/// Physical channel on which a `JoinReq` arrived and its `JoinAck` MUST reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JoinAckChannel {
    DiscoveryChannel,
    WorkingChannel,
}

impl JoinAckChannel {
    pub const fn from_rx_freq(
        region: SimRegime,
        working_freq_hz: u32,
        discovery_freq_hz: u32,
        rx_freq_hz: u32,
    ) -> Option<Self> {
        match region {
            SimRegime::Eu868 if rx_freq_hz == working_freq_hz => Some(Self::WorkingChannel),
            SimRegime::Eu868 if rx_freq_hz == discovery_freq_hz => Some(Self::DiscoveryChannel),
            // US915 hops within the logical working channel.
            SimRegime::Us915 => Some(Self::WorkingChannel),
            SimRegime::Eu868 | SimRegime::Unknown => None,
        }
    }

    pub const fn is_discovery(self) -> bool {
        matches!(self, Self::DiscoveryChannel)
    }
}

/// Bounded pending staggered `JoinAck` slot on an infrastructure anchor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingJoinAck {
    pub dst_uid: u32,
    pub channel: JoinAckChannel,
    pub tier: RepTier,
    pub queued_at_ms: u64,
    pub fire_at_ms: u64,
    pub gen: u32,
}

/// Generation-fenced timer correlation token packed into `TimerId::Custom { tag: 7, arg }`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JoinAckTimerToken {
    pub dst_uid: u32,
    pub gen: u32,
}

impl JoinAckTimerToken {
    pub const fn from_u64(arg: u64) -> Self {
        Self {
            dst_uid: (arg & 0xFFFF_FFFF) as u32,
            gen: ((arg >> 32) & 0xFFFF_FFFF) as u32,
        }
    }

    pub const fn to_u64(self) -> u64 {
        ((self.gen as u64) << 32) | (self.dst_uid as u64)
    }

    pub const fn timer_id(self) -> TimerId {
        TimerId::Custom {
            tag: JOIN_ACK_TIMER_TAG,
            arg: self.to_u64(),
        }
    }
}

/// Pure leaf discovery scan frequency, PHY, dwell, escalation, and retry plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeafDiscoveryScanPlan {
    pub scan_freq_hz: u32,
    pub scan_phy: PhyModulation,
    pub is_discovery_ch: bool,
    pub dwell_ms: u32,
    pub solicit_micro: bool,
    pub retry_delay_ms: u64,
}

/// Pure infrastructure discovery beacon tick plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscoveryBeaconPlan {
    pub next_tick_at_ms: Option<u64>,
    pub eu_disc_listen_dwell_ms: Option<u64>,
    pub emit_signed_advert: bool,
}

/// Inputs for scheduling a staggered or immediate `JoinAck` reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JoinAckScheduleRequest {
    pub region: SimRegime,
    pub role: NodeRoleKind,
    pub snr_db_x4: i16,
    pub node_idx: u16,
    pub is_explicit_target: bool,
    pub dst_uid: u32,
    pub channel: JoinAckChannel,
    pub tier: RepTier,
}

/// Authoritative decision returned by [`DiscoveryJoinFsm::schedule_join_ack_into_sink`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JoinAckScheduleDecision {
    Immediate {
        channel: JoinAckChannel,
    },
    Scheduled {
        slot_idx: usize,
        channel: JoinAckChannel,
        fire_at_ms: u64,
        token: JoinAckTimerToken,
    },
    QueueFullRejected,
    SinkRejected,
}

/// Single-owner discovery/join FSM owning `PendingJoinAck[4]`, monotonic `JoinAck` timer
/// generations, and the infrastructure `discovery_beacon_timer`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscoveryJoinFsm {
    pending_join_acks: [Option<PendingJoinAck>; MAX_PENDING_JOIN_ACKS],
    next_ack_gen: u32,
    discovery_beacon_timer: SingleFlightTimer,
}

impl DiscoveryJoinFsm {
    pub const fn new() -> Self {
        Self {
            pending_join_acks: [None; MAX_PENDING_JOIN_ACKS],
            next_ack_gen: 1,
            discovery_beacon_timer: SingleFlightTimer::new(),
        }
    }

    #[inline]
    fn alloc_gen(&mut self) -> u32 {
        let g = if self.next_ack_gen == 0 {
            1
        } else {
            self.next_ack_gen
        };
        let next = g.wrapping_add(1);
        self.next_ack_gen = if next == 0 { 1 } else { next };
        g
    }

    /// Clear all pending `JoinAck` slots, disarm the discovery beacon timer, and bump `next_ack_gen`
    /// so any pre-reset `TIMER_TAG_JOIN_ACK_REPLY` timers remain permanently fenced.
    pub fn reset(&mut self) {
        self.pending_join_acks = [None; MAX_PENDING_JOIN_ACKS];
        self.discovery_beacon_timer.disarm();
        let _ = self.alloc_gen();
    }

    pub(crate) const fn accepts_join_request(dst: u32, target: u32, uid: u32, cell: u32) -> bool {
        (dst == u32::MAX || dst == uid)
            && (target == 0 || target == cell || (dst == uid && target == uid))
    }

    #[allow(clippy::too_many_arguments)]
    pub const fn plan_leaf_scan(
        region: SimRegime,
        working_freq_hz: u32,
        discovery_freq_hz: u32,
        base_phy: PhyModulation,
        discovery_phy: PhyModulation,
        configured_dwell_ms: u32,
        attempts_after: u8,
        is_odd_attempt: bool,
        seed_salt: u64,
    ) -> LeafDiscoveryScanPlan {
        let min_dwell_ms = if matches!(region, SimRegime::Eu868) {
            EU868_MIN_DISC_DWELL_MS
        } else {
            100
        };
        let dwell_ms = if configured_dwell_ms < min_dwell_ms {
            min_dwell_ms
        } else if configured_dwell_ms > SleepLockKind::DiscoveryDwell.max_ttl_ms() {
            SleepLockKind::DiscoveryDwell.max_ttl_ms()
        } else {
            configured_dwell_ms
        };
        let (scan_freq_hz, is_discovery_ch) =
            plan_discovery_scan_freq(region, working_freq_hz, discovery_freq_hz, is_odd_attempt);
        let scan_phy = if is_discovery_ch {
            discovery_phy
        } else {
            base_phy
        };
        let solicit_micro =
            should_solicit_micro_anchor(region, working_freq_hz, discovery_freq_hz, attempts_after);
        let capped_attempts = if attempts_after > 5 {
            5
        } else {
            attempts_after
        };
        let backoff = 4_000u64.saturating_add((capped_attempts as u64).saturating_mul(3_000));
        let jitter = seed_salt % 4_500;
        let retry_delay_ms = (dwell_ms as u64)
            .saturating_add(backoff)
            .saturating_add(jitter);
        LeafDiscoveryScanPlan {
            scan_freq_hz,
            scan_phy,
            is_discovery_ch,
            dwell_ms,
            solicit_micro,
            retry_delay_ms,
        }
    }

    pub fn arm_discovery_beacon_timer(&mut self, at_ms: u64) -> bool {
        self.discovery_beacon_timer.replace_arm(at_ms)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn on_discovery_beacon_tick(
        &mut self,
        now_ms: u64,
        role: NodeRoleKind,
        region: SimRegime,
        is_concentrator: bool,
        beacon_interval_s: u64,
        configured_dwell_ms: u32,
        sim_duration_ms: u64,
        out: &mut dyn OutputSink,
    ) -> Option<DiscoveryBeaconPlan> {
        let is_infra = matches!(
            role,
            NodeRoleKind::HilltopAnchor | NodeRoleKind::MicroAnchor
        );
        if !is_infra || !self.discovery_beacon_timer.try_fire_or_unarmed(now_ms) {
            return None;
        }
        let interval_ms = discovery_beacon_interval_ms(beacon_interval_s);
        let next_at = now_ms.saturating_add(interval_ms);
        let next_tick_at_ms = if sim_duration_ms == 0 || next_at < sim_duration_ms {
            if out.push(NodeOutput::SetTimer {
                at_ms: next_at,
                timer_id: TimerId::DiscoveryBeaconTick,
            }) {
                let _ = self.discovery_beacon_timer.replace_arm(next_at);
                Some(next_at)
            } else {
                self.discovery_beacon_timer.disarm();
                None
            }
        } else {
            None
        };
        let eu_disc_listen_dwell_ms = if matches!(region, SimRegime::Eu868) && !is_concentrator {
            Some(configured_dwell_ms.clamp(200, 2_000) as u64)
        } else {
            None
        };
        let emit_signed_advert = matches!(role, NodeRoleKind::HilltopAnchor);
        Some(DiscoveryBeaconPlan {
            next_tick_at_ms,
            eu_disc_listen_dwell_ms,
            emit_signed_advert,
        })
    }

    /// Schedule a `JoinAck` into `pending_join_acks[4]` with strict `RepTier` isolation
    /// and atomic `OutputSink` commit-or-rollback.
    pub fn schedule_join_ack_into_sink(
        &mut self,
        now_ms: u64,
        req: JoinAckScheduleRequest,
        out: &mut dyn OutputSink,
    ) -> JoinAckScheduleDecision {
        let delay_ms = plan_join_ack_delay_ms(
            req.region,
            req.role,
            req.snr_db_x4,
            req.node_idx,
            req.is_explicit_target,
        );
        if delay_ms == 0 {
            return JoinAckScheduleDecision::Immediate {
                channel: req.channel,
            };
        }

        let mut same_uid_slot: Option<usize> = None;
        let mut free_slot: Option<usize> = None;
        let mut i = 0usize;
        while i < MAX_PENDING_JOIN_ACKS {
            match self.pending_join_acks[i] {
                Some(p) if p.dst_uid == req.dst_uid => {
                    same_uid_slot = Some(i);
                    break;
                }
                Some(_) => {}
                None if free_slot.is_none() => {
                    free_slot = Some(i);
                }
                None => {}
            }
            i += 1;
        }

        let slot_idx = match same_uid_slot {
            Some(idx) => idx,
            None => match free_slot {
                Some(idx) => idx,
                None => {
                    let mut victim: Option<(usize, PendingJoinAck)> = None;
                    let mut k = 0usize;
                    while k < MAX_PENDING_JOIN_ACKS {
                        if let Some(p) = self.pending_join_acks[k] {
                            if p.tier < req.tier {
                                let better = match victim {
                                    None => true,
                                    Some((_, best)) => {
                                        (p.tier, p.queued_at_ms) < (best.tier, best.queued_at_ms)
                                    }
                                };
                                if better {
                                    victim = Some((k, p));
                                }
                            }
                        }
                        k += 1;
                    }
                    match victim {
                        Some((idx, _)) => idx,
                        None => return JoinAckScheduleDecision::QueueFullRejected,
                    }
                }
            },
        };

        let saved_next_gen = self.next_ack_gen;
        let prev_slot = self.pending_join_acks[slot_idx];
        let eff_tier = match prev_slot {
            Some(p) => {
                if p.tier > req.tier {
                    p.tier
                } else {
                    req.tier
                }
            }
            None => req.tier,
        };
        let gen = self.alloc_gen();
        let fire_at_ms = now_ms.saturating_add(delay_ms);
        let entry = PendingJoinAck {
            dst_uid: req.dst_uid,
            channel: req.channel,
            tier: eff_tier,
            queued_at_ms: now_ms,
            fire_at_ms,
            gen,
        };
        let token = JoinAckTimerToken {
            dst_uid: req.dst_uid,
            gen,
        };
        self.pending_join_acks[slot_idx] = Some(entry);

        if !out.push(NodeOutput::SetTimer {
            at_ms: fire_at_ms,
            timer_id: token.timer_id(),
        }) {
            self.pending_join_acks[slot_idx] = prev_slot;
            self.next_ack_gen = saved_next_gen;
            return JoinAckScheduleDecision::SinkRejected;
        }

        JoinAckScheduleDecision::Scheduled {
            slot_idx,
            channel: req.channel,
            fire_at_ms,
            token,
        }
    }

    pub fn take_due_join_ack(
        &mut self,
        token: JoinAckTimerToken,
        now_ms: u64,
    ) -> Option<PendingJoinAck> {
        if token.gen == 0 {
            return None;
        }
        let mut i = 0usize;
        while i < MAX_PENDING_JOIN_ACKS {
            if let Some(p) = self.pending_join_acks[i] {
                if p.dst_uid == token.dst_uid && p.gen == token.gen && now_ms >= p.fire_at_ms {
                    self.pending_join_acks[i] = None;
                    return Some(p);
                }
            }
            i += 1;
        }
        None
    }

    pub fn suppress_on_hilltop_overhear(
        &mut self,
        dst_uid: u32,
        rx_channel: JoinAckChannel,
    ) -> usize {
        let mut cleared = 0usize;
        let mut i = 0usize;
        while i < MAX_PENDING_JOIN_ACKS {
            if let Some(p) = self.pending_join_acks[i] {
                if p.dst_uid == dst_uid && p.channel == rx_channel {
                    self.pending_join_acks[i] = None;
                    cleared += 1;
                }
            }
            i += 1;
        }
        cleared
    }

    pub const fn pending_join_acks(&self) -> &[Option<PendingJoinAck>; MAX_PENDING_JOIN_ACKS] {
        &self.pending_join_acks
    }

    pub fn pending_ack_for(&self, dst_uid: u32) -> Option<PendingJoinAck> {
        let mut i = 0usize;
        while i < MAX_PENDING_JOIN_ACKS {
            if let Some(p) = self.pending_join_acks[i] {
                if p.dst_uid == dst_uid {
                    return Some(p);
                }
            }
            i += 1;
        }
        None
    }

    pub fn active_pending_ack_count(&self) -> usize {
        let mut c = 0usize;
        let mut i = 0usize;
        while i < MAX_PENDING_JOIN_ACKS {
            if self.pending_join_acks[i].is_some() {
                c += 1;
            }
            i += 1;
        }
        c
    }

    pub const fn next_ack_generation(&self) -> u32 {
        self.next_ack_gen
    }

    pub const fn discovery_beacon_timer(&self) -> SingleFlightTimer {
        self.discovery_beacon_timer
    }
}

impl Default for DiscoveryJoinFsm {
    fn default() -> Self {
        Self::new()
    }
}

/// Read-only view of one `TrackedAnchor` slot for active-uplink protection & eviction checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrackedAnchorSlotView {
    pub occupied: bool,
    pub cell_id: u32,
    pub peer_uid: u32,
    pub is_micro_anchor: bool,
    pub has_beacon_or_cursor: bool,
    pub has_pending_cursor_tx: bool,
    pub last_heard_ms: u64,
}

/// Currently active uplink bindings protected against discovery/join eviction & hijack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActiveUplinkProtection {
    pub best_anchor_cell_id: Option<u32>,
    pub best_micro_cell_id: Option<u32>,
    pub micro_upstream_cell_id: Option<u32>,
}

/// Returns `true` iff `slot` is an occupied active uplink (`best_anchor`, `best_micro`,
/// `micro_upstream`, or holds an in-flight `pending_cursor_tx`).
pub const fn is_protected_anchor(
    slot: TrackedAnchorSlotView,
    prot: ActiveUplinkProtection,
) -> bool {
    if !slot.occupied {
        return false;
    }
    let is_best_anchor = match prot.best_anchor_cell_id {
        Some(cid) => cid == slot.cell_id,
        None => false,
    };
    let is_best_micro = match prot.best_micro_cell_id {
        Some(cid) => cid == slot.cell_id,
        None => false,
    };
    let is_micro_up = match prot.micro_upstream_cell_id {
        Some(cid) => cid == slot.cell_id,
        None => false,
    };
    is_best_anchor || is_best_micro || is_micro_up || slot.has_pending_cursor_tx
}

/// Select an eviction victim among `slots`, never touching protected slots and preferring
/// discovery-only slots before beacon/cursor-backed slots (forbidden when `!allow_evict_beacon_backed`).
pub fn select_tracked_anchor_eviction_victim(
    slots: &[TrackedAnchorSlotView],
    prot: ActiveUplinkProtection,
    allow_evict_beacon_backed: bool,
) -> Option<usize> {
    let mut disc_victim: Option<(usize, u64)> = None;
    let mut beacon_victim: Option<(usize, u64)> = None;
    let mut i = 0usize;
    while i < slots.len() {
        let s = slots[i];
        if s.occupied && !is_protected_anchor(s, prot) {
            if !s.has_beacon_or_cursor {
                let better = match disc_victim {
                    None => true,
                    Some((_, best_ms)) => s.last_heard_ms < best_ms,
                };
                if better {
                    disc_victim = Some((i, s.last_heard_ms));
                }
            } else if allow_evict_beacon_backed {
                let better = match beacon_victim {
                    None => true,
                    Some((_, best_ms)) => s.last_heard_ms < best_ms,
                };
                if better {
                    beacon_victim = Some((i, s.last_heard_ms));
                }
            }
        }
        i += 1;
    }
    match disc_victim {
        Some((idx, _)) => Some(idx),
        None => beacon_victim.map(|(idx, _)| idx),
    }
}

/// Guard existing `TrackedAnchor` slots against role flips and discovery/join `peer_uid` hijacks.
/// Returns `(allow_update_peer_uid, allow_update_is_ma)`.
pub const fn allow_tracked_anchor_role_update(
    existing: TrackedAnchorSlotView,
    prot: ActiveUplinkProtection,
    incoming_peer_uid: u32,
    incoming_is_ma: bool,
    from_discovery_or_join: bool,
) -> (bool, bool) {
    let protected = is_protected_anchor(existing, prot);
    if !existing.occupied || (!protected && !existing.has_beacon_or_cursor) {
        return (true, true);
    }
    let same_role = existing.is_micro_anchor == incoming_is_ma;
    let allow_update_is_ma = if from_discovery_or_join || protected {
        same_role
    } else {
        true
    };
    let allow_update_peer_uid = if !allow_update_is_ma {
        false
    } else if from_discovery_or_join {
        existing.peer_uid == 0 || incoming_peer_uid == existing.peer_uid
    } else {
        true
    };
    (allow_update_peer_uid, allow_update_is_ma)
}

/// Guard existing `TrackedAnchor` slots updated by an Ed25519-authenticated `DiscoveryAdvert`.
/// Blocks all role flips on protected/beacon-backed slots while permitting `peer_uid` resolution
/// on a beacon-initialized placeholder (`existing.peer_uid == existing.cell_id`).
pub const fn allow_tracked_anchor_authenticated_advert_update(
    existing: TrackedAnchorSlotView,
    prot: ActiveUplinkProtection,
    incoming_peer_uid: u32,
    incoming_is_ma: bool,
) -> (bool, bool) {
    let protected = is_protected_anchor(existing, prot);
    if !existing.occupied || (!protected && !existing.has_beacon_or_cursor) {
        return (true, true);
    }
    let allow_update_is_ma = existing.is_micro_anchor == incoming_is_ma;
    let allow_update_peer_uid = allow_update_is_ma
        && (existing.peer_uid == 0
            || existing.peer_uid == existing.cell_id
            || incoming_peer_uid == existing.peer_uid);
    (allow_update_peer_uid, allow_update_is_ma)
}
