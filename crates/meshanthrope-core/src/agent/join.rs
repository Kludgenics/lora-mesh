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

/// Generation-fenced timer correlation token carried directly by [`TimerId::PendingJoinAck`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct JoinAckTimerToken {
    pub dst_uid: u32,
    pub gen: u32,
}

impl JoinAckTimerToken {
    pub const fn timer_id(self) -> TimerId {
        TimerId::PendingJoinAck(self)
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
    /// so any pre-reset `TimerId::PendingJoinAck` timers remain permanently fenced.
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

    fn find_or_evict_join_ack_slot(&self, dst_uid: u32, tier: RepTier) -> Option<usize> {
        let mut free_slot: Option<usize> = None;
        let mut i = 0usize;
        while i < MAX_PENDING_JOIN_ACKS {
            match self.pending_join_acks[i] {
                Some(p) if p.dst_uid == dst_uid => return Some(i),
                Some(_) => {}
                None if free_slot.is_none() => free_slot = Some(i),
                None => {}
            }
            i += 1;
        }
        if let Some(idx) = free_slot {
            return Some(idx);
        }
        let mut victim: Option<(usize, PendingJoinAck)> = None;
        let mut k = 0usize;
        while k < MAX_PENDING_JOIN_ACKS {
            let Some(p) = self.pending_join_acks[k] else {
                k += 1;
                continue;
            };
            if p.tier < tier
                && victim.is_none_or(|(_, best)| {
                    (p.tier, p.queued_at_ms) < (best.tier, best.queued_at_ms)
                })
            {
                victim = Some((k, p));
            }
            k += 1;
        }
        victim.map(|(idx, _)| idx)
    }

    /// Schedule a `JoinAck` into `pending_join_acks[4]` with strict `RepTier` isolation
    /// and atomic `OutputSink` commit-or-rollback.
    pub fn schedule_join_ack_into_sink(
        &mut self,
        now_ms: u64,
        req: JoinAckScheduleRequest,
        out: &mut dyn OutputSink,
    ) -> JoinAckScheduleDecision {
        self.schedule_join_ack_with_timer(now_ms, req, |at_ms, timer_id| {
            out.push(NodeOutput::SetTimer { at_ms, timer_id })
        })
    }

    fn schedule_join_ack_with_timer<F>(
        &mut self,
        now_ms: u64,
        req: JoinAckScheduleRequest,
        arm_timer: F,
    ) -> JoinAckScheduleDecision
    where
        F: FnOnce(u64, TimerId) -> bool,
    {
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
        let Some(slot_idx) = self.find_or_evict_join_ack_slot(req.dst_uid, req.tier) else {
            return JoinAckScheduleDecision::QueueFullRejected;
        };

        let saved_next_gen = self.next_ack_gen;
        let prev_slot = self.pending_join_acks[slot_idx];
        let eff_tier = prev_slot.map_or(req.tier, |p| p.tier.max(req.tier));
        let gen = self.alloc_gen();
        let fire_at_ms = now_ms.saturating_add(delay_ms);
        let token = JoinAckTimerToken {
            dst_uid: req.dst_uid,
            gen,
        };
        self.pending_join_acks[slot_idx] = Some(PendingJoinAck {
            dst_uid: req.dst_uid,
            channel: req.channel,
            tier: eff_tier,
            queued_at_ms: now_ms,
            fire_at_ms,
            gen,
        });

        if !arm_timer(fire_at_ms, token.timer_id()) {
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
        if !s.occupied || is_protected_anchor(s, prot) {
            i += 1;
            continue;
        }
        if !s.has_beacon_or_cursor {
            if disc_victim.is_none_or(|(_, best_ms)| s.last_heard_ms < best_ms) {
                disc_victim = Some((i, s.last_heard_ms));
            }
        } else if allow_evict_beacon_backed
            && beacon_victim.is_none_or(|(_, best_ms)| s.last_heard_ms < best_ms)
        {
            beacon_victim = Some((i, s.last_heard_ms));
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
    let allow_update_is_ma = same_role;
    let allow_update_peer_uid = if !allow_update_is_ma {
        false
    } else if from_discovery_or_join {
        existing.peer_uid == 0 || incoming_peer_uid == existing.peer_uid
    } else {
        !protected
            || existing.peer_uid == 0
            || existing.peer_uid == existing.cell_id
            || incoming_peer_uid == existing.peer_uid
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

// ---------------------------------------------------------------------------
// Layer-2 Vertical Protocol-Action Handlers (narrow borrows + `ActionSink`)
// Zero `&mut AnchorBeaconedAgent`, zero `.slot(...)` reach-ins.
// ---------------------------------------------------------------------------

use crate::agent::cursor_handoff::CursorHandoffOwner;
use crate::agent::leaf_sync::LeafSyncFsm;
use crate::agent::radio_session::{ActionSink, TxAdmissionMode, TxRequest};
use crate::agent::{
    demod_snr_x4, phy_to_code, PhyLeaseToken, PostTxRxIntent, ReadyTxFrame, TxPurpose,
    TxTrafficClass, FLAG_SYNC_SENDER_MICRO_ANCHOR, PROTO_VER_BASELINE,
};
use crate::codec::{encode_frame, FrameHeader, HeaderProfile, MsgType, MAX_INNER_MTU};
use crate::discovery::{
    required_pow_bits, should_replace_micro_anchor, solve_join_pow, verify_join_pow, JoinAck,
    JoinAdmissionTable, JoinReq, RendezvousPhase, SignedDiscoveryAdvert,
    CAP_JOIN_NEEDS_MICRO_ANCHOR, JOIN_ACK_WITH_HEAD_SEQ_LEN, JOIN_REQ_WITH_ROLE_LEN,
    SIGNED_DISCOVERY_ADVERT_LEN,
};
use crate::identity::{CryptoHash, CryptoVerifier};
use crate::mailbox::RecipientBloom64;
use crate::ulp::RtcBeaconCache;
use crate::wire_intent::{DecodedJoinAck, DecodedJoinRequest};

/// Read-only snapshot for encoding and emitting `JoinReq`, `JoinAck`, and `DiscoveryAdvert`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct JoinTxCtx {
    pub role: NodeRoleKind,
    pub node_uid: u32,
    pub cell_id: u32,
    pub working_freq_hz: u32,
    pub base_phy: PhyModulation,
    pub active_epoch: u16,
    pub beacon_interval_s: u64,
    pub next_beacon_at_ms: u64,
    pub skip_join_pow: bool,
    pub device_id: [u8; 32],
    pub cert_serial_hash: [u8; 8],
}

/// Parameters for one outbound `JoinReq` frame.
#[derive(Clone, Copy, Debug)]
pub(super) struct JoinReqTx {
    pub target_uid: u32,
    pub on_discovery_ch: bool,
    pub solicit_micro_anchor: bool,
}

/// Encode a `JoinReq` (including optional PoW solve) without borrowing `&mut impl ActionSink`,
/// returning `(frame_bytes, frame_len, phy_token, dst_uid)`.
pub(super) fn encode_join_req(
    ctx: &JoinTxCtx,
    tx: JoinReqTx,
    util_pct: u8,
    crypto: &impl CryptoHash,
) -> Option<([u8; MAX_INNER_MTU], usize, PhyLeaseToken, Option<u32>)> {
    let cap_bitmap = if tx.solicit_micro_anchor {
        0x0F | CAP_JOIN_NEEDS_MICRO_ANCHOR
    } else {
        0x0F
    };
    let mut req = JoinReq {
        repeater_id: tx.target_uid,
        src_pubkey: ctx.device_id,
        cert_digest: ctx.cert_serial_hash,
        epoch_challenge: [1, 2, 3],
        pow_nonce: 0,
        cap_bitmap,
    };
    if !ctx.skip_join_pow {
        let pow_bits = required_pow_bits(util_pct);
        #[cfg(kani)]
        const POW_SOLVE_MAX_ITERS: u32 = 4;
        #[cfg(not(kani))]
        const POW_SOLVE_MAX_ITERS: u32 = 4_096;
        let _ = solve_join_pow(&mut req, pow_bits, POW_SOLVE_MAX_ITERS, crypto);
    }

    let mut body = [0u8; JOIN_REQ_WITH_ROLE_LEN];
    req.encode_with_role(ctx.role as u8, &mut body);
    let hdr = FrameHeader {
        msg_type: MsgType::JoinReq as u8,
        proto_ver: PROTO_VER_BASELINE,
        src_node: ctx.node_uid,
        dst_node: if tx.target_uid != 0 {
            tx.target_uid
        } else {
            u32::MAX
        },
        epoch: ctx.active_epoch,
        flags_suite: 0x01,
        scope_id: None,
    };
    let mut frame = [0u8; MAX_INNER_MTU];
    let len = encode_frame(HeaderProfile::Baseline, &hdr, &body, &mut frame).ok()?;
    let phy_token = if tx.on_discovery_ch {
        PhyLeaseToken::Discovery
    } else {
        PhyLeaseToken::Base
    };
    let dst = (tx.target_uid != 0).then_some(tx.target_uid);
    Some((frame, len, phy_token, dst))
}

/// Submit an already-encoded `JoinReq` via `ActionSink`.
pub(super) fn submit_encoded_join_req(
    frame: &[u8],
    phy_token: PhyLeaseToken,
    dst: Option<u32>,
    sink: &mut impl ActionSink,
) {
    let Ok(ready) = ReadyTxFrame::new(
        phy_token,
        TxTrafficClass::Discovery,
        dst,
        PostTxRxIntent::PreservePrior,
        frame,
    ) else {
        return;
    };
    let req = TxRequest::new(
        TxPurpose::Traffic(TxTrafficClass::Discovery),
        ready,
        TxAdmissionMode::QueueIfBusy,
    );
    let _ = sink.submit_tx(req, sink.now_ms());
}

/// Encode and submit a `JoinAck` via `ActionSink`.
pub(super) fn emit_join_ack(
    ctx: &JoinTxCtx,
    dst_uid: u32,
    channel: JoinAckChannel,
    mmr_head_seq: u32,
    sink: &mut impl ActionSink,
) {
    let now_ms = sink.now_ms();
    let interval_ms = ctx.beacon_interval_s.clamp(30, 600) * 1_000;
    let ms_until_bcn = if ctx.role == NodeRoleKind::HilltopAnchor && ctx.next_beacon_at_ms > now_ms
    {
        ctx.next_beacon_at_ms - now_ms
    } else {
        interval_ms
    };
    let ack = JoinAck {
        repeater_id: ctx.cell_id,
        working_freq_hz: ctx.working_freq_hz,
        working_phy: phy_to_code(ctx.base_phy) as u16,
        tdma_phase_ms: ms_until_bcn.min(u32::MAX as u64) as u32,
        active_epoch: ctx.active_epoch,
        lease_ttl_s: crate::persistence::MAX_WORKING_CELL_TTL_S,
    };
    let mut ack_body = [0u8; JOIN_ACK_WITH_HEAD_SEQ_LEN];
    ack.encode_with_head_seq(mmr_head_seq, &mut ack_body);
    let flags_suite = if ctx.role == NodeRoleKind::MicroAnchor {
        0x01 | FLAG_SYNC_SENDER_MICRO_ANCHOR
    } else {
        0x01
    };
    let ack_hdr = FrameHeader {
        msg_type: MsgType::JoinAck as u8,
        proto_ver: PROTO_VER_BASELINE,
        src_node: ctx.node_uid,
        dst_node: dst_uid,
        epoch: ctx.active_epoch,
        flags_suite,
        scope_id: None,
    };
    let mut frame = [0u8; MAX_INNER_MTU];
    let Ok(len) = encode_frame(HeaderProfile::Baseline, &ack_hdr, &ack_body, &mut frame) else {
        return;
    };
    let phy_token = match channel {
        JoinAckChannel::DiscoveryChannel => PhyLeaseToken::Discovery,
        JoinAckChannel::WorkingChannel => PhyLeaseToken::Base,
    };
    let Ok(ready) = ReadyTxFrame::new(
        phy_token,
        TxTrafficClass::Discovery,
        Some(dst_uid),
        PostTxRxIntent::PreservePrior,
        &frame[..len],
    ) else {
        return;
    };
    let req = TxRequest::new(
        TxPurpose::Traffic(TxTrafficClass::Discovery),
        ready,
        TxAdmissionMode::QueueIfBusy,
    );
    let _ = sink.submit_tx(req, now_ms);
}

/// Encode and submit a periodic `SignedDiscoveryAdvert` on the discovery channel.
pub(super) fn emit_signed_advert(ctx: &JoinTxCtx, util_pct: u8, sink: &mut impl ActionSink) {
    let now_ms = sink.now_ms();
    let bcn_interval_ms = ctx.beacon_interval_s.clamp(30, 600) * 1_000;
    let ms_until_bcn = if ctx.next_beacon_at_ms > now_ms {
        ctx.next_beacon_at_ms - now_ms
    } else {
        bcn_interval_ms
    };
    let adv = SignedDiscoveryAdvert {
        repeater_id: ctx.cell_id,
        working_freq_hz: ctx.working_freq_hz,
        working_phy: phy_to_code(ctx.base_phy) as u16,
        tdma_phase_ms: ms_until_bcn.min(u32::MAX as u64) as u32,
        frame_len_ms: bcn_interval_ms.min(u16::MAX as u64) as u16,
        epoch: ctx.active_epoch,
        pow_bits: required_pow_bits(util_pct),
        epoch_challenge: [1, 2, 3],
        cap_bitmap: 0x01,
        ed25519_sig: [0x5A; 64],
    };
    let mut body = [0u8; SIGNED_DISCOVERY_ADVERT_LEN];
    adv.encode(&mut body);
    let hdr = FrameHeader {
        msg_type: MsgType::DiscoveryAdvert as u8,
        proto_ver: 1,
        src_node: ctx.node_uid,
        dst_node: u32::MAX,
        epoch: ctx.active_epoch,
        flags_suite: 0x01,
        scope_id: None,
    };
    let mut frame = [0u8; MAX_INNER_MTU];
    let Ok(len) = encode_frame(HeaderProfile::Baseline, &hdr, &body, &mut frame) else {
        return;
    };
    let Ok(ready) = ReadyTxFrame::new(
        PhyLeaseToken::Discovery,
        TxTrafficClass::Discovery,
        None,
        PostTxRxIntent::PreservePrior,
        &frame[..len],
    ) else {
        return;
    };
    let req = TxRequest::new(
        TxPurpose::Traffic(TxTrafficClass::Discovery),
        ready,
        TxAdmissionMode::QueueIfBusy,
    );
    let _ = sink.submit_tx(req, now_ms);
}

/// Read-only context for `JoinReq` / `JoinAck` / `DiscoveryAdvert` RX handlers.
#[derive(Clone, Copy, Debug)]
pub(crate) struct JoinRxCtx {
    pub region: SimRegime,
    pub role: NodeRoleKind,
    pub is_infra_role: bool,
    pub node_uid: u32,
    pub node_idx: u16,
    pub cell_id: u32,
    pub working_freq_hz: u32,
    pub discovery_freq_hz: u32,
    pub base_phy: PhyModulation,
    pub beacon_interval_s: u64,
    pub enable_sync_circuit: bool,
    pub is_eu_h17_dual_cell: bool,
    pub skip_join_pow: bool,
    pub require_signed_discovery: bool,
    pub util_pct: u8,
}

/// Inbound RF frame envelope shared by `join::on_rx_*` handlers.
#[derive(Clone, Copy)]
pub(super) struct RxFrameEnvelope<'a> {
    pub now_ms: u64,
    pub rx_freq_hz: u32,
    pub snr_db_x4: i16,
    pub hdr: &'a FrameHeader,
}

/// Narrow mutable sub-owners for `on_rx_join_req`.
pub(super) struct JoinReqState<'a> {
    pub discovery_join: &'a mut DiscoveryJoinFsm,
    pub join_admission: &'a mut JoinAdmissionTable<16>,
    pub cell_interest_bloom: &'a mut RecipientBloom64,
}

/// Narrow mutable sub-owners for `on_rx_discovery_advert` and `on_rx_join_ack`.
pub(super) struct JoinLockState<'a> {
    pub cursor_handoff: &'a mut CursorHandoffOwner,
    pub leaf_sync: &'a mut LeafSyncFsm,
    pub ulp_cache: &'a mut RtcBeaconCache,
}

/// Post-`on_rx_join_req` follow-up actions performed by the thin caller glue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum JoinReqOutcome {
    Ignored,
    SpamRejected,
    Admitted {
        src_node: u32,
        snr_db_x4: i16,
        immediate_ack: Option<JoinAckChannel>,
    },
}

fn accepts_incoming_join_req(
    ctx: &JoinRxCtx,
    env: RxFrameEnvelope<'_>,
    decoded: DecodedJoinRequest,
) -> Option<(JoinAckChannel, bool)> {
    if !ctx.is_infra_role || env.hdr.src_node == 0 {
        return None;
    }
    let channel = JoinAckChannel::from_rx_freq(
        ctx.region,
        ctx.working_freq_hz,
        ctx.discovery_freq_hz,
        env.rx_freq_hz,
    )?;
    let target_id = decoded.req.repeater_id;
    if !DiscoveryJoinFsm::accepts_join_request(
        env.hdr.dst_node,
        target_id,
        ctx.node_uid,
        ctx.cell_id,
    ) {
        return None;
    }
    let is_explicit_target = target_id != 0 || env.hdr.dst_node == ctx.node_uid;
    if ctx.role == NodeRoleKind::MicroAnchor {
        let sender_is_anchor = decoded.sender_role == NodeRoleKind::MicroAnchor as u8
            || decoded.sender_role == NodeRoleKind::HilltopAnchor as u8;
        let weak_us_bcast = ctx.region == SimRegime::Us915
            && target_id == 0
            && env.snr_db_x4 < demod_snr_x4(ctx.base_phy).saturating_add(8);
        let unescalated_bcast =
            !is_explicit_target && (decoded.req.cap_bitmap & CAP_JOIN_NEEDS_MICRO_ANCHOR) == 0;
        if sender_is_anchor || weak_us_bcast || unescalated_bcast {
            return None;
        }
    }
    Some((channel, is_explicit_target))
}

/// Narrow-borrow `JoinReq` RX handler (zero `&mut AnchorBeaconedAgent`, uses `ActionSink`).
pub(super) fn on_rx_join_req(
    ctx: &JoinRxCtx,
    env: RxFrameEnvelope<'_>,
    decoded: DecodedJoinRequest,
    state: JoinReqState<'_>,
    crypto: &impl CryptoHash,
    sink: &mut impl ActionSink,
) -> JoinReqOutcome {
    let Some((channel, is_explicit_target)) = accepts_incoming_join_req(ctx, env, decoded) else {
        return JoinReqOutcome::Ignored;
    };
    let req = decoded.req;
    let pow_verified = verify_join_pow(&req, required_pow_bits(ctx.util_pct), crypto);
    if !ctx.skip_join_pow && !pow_verified {
        return JoinReqOutcome::SpamRejected;
    }
    if ctx.role == NodeRoleKind::HilltopAnchor && ctx.enable_sync_circuit {
        state.cell_interest_bloom.insert(env.hdr.src_node as u64);
    }
    let existing_tier = state.join_admission.lookup_tier(env.hdr.src_node);
    let ack_tier = existing_tier.max(if pow_verified {
        RepTier::PowBacked
    } else {
        RepTier::Unverified
    });
    let admission_tier = existing_tier.max(if pow_verified || ctx.skip_join_pow {
        RepTier::PowBacked
    } else {
        RepTier::Unverified
    });
    let _ = state.join_admission.admit(
        env.hdr.src_node,
        admission_tier,
        env.now_ms / 1_000,
        req.cap_bitmap,
    );

    let sched = JoinAckScheduleRequest {
        region: ctx.region,
        role: ctx.role,
        snr_db_x4: env.snr_db_x4,
        node_idx: ctx.node_idx,
        is_explicit_target,
        dst_uid: env.hdr.src_node,
        channel,
        tier: ack_tier,
    };
    let immediate_ack = match state.discovery_join.schedule_join_ack_with_timer(
        env.now_ms,
        sched,
        |at_ms, timer_id| sink.set_timer(at_ms, timer_id),
    ) {
        JoinAckScheduleDecision::Immediate { channel } => Some(channel),
        JoinAckScheduleDecision::Scheduled { .. }
        | JoinAckScheduleDecision::QueueFullRejected
        | JoinAckScheduleDecision::SinkRejected => None,
    };
    JoinReqOutcome::Admitted {
        src_node: env.hdr.src_node,
        snr_db_x4: env.snr_db_x4,
        immediate_ack,
    }
}

/// Post-`on_rx_discovery_advert` follow-up for the thin caller glue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AdvertOutcome {
    Done,
    SpamRejected,
    RecordHilltopNeighbor,
    LockedInitial {
        is_ma: bool,
        mcid: Option<u32>,
        sync_delay_ms: u64,
        sync_target: Option<(u32, u32)>,
    },
    LockedSecondaryHilltop,
}

fn apply_initial_advert_lock(
    ctx: &JoinRxCtx,
    now_ms: u64,
    adv: SignedDiscoveryAdvert,
    is_ma: bool,
    seen_head: u32,
    known: u32,
    state: &mut JoinLockState<'_>,
) -> AdvertOutcome {
    state.leaf_sync.reset_disc_attempts();
    let mcid = if !is_ma {
        state.leaf_sync.lock_hilltop_on_advert_or_join_ack(
            adv.repeater_id,
            adv.working_freq_hz,
            adv.epoch.max(1),
            now_ms / 1_000,
            true,
            state.ulp_cache,
        );
        None
    } else {
        let cur_heard = state
            .leaf_sync
            .best_micro_cell_id()
            .and_then(|cid| state.cursor_handoff.last_heard_ms_by_cell(cid));
        Some(state.leaf_sync.lock_micro_on_advert_or_join_ack(
            adv.repeater_id,
            cur_heard,
            now_ms,
            adv.working_freq_hz,
            adv.epoch.max(1),
            true,
            state.ulp_cache,
        ))
    };
    let sync_delay_ms = 90 + ((ctx.node_idx as u64 * 41) % 300);
    let sync_target = if seen_head > known {
        state
            .cursor_handoff
            .set_pending_cursor_target_by_cell(adv.repeater_id, seen_head);
        Some((adv.repeater_id, seen_head))
    } else {
        None
    };
    AdvertOutcome::LockedInitial {
        is_ma,
        mcid,
        sync_delay_ms,
        sync_target,
    }
}

/// Narrow-borrow `DiscoveryAdvert` RX handler (zero `&mut AnchorBeaconedAgent`, zero `.slot`).
pub(super) fn on_rx_discovery_advert(
    ctx: &JoinRxCtx,
    env: RxFrameEnvelope<'_>,
    adv: SignedDiscoveryAdvert,
    peer_pk: Option<[u8; 32]>,
    prot: ActiveUplinkProtection,
    mut state: JoinLockState<'_>,
    crypto: &impl CryptoVerifier,
) -> AdvertOutcome {
    if env.hdr.src_node == 0 {
        return AdvertOutcome::Done;
    }
    let authenticated_advert = match peer_pk {
        Some(pk) => {
            if !adv.verify_signature(&pk, crypto) {
                return AdvertOutcome::SpamRejected;
            }
            true
        }
        None if ctx.require_signed_discovery => return AdvertOutcome::SpamRejected,
        None => false,
    };
    if ctx.role == NodeRoleKind::HilltopAnchor {
        return AdvertOutcome::RecordHilltopNeighbor;
    }
    let is_ma = (adv.cap_bitmap & 0x02) != 0;
    if ctx.role == NodeRoleKind::MicroAnchor && is_ma {
        return AdvertOutcome::Done;
    }
    let interval_ms = ctx.beacon_interval_s.clamp(30, 600) * 1_000;
    let phase_ms = if adv.tdma_phase_ms > 0 && (adv.tdma_phase_ms as u64) <= interval_ms {
        adv.tdma_phase_ms as u64
    } else {
        interval_ms
    };
    let Some(a_idx) = state.cursor_handoff.upsert_advert_or_join_ack(
        adv.repeater_id,
        env.hdr.src_node,
        is_ma,
        authenticated_advert,
        authenticated_advert,
        prot,
    ) else {
        return AdvertOutcome::Done;
    };
    let next_bcn = (!is_ma).then(|| env.now_ms.saturating_add(phase_ms));
    let Some((seen_head, known)) = state.cursor_handoff.record_advert_or_join_ack_liveness(
        a_idx,
        env.snr_db_x4,
        env.now_ms,
        None,
        next_bcn,
    ) else {
        return AdvertOutcome::Done;
    };
    if ctx.is_infra_role {
        return AdvertOutcome::Done;
    }
    if state.leaf_sync.phase() != RendezvousPhase::LocalWorkingSlot {
        return apply_initial_advert_lock(
            ctx, env.now_ms, adv, is_ma, seen_head, known, &mut state,
        );
    }
    if !is_ma && state.leaf_sync.best_anchor_cell_id().is_none() {
        state.leaf_sync.lock_hilltop_on_advert_or_join_ack(
            adv.repeater_id,
            ctx.working_freq_hz,
            adv.epoch.max(1),
            env.now_ms / 1_000,
            false,
            state.ulp_cache,
        );
        state.leaf_sync.reset_disc_attempts();
        return AdvertOutcome::LockedSecondaryHilltop;
    }
    AdvertOutcome::Done
}

/// Post-`on_rx_join_ack` follow-up for the thin caller glue.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct JoinAckOutcome {
    pub updated_working_freq: Option<u32>,
    pub refreshed_sync_clock: bool,
    pub ensure_micro_pull: Option<u32>,
    pub schedule_beacon_wake: bool,
    pub pull_target: Option<(u32, u32, bool)>,
}

fn apply_join_ack_leaf_lock(
    ctx: &JoinRxCtx,
    now_ms: u64,
    decoded: DecodedJoinAck,
    known: u32,
    state: &mut JoinLockState<'_>,
) -> JoinAckOutcome {
    let mut outcome = JoinAckOutcome::default();
    let ack = decoded.ack;
    let is_ma = decoded.from_micro;
    let cell_id = ack.repeater_id;
    let working_freq_hz = ack.working_freq_hz;
    let active_epoch = ack.active_epoch.max(1);

    let cur_heard_pair = state.leaf_sync.best_micro_cell_id().and_then(|cur_cid| {
        state
            .cursor_handoff
            .last_heard_ms_by_cell(cur_cid)
            .map(|h| (cur_cid, h))
    });
    let suppress_secondary_micro = is_ma
        && state.leaf_sync.best_anchor_cell_id().is_none()
        && state.leaf_sync.best_micro_cell_id().is_some_and(|cur| {
            cur != cell_id && !should_replace_micro_anchor(cur_heard_pair, cell_id, now_ms)
        });
    let preserve_primary_lock = state.leaf_sync.phase() == RendezvousPhase::LocalWorkingSlot
        && if is_ma {
            state.leaf_sync.best_anchor_cell_id().is_some() || suppress_secondary_micro
        } else {
            state
                .leaf_sync
                .best_anchor_cell_id()
                .is_some_and(|cur| cur != cell_id)
        };

    if !preserve_primary_lock {
        if ctx.is_eu_h17_dual_cell
            && (working_freq_hz == crate::agent::EU868_MA_SPLIT_FREQ_A_HZ
                || working_freq_hz == crate::agent::EU868_MA_SPLIT_FREQ_B_HZ)
        {
            outcome.updated_working_freq = Some(working_freq_hz);
        }
        outcome.refreshed_sync_clock = true;
        state.leaf_sync.reset_disc_attempts();
    }

    let pull_allowed = if is_ma && !suppress_secondary_micro {
        let mcid = state.leaf_sync.lock_micro_on_advert_or_join_ack(
            cell_id,
            cur_heard_pair.map(|(_, h)| h),
            now_ms,
            working_freq_hz,
            active_epoch,
            !preserve_primary_lock,
            state.ulp_cache,
        );
        outcome.ensure_micro_pull = Some(mcid);
        outcome.schedule_beacon_wake = true;
        mcid == cell_id
    } else if is_ma {
        false
    } else if !preserve_primary_lock {
        state.leaf_sync.lock_hilltop_on_advert_or_join_ack(
            cell_id,
            working_freq_hz,
            active_epoch,
            now_ms / 1_000,
            true,
            state.ulp_cache,
        );
        outcome.schedule_beacon_wake = true;
        true
    } else {
        true
    };

    if pull_allowed && decoded.head_seq > known {
        outcome.pull_target = Some((cell_id, decoded.head_seq, is_ma));
    }
    outcome
}

/// Narrow-borrow `JoinAck` RX handler (zero `&mut AnchorBeaconedAgent`, zero `.slot`).
pub(super) fn on_rx_join_ack(
    ctx: &JoinRxCtx,
    env: RxFrameEnvelope<'_>,
    decoded: DecodedJoinAck,
    prot: ActiveUplinkProtection,
    discovery_join: &mut DiscoveryJoinFsm,
    mut state: JoinLockState<'_>,
) -> JoinAckOutcome {
    if env.hdr.src_node == 0 {
        return JoinAckOutcome::default();
    }
    let Some(channel) = JoinAckChannel::from_rx_freq(
        ctx.region,
        ctx.working_freq_hz,
        ctx.discovery_freq_hz,
        env.rx_freq_hz,
    ) else {
        return JoinAckOutcome::default();
    };
    let is_ma = decoded.from_micro;
    if ctx.is_infra_role {
        if !is_ma {
            let _ = discovery_join.suppress_on_hilltop_overhear(env.hdr.dst_node, channel);
        }
        return JoinAckOutcome::default();
    }
    if env.hdr.dst_node != ctx.node_uid && env.hdr.dst_node != u32::MAX {
        return JoinAckOutcome::default();
    }
    let ack = decoded.ack;
    let Some(a_idx) = state.cursor_handoff.upsert_advert_or_join_ack(
        ack.repeater_id,
        env.hdr.src_node,
        is_ma,
        false,
        false,
        prot,
    ) else {
        return JoinAckOutcome::default();
    };
    let bcn_interval_ms = ctx.beacon_interval_s.clamp(30, 600) * 1_000;
    let next_bcn = (!is_ma).then(|| {
        let ms_until = ack.tdma_phase_ms as u64;
        let phase_ms = if ms_until > 0 && ms_until <= bcn_interval_ms {
            ms_until
        } else {
            bcn_interval_ms
        };
        env.now_ms.saturating_add(phase_ms)
    });
    let Some((_, known)) = state.cursor_handoff.record_advert_or_join_ack_liveness(
        a_idx,
        env.snr_db_x4,
        env.now_ms,
        Some(decoded.head_seq),
        next_bcn,
    ) else {
        return JoinAckOutcome::default();
    };
    apply_join_ack_leaf_lock(ctx, env.now_ms, decoded, known, &mut state)
}

/// Plan one leaf discovery scan step (updating `LeafSyncFsm` + `RtcBeaconCache` atomically).
pub(super) fn plan_leaf_discovery_scan_step(
    cfg: &crate::agent::AnchorAgentConfig,
    discovery_phy: PhyModulation,
    now_ms: u64,
    leaf_sync: &mut LeafSyncFsm,
    ulp_cache: &mut RtcBeaconCache,
) -> LeafDiscoveryScanPlan {
    let (attempts_after, is_odd_attempt) = leaf_sync.begin_discovery_scan(ulp_cache);
    let seed_salt = (cfg.node_idx as u64).wrapping_mul(317) ^ now_ms.wrapping_mul(31);
    DiscoveryJoinFsm::plan_leaf_scan(
        cfg.region,
        cfg.working_freq_hz,
        cfg.discovery_freq_hz,
        cfg.base_phy,
        discovery_phy,
        cfg.disc_dwell_ms,
        attempts_after,
        is_odd_attempt,
        seed_salt,
    )
}

/// Lightweight `ActionSink` adapter over `&mut dyn OutputSink` for narrow-borrow RX handlers
/// that only emit timers/outputs while mutably borrowing sibling sub-owners.
pub(super) struct OutputSinkActionAdapter<'a> {
    out: &'a mut dyn OutputSink,
    now_ms: u64,
    util_pct: u8,
    tx_active: bool,
}

impl<'a> OutputSinkActionAdapter<'a> {
    #[inline]
    pub fn new(out: &'a mut dyn OutputSink, now_ms: u64, util_pct: u8, tx_active: bool) -> Self {
        Self {
            out,
            now_ms,
            util_pct,
            tx_active,
        }
    }
}

impl ActionSink for OutputSinkActionAdapter<'_> {
    fn submit_tx(
        &mut self,
        _req: TxRequest<'_>,
        _now_ms: u64,
    ) -> super::tx_scheduler::TxSubmitOutcome {
        super::tx_scheduler::TxSubmitOutcome::Rejected(
            super::tx_scheduler::TxRejectReason::RadioBusy,
        )
    }

    fn set_timer(&mut self, at_ms: u64, timer_id: TimerId) -> bool {
        self.out.push(NodeOutput::SetTimer { at_ms, timer_id })
    }

    fn emit_output(&mut self, output: NodeOutput) -> bool {
        self.out.push(output)
    }

    fn util_pct(&self) -> u8 {
        self.util_pct
    }

    fn now_ms(&self) -> u64 {
        self.now_ms
    }

    fn tx_active(&self) -> bool {
        self.tx_active
    }
}

/// Handle `TimerId::DiscoveryBeaconTick` planning in `join.rs` (zero `&mut AnchorBeaconedAgent`).
pub(super) fn on_timer_discovery_beacon_tick(
    cfg: &crate::agent::AnchorAgentConfig,
    now_ms: u64,
    discovery_join: &mut DiscoveryJoinFsm,
    out: &mut dyn OutputSink,
) -> Option<DiscoveryBeaconPlan> {
    discovery_join.on_discovery_beacon_tick(
        now_ms,
        cfg.role,
        cfg.region,
        cfg.is_concentrator,
        cfg.beacon_interval_s,
        cfg.disc_dwell_ms,
        cfg.sim.sim_duration_ms,
        out,
    )
}
