//! Single-owner uplink attempt, `DirectP2p` fallback, generation-fenced timer,
//! `OutputSink` obligation, and terminal-status FSM (`MA-61 Slice 3` ↔ `formal/quint/uplink_fallback.qnt`).
//!
//! All application data enters `meshanthrope-core` exclusively as indexed `RecordTx` records
//! stored in `ScopedRecordStore` (`record_id: [u8; 16]`). This module is the sole owner of:
//! 1. **Admission backpressure (`UplinkTableFull`):** slots holding active attempts, unaccepted
//!    terminal `UplinkDeliveryStatus` notifications (`status_emitted == false`), or unaccepted
//!    `PendingUplinkTimer` obligations (`pending_timer.is_some()`) are **never** evicted.
//! 2. **Monotonic generation tokens (`gen: u32`):** `next_gen` starts at `1`, advances on every
//!    slot allocation and on `clear()`, and never resets to `0`, so stale `P2pFallbackCheck`,
//!    `UplinkAckCheck`, and `AppOriginRetry` timers across reset/cancellation/reuse are ignored.
//! 3. **Pre-TX vs. Post-TX phase separation:** `DeferredInitial` (`0` wire TX sent so far)
//!    unconditionally rejects inbound wire `LINK_ACK`s, `AwaitingDirectP2pAck { peer_uid }`
//!    accepts strictly `sender_uid == peer_uid`, and `AwaitingAnchorAck` / `PostTxRetry`
//!    reject `p2p_fallback_from_peer` and enforce `dst_uid = None` permanently after fallback.
//! 4. **Commit-after-acceptance obligations (`AGENTS.md` §5.5):** both `SetTimer` and terminal
//!    `UplinkStatus` obligations remain stored in the slot until `OutputSink::push` returns `true`
//!    via `flush_obligations`.

use super::{NodeOutput, OutputSink, TimerId, UplinkDeliveryStatus};
use crate::dtn::Priority;

/// Admission error when all `N` slots hold active attempts or unaccepted output obligations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UplinkTableFull;

/// Locally scheduled timer obligation retained until `OutputSink::push(NodeOutput::SetTimer)` succeeds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PendingUplinkTimer {
    P2pFallback { at_ms: u64 },
    AckCheck { at_ms: u64, attempt: u8 },
    OriginRetry { at_ms: u64, attempt: u8 },
}

/// Explicit lifecycle phase for an in-flight or completed record uplink attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UplinkPhase {
    /// Deferred before any wire transmission (`PostBeaconSnoop` or busy radio before first TX).
    /// Zero frames have left the radio, so inbound wire `LINK_ACK`s are unconditionally rejected.
    DeferredInitial { next_attempt: u8 },
    /// Sent on RF as `DirectP2p` to `peer_uid`; waiting for peer `LINK_ACK` or `P2pFallbackCheck`.
    AwaitingDirectP2pAck { peer_uid: u32 },
    /// Sent on RF as anchor `AppUplink` on `attempt`; waiting for `LINK_ACK` or `UplinkAckCheck`.
    AwaitingAnchorAck { attempt: u8 },
    /// At least one anchor `AppUplink` has been transmitted on RF; waiting for `AppOriginRetry`
    /// while still accepting a late anchor `LINK_ACK` (`sender_uid != p2p_fallback_from_peer`).
    PostTxRetry { next_attempt: u8 },
    /// Terminal outcome reached; `status_emitted` flips to `true` only after `OutputSink` accepts.
    Terminal {
        status: UplinkDeliveryStatus,
        status_emitted: bool,
        last_attempt: u8,
    },
}

/// Single tracked record uplink attempt slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UplinkSlot {
    pub event_id: u32,
    pub gen: u32,
    pub priority: Priority,
    pub dst_uid: Option<u32>,
    pub record_id: [u8; 16],
    pub phase: UplinkPhase,
    /// Pending `NodeOutput::SetTimer` obligation awaiting `OutputSink` acceptance.
    pub pending_timer: Option<PendingUplinkTimer>,
    /// When `Some(peer_uid)`, this attempt already fell back from `DirectP2p` to anchor `AppUplink`,
    /// so `dst_uid` remains `None` and late `LINK_ACK`s from `peer_uid` are ignored.
    p2p_fallback_from_peer: Option<u32>,
}

impl UplinkSlot {
    /// Returns `true` iff this slot has completed all obligations and may be reclaimed for a new attempt.
    #[inline]
    pub const fn is_reusable(&self) -> bool {
        matches!(
            self.phase,
            UplinkPhase::Terminal {
                status_emitted: true,
                ..
            }
        ) && self.pending_timer.is_none()
    }

    #[inline]
    pub const fn p2p_fallback_peer(&self) -> Option<u32> {
        self.p2p_fallback_from_peer
    }
}

/// Action returned when `TimerId::P2pFallbackCheck` fires on a live `AwaitingDirectP2pAck` slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UplinkFallbackPlan {
    pub gen: u32,
    pub priority: Priority,
    pub record_id: [u8; 16],
}

/// Action returned when `TimerId::AppOriginRetry` matches a live `DeferredInitial` or `PostTxRetry` slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UplinkRetryPlan {
    pub gen: u32,
    pub priority: Priority,
    pub dst_uid: Option<u32>,
    pub record_id: [u8; 16],
}

/// Decision returned when `TimerId::UplinkAckCheck` fires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AckCheckDecision {
    /// Stale generation, already-acked, already-failed, non-anchor phase, or mismatched attempt: ignore.
    Ignored,
    /// Retry budget remaining: `PendingUplinkTimer::OriginRetry` stored on slot for `flush_obligations`.
    ScheduleRetry { next_attempt: u8, gen: u32 },
    /// Retry limit exhausted: slot transitioned to `Terminal { Failed, status_emitted: false }`.
    TerminalFailed,
}

/// Fixed-capacity, zero-heap single owner of in-flight and recently-terminal record uplink attempts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UplinkAttemptTable<const N: usize> {
    slots: [Option<UplinkSlot>; N],
    next_gen: u32,
}

impl<const N: usize> UplinkAttemptTable<N> {
    pub const fn new() -> Self {
        Self {
            slots: [None; N],
            next_gen: 1,
        }
    }

    /// True if any slot holds a live attempt or unemitted timer/terminal-status obligation
    /// (`DeferredInitial`, `PostTxRetry`, `PendingUplinkTimer`, or `Terminal { status_emitted: false }`).
    pub const fn has_pending_work(&self) -> bool {
        let mut i = 0;
        while i < N {
            if let Some(slot) = self.slots[i] {
                if !slot.is_reusable() {
                    return true;
                }
            }
            i += 1;
        }
        false
    }

    #[inline]
    fn alloc_gen(&mut self) -> u32 {
        let g = if self.next_gen == 0 { 1 } else { self.next_gen };
        let next = g.wrapping_add(1);
        self.next_gen = if next == 0 { 1 } else { next };
        g
    }

    /// Atomically clear all volatile uplink slots on `cold_boot()` / `reset()` while advancing
    /// `next_gen` monotonically so pre-reset timers remain permanently fenced.
    pub fn clear(&mut self) {
        let mut i = 0;
        while i < N {
            self.slots[i] = None;
            i += 1;
        }
        let _ = self.alloc_gen();
    }

    /// Current monotonic generation watermark (strictly `>= 1`).
    #[inline]
    pub const fn next_generation(&self) -> u32 {
        self.next_gen
    }

    /// Read-only lookup of the newest (highest-generation or active) slot for `event_id`.
    pub fn slot_for(&self, event_id: u32) -> Option<&UplinkSlot> {
        let mut best: Option<&UplinkSlot> = None;
        let mut i = 0;
        while i < N {
            if let Some(ref slot) = self.slots[i] {
                if slot.event_id == event_id {
                    let take = match best {
                        None => true,
                        Some(prev) => prev.is_reusable() && !slot.is_reusable(),
                    };
                    if take {
                        best = Some(slot);
                    }
                }
            }
            i += 1;
        }
        best
    }

    /// Read-only raw slot access for invariant inspection and bounded proofs.
    #[inline]
    pub const fn raw_slots(&self) -> &[Option<UplinkSlot>; N] {
        &self.slots
    }

    /// Returns `true` iff at least one slot is `None` or `Terminal { status_emitted: true }`
    /// with no pending timer obligation.
    pub fn can_admit_new(&self) -> bool {
        let mut i = 0;
        while i < N {
            match self.slots[i] {
                None => return true,
                Some(ref s) if s.is_reusable() => return true,
                Some(_) => {}
            }
            i += 1;
        }
        false
    }

    fn try_allocate_new_slot(&mut self) -> Result<(usize, u32), UplinkTableFull> {
        let mut i = 0;
        while i < N {
            if self.slots[i].is_none() {
                let gen = self.alloc_gen();
                return Ok((i, gen));
            }
            i += 1;
        }
        let mut j = 0;
        while j < N {
            if let Some(ref s) = self.slots[j] {
                if s.is_reusable() {
                    let gen = self.alloc_gen();
                    return Ok((j, gen));
                }
            }
            j += 1;
        }
        Err(UplinkTableFull)
    }

    fn find_slot_by_gen_mut(&mut self, event_id: u32, gen: u32) -> Option<&mut UplinkSlot> {
        if gen == 0 {
            return None;
        }
        let mut i = 0;
        while i < N {
            if let Some(ref s) = self.slots[i] {
                if s.event_id == event_id && s.gen == gen {
                    return self.slots[i].as_mut();
                }
            }
            i += 1;
        }
        None
    }

    /// Record an accepted `DirectP2p` transmission awaiting peer `LINK_ACK` or `P2pFallbackCheck`.
    /// Stores `PendingUplinkTimer::P2pFallback` inside the slot until `flush_obligations` succeeds.
    #[allow(clippy::too_many_arguments)]
    pub fn record_direct_p2p_sent(
        &mut self,
        event_id: u32,
        existing_gen: Option<u32>,
        priority: Priority,
        peer_uid: u32,
        record_id: [u8; 16],
        fallback_at_ms: u64,
    ) -> Result<u32, UplinkTableFull> {
        if let Some(gen) = existing_gen {
            if let Some(slot) = self.find_slot_by_gen_mut(event_id, gen) {
                if slot.p2p_fallback_from_peer.is_none() {
                    slot.priority = priority;
                    slot.dst_uid = Some(peer_uid);
                    slot.record_id = record_id;
                    slot.phase = UplinkPhase::AwaitingDirectP2pAck { peer_uid };
                    slot.pending_timer = Some(PendingUplinkTimer::P2pFallback {
                        at_ms: fallback_at_ms,
                    });
                    return Ok(gen);
                }
            }
        }
        let (idx, gen) = self.try_allocate_new_slot()?;
        self.slots[idx] = Some(UplinkSlot {
            event_id,
            gen,
            priority,
            dst_uid: Some(peer_uid),
            record_id,
            phase: UplinkPhase::AwaitingDirectP2pAck { peer_uid },
            pending_timer: Some(PendingUplinkTimer::P2pFallback {
                at_ms: fallback_at_ms,
            }),
            p2p_fallback_from_peer: None,
        });
        Ok(gen)
    }

    /// Record an accepted anchor `AppUplink` transmission awaiting `LINK_ACK` or `UplinkAckCheck`.
    /// Preserves `p2p_fallback_from_peer` and enforces `dst_uid = None` after a P2P fallback.
    #[allow(clippy::too_many_arguments)]
    pub fn record_anchor_sent(
        &mut self,
        event_id: u32,
        existing_gen: Option<u32>,
        priority: Priority,
        dst_uid: Option<u32>,
        attempt: u8,
        record_id: [u8; 16],
        ack_check_at_ms: u64,
    ) -> Result<u32, UplinkTableFull> {
        if let Some(gen) = existing_gen {
            if let Some(slot) = self.find_slot_by_gen_mut(event_id, gen) {
                let effective_dst = if slot.p2p_fallback_from_peer.is_some() {
                    None
                } else {
                    dst_uid
                };
                slot.priority = priority;
                slot.dst_uid = effective_dst;
                slot.record_id = record_id;
                slot.phase = UplinkPhase::AwaitingAnchorAck { attempt };
                slot.pending_timer = Some(PendingUplinkTimer::AckCheck {
                    at_ms: ack_check_at_ms,
                    attempt,
                });
                return Ok(gen);
            }
        }
        let (idx, gen) = self.try_allocate_new_slot()?;
        self.slots[idx] = Some(UplinkSlot {
            event_id,
            gen,
            priority,
            dst_uid,
            record_id,
            phase: UplinkPhase::AwaitingAnchorAck { attempt },
            pending_timer: Some(PendingUplinkTimer::AckCheck {
                at_ms: ack_check_at_ms,
                attempt,
            }),
            p2p_fallback_from_peer: None,
        });
        Ok(gen)
    }

    /// Schedule a pre-transmission `DeferredInitial` retry or post-transmission `PostTxRetry`.
    /// If the slot has never transmitted on RF yet (`existing_gen == None` or currently
    /// `DeferredInitial`), keeps `DeferredInitial` so pre-TX wire `LINK_ACK`s stay rejected.
    #[allow(clippy::too_many_arguments)]
    pub fn record_retry_scheduled(
        &mut self,
        event_id: u32,
        existing_gen: Option<u32>,
        priority: Priority,
        dst_uid: Option<u32>,
        next_attempt: u8,
        record_id: [u8; 16],
        retry_at_ms: u64,
    ) -> Result<u32, UplinkTableFull> {
        if let Some(gen) = existing_gen {
            if let Some(slot) = self.find_slot_by_gen_mut(event_id, gen) {
                let effective_dst = if slot.p2p_fallback_from_peer.is_some() {
                    None
                } else {
                    dst_uid
                };
                let already_sent = !matches!(slot.phase, UplinkPhase::DeferredInitial { .. });
                slot.priority = priority;
                slot.dst_uid = effective_dst;
                slot.record_id = record_id;
                slot.phase = if already_sent {
                    UplinkPhase::PostTxRetry { next_attempt }
                } else {
                    UplinkPhase::DeferredInitial { next_attempt }
                };
                slot.pending_timer = Some(PendingUplinkTimer::OriginRetry {
                    at_ms: retry_at_ms,
                    attempt: next_attempt,
                });
                return Ok(gen);
            }
        }
        let (idx, gen) = self.try_allocate_new_slot()?;
        self.slots[idx] = Some(UplinkSlot {
            event_id,
            gen,
            priority,
            dst_uid,
            record_id,
            phase: UplinkPhase::DeferredInitial { next_attempt },
            pending_timer: Some(PendingUplinkTimer::OriginRetry {
                at_ms: retry_at_ms,
                attempt: next_attempt,
            }),
            p2p_fallback_from_peer: None,
        });
        Ok(gen)
    }

    /// Release an untracked fallback slot when `wants_uplink_ack == false` after fallback TX succeeds.
    pub fn release_untracked_slot(&mut self, event_id: u32, gen: u32) {
        let mut i = 0;
        while i < N {
            if let Some(ref s) = self.slots[i] {
                if s.event_id == event_id
                    && s.gen == gen
                    && !matches!(
                        s.phase,
                        UplinkPhase::Terminal {
                            status_emitted: false,
                            ..
                        }
                    )
                {
                    self.slots[i] = None;
                    return;
                }
            }
            i += 1;
        }
    }

    /// Handle `TimerId::P2pFallbackCheck { event_id, gen }`.
    /// Fires strictly if `slot.gen == gen` and `slot.phase == AwaitingDirectP2pAck`;
    /// clears `dst_uid = None` and records `p2p_fallback_from_peer` so retries never bounce back.
    pub fn on_p2p_fallback_check(
        &mut self,
        event_id: u32,
        gen: u32,
        fallback_retry_at_ms: u64,
    ) -> Option<UplinkFallbackPlan> {
        let slot = self.find_slot_by_gen_mut(event_id, gen)?;
        if let UplinkPhase::AwaitingDirectP2pAck { peer_uid } = slot.phase {
            slot.p2p_fallback_from_peer = Some(peer_uid);
            slot.dst_uid = None;
            slot.phase = UplinkPhase::PostTxRetry { next_attempt: 0 };
            // Pre-populate a fallback retry obligation in case immediate TX is busy/rejected;
            // overwritten atomically by `record_anchor_sent` if immediate fallback TX succeeds.
            slot.pending_timer = Some(PendingUplinkTimer::OriginRetry {
                at_ms: fallback_retry_at_ms,
                attempt: 0,
            });
            return Some(UplinkFallbackPlan {
                gen,
                priority: slot.priority,
                record_id: slot.record_id,
            });
        }
        None
    }

    /// Handle `TimerId::UplinkAckCheck { event_id, attempt, gen }`.
    /// Fires **strictly** when `slot.gen == gen` and `slot.phase == AwaitingAnchorAck { attempt }`
    /// (never burning unsent retries in `DeferredInitial` or `PostTxRetry`).
    pub fn on_ack_check_timeout(
        &mut self,
        event_id: u32,
        attempt: u8,
        gen: u32,
        retry_limit: u8,
        retry_at_ms: u64,
    ) -> AckCheckDecision {
        let Some(slot) = self.find_slot_by_gen_mut(event_id, gen) else {
            return AckCheckDecision::Ignored;
        };
        let UplinkPhase::AwaitingAnchorAck { attempt: live } = slot.phase else {
            return AckCheckDecision::Ignored;
        };
        if live != attempt {
            return AckCheckDecision::Ignored;
        }
        if attempt < retry_limit {
            let next_attempt = attempt.saturating_add(1);
            slot.phase = UplinkPhase::PostTxRetry { next_attempt };
            slot.pending_timer = Some(PendingUplinkTimer::OriginRetry {
                at_ms: retry_at_ms,
                attempt: next_attempt,
            });
            AckCheckDecision::ScheduleRetry { next_attempt, gen }
        } else {
            slot.phase = UplinkPhase::Terminal {
                status: UplinkDeliveryStatus::Failed,
                status_emitted: false,
                last_attempt: attempt,
            };
            slot.pending_timer = None;
            AckCheckDecision::TerminalFailed
        }
    }

    /// Handle `TimerId::AppOriginRetry { event_id, attempt, gen }`.
    /// Fires strictly when `slot.gen == gen` and `slot.phase` is `DeferredInitial { next_attempt }`
    /// or `PostTxRetry { next_attempt }` with `next_attempt == attempt`.
    pub fn take_retry_if_due(
        &self,
        event_id: u32,
        attempt: u8,
        gen: u32,
    ) -> Option<UplinkRetryPlan> {
        if gen == 0 {
            return None;
        }
        let mut i = 0;
        while i < N {
            if let Some(ref slot) = self.slots[i] {
                if slot.event_id == event_id && slot.gen == gen {
                    match slot.phase {
                        UplinkPhase::DeferredInitial { next_attempt }
                        | UplinkPhase::PostTxRetry { next_attempt }
                            if next_attempt == attempt =>
                        {
                            return Some(UplinkRetryPlan {
                                gen: slot.gen,
                                priority: slot.priority,
                                dst_uid: slot.dst_uid,
                                record_id: slot.record_id,
                            });
                        }
                        _ => return None,
                    }
                }
            }
            i += 1;
        }
        None
    }

    /// Mark an active slot terminal `Failed` (at most once) when its stored record was evicted
    /// or all busy-radio retries were exhausted.
    pub fn mark_attempt_failed(&mut self, event_id: u32, gen: u32, last_attempt: u8) {
        if let Some(slot) = self.find_slot_by_gen_mut(event_id, gen) {
            if !matches!(slot.phase, UplinkPhase::Terminal { .. }) {
                slot.phase = UplinkPhase::Terminal {
                    status: UplinkDeliveryStatus::Failed,
                    status_emitted: false,
                    last_attempt,
                };
                slot.pending_timer = None;
            }
        }
    }

    /// Handle an inbound wire `LINK_ACK` addressed to this node from `sender_uid` for `event_id`.
    /// Returns `true` iff this ACK transitioned a live **transmitted** attempt into `Terminal { Acked }`.
    pub fn on_link_ack(&mut self, event_id: u32, sender_uid: u32) -> bool {
        let mut i = 0;
        while i < N {
            if let Some(ref mut slot) = self.slots[i] {
                if slot.event_id == event_id {
                    match slot.phase {
                        // Never transmitted on RF yet: reject all inbound ACKs!
                        UplinkPhase::DeferredInitial { .. } => {}
                        UplinkPhase::AwaitingDirectP2pAck { peer_uid } => {
                            if sender_uid == peer_uid {
                                slot.phase = UplinkPhase::Terminal {
                                    status: UplinkDeliveryStatus::Acked,
                                    status_emitted: false,
                                    last_attempt: 0,
                                };
                                slot.pending_timer = None;
                                return true;
                            }
                        }
                        UplinkPhase::AwaitingAnchorAck { .. } | UplinkPhase::PostTxRetry { .. } => {
                            if slot.p2p_fallback_from_peer != Some(sender_uid) {
                                slot.phase = UplinkPhase::Terminal {
                                    status: UplinkDeliveryStatus::Acked,
                                    status_emitted: false,
                                    last_attempt: 0,
                                };
                                slot.pending_timer = None;
                                return true;
                            }
                        }
                        UplinkPhase::Terminal { .. } => {}
                    }
                }
            }
            i += 1;
        }
        false
    }

    /// Flush both pending `NodeOutput::SetTimer` obligations and pending terminal
    /// `NodeOutput::UplinkStatus` notifications, committing each obligation **only**
    /// after `out.push(...)` returns `true` (`AGENTS.md` §5.5).
    pub fn flush_obligations(&mut self, out: &mut dyn OutputSink) {
        let mut i = 0;
        while i < N {
            if let Some(ref mut slot) = self.slots[i] {
                if let Some(pending) = slot.pending_timer {
                    let output = match pending {
                        PendingUplinkTimer::P2pFallback { at_ms } => NodeOutput::SetTimer {
                            at_ms,
                            timer_id: TimerId::P2pFallbackCheck {
                                event_id: slot.event_id,
                                gen: slot.gen,
                            },
                        },
                        PendingUplinkTimer::AckCheck { at_ms, attempt } => NodeOutput::SetTimer {
                            at_ms,
                            timer_id: TimerId::UplinkAckCheck {
                                event_id: slot.event_id,
                                attempt,
                                gen: slot.gen,
                            },
                        },
                        PendingUplinkTimer::OriginRetry { at_ms, attempt } => {
                            NodeOutput::SetTimer {
                                at_ms,
                                timer_id: TimerId::AppOriginRetry {
                                    event_id: slot.event_id,
                                    attempt,
                                    gen: slot.gen,
                                },
                            }
                        }
                    };
                    if out.push(output) {
                        slot.pending_timer = None;
                    }
                }
                if let UplinkPhase::Terminal {
                    status,
                    status_emitted: false,
                    last_attempt,
                } = slot.phase
                {
                    if out.push(NodeOutput::UplinkStatus {
                        event_id: slot.event_id,
                        status,
                    }) {
                        slot.phase = UplinkPhase::Terminal {
                            status,
                            status_emitted: true,
                            last_attempt,
                        };
                    }
                }
            }
            i += 1;
        }
    }

    /// Returns `true` iff any slot is actively waiting on RF for a `LINK_ACK` (`AwaitingDirectP2pAck` or `AwaitingAnchorAck`).
    pub fn has_awaiting_rx_ack(&self) -> bool {
        let mut i = 0;
        while i < N {
            if let Some(ref slot) = self.slots[i] {
                if matches!(
                    slot.phase,
                    UplinkPhase::AwaitingDirectP2pAck { .. }
                        | UplinkPhase::AwaitingAnchorAck { .. }
                ) {
                    return true;
                }
            }
            i += 1;
        }
        false
    }

    /// Maximum active retry attempt across all slots (for Quint `node_agent` ITF parity).
    pub fn max_pending_retry_attempt(&self) -> u8 {
        let mut max_att = 0u8;
        let mut i = 0;
        while i < N {
            if let Some(ref slot) = self.slots[i] {
                let att = match slot.phase {
                    UplinkPhase::AwaitingDirectP2pAck { .. } => 0,
                    UplinkPhase::DeferredInitial { next_attempt } => next_attempt,
                    UplinkPhase::AwaitingAnchorAck { attempt } => attempt,
                    UplinkPhase::PostTxRetry { next_attempt } => next_attempt,
                    UplinkPhase::Terminal {
                        status: UplinkDeliveryStatus::Failed,
                        last_attempt,
                        ..
                    } => last_attempt,
                    UplinkPhase::Terminal {
                        status: UplinkDeliveryStatus::Acked,
                        ..
                    } => 0,
                };
                if att > max_att {
                    max_att = att;
                }
            }
            i += 1;
        }
        max_att
    }
}

impl<const N: usize> Default for UplinkAttemptTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Deferred P2 DTN record reference waiting for `TimerId::DtnDrain` (body lives in `ScopedRecordStore`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeferredRecordItem {
    pub event_id: u32,
    pub priority: Priority,
    pub dst_uid: Option<u32>,
    pub record_id: [u8; 16],
}

/// Option-backed bounded table of DTN-deferred P2 `RecordTx` handles (zero raw byte copies).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeferredRecordTable<const N: usize> {
    slots: [Option<DeferredRecordItem>; N],
}

impl<const N: usize> DeferredRecordTable<N> {
    pub const fn new() -> Self {
        Self { slots: [None; N] }
    }

    pub const fn is_empty(&self) -> bool {
        let mut i = 0;
        while i < N {
            if self.slots[i].is_some() {
                return false;
            }
            i += 1;
        }
        true
    }

    pub fn clear(&mut self) {
        let mut i = 0;
        while i < N {
            self.slots[i] = None;
            i += 1;
        }
    }

    /// Store a deferred record handle in the first empty slot (returns `false` if full).
    pub fn push(
        &mut self,
        event_id: u32,
        priority: Priority,
        dst_uid: Option<u32>,
        record_id: [u8; 16],
    ) -> bool {
        let mut i = 0;
        while i < N {
            if self.slots[i].is_none() {
                self.slots[i] = Some(DeferredRecordItem {
                    event_id,
                    priority,
                    dst_uid,
                    record_id,
                });
                return true;
            }
            i += 1;
        }
        false
    }

    /// Remove and return the deferred record handle matching `event_id`.
    pub fn take_by_event_id(&mut self, event_id: u32) -> Option<DeferredRecordItem> {
        let mut i = 0;
        while i < N {
            if let Some(item) = self.slots[i] {
                if item.event_id == event_id {
                    self.slots[i] = None;
                    return Some(item);
                }
            }
            i += 1;
        }
        None
    }
}

impl<const N: usize> Default for DeferredRecordTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::AgentOutputBuf;

    #[test]
    fn pending_status_survives_full_8_slot_table_saturation_and_rejects_9th_submission() {
        // Reproduces Astra P0 Probe #1 directly on the production 8-slot table.
        let mut tbl = UplinkAttemptTable::<8>::new();
        let mut sink_ok = AgentOutputBuf::<16>::new();
        for eid in 1..=8u32 {
            tbl.record_anchor_sent(
                eid,
                None,
                Priority::P1Standard,
                None,
                0,
                [eid as u8; 16],
                1_500,
            )
            .expect("admit 1..=8");
            tbl.flush_obligations(&mut sink_ok);
            sink_ok.clear();
        }
        // Acknowledge event 1, then reject its terminal status at a 0-capacity sink.
        assert!(tbl.on_link_ack(1, 999));
        let mut full_sink = AgentOutputBuf::<0>::new();
        tbl.flush_obligations(&mut full_sink);

        // Attempt to submit event 9 while all 8 slots carry live attempts or unemitted status:
        // MUST fail closed with backpressure instead of evicting event 1!
        assert!(!tbl.can_admit_new());
        assert_eq!(
            tbl.record_anchor_sent(9, None, Priority::P1Standard, None, 0, [9u8; 16], 2_000),
            Err(UplinkTableFull)
        );

        // Restore output acceptance -> event 1's Acked status is emitted intact!
        tbl.flush_obligations(&mut sink_ok);
        assert!(sink_ok.iter().any(|o| matches!(
            o,
            NodeOutput::UplinkStatus {
                event_id: 1,
                status: UplinkDeliveryStatus::Acked
            }
        )));
        // Now slot 0 is reusable (`status_emitted == true`), so event 9 succeeds!
        assert!(tbl.can_admit_new());
        assert!(tbl
            .record_anchor_sent(9, None, Priority::P1Standard, None, 0, [9u8; 16], 2_500)
            .is_ok());
    }

    #[test]
    fn clear_and_same_event_id_reuse_rejects_old_generation_callbacks() {
        // Reproduces Astra P0 Probe #2: send event 9 attempt 0 -> clear -> reuse event 9 attempt 0 -> deliver old timeout.
        let mut tbl = UplinkAttemptTable::<8>::new();
        let old_gen = tbl
            .record_anchor_sent(9, None, Priority::P1Standard, None, 0, [0x11; 16], 1_500)
            .unwrap();
        let mut out = AgentOutputBuf::<8>::new();
        tbl.flush_obligations(&mut out);
        out.clear();

        tbl.clear();
        let new_gen = tbl
            .record_anchor_sent(9, None, Priority::P1Standard, None, 0, [0x22; 16], 3_500)
            .unwrap();
        assert_ne!(old_gen, new_gen);
        tbl.flush_obligations(&mut out);
        out.clear();

        // Deliver old timeout from before `clear()` -> MUST be Ignored!
        assert_eq!(
            tbl.on_ack_check_timeout(9, 0, old_gen, 2, 4_000),
            AckCheckDecision::Ignored
        );
        assert_eq!(
            tbl.slot_for(9).unwrap().phase,
            UplinkPhase::AwaitingAnchorAck { attempt: 0 }
        );

        // Current generation timeout fires normally.
        assert_eq!(
            tbl.on_ack_check_timeout(9, 0, new_gen, 2, 4_500),
            AckCheckDecision::ScheduleRetry {
                next_attempt: 1,
                gen: new_gen
            }
        );
    }

    #[test]
    fn pre_transmission_deferred_initial_rejects_all_wire_acks() {
        // Reproduces Astra P0 Probe #3: unsent deferred uplink rejects ACKs from any sender.
        let mut tbl = UplinkAttemptTable::<4>::new();
        let gen = tbl
            .record_retry_scheduled(55, None, Priority::P1Standard, None, 0, [0x55; 16], 1_200)
            .unwrap();
        assert!(!tbl.on_link_ack(55, 1));
        assert!(!tbl.on_link_ack(55, 20));
        assert_eq!(
            tbl.on_ack_check_timeout(55, 0, gen, 2, 1_800),
            AckCheckDecision::Ignored
        );

        // Even a second busy deferral before first TX stays in `DeferredInitial` and rejects ACKs!
        let _ = tbl
            .record_retry_scheduled(
                55,
                Some(gen),
                Priority::P1Standard,
                None,
                1,
                [0x55; 16],
                1_900,
            )
            .unwrap();
        assert!(!tbl.on_link_ack(55, 1));

        // Once actually transmitted on anchor, transitioning to PostTxRetry DOES accept late anchor ACK.
        let _ = tbl
            .record_anchor_sent(
                55,
                Some(gen),
                Priority::P1Standard,
                None,
                1,
                [0x55; 16],
                2_500,
            )
            .unwrap();
        assert_eq!(
            tbl.on_ack_check_timeout(55, 1, gen, 2, 3_200),
            AckCheckDecision::ScheduleRetry {
                next_attempt: 2,
                gen
            }
        );
        assert!(tbl.on_link_ack(55, 1));
    }

    #[test]
    fn p2p_fallback_fences_old_peer_ack_retains_timer_obligation_and_never_bounces_back() {
        let mut tbl = UplinkAttemptTable::<4>::new();
        let rid = [0x55u8; 16];
        let mut full = AgentOutputBuf::<0>::new();
        let mut out = AgentOutputBuf::<8>::new();

        // Timer rejected on initial DirectP2p -> retained in `pending_timer` until sink accepts!
        let gen = tbl
            .record_direct_p2p_sent(100, None, Priority::P1Standard, 20, rid, 1_450)
            .unwrap();
        tbl.flush_obligations(&mut full);
        assert!(tbl.slot_for(100).unwrap().pending_timer.is_some());
        tbl.flush_obligations(&mut out);
        assert!(tbl.slot_for(100).unwrap().pending_timer.is_none());
        assert!(out.iter().any(|o| matches!(
            o,
            NodeOutput::SetTimer {
                at_ms: 1_450,
                timer_id: TimerId::P2pFallbackCheck {
                    event_id: 100,
                    gen: g
                }
            } if *g == gen
        )));
        out.clear();

        // Wrong peer ACK while awaiting peer 20 must be ignored
        assert!(!tbl.on_link_ack(100, 99));

        // DirectP2p times out -> fallback to anchor (clears dst_uid = None, records fallback peer 20)
        let fb = tbl
            .on_p2p_fallback_check(100, gen, 1_900)
            .expect("P2pFallbackCheck must fire");
        assert_eq!(fb.record_id, rid);
        assert!(tbl.on_p2p_fallback_check(100, gen, 1_900).is_none());

        // Even if caller passes Some(20), record_anchor_sent keeps dst_uid == None (no P2P bounce!)
        tbl.record_anchor_sent(
            100,
            Some(gen),
            Priority::P1Standard,
            Some(20),
            0,
            rid,
            2_500,
        )
        .unwrap();
        let slot = tbl.slot_for(100).unwrap();
        assert_eq!(slot.dst_uid, None);
        assert_eq!(slot.phase, UplinkPhase::AwaitingAnchorAck { attempt: 0 });

        // Late ACK from timed-out DirectP2p peer 20 must be ignored after fallback
        assert!(!tbl.on_link_ack(100, 20));
        // Anchor ACK (uid = 1) confirms the uplink exactly once
        assert!(tbl.on_link_ack(100, 1));
        assert!(!tbl.on_link_ack(100, 1));
    }
}

// ---------------------------------------------------------------------------
// Layer-2 Vertical Protocol-Action Handlers (narrow borrows + `ActionSink`)
// Zero `&mut AnchorBeaconedAgent`, zero `.slot(...)` / `find_anchor_idx` reach-ins.
// ---------------------------------------------------------------------------

use crate::agent::cursor_handoff::CursorHandoffOwner;
use crate::agent::link_tpc::{decode_single_radio_tpc_snr_qdb, LinkTpcOwner};
use crate::agent::radio_session::{ActionSink, TxAdmissionMode, TxRequest};
use crate::agent::{
    decode_concentrator_adr_tpc, PhyLeaseToken, PostTxRxIntent, ReadyTxFrame, TxPurpose,
    TxTrafficClass, DIRECT_P2P_SUBTYPE_LINK_ACK,
};
use crate::codec::{encode_frame, FrameHeader, HeaderProfile, MsgType, MAX_INNER_MTU};
use crate::reconcile::NodeRoleKind;
use crate::toa::PhyModulation;
use crate::wire_intent::DecodedLinkAck;

/// Read-only context for encoding and emitting a `LINK_ACK`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LinkAckTxCtx {
    pub node_uid: u32,
    pub active_epoch: u16,
    pub is_concentrator: bool,
}

/// Parameters for one outbound `LINK_ACK` frame.
#[derive(Clone, Copy)]
pub(crate) struct LinkAckTx {
    pub dst_uid: u32,
    pub event_id: u32,
    pub head_seq: u32,
    pub is_direct_p2p: bool,
    pub rx1_token: PhyLeaseToken,
    pub adr_tpc_byte: u8,
}

/// Encode and submit a `LINK_ACK` via `ActionSink`.
pub(crate) fn send_link_ack(ctx: &LinkAckTxCtx, tx: LinkAckTx, sink: &mut impl ActionSink) {
    let mut body = [0u8; 10];
    body[0] = DIRECT_P2P_SUBTYPE_LINK_ACK;
    body[1..5].copy_from_slice(&tx.event_id.to_le_bytes());
    body[5..9].copy_from_slice(&tx.head_seq.to_le_bytes());
    body[9] = tx.adr_tpc_byte;
    let body_len = if ctx.is_concentrator || tx.adr_tpc_byte != 0 {
        10
    } else {
        9
    };
    let hdr = FrameHeader {
        msg_type: MsgType::DirectP2p as u8,
        proto_ver: 1,
        src_node: ctx.node_uid,
        dst_node: tx.dst_uid,
        epoch: ctx.active_epoch,
        flags_suite: if tx.is_direct_p2p { 0x01 } else { 0x00 },
        scope_id: None,
    };
    let mut frame = [0u8; MAX_INNER_MTU];
    let Ok(len) = encode_frame(HeaderProfile::Baseline, &hdr, &body[..body_len], &mut frame) else {
        return;
    };
    let Ok(ready) = ReadyTxFrame::new(
        tx.rx1_token,
        TxTrafficClass::ControlSync,
        Some(tx.dst_uid),
        PostTxRxIntent::PreservePrior,
        &frame[..len],
    ) else {
        return;
    };
    let req = TxRequest::new(TxPurpose::LinkAck, ready, TxAdmissionMode::QueueIfBusy);
    let _ = sink.submit_tx(req, sink.now_ms());
}

/// Apply closed-loop TPC/ADR feedback strictly for live, matching-peer `LINK_ACK`s.
pub(crate) fn apply_link_ack_tpc_feedback(
    link_tpc: &mut LinkTpcOwner,
    acked_live: bool,
    src_node: u32,
    is_conc: bool,
    adr_tpc_byte: Option<u8>,
) {
    if !acked_live || src_node != link_tpc.active_peer() || !link_tpc.awaiting_unicast_ack() {
        link_tpc.ignore_stale_or_wrong_peer_ack();
        return;
    }
    if is_conc {
        if !link_tpc.is_concentrator_peer() {
            let _ = link_tpc.switch_peer(src_node, true);
        } else if adr_tpc_byte.is_some() {
            let _ = link_tpc.observe_uplink_snr_ack(0);
        } else {
            let _ = link_tpc.observe_ack_no_uplink_snr();
        }
        return;
    }
    if let Some(obs_snr_qdb) = adr_tpc_byte.and_then(decode_single_radio_tpc_snr_qdb) {
        let _ = link_tpc.observe_uplink_snr_ack(obs_snr_qdb);
    } else {
        let _ = link_tpc.observe_ack_no_uplink_snr();
    }
}

/// Read-only context for `LINK_ACK` RX handling.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LinkAckRxCtx {
    pub node_uid: u32,
    pub node_idx: u16,
    pub role: NodeRoleKind,
    pub enable_tpc: bool,
    pub micro_upstream_cell_id: Option<u32>,
    pub last_ma_sync_sched_ms: u64,
}

/// Post-`on_rx_link_ack` follow-up actions for the thin caller glue.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct LinkAckOutcome {
    pub acked_live: bool,
    pub reward_cell_id: Option<u32>,
    pub concentrator_adr: Option<(u8, u8)>,
    pub schedule_ma_upstream_sync_at: Option<u64>,
}

/// Bridges `&mut impl ActionSink` to `&mut dyn OutputSink` for `UplinkAttemptTable::flush_obligations`.
struct ActionSinkAsOutput<'a, S: ActionSink>(&'a mut S);

impl<S: ActionSink> OutputSink for ActionSinkAsOutput<'_, S> {
    fn push(&mut self, output: NodeOutput) -> bool {
        self.0.emit_output(output)
    }
}

/// Narrow mutable sub-owners for `on_rx_link_ack`.
pub(crate) struct LinkAckRxState<'a, const N: usize> {
    pub uplinks: &'a mut UplinkAttemptTable<N>,
    pub cursor_handoff: &'a mut CursorHandoffOwner,
    pub link_tpc: &'a mut LinkTpcOwner,
}

fn apply_addressed_link_ack<const N: usize>(
    ctx: &LinkAckRxCtx,
    src_node: u32,
    decoded: DecodedLinkAck,
    state: &mut LinkAckRxState<'_, N>,
    sink: &mut impl ActionSink,
    outcome: &mut LinkAckOutcome,
) {
    let acked_live = state.uplinks.on_link_ack(decoded.event_id, src_node);
    outcome.acked_live = acked_live;
    if acked_live {
        state
            .uplinks
            .flush_obligations(&mut ActionSinkAsOutput(sink));
    }
    let target = state.cursor_handoff.link_ack_target_by_uid(src_node);
    let is_conc = target.is_some_and(|(_, c)| c);
    if ctx.enable_tpc {
        apply_link_ack_tpc_feedback(
            state.link_tpc,
            acked_live,
            src_node,
            is_conc,
            decoded.adr_tpc_byte,
        );
    }
    let Some((cid, is_conc)) = target else {
        return;
    };
    outcome.reward_cell_id = Some(cid);
    if is_conc {
        if let Some(adr_byte) = decoded.adr_tpc_byte {
            let (tier, backoff_cb) = decode_concentrator_adr_tpc(adr_byte);
            outcome.concentrator_adr = Some((tier, (backoff_cb / 200) as u8));
        }
    }
    if decoded.head_seq > 0 {
        state
            .cursor_handoff
            .record_link_ack_progress_by_uid(src_node, decoded.head_seq);
    }
}

/// Narrow-borrow `LINK_ACK` RX handler (zero `&mut AnchorBeaconedAgent`, zero `.slot`).
pub(crate) fn on_rx_link_ack<const N: usize>(
    ctx: &LinkAckRxCtx,
    now_ms: u64,
    hdr: &FrameHeader,
    decoded: DecodedLinkAck,
    mut state: LinkAckRxState<'_, N>,
    sink: &mut impl ActionSink,
) -> LinkAckOutcome {
    let mut outcome = LinkAckOutcome::default();
    if hdr.dst_node == ctx.node_uid {
        apply_addressed_link_ack(ctx, hdr.src_node, decoded, &mut state, sink, &mut outcome);
    }
    if decoded.head_seq == 0 || ctx.role != NodeRoleKind::MicroAnchor {
        return outcome;
    }
    let Some(up_cid) = ctx.micro_upstream_cell_id else {
        return outcome;
    };
    let needs_sync =
        state
            .cursor_handoff
            .micro_upstream_needs_sync(up_cid, hdr.src_node, decoded.head_seq);
    if needs_sync && now_ms.saturating_sub(ctx.last_ma_sync_sched_ms) >= 3_000 {
        let delay = 1_200 + ((ctx.node_idx as u64 * 173) % 2_500);
        outcome.schedule_ma_upstream_sync_at = Some(now_ms.saturating_add(delay));
    }
    outcome
}

/// Read-only timer parameters for `on_timer_uplink_ack_check`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct AckCheckTimerCtx {
    pub event_id: u32,
    pub attempt: u8,
    pub gen: u32,
    pub now_ms: u64,
    pub node_idx: u16,
    pub uplink_retry_limit: u8,
    pub enable_tpc: bool,
}

/// Narrow-borrow `TimerId::UplinkAckCheck` handler (takes `&mut impl ActionSink`).
pub(crate) fn on_timer_uplink_ack_check<const N: usize>(
    ctx: AckCheckTimerCtx,
    uplinks: &mut UplinkAttemptTable<N>,
    link_tpc: &mut LinkTpcOwner,
    sink: &mut impl ActionSink,
) -> bool {
    let backoff = 350 + ((ctx.node_idx as u64 * 131 + ctx.attempt as u64 * 257) % 1_100);
    let decision = uplinks.on_ack_check_timeout(
        ctx.event_id,
        ctx.attempt,
        ctx.gen,
        ctx.uplink_retry_limit,
        ctx.now_ms.saturating_add(backoff),
    );
    if matches!(decision, AckCheckDecision::Ignored) {
        return false;
    }
    if ctx.enable_tpc {
        let _ = link_tpc.observe_missed_ack();
    }
    uplinks.flush_obligations(&mut ActionSinkAsOutput(sink));
    true
}

// =============================================================================
// Uplink Origination, Encoding, AppUplink RX & Retry Timers (Slice 5c-2b)
// =============================================================================

#[inline]
pub(crate) const fn priority_to_tx_class(priority: Priority) -> TxTrafficClass {
    match priority {
        Priority::P0Sos => TxTrafficClass::P0,
        Priority::P1Standard => TxTrafficClass::P1,
        Priority::P2Backfill => TxTrafficClass::P2,
    }
}

#[inline]
pub(crate) const fn uplink_rx1_freq_phy(
    uplink_tok: PhyLeaseToken,
    working_freq_hz: u32,
    base_phy: PhyModulation,
) -> (u32, PhyModulation) {
    match uplink_tok {
        PhyLeaseToken::ConcentratorUplink { phy, freq_hz } => (freq_hz, phy),
        _ => (working_freq_hz, base_phy),
    }
}

pub(crate) fn compute_record_ack_wait_ms(
    region: crate::regulatory::SimRegime,
    uplink_tok: PhyLeaseToken,
    rx1_phy: PhyModulation,
    tx_len: usize,
) -> u64 {
    let rx1_bundle_toa = crate::toa::phy_toa_ms_ceil(rx1_phy, MAX_INNER_MTU);
    if matches!(uplink_tok, PhyLeaseToken::ConcentratorUplink { .. }) {
        let extra_bundle = if rx1_bundle_toa <= 400 {
            u64::from(rx1_bundle_toa)
        } else {
            0
        };
        u64::from(crate::toa::phy_toa_ms_ceil(rx1_phy, tx_len))
            .saturating_add(u64::from(crate::toa::phy_toa_ms_ceil(rx1_phy, 32)))
            .saturating_add(extra_bundle)
            .saturating_add(180)
            .max(350)
    } else if region == crate::regulatory::SimRegime::Eu868 {
        u64::from(rx1_bundle_toa)
            .saturating_mul(2)
            .saturating_add(300)
            .max(650)
    } else {
        650
    }
}

/// Preflight minimum `IndexOnly` wire fit against the selected uplink PHY MTU.
pub(crate) fn preflight_uplink_fit(
    phy_mtu: usize,
    is_direct_p2p: bool,
    has_scope_key: bool,
    index: &crate::records::RecordIndex,
) -> bool {
    if phy_mtu == 0 {
        return true;
    }
    let profile = if is_direct_p2p && index.is_encrypted() && has_scope_key {
        HeaderProfile::ScopedAead
    } else {
        HeaderProfile::Baseline
    };
    let hdr_off = if is_direct_p2p {
        crate::codec::DIRECT_P2P_DATA_HDR_LEN
    } else {
        crate::codec::APP_UPLINK_HDR_LEN
    };
    let max_body_payload = profile
        .max_payload()
        .min(phy_mtu.saturating_sub(profile.header_len()))
        .min(MAX_INNER_MTU);
    max_body_payload >= hdr_off + 1 + index.wire_len()
}

/// Normalize a caller-provided `RecordIndex` (origin, timestamp, record_id, inline flag).
pub(crate) fn prepare_uplink_index(
    node_uid: u32,
    now_ms: u64,
    mut index: crate::records::RecordIndex,
    body_len: usize,
    crypto: &impl crate::identity::CryptoHash,
) -> crate::records::RecordIndex {
    if index.origin_uid == 0 {
        index.origin_uid = node_uid;
    }
    if index.ts_delta_ms == 0 {
        index.ts_delta_ms = (now_ms as u32).min(super::MAX_EPOCH_TS_DELTA_MS.saturating_sub(1));
    }
    if index.record_id == [0u8; 16] {
        index.record_id = crate::records::RecordIndex::compute_record_id(
            index.origin_uid,
            index.kind,
            index.scope_id,
            index.key,
            index.version,
            crypto,
        );
    }
    index.body_len = body_len.min(u16::MAX as usize) as u16;
    if body_len <= crate::records::INLINE_BODY_MAX_LEN {
        index.flags |= crate::records::RECORD_FLAG_INLINE_BODY;
    }
    index
}

/// Build the post-TX RX listen disposition for an originated uplink frame.
#[derive(Clone, Copy)]
pub(crate) struct UplinkPostTxRxCtx {
    pub is_always_on: bool,
    pub is_direct_p2p: bool,
    pub needs_body_serve_rx: bool,
    pub wants_uplink_ack: bool,
    pub region: crate::regulatory::SimRegime,
    pub working_freq_hz: u32,
    pub base_phy: PhyModulation,
    pub uplink_tok: PhyLeaseToken,
    pub rx1_freq: u32,
    pub rx1_phy: PhyModulation,
    pub tx_len: usize,
}

pub(crate) fn build_uplink_post_tx_rx(ctx: UplinkPostTxRxCtx) -> PostTxRxIntent {
    if ctx.is_always_on {
        return PostTxRxIntent::PreservePrior;
    }
    if ctx.needs_body_serve_rx {
        return PostTxRxIntent::fixed(
            ctx.working_freq_hz,
            ctx.base_phy,
            super::BODY_SERVE_RX_LISTEN_MS,
        );
    }
    if ctx.is_direct_p2p {
        return PostTxRxIntent::OpenWorking {
            freq_hz: ctx.working_freq_hz,
            phy: ctx.base_phy,
            min_duration_ms: 0,
            toa_plus_ms: Some(450),
        };
    }
    if ctx.wants_uplink_ack {
        return PostTxRxIntent::OpenWorking {
            freq_hz: ctx.rx1_freq,
            phy: ctx.rx1_phy,
            min_duration_ms: compute_record_ack_wait_ms(
                ctx.region,
                ctx.uplink_tok,
                ctx.rx1_phy,
                ctx.tx_len,
            ),
            toa_plus_ms: Some(450),
        };
    }
    PostTxRxIntent::PreservePrior
}

/// Encoded uplink wire frame metadata returned by `encode_direct_p2p_uplink` / `encode_anchor_app_uplink`.
#[derive(Clone, Copy)]
pub(crate) struct EncodedUplinkFrame {
    pub tx_len: usize,
    pub dst_uid_wire: u32,
    pub sent_index_only: bool,
    pub pending_wire_nonce: Option<u32>,
}

/// Context for encoding a `DirectP2p` or `AppUplink` record frame.
#[derive(Clone, Copy)]
pub(crate) struct UplinkEncodeCtx {
    pub node_uid: u32,
    pub active_epoch: u16,
    pub is_infra_role: bool,
    pub phy_mtu: usize,
    pub event_id: u32,
    pub priority: Priority,
    pub dst_uid: u32,
}

#[allow(clippy::too_many_arguments)]
fn seal_or_encode_direct_p2p_frame(
    ctx: UplinkEncodeCtx,
    index: &crate::records::RecordIndex,
    p2p_body: &[u8],
    sent_index_only: bool,
    scope_key: Option<[u8; 32]>,
    nonce_guard: &crate::crypto::RebootNonceGuard,
    crypto: &impl crate::crypto::AeadCipher,
    frame: &mut [u8; MAX_INNER_MTU],
) -> Option<EncodedUplinkFrame> {
    if let (true, Some(key)) = (index.is_encrypted(), scope_key) {
        let (next_counter, nonce) = nonce_guard.peek_next_wire_nonce().ok()?;
        let hdr = FrameHeader {
            msg_type: MsgType::DirectP2p as u8,
            proto_ver: crate::wire_intent::PROTO_VER_SCOPED_AEAD,
            src_node: ctx.node_uid,
            dst_node: ctx.dst_uid,
            epoch: ctx.active_epoch,
            flags_suite: crate::crypto::CipherSuite::X25519ChaCha20Poly1305 as u8,
            scope_id: Some(index.scope_id),
        };
        let tx_len = crate::crypto::seal_frame_header(
            HeaderProfile::ScopedAead,
            &hdr,
            nonce,
            &key,
            p2p_body,
            frame,
            crypto,
        )
        .ok()?;
        return Some(EncodedUplinkFrame {
            tx_len,
            dst_uid_wire: ctx.dst_uid,
            sent_index_only,
            pending_wire_nonce: Some(next_counter),
        });
    }
    let hdr = FrameHeader {
        msg_type: MsgType::DirectP2p as u8,
        proto_ver: crate::wire_intent::PROTO_VER_BASELINE,
        src_node: ctx.node_uid,
        dst_node: ctx.dst_uid,
        epoch: ctx.active_epoch,
        flags_suite: 0x01,
        scope_id: None,
    };
    let tx_len = encode_frame(HeaderProfile::Baseline, &hdr, p2p_body, frame).ok()?;
    Some(EncodedUplinkFrame {
        tx_len,
        dst_uid_wire: ctx.dst_uid,
        sent_index_only,
        pending_wire_nonce: None,
    })
}

/// Encode a `DirectP2p` record frame (`ScopedAead` when key is available, else `Baseline`).
pub(crate) fn encode_direct_p2p_uplink(
    ctx: UplinkEncodeCtx,
    index: &crate::records::RecordIndex,
    body: &[u8],
    scope_key: Option<[u8; 32]>,
    nonce_guard: &crate::crypto::RebootNonceGuard,
    crypto: &impl crate::crypto::AeadCipher,
    frame: &mut [u8; MAX_INNER_MTU],
) -> Option<EncodedUplinkFrame> {
    let profile = if index.is_encrypted() && scope_key.is_some() {
        HeaderProfile::ScopedAead
    } else {
        HeaderProfile::Baseline
    };
    let mut p2p_body = [0u8; MAX_INNER_MTU];
    let max_body_payload = if ctx.phy_mtu > 0 {
        profile
            .max_payload()
            .min(ctx.phy_mtu.saturating_sub(profile.header_len()))
    } else {
        profile.max_payload()
    }
    .min(p2p_body.len());
    let hdr_off = crate::codec::DIRECT_P2P_DATA_HDR_LEN;
    if max_body_payload < hdr_off + 1 + index.wire_len() {
        return None;
    }
    p2p_body[0] = super::DIRECT_P2P_SUBTYPE_DATA;
    p2p_body[1..5].copy_from_slice(&ctx.event_id.to_le_bytes());
    let pf = super::priority_to_u8(ctx.priority);
    p2p_body[5..9]
        .copy_from_slice(&crate::codec::pack_ts_prio(index.ts_delta_ms, pf).to_le_bytes());
    let max_inline_slice = max_body_payload
        .saturating_sub(hdr_off)
        .saturating_sub(1 + index.wire_len())
        .min(crate::records::INLINE_BODY_MAX_LEN);
    let sent_index_only = body.len() > max_inline_slice;
    let inline_slice: &[u8] = if sent_index_only { &[] } else { body };
    let rec_len = crate::records::encode_inline_record(
        index,
        inline_slice,
        &mut p2p_body[hdr_off..max_body_payload],
    )
    .ok()?;
    seal_or_encode_direct_p2p_frame(
        ctx,
        index,
        &p2p_body[..hdr_off + rec_len],
        sent_index_only,
        scope_key,
        nonce_guard,
        crypto,
        frame,
    )
}

/// Encode a `Baseline` `AppUplink` record frame addressed to an anchor/broadcast target.
pub(crate) fn encode_anchor_app_uplink(
    ctx: UplinkEncodeCtx,
    index: &crate::records::RecordIndex,
    body: &[u8],
    frame: &mut [u8; MAX_INNER_MTU],
) -> Option<EncodedUplinkFrame> {
    let mut up_body = [0u8; MAX_INNER_MTU];
    let max_up_body = if ctx.phy_mtu > 0 {
        HeaderProfile::Baseline.max_payload().min(
            ctx.phy_mtu
                .saturating_sub(HeaderProfile::Baseline.header_len()),
        )
    } else {
        HeaderProfile::Baseline.max_payload()
    }
    .min(up_body.len());
    let hdr_off = crate::codec::APP_UPLINK_HDR_LEN;
    if max_up_body < hdr_off + 1 + index.wire_len() {
        return None;
    }
    let mut up_hdr = [0u8; crate::codec::APP_UPLINK_HDR_LEN];
    crate::codec::AppUplinkHeader {
        event_id: ctx.event_id,
        ts_delta_ms: index.ts_delta_ms,
        prio_flags: super::priority_to_u8(ctx.priority),
    }
    .encode(&mut up_hdr);
    up_body[..hdr_off].copy_from_slice(&up_hdr);
    let max_inline_slice = max_up_body
        .saturating_sub(hdr_off)
        .saturating_sub(1 + index.wire_len())
        .min(crate::records::INLINE_BODY_MAX_LEN);
    let sent_index_only = body.len() > max_inline_slice;
    let inline_slice: &[u8] = if sent_index_only { &[] } else { body };
    let rec_len = crate::records::encode_inline_record(
        index,
        inline_slice,
        &mut up_body[hdr_off..max_up_body],
    )
    .ok()?;
    let flags_suite = if !ctx.is_infra_role {
        0x01 | super::FLAG_BUNDLE_UPLINK
    } else {
        0x01
    };
    let hdr = FrameHeader {
        msg_type: MsgType::AppUplink as u8,
        proto_ver: crate::wire_intent::PROTO_VER_BASELINE,
        src_node: ctx.node_uid,
        dst_node: ctx.dst_uid,
        epoch: ctx.active_epoch,
        flags_suite,
        scope_id: None,
    };
    let tx_len = encode_frame(
        HeaderProfile::Baseline,
        &hdr,
        &up_body[..hdr_off + rec_len],
        frame,
    )
    .ok()?;
    Some(EncodedUplinkFrame {
        tx_len,
        dst_uid_wire: ctx.dst_uid,
        sent_index_only,
        pending_wire_nonce: None,
    })
}

/// Resolve the RX1 `PhyLeaseToken` and `adr_tpc_byte` for an anchor replying with `LINK_ACK`.
pub(crate) fn resolve_rx1_ack_token(
    cfg: &super::AnchorAgentConfig,
    rx_freq_hz: u32,
    rx_phy: PhyModulation,
    snr_db_x4: i16,
) -> (PhyLeaseToken, u8) {
    if cfg.is_concentrator && (rx_freq_hz != cfg.working_freq_hz || rx_phy != cfg.base_phy) {
        return (
            PhyLeaseToken::ConcentratorRx1 {
                phy: rx_phy,
                freq_hz: rx_freq_hz,
            },
            crate::agent::encode_concentrator_adr_tpc(cfg.region, snr_db_x4),
        );
    }
    if !cfg.is_concentrator && cfg.enable_tpc {
        return (
            PhyLeaseToken::Base,
            crate::agent::link_tpc::encode_single_radio_tpc_snr_byte(snr_db_x4),
        );
    }
    (PhyLeaseToken::Base, 0)
}

/// Deduplicated record-store fetch copying a stored record body into a stack buffer for retry/drain.
pub(crate) fn fetch_stored_record_copy<const R: usize, const A: usize>(
    store: &crate::records::ScopedRecordStore<R, A>,
    record_id: &[u8; 16],
) -> Option<(
    crate::records::RecordIndex,
    [u8; crate::records::MAX_RECORD_BODY_BYTES],
    usize,
)> {
    store.get(record_id).map(|(idx, body)| {
        let mut buf = [0u8; crate::records::MAX_RECORD_BODY_BYTES];
        let n = body.len().min(crate::records::MAX_RECORD_BODY_BYTES);
        buf[..n].copy_from_slice(&body[..n]);
        (*idx, buf, n)
    })
}

/// Retry parameters returned by `on_timer_app_origin_retry` / `on_timer_p2p_fallback_check`.
/// Body bytes are copied into the caller-supplied `body_buf` to keep the return value compact.
pub(crate) struct RetryOriginPlan {
    pub event_id: u32,
    pub existing_gen: Option<u32>,
    pub priority: Priority,
    pub dst_uid: Option<u32>,
    pub attempt: u8,
    pub index: crate::records::RecordIndex,
    pub body_len: usize,
}

/// Narrow-borrow `TimerId::AppOriginRetry` handler.
pub(crate) fn on_timer_app_origin_retry<const N: usize, const R: usize, const A: usize>(
    event_id: u32,
    attempt: u8,
    gen: u32,
    uplinks: &mut UplinkAttemptTable<N>,
    record_store: &crate::records::ScopedRecordStore<R, A>,
    body_buf: &mut [u8; crate::records::MAX_RECORD_BODY_BYTES],
    sink: &mut impl ActionSink,
) -> Option<RetryOriginPlan> {
    let plan = uplinks.take_retry_if_due(event_id, attempt, gen)?;
    if let Some((index, buf, body_len)) = fetch_stored_record_copy(record_store, &plan.record_id) {
        body_buf[..body_len].copy_from_slice(&buf[..body_len]);
        return Some(RetryOriginPlan {
            event_id,
            existing_gen: Some(plan.gen),
            priority: plan.priority,
            dst_uid: plan.dst_uid,
            attempt,
            index,
            body_len,
        });
    }
    uplinks.mark_attempt_failed(event_id, plan.gen, attempt);
    uplinks.flush_obligations(&mut ActionSinkAsOutput(sink));
    None
}

/// Outcome of `on_timer_p2p_fallback_check`.
pub(crate) enum P2pFallbackTimerOutcome {
    FinishRxListen,
    Retry(RetryOriginPlan),
    EvictedTerminal,
}

/// Read-only timer parameters for `on_timer_p2p_fallback_check`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct P2pFallbackTimerCtx {
    pub event_id: u32,
    pub gen: u32,
    pub now_ms: u64,
    pub node_idx: u16,
    pub enable_tpc: bool,
}

/// Narrow-borrow `TimerId::P2pFallbackCheck` handler.
pub(crate) fn on_timer_p2p_fallback_check<const N: usize, const R: usize, const A: usize>(
    ctx: P2pFallbackTimerCtx,
    uplinks: &mut UplinkAttemptTable<N>,
    link_tpc: &mut LinkTpcOwner,
    record_store: &crate::records::ScopedRecordStore<R, A>,
    body_buf: &mut [u8; crate::records::MAX_RECORD_BODY_BYTES],
    sink: &mut impl ActionSink,
) -> P2pFallbackTimerOutcome {
    let fallback_retry_at = ctx
        .now_ms
        .saturating_add(350)
        .saturating_add((ctx.node_idx as u64 * 131) % 1_100);
    let Some(plan) = uplinks.on_p2p_fallback_check(ctx.event_id, ctx.gen, fallback_retry_at) else {
        return P2pFallbackTimerOutcome::FinishRxListen;
    };
    if ctx.enable_tpc {
        let _ = link_tpc.timeout_restore();
    }
    if let Some((index, buf, body_len)) = fetch_stored_record_copy(record_store, &plan.record_id) {
        body_buf[..body_len].copy_from_slice(&buf[..body_len]);
        return P2pFallbackTimerOutcome::Retry(RetryOriginPlan {
            event_id: ctx.event_id,
            existing_gen: Some(plan.gen),
            priority: plan.priority,
            dst_uid: None,
            attempt: 0,
            index,
            body_len,
        });
    }
    uplinks.mark_attempt_failed(ctx.event_id, plan.gen, 0);
    uplinks.flush_obligations(&mut ActionSinkAsOutput(sink));
    P2pFallbackTimerOutcome::EvictedTerminal
}

/// Read-only timer parameters for `on_timer_dtn_drain`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct DtnDrainCtx {
    pub now_ms: u64,
    pub p2_defer_backoff_ms: u64,
    pub sim_duration_ms: u64,
}

/// Narrow-borrow `TimerId::DtnDrain` handler.
pub(crate) fn on_timer_dtn_drain<const N: usize, const R: usize, const A: usize>(
    ctx: DtnDrainCtx,
    dtn_drain_timer: &mut super::sync_schedule::SingleFlightTimer,
    reg: &mut super::regulatory_gate::RegulatoryGate,
    deferred_records: &mut DeferredRecordTable<N>,
    record_store: &crate::records::ScopedRecordStore<R, A>,
    body_buf: &mut [u8; crate::records::MAX_RECORD_BODY_BYTES],
    sink: &mut impl ActionSink,
) -> Option<RetryOriginPlan> {
    if !dtn_drain_timer.try_fire_or_unarmed(ctx.now_ms) {
        return None;
    }
    if let Some(item) = reg.pop_dtn_admitted(sink.util_pct()) {
        let def = deferred_records.take_by_event_id(item.event_id)?;
        let (index, buf, body_len) = fetch_stored_record_copy(record_store, &def.record_id)?;
        body_buf[..body_len].copy_from_slice(&buf[..body_len]);
        return Some(RetryOriginPlan {
            event_id: def.event_id,
            existing_gen: None,
            priority: def.priority,
            dst_uid: def.dst_uid,
            attempt: 0,
            index,
            body_len,
        });
    }
    let within_sim = ctx.sim_duration_ms == 0
        || ctx.now_ms.saturating_add(ctx.p2_defer_backoff_ms) < ctx.sim_duration_ms;
    if !reg.dtn_queue_is_empty() && within_sim {
        let next_at = ctx.now_ms.saturating_add(ctx.p2_defer_backoff_ms);
        if dtn_drain_timer.try_arm_earlier(ctx.now_ms, next_at) {
            let _ = sink.set_timer(next_at, TimerId::DtnDrain);
        }
    }
    None
}

// =============================================================================
// Vertical Layer-2 Record Origination & AppUplink RX Handlers (Slice 5c-2b)
// =============================================================================

/// Typed parameters for a single record uplink attempt (replaces 9 positional args).
pub(crate) struct RecordTxAttempt<'a> {
    pub event_id: u32,
    pub existing_gen: Option<u32>,
    pub priority: Priority,
    pub dst: Option<u32>,
    pub index: crate::records::RecordIndex,
    pub body: &'a [u8],
    pub attempt: u8,
}

/// Read-only context for `prepare_uplink_tx` and `complete_uplink_tx`.
#[derive(Clone, Copy)]
pub(crate) struct UplinkOrigCtx {
    pub now_ms: u64,
    pub join_time_ms: u64,
    pub node_uid: u32,
    pub node_idx: u16,
    pub active_epoch: u16,
    pub role: NodeRoleKind,
    pub region: crate::regulatory::SimRegime,
    pub is_infra_role: bool,
    pub is_always_on: bool,
    pub is_spammer: bool,
    pub enable_uplink_ack: bool,
    pub enable_cell_tdma: bool,
    pub uplink_retry_limit: u8,
    pub p2_defer_backoff_ms: u64,
    pub p2_suppress_util_pct: u8,
    pub working_freq_hz: u32,
    pub base_phy: PhyModulation,
    pub util_pct: u8,
    pub rtc_valid: bool,
    pub in_post_beacon_snoop: bool,
    pub rx_until_ms: u64,
    pub is_direct_p2p: bool,
    pub uplink_tok: PhyLeaseToken,
    pub phy_mtu: usize,
    pub target_uid: u32,
    pub scope_key: Option<[u8; 32]>,
    pub in_amnesia_sleep: bool,
}

/// Narrow mutable sub-owners for `prepare_uplink_tx`.
pub(crate) struct UplinkOrigState<'a, const N: usize, const R: usize, const A: usize> {
    pub uplinks: &'a mut UplinkAttemptTable<N>,
    pub deferred_records: &'a mut DeferredRecordTable<N>,
    pub record_store: &'a mut crate::records::ScopedRecordStore<R, A>,
    pub reg: &'a mut super::regulatory_gate::RegulatoryGate,
    pub nonce_guard: &'a crate::crypto::RebootNonceGuard,
    pub stats: &'a mut super::AgentStats,
    pub dtn_drain_timer: &'a mut super::sync_schedule::SingleFlightTimer,
}

/// Fully encoded, DTN-reserved uplink metadata ready for Layer-1 `try_transmit_no_queue`.
/// Encoded wire bytes are written into the caller-supplied `frame_out` buffer.
pub(crate) struct PreparedUplinkTx {
    pub dtn_res: super::regulatory_gate::DtnReservation,
    pub rx1_phy: PhyModulation,
    pub wants_uplink_ack: bool,
    pub needs_tracking: bool,
    pub index: crate::records::RecordIndex,
    pub encoded: EncodedUplinkFrame,
    pub post_tx_rx: PostTxRxIntent,
}

fn defer_or_retry_dtn_exhaustion<const N: usize, const R: usize, const A: usize>(
    ctx: &UplinkOrigCtx,
    req: &RecordTxAttempt<'_>,
    record_id: [u8; 16],
    toa_ms: u32,
    state: &mut UplinkOrigState<'_, N, R, A>,
    sink: &mut impl ActionSink,
) -> bool {
    let can_defer_p2 = !ctx.is_spammer
        && req.priority == Priority::P2Backfill
        && req.existing_gen.is_none()
        && state.reg.enqueue_dtn(
            ctx.rtc_valid,
            req.priority,
            toa_ms as u16,
            req.event_id,
            ctx.now_ms,
        );
    if can_defer_p2 {
        let _ = state
            .deferred_records
            .push(req.event_id, req.priority, req.dst, record_id);
        let drain_at = ctx.now_ms.saturating_add(ctx.p2_defer_backoff_ms);
        if state.dtn_drain_timer.try_arm_earlier(ctx.now_ms, drain_at) {
            let _ = sink.set_timer(drain_at, TimerId::DtnDrain);
        }
        return !ctx.is_always_on && ctx.in_amnesia_sleep;
    }
    let Some(gen) = req.existing_gen else {
        return false;
    };
    if req.attempt < ctx.uplink_retry_limit {
        let backoff = 350 + ((ctx.node_idx as u64 * 131 + req.attempt as u64 * 257) % 1_100);
        let _ = state.uplinks.record_retry_scheduled(
            req.event_id,
            Some(gen),
            req.priority,
            req.dst,
            req.attempt.saturating_add(1),
            record_id,
            ctx.now_ms.saturating_add(backoff),
        );
    } else {
        state
            .uplinks
            .mark_attempt_failed(req.event_id, gen, req.attempt);
    }
    state
        .uplinks
        .flush_obligations(&mut ActionSinkAsOutput(sink));
    false
}

/// Named abort reason returned by [`prepare_uplink_tx`] when no TX is emitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UplinkPrepAbort {
    Silent,
    WakeFromAmnesia,
}

fn validate_and_store_uplink_record<const N: usize, const R: usize, const A: usize>(
    ctx: &UplinkOrigCtx,
    req: &RecordTxAttempt<'_>,
    state: &mut UplinkOrigState<'_, N, R, A>,
    crypto: &impl crate::identity::CryptoHash,
    sink: &mut impl ActionSink,
) -> Result<(crate::records::RecordIndex, bool, bool), UplinkPrepAbort> {
    if ctx.now_ms < ctx.join_time_ms {
        return Err(UplinkPrepAbort::Silent);
    }
    if req.body.len() > crate::records::MAX_RECORD_BODY_BYTES {
        state.stats.app_payload_exceeds_mtu = state.stats.app_payload_exceeds_mtu.saturating_add(1);
        if let Some(gen) = req.existing_gen {
            state
                .uplinks
                .mark_attempt_failed(req.event_id, gen, req.attempt);
            state
                .uplinks
                .flush_obligations(&mut ActionSinkAsOutput(sink));
        }
        return Err(UplinkPrepAbort::Silent);
    }
    let wants_uplink_ack = !ctx.is_infra_role
        && !ctx.is_spammer
        && ctx.enable_uplink_ack
        && matches!(req.priority, Priority::P0Sos | Priority::P1Standard);
    let needs_tracking = !ctx.is_spammer && (ctx.is_direct_p2p || wants_uplink_ack);
    if req.existing_gen.is_none() && needs_tracking && !state.uplinks.can_admit_new() {
        state.stats.ctrl_queue_full_drops = state.stats.ctrl_queue_full_drops.saturating_add(1);
        return Err(UplinkPrepAbort::Silent);
    }
    if !preflight_uplink_fit(
        ctx.phy_mtu,
        ctx.is_direct_p2p,
        ctx.scope_key.is_some(),
        &req.index,
    ) {
        state.stats.app_payload_exceeds_mtu = state.stats.app_payload_exceeds_mtu.saturating_add(1);
        if let Some(gen) = req.existing_gen {
            state
                .uplinks
                .mark_attempt_failed(req.event_id, gen, req.attempt);
            state
                .uplinks
                .flush_obligations(&mut ActionSinkAsOutput(sink));
        }
        return Err(UplinkPrepAbort::Silent);
    }
    let index = prepare_uplink_index(ctx.node_uid, ctx.now_ms, req.index, req.body.len(), crypto);
    if req.existing_gen.is_none() {
        let policy = if index.is_latest_wins() {
            crate::records::StorePolicy::LatestWins
        } else {
            crate::records::StorePolicy::AppendOnly
        };
        let tier = super::record_retention_tier(
            req.priority,
            &index,
            Some(crate::records::TrustedRecordWitness::mint_for_verified_source()),
        );
        let _ = state.record_store.insert(index, req.body, policy, tier);
    }
    Ok((index, wants_uplink_ack, needs_tracking))
}

/// Phase 1 of record uplink origination: preflight, store, TDMA/DTN deferral, and frame encode.
pub(crate) fn prepare_uplink_tx<const N: usize, const R: usize, const A: usize>(
    ctx: &UplinkOrigCtx,
    req: &RecordTxAttempt<'_>,
    state: &mut UplinkOrigState<'_, N, R, A>,
    crypto: &(impl crate::identity::CryptoHash + crate::crypto::AeadCipher),
    frame_out: &mut [u8; MAX_INNER_MTU],
    sink: &mut impl ActionSink,
) -> Result<PreparedUplinkTx, UplinkPrepAbort> {
    let (index, wants_uplink_ack, needs_tracking) =
        validate_and_store_uplink_record(ctx, req, state, crypto, sink)?;
    let (rx1_freq, rx1_phy) =
        uplink_rx1_freq_phy(ctx.uplink_tok, ctx.working_freq_hz, ctx.base_phy);
    if ctx.enable_cell_tdma
        && ctx.role == NodeRoleKind::BatteryLeaf
        && !ctx.is_spammer
        && ctx.in_post_beacon_snoop
    {
        let jitter =
            ((ctx.node_idx as u64).wrapping_mul(43) + (req.attempt as u64).wrapping_mul(97)) % 240;
        let retry_at = ctx.rx_until_ms.saturating_add(40).saturating_add(jitter);
        let _ = state.uplinks.record_retry_scheduled(
            req.event_id,
            req.existing_gen,
            req.priority,
            req.dst,
            req.attempt,
            index.record_id,
            retry_at,
        );
        state
            .uplinks
            .flush_obligations(&mut ActionSinkAsOutput(sink));
        return Err(UplinkPrepAbort::Silent);
    }
    let approx_len = (req.body.len() + index.wire_len() + 36).min(MAX_INNER_MTU);
    let toa_ms = crate::toa::phy_toa_ms_ceil(ctx.base_phy, approx_len);
    let eff_util = if ctx.util_pct
        >= ctx
            .p2_suppress_util_pct
            .min(crate::dtn::P2_UTIL_SUPPRESS_PCT)
    {
        crate::dtn::P2_UTIL_SUPPRESS_PCT
    } else {
        ctx.util_pct
    };
    let Some(dtn_res) =
        state
            .reg
            .admit_dtn(ctx.now_ms, ctx.rtc_valid, req.priority, toa_ms, eff_util)
    else {
        if ctx.is_spammer {
            state.stats.spam_rejected = state.stats.spam_rejected.saturating_add(1);
        }
        let wake = defer_or_retry_dtn_exhaustion(ctx, req, index.record_id, toa_ms, state, sink);
        return Err(if wake {
            UplinkPrepAbort::WakeFromAmnesia
        } else {
            UplinkPrepAbort::Silent
        });
    };
    let enc_ctx = UplinkEncodeCtx {
        node_uid: ctx.node_uid,
        active_epoch: ctx.active_epoch,
        is_infra_role: ctx.is_infra_role,
        phy_mtu: ctx.phy_mtu,
        event_id: req.event_id,
        priority: req.priority,
        dst_uid: ctx.target_uid,
    };
    let encoded = if ctx.is_direct_p2p {
        encode_direct_p2p_uplink(
            enc_ctx,
            &index,
            req.body,
            ctx.scope_key,
            state.nonce_guard,
            crypto,
            frame_out,
        )
    } else {
        encode_anchor_app_uplink(enc_ctx, &index, req.body, frame_out)
    };
    let Some(encoded) = encoded else {
        dtn_res.rollback(state.reg);
        state.stats.app_payload_exceeds_mtu = state.stats.app_payload_exceeds_mtu.saturating_add(1);
        if let Some(gen) = req.existing_gen {
            state
                .uplinks
                .mark_attempt_failed(req.event_id, gen, req.attempt);
            state
                .uplinks
                .flush_obligations(&mut ActionSinkAsOutput(sink));
        }
        return Err(UplinkPrepAbort::Silent);
    };
    let post_tx_rx = build_uplink_post_tx_rx(UplinkPostTxRxCtx {
        is_always_on: ctx.is_always_on,
        is_direct_p2p: ctx.is_direct_p2p,
        needs_body_serve_rx: !ctx.is_always_on && encoded.sent_index_only,
        wants_uplink_ack,
        region: ctx.region,
        working_freq_hz: ctx.working_freq_hz,
        base_phy: ctx.base_phy,
        uplink_tok: ctx.uplink_tok,
        rx1_freq,
        rx1_phy,
        tx_len: encoded.tx_len,
    });
    Ok(PreparedUplinkTx {
        dtn_res,
        rx1_phy,
        wants_uplink_ack,
        needs_tracking,
        index,
        encoded,
        post_tx_rx,
    })
}

/// Narrow mutable sub-owners for `complete_uplink_tx`.
pub(crate) struct UplinkCompleteState<'a, const N: usize> {
    pub reg: &'a mut super::regulatory_gate::RegulatoryGate,
    pub nonce_guard: &'a mut crate::crypto::RebootNonceGuard,
    pub uplinks: &'a mut UplinkAttemptTable<N>,
}

fn handle_rejected_uplink_tx<const N: usize>(
    ctx: &UplinkOrigCtx,
    req: &RecordTxAttempt<'_>,
    prep: PreparedUplinkTx,
    reason: super::tx_scheduler::TxRejectReason,
    state: UplinkCompleteState<'_, N>,
    sink: &mut impl ActionSink,
) {
    prep.dtn_res.rollback(state.reg);
    if matches!(reason, super::tx_scheduler::TxRejectReason::OutputRejected)
        && req.existing_gen.is_none()
    {
        return;
    }
    let retryable = !ctx.is_spammer
        && (reason != super::tx_scheduler::TxRejectReason::RegulatoryBlocked
            || req.existing_gen.is_some());
    if !retryable || (!prep.needs_tracking && req.existing_gen.is_none()) {
        return;
    }
    let effective_limit = ctx.uplink_retry_limit.saturating_add(u8::from(
        reason == super::tx_scheduler::TxRejectReason::RadioBusy,
    ));
    if req.attempt < effective_limit {
        let backoff = 350 + ((ctx.node_idx as u64 * 131 + req.attempt as u64 * 257) % 1_100);
        let _ = state.uplinks.record_retry_scheduled(
            req.event_id,
            req.existing_gen,
            req.priority,
            req.dst,
            req.attempt.saturating_add(1),
            prep.index.record_id,
            ctx.now_ms.saturating_add(backoff),
        );
        state
            .uplinks
            .flush_obligations(&mut ActionSinkAsOutput(sink));
    } else if let Some(gen) = req.existing_gen {
        state
            .uplinks
            .mark_attempt_failed(req.event_id, gen, req.attempt);
        state
            .uplinks
            .flush_obligations(&mut ActionSinkAsOutput(sink));
    }
}

/// Phase 2 of record uplink origination: commit or roll back after Layer-1 TX submission.
pub(crate) fn complete_uplink_tx<const N: usize>(
    ctx: &UplinkOrigCtx,
    req: &RecordTxAttempt<'_>,
    prep: PreparedUplinkTx,
    tx_result: Result<super::TxReceipt, super::tx_scheduler::TxRejectReason>,
    state: UplinkCompleteState<'_, N>,
    sink: &mut impl ActionSink,
) -> bool {
    let actual_toa = match tx_result {
        Err(reason) => {
            handle_rejected_uplink_tx(ctx, req, prep, reason, state, sink);
            return false;
        }
        Ok(super::TxReceipt { toa_ms, .. }) => toa_ms,
    };

    if let Some(next_counter) = prep.encoded.pending_wire_nonce {
        state.nonce_guard.commit_wire_nonce(next_counter);
    }
    prep.dtn_res.commit();

    if ctx.is_direct_p2p {
        let fallback_at_ms = ctx.now_ms.saturating_add(actual_toa).saturating_add(450);
        let _ = state.uplinks.record_direct_p2p_sent(
            req.event_id,
            req.existing_gen,
            req.priority,
            prep.encoded.dst_uid_wire,
            prep.index.record_id,
            fallback_at_ms,
        );
        state
            .uplinks
            .flush_obligations(&mut ActionSinkAsOutput(sink));
        return true;
    }
    let needs_body_serve_rx = !ctx.is_always_on && prep.encoded.sent_index_only;
    let ack_wait_ms = if needs_body_serve_rx {
        actual_toa.saturating_add(2_600)
    } else {
        compute_record_ack_wait_ms(
            ctx.region,
            ctx.uplink_tok,
            prep.rx1_phy,
            prep.encoded.tx_len,
        )
        .max(actual_toa.saturating_add(450))
    };
    if prep.wants_uplink_ack {
        let _ = state.uplinks.record_anchor_sent(
            req.event_id,
            req.existing_gen,
            req.priority,
            req.dst,
            req.attempt,
            prep.index.record_id,
            ctx.now_ms.saturating_add(ack_wait_ms),
        );
        state
            .uplinks
            .flush_obligations(&mut ActionSinkAsOutput(sink));
    } else if let Some(gen) = req.existing_gen {
        state.uplinks.release_untracked_slot(req.event_id, gen);
    }
    true
}

/// Read-only context for `on_rx_app_uplink`.
#[derive(Clone, Copy)]
pub(crate) struct AppUplinkRxCtx {
    pub now_ms: u64,
    pub rx_freq_hz: u32,
    pub rx_phy: PhyModulation,
    pub snr_db_x4: i16,
    pub node_uid: u32,
    pub node_idx: u16,
    pub role: NodeRoleKind,
    pub is_infra_role: bool,
    pub enable_sync_circuit: bool,
    pub enable_uplink_ack: bool,
    pub enable_fast_backbone: bool,
    pub inter_anchor_sync_interval_s: u64,
    pub last_inter_anchor_sync_ms: u64,
    pub micro_upstream_cell_id: Option<u32>,
}

/// Narrow mutable sub-owners for `on_rx_app_uplink`.
pub(crate) struct AppUplinkRxState<'a, const R: usize, const A: usize> {
    pub join_admission: &'a crate::discovery::JoinAdmissionTable<16>,
    pub mailbox: &'a mut [Option<crate::mailbox::MailboxSlot>; crate::mailbox::MAX_MAILBOXES],
    pub mailbox_bloom: &'a mut crate::mailbox::RecipientBloom64,
    pub cell_interest_bloom: &'a mut crate::mailbox::RecipientBloom64,
    pub record_store: &'a mut crate::records::ScopedRecordStore<R, A>,
    pub cursor_handoff: &'a CursorHandoffOwner,
    pub stats: &'a mut super::AgentStats,
}

/// Post-`on_rx_app_uplink` follow-up actions for the thin caller glue.
#[derive(Clone, Copy, Default)]
pub(crate) struct AppUplinkRxOutcome {
    pub rejected_spam: bool,
    pub enqueue_body_fetch: bool,
    pub delivered_inline: bool,
    pub stored_record_id: Option<[u8; 16]>,
    pub track_mmr: bool,
    pub send_ack: Option<(PhyLeaseToken, u8)>,
    pub schedule_inter_anchor_at: Option<u64>,
    pub forward_micro_to_uid: Option<u32>,
}

/// Narrow-borrow `AppUplink` RX handler (zero `&mut AnchorBeaconedAgent`, zero `.slot`).
pub(crate) fn on_rx_app_uplink<const R: usize, const A: usize>(
    cfg: &super::AnchorAgentConfig,
    ctx: &AppUplinkRxCtx,
    hdr: &FrameHeader,
    decoded: crate::wire_intent::DecodedAppUplink<'_>,
    state: AppUplinkRxState<'_, R, A>,
) -> AppUplinkRxOutcome {
    let mut outcome = AppUplinkRxOutcome::default();
    let up = decoded.header;
    let idx = decoded.index;
    let rec_body = decoded.record_body;
    let is_hilltop = ctx.role == NodeRoleKind::HilltopAnchor;
    let is_target = hdr.dst_node == ctx.node_uid;
    let is_uplink = (hdr.flags_suite & super::FLAG_BUNDLE_UPLINK) != 0;

    if is_hilltop && is_uplink {
        let tier = state.join_admission.lookup_tier(hdr.src_node);
        let is_p0 = super::u8_to_priority(up.prio_flags) == Priority::P0Sos;
        if !crate::mailbox::insert_mailbox_generic(
            state.mailbox,
            hdr.src_node,
            hdr.dst_node as u64,
            is_p0,
            tier,
        ) {
            state.stats.spam_rejected = state.stats.spam_rejected.saturating_add(1);
            outcome.rejected_spam = true;
            return outcome;
        }
        if hdr.dst_node != u32::MAX && hdr.dst_node != 0 {
            state.mailbox_bloom.insert(hdr.dst_node as u64);
        }
    }

    let needs_body_fetch = !idx.is_tombstone() && rec_body.len() < idx.body_len as usize;
    if needs_body_fetch {
        let is_addressed = idx.has_recipient() && idx.recipient_tag == ctx.node_uid;
        let should_fetch =
            is_target || is_addressed || (ctx.is_infra_role && hdr.dst_node == u32::MAX);
        outcome.enqueue_body_fetch = should_fetch && !state.record_store.contains(&idx.record_id);
    } else {
        let policy = if idx.is_latest_wins() {
            crate::records::StorePolicy::LatestWins
        } else {
            crate::records::StorePolicy::AppendOnly
        };
        let trusted = if hdr.proto_ver == crate::wire_intent::PROTO_VER_SCOPED_AEAD
            || state.join_admission.lookup_tier(hdr.src_node)
                == crate::mailbox::RepTier::Allowlisted
        {
            Some(crate::records::TrustedRecordWitness::mint_for_verified_source())
        } else {
            None
        };
        let tier =
            super::record_retention_tier(super::u8_to_priority(up.prio_flags), &idx, trusted);
        let _ = state.record_store.insert(idx, rec_body, policy, tier);
        outcome.stored_record_id = Some(idx.record_id);
        outcome.delivered_inline = true;
        if idx.has_recipient() && idx.recipient_tag != 0 {
            state.mailbox_bloom.insert(idx.recipient_tag as u64);
        }
    }

    if is_hilltop && ctx.enable_sync_circuit {
        state.cell_interest_bloom.insert(hdr.src_node as u64);
        if hdr.dst_node != u32::MAX && hdr.dst_node != 0 {
            state.cell_interest_bloom.insert(hdr.dst_node as u64);
        }
    }
    outcome.track_mmr =
        (ctx.is_infra_role || ctx.role == NodeRoleKind::MobileFerry) && !needs_body_fetch;
    if ctx.is_infra_role && is_uplink {
        plan_infra_uplink_followups(
            cfg,
            ctx,
            hdr,
            up.prio_flags,
            needs_body_fetch,
            state.cursor_handoff,
            &mut outcome,
        );
    }
    outcome
}

fn plan_infra_uplink_followups(
    cfg: &super::AnchorAgentConfig,
    ctx: &AppUplinkRxCtx,
    hdr: &FrameHeader,
    prio_flags: u8,
    needs_body_fetch: bool,
    cursor_handoff: &CursorHandoffOwner,
    outcome: &mut AppUplinkRxOutcome,
) {
    let is_target = hdr.dst_node == ctx.node_uid;
    let is_hilltop = ctx.role == NodeRoleKind::HilltopAnchor;
    let is_micro = ctx.role == NodeRoleKind::MicroAnchor;
    if !needs_body_fetch
        && ctx.enable_uplink_ack
        && is_target
        && matches!(
            super::u8_to_priority(prio_flags),
            Priority::P0Sos | Priority::P1Standard
        )
    {
        outcome.send_ack = Some(resolve_rx1_ack_token(
            cfg,
            ctx.rx_freq_hz,
            ctx.rx_phy,
            ctx.snr_db_x4,
        ));
    }
    if is_hilltop && !ctx.enable_fast_backbone {
        let min_gap = ctx
            .inter_anchor_sync_interval_s
            .saturating_mul(1_000)
            .max(6_000);
        if ctx.now_ms.saturating_sub(ctx.last_inter_anchor_sync_ms) >= min_gap {
            let delay = 300 + ((ctx.node_idx as u64 * 430) % 2_000);
            outcome.schedule_inter_anchor_at = Some(ctx.now_ms.saturating_add(delay));
        }
        return;
    }
    if is_micro && is_target && !cursor_handoff.is_tracked_hilltop_uid(hdr.src_node) {
        if let Some(up_cid) = ctx.micro_upstream_cell_id {
            outcome.forward_micro_to_uid =
                Some(cursor_handoff.peer_uid_for_cell(up_cid).unwrap_or(up_cid));
        }
    }
}
