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
