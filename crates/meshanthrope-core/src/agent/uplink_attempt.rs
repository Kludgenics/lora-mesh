//! Single-owner uplink attempt, DirectP2p fallback, retry, and terminal-status FSM
//! (`MA-61 Slice 3` ↔ `formal/quint/uplink_fallback.qnt`).
//!
//! Replaces the loose-boolean `PendingUplink` struct (`occupied`, `acked`, `is_direct_p2p`,
//! raw `(payload, payload_len)`, `Option<record_id>`) with an explicit sum-type phase FSM
//! (`UplinkPhase`), a private-field bounded byte buffer (`BoundedUplinkBytes<64>`), and
//! option-backed fixed tables (`UplinkAttemptTable<N>`, `DeferredAppTable<N>`).
//!
//! Wire ACK policy note: `DIRECT_P2P_SUBTYPE_LINK_ACK` carries `(src_node, dst_node, event_id,
//! head_seq)` without an attempt counter. To prevent stale or wrong-peer ACKs from falsely
//! completing an attempt:
//! - In `AwaitingDirectP2pAck { peer_uid }`, only `sender_uid == peer_uid` is accepted.
//! - After `P2pFallbackCheck` hands off to anchor `AppUplink`, `p2p_fallback_from_peer` records
//!   the timed-out peer so a late `LINK_ACK` from that peer cannot confirm the anchor attempt,
//!   and `dst_uid` is permanently cleared to `None` so retries never bounce back to `DirectP2p`.
//! - Terminal `UplinkDeliveryStatus` (`Acked` / `Failed`) is emitted at most once, committing
//!   `status_emitted = true` only after `OutputSink::push` accepts the output.

use super::{NodeOutput, OutputSink, UplinkDeliveryStatus};
use crate::dtn::Priority;

/// Private-field bounded byte buffer (`<= CAP` bytes, zeroed tail invariant).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoundedUplinkBytes<const CAP: usize> {
    buf: [u8; CAP],
    len: u8,
}

impl<const CAP: usize> BoundedUplinkBytes<CAP> {
    pub const EMPTY: Self = Self {
        buf: [0u8; CAP],
        len: 0,
    };

    /// Copy up to `CAP` bytes from `src` (tail bytes `len..CAP` are guaranteed `0`).
    pub fn from_slice_truncated(src: &[u8]) -> Self {
        let mut out = Self::EMPTY;
        let max_len = if CAP > u8::MAX as usize {
            u8::MAX as usize
        } else {
            CAP
        };
        let n = if src.len() < max_len {
            src.len()
        } else {
            max_len
        };
        let mut i = 0;
        while i < n {
            out.buf[i] = src[i];
            i += 1;
        }
        out.len = n as u8;
        out
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        let n = (self.len as usize).min(CAP);
        &self.buf[..n]
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Payload representation carried by an active uplink attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UplinkPayload {
    /// Legacy `AppTx` inline bytes (up to 64 B retained for retry/fallback).
    Legacy {
        is_pli: bool,
        bytes: BoundedUplinkBytes<64>,
    },
    /// Schema-blind `RecordTx` handle pointing into `ScopedRecordStore`.
    StoredRecord { record_id: [u8; 16] },
}

/// Explicit lifecycle phase for an in-flight or completed uplink attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UplinkPhase {
    /// Sent as `DirectP2p` to `peer_uid`; waiting for `LINK_ACK` or `P2pFallbackCheck`.
    AwaitingDirectP2pAck { peer_uid: u32 },
    /// Sent as anchor `AppUplink` on `attempt`; waiting for `LINK_ACK` or `UplinkAckCheck`.
    AwaitingAnchorAck { attempt: u8 },
    /// Backoff / TDMA snoop / busy-radio retry armed for `TimerId::AppOriginRetry { next_attempt }`.
    RetryScheduled { next_attempt: u8 },
    /// Terminal outcome reached; `status_emitted` flips to `true` only after `OutputSink` accepts.
    Terminal {
        status: UplinkDeliveryStatus,
        status_emitted: bool,
        last_attempt: u8,
    },
}

/// Single tracked uplink attempt slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UplinkSlot {
    pub event_id: u32,
    pub priority: Priority,
    pub dst_uid: Option<u32>,
    pub payload: UplinkPayload,
    pub phase: UplinkPhase,
    /// When `Some(peer_uid)`, this attempt already fell back from `DirectP2p` to anchor `AppUplink`,
    /// so `dst_uid` remains `None` and late `LINK_ACK`s from `peer_uid` are ignored.
    p2p_fallback_from_peer: Option<u32>,
}

/// Action returned when `TimerId::P2pFallbackCheck` fires on a live `AwaitingDirectP2pAck` slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UplinkFallbackPlan {
    pub priority: Priority,
    pub payload: UplinkPayload,
}

/// Action returned when `TimerId::AppOriginRetry` matches a live `RetryScheduled` slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UplinkRetryPlan {
    pub priority: Priority,
    pub dst_uid: Option<u32>,
    pub payload: UplinkPayload,
}

/// Decision returned when `TimerId::UplinkAckCheck` fires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AckCheckDecision {
    /// Stale, already-acked, already-failed, or mismatched-attempt timer: ignore.
    Ignored,
    /// Retry budget remaining: arm `TimerId::AppOriginRetry { event_id, attempt: next_attempt }`.
    ScheduleRetry { next_attempt: u8 },
    /// Retry limit exhausted: slot transitioned to `Terminal { Failed, status_emitted: false }`.
    TerminalFailed,
}

/// Fixed-capacity, zero-heap single owner of in-flight and recently-terminal uplink attempts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UplinkAttemptTable<const N: usize> {
    slots: [Option<UplinkSlot>; N],
    evict_cursor: usize,
}

impl<const N: usize> UplinkAttemptTable<N> {
    pub const fn new() -> Self {
        Self {
            slots: [None; N],
            evict_cursor: 0,
        }
    }

    /// Atomically clear all volatile uplink obligations on `cold_boot()` / `reset()`.
    pub fn clear(&mut self) {
        let mut i = 0;
        while i < N {
            self.slots[i] = None;
            i += 1;
        }
        self.evict_cursor = 0;
    }

    /// Read-only lookup by `event_id`.
    pub fn slot_for(&self, event_id: u32) -> Option<&UplinkSlot> {
        let mut i = 0;
        while i < N {
            if let Some(ref slot) = self.slots[i] {
                if slot.event_id == event_id {
                    return Some(slot);
                }
            }
            i += 1;
        }
        None
    }

    /// Allocate or reuse a slot index for `event_id`:
    /// 1. Existing slot with matching `event_id`
    /// 2. First empty (`None`) slot
    /// 3. First `Terminal { status_emitted: true, .. }` slot
    /// 4. First `Terminal { .. }` slot
    /// 5. Bounded round-robin eviction cursor
    fn select_slot_index(&mut self, event_id: u32) -> usize {
        let mut i = 0;
        while i < N {
            if let Some(ref s) = self.slots[i] {
                if s.event_id == event_id {
                    return i;
                }
            }
            i += 1;
        }
        let mut j = 0;
        while j < N {
            if self.slots[j].is_none() {
                return j;
            }
            j += 1;
        }
        let mut k = 0;
        while k < N {
            if matches!(
                self.slots[k],
                Some(UplinkSlot {
                    phase: UplinkPhase::Terminal {
                        status_emitted: true,
                        ..
                    },
                    ..
                })
            ) {
                return k;
            }
            k += 1;
        }
        let mut m = 0;
        while m < N {
            if matches!(
                self.slots[m],
                Some(UplinkSlot {
                    phase: UplinkPhase::Terminal { .. },
                    ..
                })
            ) {
                return m;
            }
            m += 1;
        }
        let idx = self.evict_cursor % N;
        self.evict_cursor = (idx + 1) % N;
        idx
    }

    /// Record an accepted `DirectP2p` transmission awaiting peer `LINK_ACK` or `P2pFallbackCheck`.
    pub fn record_direct_p2p_sent(
        &mut self,
        event_id: u32,
        priority: Priority,
        peer_uid: u32,
        payload: UplinkPayload,
    ) {
        if N == 0 {
            return;
        }
        let idx = self.select_slot_index(event_id);
        self.slots[idx] = Some(UplinkSlot {
            event_id,
            priority,
            dst_uid: Some(peer_uid),
            payload,
            phase: UplinkPhase::AwaitingDirectP2pAck { peer_uid },
            p2p_fallback_from_peer: None,
        });
    }

    /// Record an accepted anchor `AppUplink` transmission awaiting `LINK_ACK` or `UplinkAckCheck`.
    /// Preserves `p2p_fallback_from_peer` and enforces `dst_uid = None` after a P2P fallback.
    pub fn record_anchor_sent(
        &mut self,
        event_id: u32,
        priority: Priority,
        dst_uid: Option<u32>,
        attempt: u8,
        payload: UplinkPayload,
    ) {
        if N == 0 {
            return;
        }
        let idx = self.select_slot_index(event_id);
        let fallback_peer = match self.slots[idx] {
            Some(ref s) if s.event_id == event_id => s.p2p_fallback_from_peer,
            _ => None,
        };
        let effective_dst = if fallback_peer.is_some() {
            None
        } else {
            dst_uid
        };
        self.slots[idx] = Some(UplinkSlot {
            event_id,
            priority,
            dst_uid: effective_dst,
            payload,
            phase: UplinkPhase::AwaitingAnchorAck { attempt },
            p2p_fallback_from_peer: fallback_peer,
        });
    }

    /// Record a scheduled retry (`TimerId::AppOriginRetry { event_id, attempt: next_attempt }`)
    /// due to TDMA snoop deferral, transient busy radio, or `UplinkAckCheck` backoff.
    pub fn record_retry_scheduled(
        &mut self,
        event_id: u32,
        priority: Priority,
        dst_uid: Option<u32>,
        next_attempt: u8,
        payload: UplinkPayload,
    ) {
        if N == 0 {
            return;
        }
        let idx = self.select_slot_index(event_id);
        let fallback_peer = match self.slots[idx] {
            Some(ref s) if s.event_id == event_id => s.p2p_fallback_from_peer,
            _ => None,
        };
        let effective_dst = if fallback_peer.is_some() {
            None
        } else {
            dst_uid
        };
        self.slots[idx] = Some(UplinkSlot {
            event_id,
            priority,
            dst_uid: effective_dst,
            payload,
            phase: UplinkPhase::RetryScheduled { next_attempt },
            p2p_fallback_from_peer: fallback_peer,
        });
    }

    /// Handle `TimerId::P2pFallbackCheck { event_id }`.
    /// Fires strictly if the slot is currently `AwaitingDirectP2pAck`; clears `dst_uid = None`
    /// and records `p2p_fallback_from_peer` so retries never bounce back to `DirectP2p`.
    pub fn on_p2p_fallback_check(&mut self, event_id: u32) -> Option<UplinkFallbackPlan> {
        let mut i = 0;
        while i < N {
            if let Some(ref mut slot) = self.slots[i] {
                if slot.event_id == event_id {
                    if let UplinkPhase::AwaitingDirectP2pAck { peer_uid } = slot.phase {
                        slot.p2p_fallback_from_peer = Some(peer_uid);
                        slot.dst_uid = None;
                        slot.phase = UplinkPhase::RetryScheduled { next_attempt: 0 };
                        return Some(UplinkFallbackPlan {
                            priority: slot.priority,
                            payload: slot.payload,
                        });
                    }
                    return None;
                }
            }
            i += 1;
        }
        None
    }

    /// Handle `TimerId::UplinkAckCheck { event_id, attempt }`.
    /// Fires strictly when `phase == AwaitingAnchorAck { attempt }` (fencing stale timers).
    pub fn on_ack_check_timeout(
        &mut self,
        event_id: u32,
        attempt: u8,
        retry_limit: u8,
    ) -> AckCheckDecision {
        let mut i = 0;
        while i < N {
            if let Some(ref mut slot) = self.slots[i] {
                if slot.event_id == event_id {
                    let live_attempt = match slot.phase {
                        UplinkPhase::AwaitingAnchorAck { attempt: a } => a,
                        UplinkPhase::RetryScheduled { next_attempt: a } => a,
                        UplinkPhase::AwaitingDirectP2pAck { .. } | UplinkPhase::Terminal { .. } => {
                            return AckCheckDecision::Ignored
                        }
                    };
                    if live_attempt != attempt {
                        return AckCheckDecision::Ignored;
                    }
                    if attempt < retry_limit {
                        let next_attempt = attempt.saturating_add(1);
                        slot.phase = UplinkPhase::RetryScheduled { next_attempt };
                        return AckCheckDecision::ScheduleRetry { next_attempt };
                    } else {
                        slot.phase = UplinkPhase::Terminal {
                            status: UplinkDeliveryStatus::Failed,
                            status_emitted: false,
                            last_attempt: attempt,
                        };
                        return AckCheckDecision::TerminalFailed;
                    }
                }
            }
            i += 1;
        }
        AckCheckDecision::Ignored
    }

    /// Handle `TimerId::AppOriginRetry { event_id, attempt }`.
    /// Fires strictly when `phase == RetryScheduled { next_attempt }` with `next_attempt == attempt`.
    pub fn take_retry_if_due(&self, event_id: u32, attempt: u8) -> Option<UplinkRetryPlan> {
        let mut i = 0;
        while i < N {
            if let Some(ref slot) = self.slots[i] {
                if slot.event_id == event_id {
                    if let UplinkPhase::RetryScheduled { next_attempt } = slot.phase {
                        if next_attempt == attempt {
                            return Some(UplinkRetryPlan {
                                priority: slot.priority,
                                dst_uid: slot.dst_uid,
                                payload: slot.payload,
                            });
                        }
                    }
                    return None;
                }
            }
            i += 1;
        }
        None
    }

    /// Mark an active slot terminal `Failed` if its stored record was evicted before retry.
    pub fn mark_evicted_record_failed(&mut self, event_id: u32) {
        let mut i = 0;
        while i < N {
            if let Some(ref mut slot) = self.slots[i] {
                if slot.event_id == event_id && !matches!(slot.phase, UplinkPhase::Terminal { .. })
                {
                    slot.phase = UplinkPhase::Terminal {
                        status: UplinkDeliveryStatus::Failed,
                        status_emitted: false,
                        last_attempt: 0,
                    };
                    return;
                }
            }
            i += 1;
        }
    }

    /// Handle an inbound `LINK_ACK` addressed to this node from `sender_uid` for `event_id`.
    /// Returns `true` iff this ACK transitioned a live attempt into `Terminal { Acked }`.
    pub fn on_link_ack(&mut self, event_id: u32, sender_uid: u32) -> bool {
        let mut i = 0;
        while i < N {
            if let Some(ref mut slot) = self.slots[i] {
                if slot.event_id == event_id {
                    match slot.phase {
                        UplinkPhase::AwaitingDirectP2pAck { peer_uid } => {
                            if sender_uid != peer_uid {
                                return false;
                            }
                            slot.phase = UplinkPhase::Terminal {
                                status: UplinkDeliveryStatus::Acked,
                                status_emitted: false,
                                last_attempt: 0,
                            };
                            return true;
                        }
                        UplinkPhase::AwaitingAnchorAck { .. }
                        | UplinkPhase::RetryScheduled { .. } => {
                            if slot.p2p_fallback_from_peer == Some(sender_uid) {
                                return false;
                            }
                            slot.phase = UplinkPhase::Terminal {
                                status: UplinkDeliveryStatus::Acked,
                                status_emitted: false,
                                last_attempt: 0,
                            };
                            return true;
                        }
                        UplinkPhase::Terminal { .. } => return false,
                    }
                }
            }
            i += 1;
        }
        false
    }

    /// Emit pending terminal `NodeOutput::UplinkStatus` notifications, committing `status_emitted`
    /// only after `out.push(...)` accepts the output. Preserves rejected notifications for retry
    /// without retransmitting completed data.
    pub fn flush_pending_statuses(&mut self, out: &mut dyn OutputSink) {
        let mut i = 0;
        while i < N {
            if let Some(ref mut slot) = self.slots[i] {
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

    /// Maximum active retry attempt across all non-terminal slots (for Quint ITF parity).
    pub fn max_pending_retry_attempt(&self) -> u8 {
        let mut max_att = 0u8;
        let mut i = 0;
        while i < N {
            if let Some(ref slot) = self.slots[i] {
                let att = match slot.phase {
                    UplinkPhase::AwaitingDirectP2pAck { .. } => 0,
                    UplinkPhase::AwaitingAnchorAck { attempt } => attempt,
                    UplinkPhase::RetryScheduled { next_attempt } => next_attempt,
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

/// Deferred P2 DTN item waiting for `TimerId::DtnDrain`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeferredAppItem {
    pub event_id: u32,
    pub priority: Priority,
    pub dst_uid: Option<u32>,
    pub is_pli: bool,
    pub payload: BoundedUplinkBytes<64>,
}

/// Option-backed bounded table of DTN-deferred P2 legacy `AppTx` payloads (zero `occupied: bool`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeferredAppTable<const N: usize> {
    slots: [Option<DeferredAppItem>; N],
}

impl<const N: usize> DeferredAppTable<N> {
    pub const fn new() -> Self {
        Self { slots: [None; N] }
    }

    pub fn clear(&mut self) {
        let mut i = 0;
        while i < N {
            self.slots[i] = None;
            i += 1;
        }
    }

    /// Store a deferred item in the first empty slot (returns `false` if full).
    pub fn push(
        &mut self,
        event_id: u32,
        priority: Priority,
        dst_uid: Option<u32>,
        is_pli: bool,
        payload: &[u8],
    ) -> bool {
        let mut i = 0;
        while i < N {
            if self.slots[i].is_none() {
                self.slots[i] = Some(DeferredAppItem {
                    event_id,
                    priority,
                    dst_uid,
                    is_pli,
                    payload: BoundedUplinkBytes::from_slice_truncated(payload),
                });
                return true;
            }
            i += 1;
        }
        false
    }

    /// Remove and return the deferred item matching `event_id`.
    pub fn take_by_event_id(&mut self, event_id: u32) -> Option<DeferredAppItem> {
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

impl<const N: usize> Default for DeferredAppTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::AgentOutputBuf;

    #[test]
    fn bounded_uplink_bytes_enforces_exact_cap_and_truncates_over_cap_with_zero_tail() {
        let exact = [0xABu8; 64];
        let b_exact = BoundedUplinkBytes::<64>::from_slice_truncated(&exact);
        assert_eq!(b_exact.len(), 64);
        assert_eq!(b_exact.as_slice(), &exact[..]);

        let over = [0xCDu8; 65];
        let b_over = BoundedUplinkBytes::<64>::from_slice_truncated(&over);
        assert_eq!(b_over.len(), 64);
        assert_eq!(b_over.as_slice(), &[0xCDu8; 64]);

        let short = [0x11u8, 0x22, 0x33];
        let b_short = BoundedUplinkBytes::<64>::from_slice_truncated(&short);
        assert_eq!(b_short.len(), 3);
        assert_eq!(b_short.as_slice(), &short);
        assert!(b_short.buf[3..].iter().all(|&b| b == 0));
    }

    #[test]
    fn p2p_fallback_fences_old_peer_ack_old_timeout_and_never_bounces_back() {
        let mut tbl = UplinkAttemptTable::<4>::new();
        let payload = UplinkPayload::StoredRecord {
            record_id: [0x55u8; 16],
        };
        tbl.record_direct_p2p_sent(100, Priority::P1Standard, 20, payload);

        // Wrong peer ACK while awaiting peer 20 must be ignored
        assert!(!tbl.on_link_ack(100, 99));

        // DirectP2p times out -> fallback to anchor (clears dst_uid = None, records fallback peer 20)
        let fb = tbl
            .on_p2p_fallback_check(100)
            .expect("P2pFallbackCheck must fire");
        assert_eq!(fb.payload, payload);
        // Duplicate P2pFallbackCheck is ignored
        assert!(tbl.on_p2p_fallback_check(100).is_none());

        // Even if caller passes Some(20), record_anchor_sent keeps dst_uid == None (no P2P bounce!)
        tbl.record_anchor_sent(100, Priority::P1Standard, Some(20), 0, payload);
        let slot = tbl.slot_for(100).unwrap();
        assert_eq!(slot.dst_uid, None);
        assert_eq!(slot.phase, UplinkPhase::AwaitingAnchorAck { attempt: 0 });

        // Late ACK from timed-out DirectP2p peer 20 must be ignored after fallback
        assert!(!tbl.on_link_ack(100, 20));
        // Anchor ACK (uid = 1) confirms the uplink exactly once
        assert!(tbl.on_link_ack(100, 1));
        // Duplicate ACK from anchor is ignored
        assert!(!tbl.on_link_ack(100, 1));
        // Stale UplinkAckCheck after Acked is ignored
        assert_eq!(
            tbl.on_ack_check_timeout(100, 0, 2),
            AckCheckDecision::Ignored
        );
    }

    #[test]
    fn terminal_status_obligation_survives_output_rejection_without_retransmitting() {
        let mut tbl = UplinkAttemptTable::<4>::new();
        let payload = UplinkPayload::Legacy {
            is_pli: false,
            bytes: BoundedUplinkBytes::from_slice_truncated(b"hi"),
        };
        tbl.record_anchor_sent(200, Priority::P1Standard, None, 2, payload);
        assert_eq!(
            tbl.on_ack_check_timeout(200, 2, 2),
            AckCheckDecision::TerminalFailed
        );

        // First flush fails because sink is full (0 capacity)
        let mut full = AgentOutputBuf::<0>::new();
        tbl.flush_pending_statuses(&mut full);
        assert_eq!(
            tbl.slot_for(200).unwrap().phase,
            UplinkPhase::Terminal {
                status: UplinkDeliveryStatus::Failed,
                status_emitted: false,
                last_attempt: 2,
            }
        );

        // Second flush succeeds on normal sink and commits status_emitted = true
        let mut out = AgentOutputBuf::<4>::new();
        tbl.flush_pending_statuses(&mut out);
        assert_eq!(out.len(), 1);
        assert!(matches!(
            out.iter().next(),
            Some(NodeOutput::UplinkStatus {
                event_id: 200,
                status: UplinkDeliveryStatus::Failed
            })
        ));
        // Third flush emits nothing (at-most-once accepted emission)
        out.clear();
        tbl.flush_pending_statuses(&mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn clear_fences_stale_callbacks_across_reset_and_slot_reuse() {
        let mut tbl = UplinkAttemptTable::<2>::new();
        let payload = UplinkPayload::Legacy {
            is_pli: false,
            bytes: BoundedUplinkBytes::from_slice_truncated(b"old"),
        };
        tbl.record_anchor_sent(300, Priority::P1Standard, None, 0, payload);
        tbl.clear();

        // Stale timeout, retry, and ACK from before reset are all ignored
        assert_eq!(
            tbl.on_ack_check_timeout(300, 0, 2),
            AckCheckDecision::Ignored
        );
        assert!(tbl.take_retry_if_due(300, 1).is_none());
        assert!(!tbl.on_link_ack(300, 1));
    }
}
