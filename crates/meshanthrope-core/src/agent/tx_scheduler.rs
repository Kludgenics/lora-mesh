//! Authoritative single-owner TX submission outcomes, non-preemptable `PendingBurst` FSM,
//! and option-backed `CtrlTxQueue` (zero `occupied: bool` slots).
//!
//! Eliminates two entire classes of protocol bugs at compile/API time:
//! 1. **Busy-queue duplication:** `TxSubmitOutcome` forces callers to distinguish
//!    `Sent(TxReceipt)`, `QueuedCtrl` (already queued for `TxDone`), and `Rejected(TxRejectReason)`,
//!    while `try_transmit_no_queue` / `try_transmit_immediate_frame` never touch `ctrl_queue`.
//! 2. **Mid-chunk burst preemption:** `PendingBurst<B>` encapsulates `Idle | Queued | InFlightChunked`
//!    behind private fields so `try_begin` rejects overwriting any burst once chunk 0 has aired.

use super::TxReceipt;

/// Failure reason when a frame is not transmitted and not queued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxRejectReason {
    InvalidFrame,
    PhyLeaseRejected,
    RadioBusy,
    RegulatoryBlocked,
    OutputRejected,
    CtrlQueueFull,
}

/// Authoritative outcome of a queueable control-plane TX attempt.
///
/// Unlike `Result<TxReceipt, TxError::Blocked>`, this sum type makes it impossible
/// for a caller to mistake a queued control frame (`QueuedCtrl`) for a failed TX
/// that needs an application-level retry timer.
#[must_use = "Callers must distinguish Sent, QueuedCtrl, and Rejected so queued frames are never duplicated by retries"]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxSubmitOutcome {
    /// Frame was accepted by `check_tx_legal` and `OutputSink` and is now on air.
    Sent(TxReceipt),
    /// Radio was busy (`tx_active == true`), so the frame was placed in `ctrl_queue`
    /// and will transmit automatically on `TxDone`. Callers MUST NOT schedule a duplicate retry.
    QueuedCtrl,
    /// Frame was neither transmitted nor queued; callers may roll back reservations or retry.
    Rejected(TxRejectReason),
}

impl TxSubmitOutcome {
    #[inline]
    pub const fn is_sent(self) -> bool {
        matches!(self, Self::Sent(_))
    }

    #[inline]
    pub const fn is_sent_or_queued(self) -> bool {
        matches!(self, Self::Sent(_) | Self::QueuedCtrl)
    }
}

/// Error returned when a caller attempts to replace a burst that is already mid-chunk on air.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BurstPreemptError {
    MidChunkInFlight,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PendingBurstInner<B> {
    Idle,
    /// Burst is queued or preparing chunk 0 (`chunk.idx == 0`) — may still be replaced.
    Queued(B),
    /// Chunk 0 has already aired (`chunk.idx > 0`) — MUST NOT be preempted until completion or reset.
    InFlightChunked(B),
}

/// Private-field finite state machine protecting multi-chunk `DataBundle` bursts from
/// mid-flight preemption.
///
/// ```compile_fail
/// use meshanthrope_core::agent::tx_scheduler::PendingBurst;
///
/// fn bypass_fsm() {
///     let _ = PendingBurst::InFlightChunked(1u32);
/// }
/// ```
///
/// ```
/// use meshanthrope_core::agent::tx_scheduler::{BurstPreemptError, PendingBurst};
///
/// let mut slot = PendingBurst::idle();
/// assert!(slot.try_begin(10u32).is_ok());
/// // Before chunk 0 airs, a newer burst may still replace the queued burst:
/// assert!(slot.try_begin(20u32).is_ok());
/// // Once chunk 0 airs, preemption is rejected at the owner boundary:
/// slot.mark_in_flight_chunked();
/// assert_eq!(slot.try_begin(30u32), Err(BurstPreemptError::MidChunkInFlight));
/// assert_eq!(slot.as_ref().copied(), Some(20u32));
/// // Completing the chunked bundle returns to Queued or clear() returns to Idle:
/// slot.clear();
/// assert!(slot.try_begin(30u32).is_ok());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingBurst<B> {
    inner: PendingBurstInner<B>,
}

impl<B> PendingBurst<B> {
    #[inline]
    pub const fn idle() -> Self {
        Self {
            inner: PendingBurstInner::Idle,
        }
    }

    #[inline]
    pub const fn is_none(&self) -> bool {
        matches!(self.inner, PendingBurstInner::Idle)
    }

    #[inline]
    pub const fn is_some(&self) -> bool {
        !self.is_none()
    }

    #[inline]
    pub const fn is_in_flight_chunked(&self) -> bool {
        matches!(self.inner, PendingBurstInner::InFlightChunked(_))
    }

    #[inline]
    pub const fn as_ref(&self) -> Option<&B> {
        match &self.inner {
            PendingBurstInner::Idle => None,
            PendingBurstInner::Queued(b) | PendingBurstInner::InFlightChunked(b) => Some(b),
        }
    }

    #[inline]
    pub fn as_mut(&mut self) -> Option<&mut B> {
        match &mut self.inner {
            PendingBurstInner::Idle => None,
            PendingBurstInner::Queued(b) | PendingBurstInner::InFlightChunked(b) => Some(b),
        }
    }

    /// Begin a new burst, failing closed if an existing multi-chunk bundle is already mid-flight.
    pub fn try_begin(&mut self, burst: B) -> Result<(), BurstPreemptError> {
        if self.is_in_flight_chunked() {
            return Err(BurstPreemptError::MidChunkInFlight);
        }
        self.inner = PendingBurstInner::Queued(burst);
        Ok(())
    }

    /// Promote a `Queued` burst to `InFlightChunked` once chunk 0 has been transmitted.
    /// Idempotent if already `InFlightChunked`.
    pub fn mark_in_flight_chunked(&mut self) {
        self.inner = match core::mem::replace(&mut self.inner, PendingBurstInner::Idle) {
            PendingBurstInner::Idle => PendingBurstInner::Idle,
            PendingBurstInner::Queued(b) | PendingBurstInner::InFlightChunked(b) => {
                PendingBurstInner::InFlightChunked(b)
            }
        };
    }

    /// Demote `InFlightChunked` back to `Queued` after the final chunk of the current bundle
    /// finishes and the burst advances to a subsequent bundle. Idempotent if already `Queued`.
    pub fn mark_chunk_completed_stay_queued(&mut self) {
        self.inner = match core::mem::replace(&mut self.inner, PendingBurstInner::Idle) {
            PendingBurstInner::Idle => PendingBurstInner::Idle,
            PendingBurstInner::Queued(b) | PendingBurstInner::InFlightChunked(b) => {
                PendingBurstInner::Queued(b)
            }
        };
    }

    /// Clear the burst on completion, unrecoverable encode error, backbone window end, or reset.
    #[inline]
    pub fn clear(&mut self) {
        self.inner = PendingBurstInner::Idle;
    }
}

/// Fixed-capacity option-backed control TX queue (zero `occupied: bool` slots).
#[derive(Clone, Copy, Debug)]
pub struct CtrlTxQueue<T: Copy, const N: usize> {
    slots: [Option<T>; N],
}

impl<T: Copy, const N: usize> CtrlTxQueue<T, N> {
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

    /// Enqueue `item` while reserving `reserved_slots` exclusively for high-priority entries
    /// (`is_reserved(&item) == true`, e.g., `BeaconFrame` or `LinkAck`) so inbound request floods
    /// can never crowd them out (`AGENTS.md` §5.9).
    ///
    /// - Non-reserved items can occupy at most `N.saturating_sub(reserved_slots)` slots.
    /// - Reserved items can claim any free slot (including the reserved slots) and, if all `N`
    ///   slots are occupied by at least one non-reserved item, evict the first non-reserved item.
    /// - If rejected, leaves all slots untouched.
    pub fn push(&mut self, item: T, reserved_slots: usize, is_reserved: fn(&T) -> bool) -> bool {
        let item_is_reserved = is_reserved(&item);
        let mut non_reserved_count = 0usize;
        let mut first_free: Option<usize> = None;
        let mut first_non_reserved: Option<usize> = None;
        let mut i = 0;
        while i < N {
            match &self.slots[i] {
                None => {
                    if first_free.is_none() {
                        first_free = Some(i);
                    }
                }
                Some(existing) => {
                    if !is_reserved(existing) {
                        non_reserved_count += 1;
                        if first_non_reserved.is_none() {
                            first_non_reserved = Some(i);
                        }
                    }
                }
            }
            i += 1;
        }
        if !item_is_reserved {
            if non_reserved_count >= N.saturating_sub(reserved_slots) {
                return false;
            }
            if let Some(idx) = first_free {
                self.slots[idx] = Some(item);
                return true;
            }
            return false;
        }
        if let Some(idx) = first_free {
            self.slots[idx] = Some(item);
            return true;
        }
        if let Some(victim) = first_non_reserved {
            self.slots[victim] = Some(item);
            return true;
        }
        false
    }

    /// Peek at the first occupied slot index and item without removing it.
    pub fn first_occupied(&self) -> Option<(usize, T)> {
        let mut i = 0;
        while i < N {
            if let Some(item) = self.slots[i] {
                return Some((i, item));
            }
            i += 1;
        }
        None
    }

    /// Peek at the highest-priority occupied slot (`is_reserved` items drain ahead of normal items).
    pub fn first_prioritized(&self, is_reserved: fn(&T) -> bool) -> Option<(usize, T)> {
        let mut i = 0;
        while i < N {
            if let Some(item) = self.slots[i] {
                if is_reserved(&item) {
                    return Some((i, item));
                }
            }
            i += 1;
        }
        self.first_occupied()
    }

    /// Remove the item at `idx` after it has been accepted by the radio.
    pub fn remove(&mut self, idx: usize) {
        if idx < N {
            self.slots[idx] = None;
        }
    }

    pub fn is_empty(&self) -> bool {
        self.first_occupied().is_none()
    }

    #[cfg(any(test, kani))]
    pub fn slot(&self, idx: usize) -> Option<&T> {
        self.slots.get(idx).and_then(|s| s.as_ref())
    }

    #[cfg(test)]
    pub fn set_slot_for_test(&mut self, idx: usize, val: Option<T>) {
        if idx < N {
            self.slots[idx] = val;
        }
    }
}

impl<T: Copy, const N: usize> Default for CtrlTxQueue<T, N> {
    fn default() -> Self {
        Self::new()
    }
}
