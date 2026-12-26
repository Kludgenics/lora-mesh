//! Authoritative single-owner multi-chunk body fetch, DataBundle reassembly, and `RxPhyLease`
//! lifecycle state machine (`BodyTransferFsm`).
//!
//! Pure `#![no_std]`, zero heap, `#![forbid(unsafe_code)]`, zero `_ =>` wildcards.
//!
//! Eliminates four classes of protocol and resource-exhaustion bugs at the owner boundary:
//! 1. **Zero `SharedScratch` cross-talk & zero `237 B` truncation:** each [`PendingBodyFetch`]
//!    slot owns its own isolated `[u8; MAX_RECORD_BODY_BYTES]` (`512 B`) buffer, completely
//!    separated from `RatelessPeelSession` and sibling fetch slots.
//! 2. **P2 anti-starvation & zero-byte poisoning:** `P2Backfill` fetches are capped at
//!    `MAX_PENDING_BODY_FETCHES / 2` and lower-priority `Queued` slots yield to `P0Sos` /
//!    addressed / authenticated records; 0-byte or mismatched `BodyChunk`s never mark completion.
//! 3. **`ActiveReassembler` anti-thrash protection:** active multi-chunk bursts that already
//!    hold `>= 2` verified systematic chunks cannot be evicted by 1-chunk spoofed headers within
//!    `REASM_PROTECT_WINDOW_MS`, and orphan parity chunks never allocate/evict slots.
//! 4. **Hard per-epoch battery RX-hold ceilings:** both `RxPhyLease` renewals (`<= 4_000 ms`
//!    per burst) and `BODY_REQ` RX-listen reservations (`<= 12_000 ms` per `60_000 ms` epoch)
//!    are strictly capped on battery leaves so spoofed partial chunks or fake index-only frames
//!    cannot pin a leaf in continuous RX; failed `OutputSink` renewals leave lease state unchanged.

use super::NodeUid;
use crate::codec::{DataBundleHeader, DataBundleReassembler, FLAG_CHUNKED};
use crate::dtn::Priority;
use crate::records::{record_id_eq, BodyChunk, RecordIndex, MAX_RECORD_BODY_BYTES};
use crate::toa::PhyModulation;

/// Bounded concurrent pending body-fetch slots (each owning a `512 B` isolated buffer).
pub const MAX_PENDING_BODY_FETCHES: usize = 4;
/// Bounded concurrent multi-chunk `DataBundle` reassembler slots.
pub const MAX_ACTIVE_REASSEMBLERS: usize = 4;

/// Single source of truth for `> INLINE_BODY_MAX_LEN` `BODY_REQ` / `BODY_CHUNK` timing.
pub const BODY_FETCH_TIMEOUT_MS: u64 = 2_200;
pub const BODY_FETCH_RX_LISTEN_MS: u64 = 2_400;
pub const BODY_SERVE_RX_LISTEN_MS: u64 = 4_500;
pub const BODY_FETCH_MAX_RETRIES: u8 = 2;

/// Hard wall-clock ceiling (ms) for a single battery-leaf `RxPhyLease` burst.
pub const MAX_BATTERY_RX_LEASE_HOLD_MS: u64 = 4_000;
/// Battery-leaf `BODY_REQ` RX-hold accounting epoch length (ms).
pub const BODY_REQ_HOLD_EPOCH_MS: u64 = 60_000;
/// Hard per-epoch wall-clock ceiling (ms) for battery-leaf `BODY_REQ` RX-listen holds (20% of 60 s).
pub const MAX_BATTERY_BODY_FETCH_HOLD_PER_EPOCH_MS: u64 = 12_000;
/// Active multi-chunk reassembly protection window (ms) against 1-chunk thrash eviction.
pub const REASM_PROTECT_WINDOW_MS: u64 = 15_000;

/// Active off-PHY / split-channel RX lease owned by [`BodyTransferFsm`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RxPhyLease {
    pub freq_hz: u32,
    pub phy: PhyModulation,
    pub peer: NodeUid,
    pub started_at_ms: u64,
    pub until_ms: u64,
    pub hard_ceiling_ms: u64,
}

impl RxPhyLease {
    pub const fn is_live(&self, now_ms: u64) -> bool {
        now_ms < self.until_ms && now_ms < self.hard_ceiling_ms
    }
}

/// Result of attempting to renew an active [`RxPhyLease`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaseRenewOutcome {
    NoActiveLease,
    CeilingExpired,
    OutputRejected,
    Renewed(RxPhyLease),
}

/// Lifecycle phase of a [`PendingBodyFetch`] slot (zero `occupied: bool`, zero `in_flight: bool`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyFetchStage {
    Queued {
        received_mask: u8,
        total_chunks: u8,
        total_len: u16,
    },
    InFlight {
        requested_at_ms: u64,
        received_mask: u8,
        total_chunks: u8,
        total_len: u16,
    },
}

/// Per-slot isolated record-body fetch state (`512 B` assembly buffer owned exclusively by the slot).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingBodyFetch {
    pub peer_uid: u32,
    pub event_id: u32,
    pub index: RecordIndex,
    pub retries: u8,
    pub stage: BodyFetchStage,
    body: [u8; MAX_RECORD_BODY_BYTES],
}

impl PendingBodyFetch {
    pub fn body_bytes(&self) -> &[u8] {
        match self.stage {
            BodyFetchStage::Queued { .. } => &[],
            BodyFetchStage::InFlight { total_len, .. } => {
                let len = if (total_len as usize) <= MAX_RECORD_BODY_BYTES {
                    total_len as usize
                } else {
                    MAX_RECORD_BODY_BYTES
                };
                &self.body[..len]
            }
        }
    }

    pub const fn raw_buf(&self) -> &[u8; MAX_RECORD_BODY_BYTES] {
        &self.body
    }
}

/// Active multi-chunk `DataBundle` reassembly slot (zero `occupied: bool`).
pub struct ActiveReassembler {
    pub bundle_id: u16,
    pub sender_uid: u32,
    pub last_used_ms: u64,
    pub total_chunks: u8,
    pub reasm: DataBundleReassembler<384, 8>,
}

/// Outcome of pumping [`BodyTransferFsm::next_fetch_to_request`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyPumpAction {
    Idle,
    WaitInFlight,
    ExpiredMissing {
        index: RecordIndex,
    },
    ReadyToRequest {
        slot_idx: usize,
        peer_uid: u32,
        record_id: [u8; 16],
    },
}

/// Outcome of ingesting a `BODY_CHUNK` into [`BodyTransferFsm`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyChunkOutcome {
    Ignored,
    AcceptedPartial,
    RequestNextChunk {
        slot_idx: usize,
        record_id: [u8; 16],
        next_chunk: u8,
    },
    Completed {
        slot_idx: usize,
        event_id: u32,
        index: RecordIndex,
        total_len: usize,
    },
}

/// Outcome of ingesting a chunked `DataBundle` into [`BodyTransferFsm`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReasmIngestOutcome {
    OrphanParityRejected,
    ProtectedTableFull,
    NeedMoreChunks,
    Completed { slot_idx: usize, len: usize },
    Error,
}

/// Compute priority rank for `PendingBodyFetch` admission & scheduling (`P0 > addressed > authenticated > unauth`).
pub const fn body_fetch_priority(idx: &RecordIndex, local_node_uid: u32) -> u8 {
    if idx.is_priority_p0() {
        3
    } else if idx.is_addressed_to(local_node_uid) {
        2
    } else if idx.is_authenticated() {
        1
    } else {
        0
    }
}

/// Authoritative single-owner FSM for `PendingBodyFetch[4]`, `ActiveReassembler[4]`,
/// `RxPhyLease` turnaround & renewal, and battery `BODY_REQ` RX-hold ceilings.
pub struct BodyTransferFsm {
    fetches: [Option<PendingBodyFetch>; MAX_PENDING_BODY_FETCHES],
    reassemblers: [Option<ActiveReassembler>; MAX_ACTIVE_REASSEMBLERS],
    active_rx_lease: Option<RxPhyLease>,
    body_req_hold_epoch_start_ms: u64,
    body_req_hold_used_ms: u64,
}

impl BodyTransferFsm {
    pub const fn new() -> Self {
        Self {
            fetches: [const { None }; MAX_PENDING_BODY_FETCHES],
            reassemblers: [const { None }; MAX_ACTIVE_REASSEMBLERS],
            active_rx_lease: None,
            body_req_hold_epoch_start_ms: 0,
            body_req_hold_used_ms: 0,
        }
    }

    /// Atomically clear all pending body fetches, reassemblers, RX lease,
    /// and per-epoch battery hold accounting (`cold_boot` / `reset`).
    pub fn reset(&mut self) {
        let mut i = 0;
        while i < MAX_PENDING_BODY_FETCHES {
            self.fetches[i] = None;
            i += 1;
        }
        let mut r = 0;
        while r < MAX_ACTIVE_REASSEMBLERS {
            self.reassemblers[r] = None;
            r += 1;
        }
        self.active_rx_lease = None;
        self.body_req_hold_epoch_start_ms = 0;
        self.body_req_hold_used_ms = 0;
    }

    #[inline]
    pub fn has_pending_fetches(&self) -> bool {
        let mut i = 0;
        while i < MAX_PENDING_BODY_FETCHES {
            if self.fetches[i].is_some() {
                return true;
            }
            i += 1;
        }
        false
    }

    #[inline]
    pub fn fetch_slot(&self, idx: usize) -> Option<&PendingBodyFetch> {
        self.fetches.get(idx).and_then(|s| s.as_ref())
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn set_in_flight_for_test(
        &mut self,
        idx: usize,
        peer_uid: u32,
        event_id: u32,
        index: RecordIndex,
        retries: u8,
        requested_at_ms: u64,
        total_chunks: u8,
        total_len: u16,
    ) {
        if idx < MAX_PENDING_BODY_FETCHES {
            self.fetches[idx] = Some(PendingBodyFetch {
                peer_uid,
                event_id,
                index,
                retries,
                stage: BodyFetchStage::InFlight {
                    requested_at_ms,
                    received_mask: 0,
                    total_chunks,
                    total_len,
                },
                body: [0u8; MAX_RECORD_BODY_BYTES],
            });
        }
    }

    #[inline]
    pub fn active_reasm_count(&self) -> usize {
        let mut c = 0;
        let mut i = 0;
        while i < MAX_ACTIVE_REASSEMBLERS {
            if self.reassemblers[i].is_some() {
                c += 1;
            }
            i += 1;
        }
        c
    }

    #[inline]
    pub fn reasm_slot(&self, idx: usize) -> Option<&ActiveReassembler> {
        self.reassemblers.get(idx).and_then(|s| s.as_ref())
    }

    #[cfg(kani)]
    pub(crate) fn seed_reasm_slot_for_kani(
        &mut self,
        idx: usize,
        bundle_id: u16,
        sender_uid: u32,
        last_used_ms: u64,
        total_chunks: u8,
        received_count: u8,
    ) {
        if idx < MAX_ACTIVE_REASSEMBLERS {
            self.reassemblers[idx] = Some(ActiveReassembler {
                bundle_id,
                sender_uid,
                last_used_ms,
                total_chunks,
                reasm: DataBundleReassembler::with_received_count_for_kani(
                    bundle_id,
                    total_chunks,
                    received_count,
                ),
            });
        }
    }

    #[inline]
    pub fn reasm_bytes(&self, slot_idx: usize) -> Option<&[u8]> {
        self.reassemblers
            .get(slot_idx)
            .and_then(|s| s.as_ref())
            .map(|r| r.reasm.reassembled_bytes())
    }

    #[inline]
    pub const fn rx_lease(&self) -> Option<RxPhyLease> {
        self.active_rx_lease
    }

    #[inline]
    pub fn set_rx_lease(&mut self, lease: Option<RxPhyLease>) {
        self.active_rx_lease = lease;
    }

    #[inline]
    pub fn release_rx_lease(&mut self) {
        self.active_rx_lease = None;
    }

    #[inline]
    pub const fn body_req_hold_used_ms(&self) -> u64 {
        self.body_req_hold_used_ms
    }

    /// Plan a battery `BODY_REQ` `RxListen` hold within the current `60_000 ms` epoch without
    /// charging `body_req_hold_used_ms` until [`Self::commit_body_req_rx_hold`] is called after
    /// TX acceptance (`AGENTS.md` §5.5).
    pub fn plan_body_req_rx_hold(
        &mut self,
        now_ms: u64,
        requested_hold_ms: u64,
        is_always_on: bool,
    ) -> Option<u64> {
        if is_always_on {
            return Some(requested_hold_ms);
        }
        if now_ms.saturating_sub(self.body_req_hold_epoch_start_ms) >= BODY_REQ_HOLD_EPOCH_MS {
            self.body_req_hold_epoch_start_ms = now_ms;
            self.body_req_hold_used_ms = 0;
        }
        let rem =
            MAX_BATTERY_BODY_FETCH_HOLD_PER_EPOCH_MS.saturating_sub(self.body_req_hold_used_ms);
        if rem == 0 {
            return None;
        }
        Some(requested_hold_ms.min(rem))
    }

    /// Commit a planned battery `BODY_REQ` `RxListen` hold after `RadioTx` acceptance.
    #[inline]
    pub fn commit_body_req_rx_hold(&mut self, granted_ms: u64) {
        self.body_req_hold_used_ms = self
            .body_req_hold_used_ms
            .saturating_add(granted_ms)
            .min(MAX_BATTERY_BODY_FETCH_HOLD_PER_EPOCH_MS);
    }

    /// Credit back unused worst-case `BODY_FETCH_RX_LISTEN_MS` hold when a matching `BODY_CHUNK`
    /// arrives early within the same epoch, while still charging actual elapsed RX time (floor
    /// `100 ms`) so total battery RX time per epoch remains hard-capped at
    /// `MAX_BATTERY_BODY_FETCH_HOLD_PER_EPOCH_MS`.
    #[inline]
    pub fn refund_early_body_req_rx_hold(&mut self, requested_at_ms: u64, now_ms: u64) {
        if requested_at_ms < self.body_req_hold_epoch_start_ms || self.body_req_hold_used_ms == 0 {
            return;
        }
        let actual_ms = now_ms
            .saturating_sub(requested_at_ms)
            .clamp(100, BODY_FETCH_RX_LISTEN_MS);
        let unused_ms = BODY_FETCH_RX_LISTEN_MS.saturating_sub(actual_ms);
        self.body_req_hold_used_ms = self.body_req_hold_used_ms.saturating_sub(unused_ms);
    }

    /// Return `true` if the current `60_000 ms` battery `BODY_REQ` RX-hold epoch budget is exhausted.
    #[inline]
    pub const fn is_body_req_hold_exhausted(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.body_req_hold_epoch_start_ms) < BODY_REQ_HOLD_EPOCH_MS
            && self.body_req_hold_used_ms >= MAX_BATTERY_BODY_FETCH_HOLD_PER_EPOCH_MS
    }

    /// Reserve `requested_hold_ms` of battery `BODY_REQ` `RxListen` hold within the current
    /// `60_000 ms` epoch, clamping/denying once `MAX_BATTERY_BODY_FETCH_HOLD_PER_EPOCH_MS`
    /// is exhausted so spoofed index-only frames cannot deny sleep (`AGENTS.md` §5.9).
    pub fn try_reserve_body_req_rx_hold(
        &mut self,
        now_ms: u64,
        requested_hold_ms: u64,
        is_always_on: bool,
    ) -> Option<u64> {
        let granted = self.plan_body_req_rx_hold(now_ms, requested_hold_ms, is_always_on)?;
        if !is_always_on {
            self.commit_body_req_rx_hold(granted);
        }
        Some(granted)
    }

    /// Arm a fresh [`RxPhyLease`] enforcing `MAX_BATTERY_RX_LEASE_HOLD_MS` when `is_battery == true`.
    pub fn arm_rx_lease(
        &mut self,
        freq_hz: u32,
        phy: PhyModulation,
        peer: NodeUid,
        now_ms: u64,
        duration_ms: u64,
        is_battery: bool,
    ) -> Option<RxPhyLease> {
        let ceiling = if is_battery {
            now_ms.saturating_add(MAX_BATTERY_RX_LEASE_HOLD_MS)
        } else {
            u64::MAX
        };
        let until_ms = now_ms.saturating_add(duration_ms).min(ceiling);
        if until_ms <= now_ms {
            return None;
        }
        let lease = RxPhyLease {
            freq_hz,
            phy,
            peer,
            started_at_ms: now_ms,
            until_ms,
            hard_ceiling_ms: ceiling,
        };
        self.active_rx_lease = Some(lease);
        Some(lease)
    }

    /// Return `true` iff `(src_node, phy, freq_hz)` matches a live [`RxPhyLease`] at `now_ms`.
    pub fn is_leased_response(
        &self,
        src_node: u32,
        phy: PhyModulation,
        freq_hz: u32,
        now_ms: u64,
    ) -> bool {
        self.active_rx_lease.is_some_and(|lease| {
            lease.peer == NodeUid(src_node)
                && lease.phy == phy
                && lease.freq_hz == freq_hz
                && lease.is_live(now_ms)
        })
    }

    /// Plan an [`RxPhyLease`] renewal while enforcing the battery hard ceiling, without
    /// mutating `lease.until_ms` until [`Self::commit_rx_lease_renewal`] is called after
    /// `OutputSink` acceptance.
    pub fn plan_rx_lease_renewal(
        &mut self,
        now_ms: u64,
        lease_window_ms: u64,
        is_battery: bool,
    ) -> Result<(u32, u64), LeaseRenewOutcome> {
        let Some(lease) = self.active_rx_lease else {
            return Err(LeaseRenewOutcome::NoActiveLease);
        };
        if is_battery && now_ms >= lease.hard_ceiling_ms {
            self.active_rx_lease = None;
            return Err(LeaseRenewOutcome::CeilingExpired);
        }
        let desired = lease.until_ms.max(now_ms.saturating_add(lease_window_ms));
        let next_until = if is_battery {
            desired.min(lease.hard_ceiling_ms)
        } else {
            desired
        };
        if next_until <= now_ms {
            self.active_rx_lease = None;
            return Err(LeaseRenewOutcome::CeilingExpired);
        }
        Ok((lease.freq_hz, next_until))
    }

    /// Commit a planned [`RxPhyLease`] renewal after `OutputSink` acceptance.
    pub fn commit_rx_lease_renewal(&mut self, next_until: u64) -> Option<RxPhyLease> {
        if let Some(mut lease) = self.active_rx_lease {
            lease.until_ms = next_until;
            self.active_rx_lease = Some(lease);
            Some(lease)
        } else {
            None
        }
    }

    /// Renew an active [`RxPhyLease`] on a non-final chunk while enforcing the battery hard ceiling
    /// and committing `lease.until_ms` **only** if `open_rx` accepts the radio mode change.
    pub fn renew_rx_lease(
        &mut self,
        now_ms: u64,
        phy: PhyModulation,
        lease_window_ms: u64,
        is_battery: bool,
        open_rx: impl FnOnce(u32, PhyModulation, u64) -> bool,
    ) -> LeaseRenewOutcome {
        let (freq_hz, next_until) =
            match self.plan_rx_lease_renewal(now_ms, lease_window_ms, is_battery) {
                Ok(plan) => plan,
                Err(outcome) => return outcome,
            };
        if !open_rx(freq_hz, phy, next_until) {
            // Preserve prior lease untouched on OutputSink rejection!
            return LeaseRenewOutcome::OutputRejected;
        }
        match self.commit_rx_lease_renewal(next_until) {
            Some(lease) => LeaseRenewOutcome::Renewed(lease),
            None => LeaseRenewOutcome::NoActiveLease,
        }
    }

    /// Expire the active [`RxPhyLease`] if `now_ms >= until_ms` or `now_ms >= hard_ceiling_ms`.
    pub fn expire_rx_lease_if_due(&mut self, now_ms: u64) -> bool {
        if let Some(lease) = self.active_rx_lease {
            if !lease.is_live(now_ms) {
                self.active_rx_lease = None;
                return true;
            }
        }
        false
    }

    /// Release `active_rx_lease` if it belongs to `peer_uid`.
    #[inline]
    fn release_rx_lease_if_peer(&mut self, peer_uid: u32) {
        if self
            .active_rx_lease
            .is_some_and(|lease| lease.peer == NodeUid(peer_uid))
        {
            self.active_rx_lease = None;
        }
    }

    // -------------------------------------------------------------------------
    // PendingBodyFetch Queue & Per-Slot Isolated 512 B Body Assembly
    // -------------------------------------------------------------------------

    /// Enqueue an index-only multi-chunk record for stop-and-wait `BODY_REQ` / `BODY_CHUNK` fetch.
    ///
    /// - Caps `Priority::P2Backfill` (unaddressed) at `MAX_PENDING_BODY_FETCHES / 2` so P2 spam
    ///   can never starve `P0Sos` or addressed `P1Standard` fetches.
    /// - Prefers always-on tracked anchors over sleeping leaf advertisers.
    /// - Lets higher-priority incoming records evict the lowest-priority `Queued` slot when full.
    fn find_or_evict_fetch_slot(&self, index: &RecordIndex, local_node_uid: u32) -> Option<usize> {
        let mut j = 0;
        while j < MAX_PENDING_BODY_FETCHES {
            if self.fetches[j].is_none() {
                return Some(j);
            }
            j += 1;
        }
        let new_prio = body_fetch_priority(index, local_node_uid);
        let mut best_victim: Option<(usize, u8)> = None;
        let mut k = 0;
        while k < MAX_PENDING_BODY_FETCHES {
            let Some(slot) = &self.fetches[k] else {
                k += 1;
                continue;
            };
            if matches!(slot.stage, BodyFetchStage::Queued { .. }) {
                let vprio = body_fetch_priority(&slot.index, local_node_uid);
                if vprio < new_prio && best_victim.is_none_or(|(_, bp)| vprio < bp) {
                    best_victim = Some((k, vprio));
                }
            }
            k += 1;
        }
        best_victim.map(|(k, _)| k)
    }

    pub fn enqueue_fetch(
        &mut self,
        peer_uid: u32,
        event_id: u32,
        index: RecordIndex,
        local_node_uid: u32,
        priority: Priority,
        is_peer_anchor: impl Fn(u32) -> bool,
    ) -> bool {
        let new_is_anchor = is_peer_anchor(peer_uid);
        let mut occupied_count = 0usize;
        let mut i = 0;
        while i < MAX_PENDING_BODY_FETCHES {
            let Some(slot) = &mut self.fetches[i] else {
                i += 1;
                continue;
            };
            occupied_count += 1;
            if record_id_eq(&slot.index.record_id, &index.record_id) {
                let cur_is_anchor = is_peer_anchor(slot.peer_uid);
                let is_queued = matches!(slot.stage, BodyFetchStage::Queued { .. });
                if (new_is_anchor && !cur_is_anchor)
                    || (is_queued && (!cur_is_anchor || new_is_anchor))
                {
                    slot.peer_uid = peer_uid;
                }
                return true;
            }
            i += 1;
        }

        let is_addressed_to_me = index.is_addressed_to(local_node_uid);
        let p2_cap = MAX_PENDING_BODY_FETCHES / 2;
        if priority == Priority::P2Backfill && !is_addressed_to_me && occupied_count >= p2_cap {
            return false;
        }
        let Some(slot_idx) = self.find_or_evict_fetch_slot(&index, local_node_uid) else {
            return false;
        };
        let total_len = (index.body_len as usize).min(MAX_RECORD_BODY_BYTES) as u16;
        self.fetches[slot_idx] = Some(PendingBodyFetch {
            peer_uid,
            event_id,
            index,
            retries: 0,
            stage: BodyFetchStage::Queued {
                received_mask: 0,
                total_chunks: 0,
                total_len,
            },
            body: [0u8; MAX_RECORD_BODY_BYTES],
        });
        true
    }

    /// Expire any stalled `InFlight` fetch or select the highest-priority `Queued` slot
    /// for stop-and-wait `BODY_REQ` transmission.
    pub fn next_fetch_to_request(
        &mut self,
        now_ms: u64,
        local_node_uid: u32,
        is_already_stored: impl Fn(&[u8; 16]) -> bool,
    ) -> BodyPumpAction {
        let mut i = 0;
        while i < MAX_PENDING_BODY_FETCHES {
            let Some(slot) = &mut self.fetches[i] else {
                i += 1;
                continue;
            };
            let BodyFetchStage::InFlight {
                requested_at_ms,
                received_mask,
                total_chunks,
                total_len,
            } = slot.stage
            else {
                i += 1;
                continue;
            };
            if now_ms.saturating_sub(requested_at_ms) < BODY_FETCH_TIMEOUT_MS {
                return BodyPumpAction::WaitInFlight;
            }
            if slot.retries < BODY_FETCH_MAX_RETRIES {
                slot.retries = slot.retries.saturating_add(1);
                slot.stage = BodyFetchStage::Queued {
                    received_mask,
                    total_chunks,
                    total_len,
                };
                i += 1;
                continue;
            }
            let peer_uid = slot.peer_uid;
            let missing_idx = slot.index;
            self.fetches[i] = None;
            self.release_rx_lease_if_peer(peer_uid);
            return BodyPumpAction::ExpiredMissing { index: missing_idx };
        }

        let mut best_slot: Option<(usize, u8)> = None;
        let mut j = 0;
        while j < MAX_PENDING_BODY_FETCHES {
            let Some(slot) = &self.fetches[j] else {
                j += 1;
                continue;
            };
            if !matches!(slot.stage, BodyFetchStage::Queued { .. }) {
                j += 1;
                continue;
            }
            if is_already_stored(&slot.index.record_id) {
                self.fetches[j] = None;
                j += 1;
                continue;
            }
            let prio = body_fetch_priority(&slot.index, local_node_uid);
            if best_slot.is_none_or(|(_, bp)| prio > bp) {
                best_slot = Some((j, prio));
            }
            j += 1;
        }

        let Some((slot_idx, _)) = best_slot else {
            return BodyPumpAction::Idle;
        };
        let Some(slot) = &self.fetches[slot_idx] else {
            return BodyPumpAction::Idle;
        };
        BodyPumpAction::ReadyToRequest {
            slot_idx,
            peer_uid: slot.peer_uid,
            record_id: slot.index.record_id,
        }
    }

    /// Commit `InFlight` transition for `slot_idx` strictly after `BODY_REQ` was accepted.
    ///
    /// Preserves already-validated partial chunks across a retry (`received_mask != 0`) while
    /// zeroing `slot.body` whenever starting fresh (`received_mask == 0`).
    pub fn mark_fetch_in_flight(&mut self, slot_idx: usize, now_ms: u64) {
        if let Some(Some(slot)) = self.fetches.get_mut(slot_idx) {
            let (received_mask, total_chunks, total_len) = match slot.stage {
                BodyFetchStage::Queued {
                    received_mask,
                    total_chunks,
                    total_len,
                }
                | BodyFetchStage::InFlight {
                    received_mask,
                    total_chunks,
                    total_len,
                    ..
                } => (received_mask, total_chunks, total_len),
            };
            slot.stage = BodyFetchStage::InFlight {
                requested_at_ms: now_ms,
                received_mask,
                total_chunks,
                total_len,
            };
        }
    }

    /// Handle `TimerId::BodyFetchTimeout { slot_idx }` with an explicit retry ceiling, releasing
    /// any matching `active_rx_lease` upon terminal retry exhaustion (`AGENTS.md` §5.9).
    pub fn on_fetch_timeout(
        &mut self,
        now_ms: u64,
        slot_idx: usize,
        max_retries: u8,
    ) -> Option<RecordIndex> {
        if slot_idx >= MAX_PENDING_BODY_FETCHES {
            return None;
        }
        let Some(slot) = &mut self.fetches[slot_idx] else {
            return None;
        };
        let BodyFetchStage::InFlight {
            requested_at_ms,
            received_mask,
            total_chunks,
            total_len,
        } = slot.stage
        else {
            return None;
        };
        if now_ms.saturating_sub(requested_at_ms) < BODY_FETCH_TIMEOUT_MS {
            return None;
        }
        if slot.retries < max_retries {
            slot.retries = slot.retries.saturating_add(1);
            slot.stage = BodyFetchStage::Queued {
                received_mask,
                total_chunks,
                total_len,
            };
            None
        } else {
            let peer_uid = slot.peer_uid;
            let missing_idx = slot.index;
            self.fetches[slot_idx] = None;
            self.release_rx_lease_if_peer(peer_uid);
            Some(missing_idx)
        }
    }

    /// Ingest a decoded `BodyChunk` into its matching `InFlight` slot's private `512 B` buffer.
    ///
    /// - Enforces canonical `total_chunks == BodyChunk::total_chunks_for(total_body_len, 192)`,
    ///   `chunk_idx < total_chunks`, consistent `total_chunks` across chunks of an `InFlight`
    ///   fetch, and exact per-chunk byte length (`192` for non-final chunks, `total_body_len -
    ///   chunk_idx * 192` for the final chunk) so spoofed short/1-chunk frames can never
    ///   prematurely complete a record or poison `EventSeenBitmap` (`AGENTS.md` §5.9.3).
    fn validate_wire_body_chunk(chunk: BodyChunk, chunk_data: &[u8]) -> Option<(usize, usize)> {
        let total_body_len = chunk.total_body_len as usize;
        if chunk.total_chunks == 0
            || chunk.total_chunks > 8
            || chunk.chunk_idx >= chunk.total_chunks
            || total_body_len > MAX_RECORD_BODY_BYTES
        {
            return None;
        }
        let expected_chunks: u8 = if total_body_len <= 192 {
            1
        } else if total_body_len <= 384 {
            2
        } else {
            3
        };
        if chunk.total_chunks != expected_chunks {
            return None;
        }
        let offset = (chunk.chunk_idx as usize).saturating_mul(192);
        if offset > total_body_len || offset > MAX_RECORD_BODY_BYTES {
            return None;
        }
        let expected_len = if chunk.chunk_idx + 1 < chunk.total_chunks {
            192usize
        } else {
            total_body_len.saturating_sub(offset)
        };
        if chunk_data.len() != expected_len || (total_body_len > 0 && chunk_data.is_empty()) {
            return None;
        }
        Some((offset, expected_len))
    }

    /// - Releases any matching `active_rx_lease` upon terminal completion.
    /// - Supports full `MAX_RECORD_BODY_BYTES = 512 B` reassembly (zero `237 B` truncation).
    pub fn on_rx_body_chunk(
        &mut self,
        now_ms: u64,
        chunk: BodyChunk,
        chunk_data: &[u8],
    ) -> BodyChunkOutcome {
        let Some((offset, expected_len)) = Self::validate_wire_body_chunk(chunk, chunk_data) else {
            return BodyChunkOutcome::Ignored;
        };
        let total_body_len = chunk.total_body_len as usize;
        let mut found: Option<usize> = None;
        let mut i = 0;
        while i < MAX_PENDING_BODY_FETCHES {
            if self.fetches[i].as_ref().is_some_and(|slot| {
                matches!(slot.stage, BodyFetchStage::InFlight { .. })
                    && record_id_eq(&slot.index.record_id, &chunk.record_id)
            }) {
                found = Some(i);
                break;
            }
            i += 1;
        }
        let Some(slot_idx) = found else {
            return BodyChunkOutcome::Ignored;
        };
        let Some(slot) = &mut self.fetches[slot_idx] else {
            return BodyChunkOutcome::Ignored;
        };
        if slot.index.body_len > 0 && chunk.total_body_len != slot.index.body_len {
            return BodyChunkOutcome::Ignored;
        }
        let BodyFetchStage::InFlight {
            ref mut requested_at_ms,
            ref mut received_mask,
            ref mut total_chunks,
            ref mut total_len,
        } = slot.stage
        else {
            return BodyChunkOutcome::Ignored;
        };
        if *total_chunks != 0 && *total_chunks != chunk.total_chunks {
            return BodyChunkOutcome::Ignored;
        }
        if expected_len > 0 {
            slot.body[offset..offset + expected_len].copy_from_slice(chunk_data);
        }
        *received_mask |= 1u8 << chunk.chunk_idx;
        *total_chunks = chunk.total_chunks;
        *total_len = total_body_len as u16;

        let full_mask: u8 = if chunk.total_chunks == 8 {
            u8::MAX
        } else {
            (1u8 << chunk.total_chunks) - 1
        };
        if (*received_mask & full_mask) == full_mask {
            let req_at = *requested_at_ms;
            let peer_uid = slot.peer_uid;
            let event_id = slot.event_id;
            let index = slot.index;
            let total_len = (*total_len as usize).min(MAX_RECORD_BODY_BYTES);
            self.refund_early_body_req_rx_hold(req_at, now_ms);
            self.release_rx_lease_if_peer(peer_uid);
            return BodyChunkOutcome::Completed {
                slot_idx,
                event_id,
                index,
                total_len,
            };
        }
        if chunk.chunk_idx + 1 < chunk.total_chunks {
            let req_at = *requested_at_ms;
            *requested_at_ms = now_ms;
            self.refund_early_body_req_rx_hold(req_at, now_ms);
            BodyChunkOutcome::RequestNextChunk {
                slot_idx,
                record_id: chunk.record_id,
                next_chunk: chunk.chunk_idx + 1,
            }
        } else {
            BodyChunkOutcome::AcceptedPartial
        }
    }

    /// Take the assembled `512 B` body out of `slot_idx` and free the slot cleanly.
    pub fn take_completed_body(
        &mut self,
        slot_idx: usize,
        out_buf: &mut [u8; MAX_RECORD_BODY_BYTES],
    ) -> Option<(u32, RecordIndex, usize)> {
        if slot_idx >= MAX_PENDING_BODY_FETCHES {
            return None;
        }
        let slot = self.fetches[slot_idx].take()?;
        let len = match slot.stage {
            BodyFetchStage::InFlight { total_len, .. } => {
                (total_len as usize).min(MAX_RECORD_BODY_BYTES)
            }
            BodyFetchStage::Queued { .. } => 0,
        };
        out_buf[..len].copy_from_slice(&slot.body[..len]);
        Some((slot.event_id, slot.index, len))
    }

    // -------------------------------------------------------------------------
    // ActiveReassembler[4] Management & Anti-Thrash Eviction Protection
    // -------------------------------------------------------------------------

    /// Select or allocate an [`ActiveReassembler`] slot for `(sender_uid, bundle_id, chunk_idx, total_chunks)`,
    /// enforcing orphan-parity rejection and protecting active multi-chunk bursts
    /// (`received_count() >= 2` and `< REASM_PROTECT_WINDOW_MS` old) from 1-chunk spoof thrashing.
    ///
    /// Returns `Ok((slot_idx, was_new))` on admission or `Err(ReasmIngestOutcome::{OrphanParityRejected, ProtectedTableFull})`.
    pub fn select_reasm_slot_for_chunk(
        &mut self,
        now_ms: u64,
        sender_uid: u32,
        bundle_id: u16,
        chunk_idx: u8,
        total_chunks: u8,
    ) -> Result<(usize, bool), ReasmIngestOutcome> {
        let mut found: Option<usize> = None;
        let mut free: Option<usize> = None;
        let mut completed_victim: Option<(usize, u64)> = None;
        let mut single_chunk_victim: Option<(usize, u64)> = None;
        let mut stale_multi_victim: Option<(usize, u64)> = None;

        let mut i = 0;
        while i < MAX_ACTIVE_REASSEMBLERS {
            let Some(slot) = &self.reassemblers[i] else {
                if free.is_none() {
                    free = Some(i);
                }
                i += 1;
                continue;
            };
            if slot.bundle_id == bundle_id && slot.sender_uid == sender_uid {
                found = Some(i);
                break;
            }
            let is_complete =
                slot.total_chunks > 0 && slot.reasm.received_count() >= slot.total_chunks;
            if is_complete
                && completed_victim.is_none_or(|(_, best_ts)| slot.last_used_ms < best_ts)
            {
                completed_victim = Some((i, slot.last_used_ms));
            } else if !is_complete
                && slot.reasm.received_count() < 2
                && single_chunk_victim.is_none_or(|(_, best_ts)| slot.last_used_ms < best_ts)
            {
                single_chunk_victim = Some((i, slot.last_used_ms));
            } else if !is_complete
                && slot.reasm.received_count() >= 2
                && now_ms.saturating_sub(slot.last_used_ms) >= REASM_PROTECT_WINDOW_MS
                && stale_multi_victim.is_none_or(|(_, best_ts)| slot.last_used_ms < best_ts)
            {
                stale_multi_victim = Some((i, slot.last_used_ms));
            }
            i += 1;
        }

        if found.is_none() && (total_chunks == 0 || chunk_idx >= total_chunks) {
            return Err(ReasmIngestOutcome::OrphanParityRejected);
        }

        let was_new = found.is_none();
        let slot_idx = if let Some(idx) = found {
            idx
        } else if let Some(idx) = free
            .or(completed_victim.map(|(idx, _)| idx))
            .or(single_chunk_victim.map(|(idx, _)| idx))
            .or(stale_multi_victim.map(|(idx, _)| idx))
        {
            self.reassemblers[idx] = Some(ActiveReassembler {
                bundle_id,
                sender_uid,
                last_used_ms: now_ms,
                total_chunks,
                reasm: DataBundleReassembler::new(),
            });
            idx
        } else {
            return Err(ReasmIngestOutcome::ProtectedTableFull);
        };
        Ok((slot_idx, was_new))
    }

    /// Ingest a chunked `DataBundle` body into [`ActiveReassembler`] slots, protecting active
    /// multi-chunk bursts (`received_count() >= 2` and `< REASM_PROTECT_WINDOW_MS` old) from
    /// 1-chunk spoofed-header eviction and blocking orphan parity chunks from allocating slots.
    pub fn ingest_bundle_chunk(
        &mut self,
        now_ms: u64,
        sender_uid: u32,
        bundle_id: u16,
        chunk_idx: u8,
        total_chunks: u8,
        raw_body: &[u8],
    ) -> ReasmIngestOutcome {
        let (slot_idx, was_new) = match self.select_reasm_slot_for_chunk(
            now_ms,
            sender_uid,
            bundle_id,
            chunk_idx,
            total_chunks,
        ) {
            Ok(pair) => pair,
            Err(reject) => return reject,
        };

        let Some(slot) = &mut self.reassemblers[slot_idx] else {
            return ReasmIngestOutcome::Error;
        };
        slot.last_used_ms = now_ms;
        match slot.reasm.ingest_body(raw_body) {
            Ok(Some(len)) => ReasmIngestOutcome::Completed { slot_idx, len },
            Ok(None) => ReasmIngestOutcome::NeedMoreChunks,
            Err(_) => {
                if was_new {
                    self.reassemblers[slot_idx] = None;
                }
                ReasmIngestOutcome::Error
            }
        }
    }

    /// Returns `true` if `DataBundleHeader` indicates a chunked bundle (`FLAG_CHUNKED`).
    #[inline]
    pub const fn is_chunked_bundle(bh: &DataBundleHeader) -> bool {
        (bh.flags & FLAG_CHUNKED) != 0
    }
}

impl Default for BodyTransferFsm {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Layer-2 Vertical Protocol-Action Handlers (narrow borrows + `ActionSink`)
// Zero `&mut AnchorBeaconedAgent`, zero `.slot(...)` / `find_anchor_idx` reach-ins.
// ---------------------------------------------------------------------------

use crate::agent::radio_session::{ActionSink, TxAdmissionMode, TxRequest};
use crate::agent::record_retention_tier;
use crate::agent::{
    PhyLeaseToken, PostTxRxIntent, ReadyTxFrame, TimerId, TxPurpose, TxTrafficClass,
    PROTO_VER_BASELINE,
};
use crate::codec::{encode_frame, FrameHeader, HeaderProfile, MsgType, MAX_INNER_MTU};
use crate::mailbox::RepTier;
use crate::records::{BodyReq, ScopedRecordStore, StorePolicy, TrustedRecordWitness, BODY_REQ_LEN};

/// Read-only context for `BODY_REQ` / `BODY_CHUNK` TX and RX actions.
#[derive(Clone, Copy)]
pub(crate) struct BodyFetchCtx {
    pub node_uid: u32,
    pub active_epoch: u16,
    pub working_freq_hz: u32,
    pub base_phy: PhyModulation,
    pub is_always_on: bool,
    pub body_chunk_max_bytes: usize,
}

/// Parameters for one outbound `BODY_REQ` frame.
#[derive(Clone, Copy, Debug)]
pub(crate) struct BodyReqTx {
    pub peer_uid: u32,
    pub record_id: [u8; 16],
    pub start_chunk: u8,
}

/// Prepared `BODY_REQ` wire frame metadata (bytes written into caller-supplied `frame_out`).
#[derive(Clone, Copy)]
pub(crate) struct EncodedBodyReq {
    pub len: usize,
    pub planned_hold_ms: Option<u64>,
    pub post_tx_rx: PostTxRxIntent,
}

/// Encode a `BODY_REQ` frame and plan battery RX-hold budget without copying `BodyTransferFsm`.
pub(crate) fn encode_body_req_frame(
    ctx: &BodyFetchCtx,
    tx: BodyReqTx,
    now_ms: u64,
    body_transfer: &mut BodyTransferFsm,
    frame_out: &mut [u8; MAX_INNER_MTU],
) -> Option<EncodedBodyReq> {
    let req = BodyReq {
        record_id: tx.record_id,
        start_chunk: tx.start_chunk,
        max_chunk_bytes: ctx.body_chunk_max_bytes as u16,
    };
    let mut body = [0u8; BODY_REQ_LEN];
    let blen = req.encode(&mut body).ok()?;
    let hdr = FrameHeader {
        msg_type: MsgType::DirectP2p as u8,
        proto_ver: PROTO_VER_BASELINE,
        src_node: ctx.node_uid,
        dst_node: tx.peer_uid,
        epoch: ctx.active_epoch,
        flags_suite: 0x01,
        scope_id: None,
    };
    let len = encode_frame(HeaderProfile::Baseline, &hdr, &body[..blen], frame_out).ok()?;
    let (planned_hold_ms, post_tx_rx) = if !ctx.is_always_on {
        let hold_ms =
            body_transfer.plan_body_req_rx_hold(now_ms, BODY_FETCH_RX_LISTEN_MS, false)?;
        (
            Some(hold_ms),
            PostTxRxIntent::fixed(ctx.working_freq_hz, ctx.base_phy, hold_ms),
        )
    } else {
        (None, PostTxRxIntent::PreservePrior)
    };
    Some(EncodedBodyReq {
        len,
        planned_hold_ms,
        post_tx_rx,
    })
}

/// Submit a prepared `BODY_REQ` frame via `ActionSink`.
pub(crate) fn submit_body_req_frame(
    peer_uid: u32,
    post_tx_rx: PostTxRxIntent,
    frame: &[u8],
    sink: &mut impl ActionSink,
) -> bool {
    let Ok(ready) = ReadyTxFrame::new(
        PhyLeaseToken::Base,
        TxTrafficClass::ControlSync,
        Some(peer_uid),
        post_tx_rx,
        frame,
    ) else {
        return false;
    };
    let req = TxRequest::new(
        TxPurpose::Traffic(TxTrafficClass::ControlSync),
        ready,
        TxAdmissionMode::ImmediateOnly,
    );
    matches!(
        sink.submit_tx(req, sink.now_ms()),
        crate::agent::tx_scheduler::TxSubmitOutcome::Sent(_)
    )
}

/// Prepared `BODY_CHUNK` response metadata (bytes written into caller-supplied `frame_out`).
#[derive(Clone, Copy)]
pub(crate) struct EncodedBodyChunkResp {
    pub len: usize,
    pub post_tx_rx: PostTxRxIntent,
}

/// Encode a `BODY_CHUNK` response from `record_store` without moving `ScopedRecordStore`.
pub(crate) fn encode_body_chunk_response<const W: usize, const R: usize>(
    ctx: &BodyFetchCtx,
    hdr: &FrameHeader,
    req: BodyReq,
    record_store: &mut ScopedRecordStore<W, R>,
    frame_out: &mut [u8; MAX_INNER_MTU],
) -> Option<EncodedBodyChunkResp> {
    if hdr.dst_node != ctx.node_uid && hdr.dst_node != u32::MAX {
        return None;
    }
    let (_idx, stored_body) = record_store.get_lru(&req.record_id)?;
    let max_chunk = (req.max_chunk_bytes as usize)
        .min(ctx.body_chunk_max_bytes)
        .clamp(32, 192);
    let total_chunks = BodyChunk::total_chunks_for(stored_body.len(), max_chunk).ok()?;
    let chunk_data = BodyChunk::chunk_slice(stored_body, req.start_chunk, max_chunk)?;
    let chunk_hdr = BodyChunk {
        record_id: req.record_id,
        chunk_idx: req.start_chunk,
        total_chunks,
        total_body_len: stored_body.len() as u16,
    };
    let mut p2p_body = [0u8; MAX_INNER_MTU];
    let blen = chunk_hdr.encode_with_data(chunk_data, &mut p2p_body).ok()?;
    let resp_hdr = FrameHeader {
        msg_type: MsgType::DirectP2p as u8,
        proto_ver: PROTO_VER_BASELINE,
        src_node: ctx.node_uid,
        dst_node: hdr.src_node,
        epoch: ctx.active_epoch,
        flags_suite: 0x01,
        scope_id: None,
    };
    let len = encode_frame(
        HeaderProfile::Baseline,
        &resp_hdr,
        &p2p_body[..blen],
        frame_out,
    )
    .ok()?;
    let post_tx_rx = if !ctx.is_always_on && req.start_chunk.saturating_add(1) < total_chunks {
        PostTxRxIntent::fixed(ctx.working_freq_hz, ctx.base_phy, 2_000)
    } else {
        PostTxRxIntent::PreservePrior
    };
    Some(EncodedBodyChunkResp { len, post_tx_rx })
}

/// Submit a prepared `BODY_CHUNK` response frame via `ActionSink`.
pub(crate) fn submit_body_chunk_response(
    dst_uid: u32,
    post_tx_rx: PostTxRxIntent,
    frame: &[u8],
    sink: &mut impl ActionSink,
) {
    let Ok(ready) = ReadyTxFrame::new(
        PhyLeaseToken::Base,
        TxTrafficClass::ControlSync,
        Some(dst_uid),
        post_tx_rx,
        frame,
    ) else {
        return;
    };
    let tx_req = TxRequest::new(
        TxPurpose::Traffic(TxTrafficClass::ControlSync),
        ready,
        TxAdmissionMode::QueueIfBusy,
    );
    let _ = sink.submit_tx(tx_req, sink.now_ms());
}

/// Result of pumping the pending body-fetch queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BodyPumpOutcome {
    Done,
    FinishRxListen,
}

/// Finalize one stop-and-wait body-fetch TX attempt using narrow borrows + `ActionSink`.
pub(crate) fn on_body_pump_tx_result(
    slot_idx: usize,
    sent: bool,
    is_always_on: bool,
    body_transfer: &mut BodyTransferFsm,
    sink: &mut impl ActionSink,
) -> BodyPumpOutcome {
    let now_ms = sink.now_ms();
    if sent {
        body_transfer.mark_fetch_in_flight(slot_idx, now_ms);
        let _ = sink.set_timer(
            now_ms.saturating_add(BODY_FETCH_TIMEOUT_MS),
            TimerId::BodyFetchTimeout {
                slot_idx: slot_idx as u8,
            },
        );
        return BodyPumpOutcome::Done;
    }
    if !is_always_on && body_transfer.is_body_req_hold_exhausted(now_ms) {
        return BodyPumpOutcome::FinishRxListen;
    }
    let _ = sink.set_timer(
        now_ms.saturating_add(80),
        TimerId::BodyFetchTimeout {
            slot_idx: MAX_PENDING_BODY_FETCHES as u8,
        },
    );
    BodyPumpOutcome::Done
}

/// Completed multi-chunk body ready for MMR recording, optional `LINK_ACK`, and delivery.
#[derive(Clone, Copy, Debug)]
pub(crate) struct CompletedBodyMeta {
    pub event_id: u32,
    pub index: RecordIndex,
    pub total_len: usize,
    pub prio: Priority,
}

/// Store a completed `BODY_CHUNK` reassembly in `ScopedRecordStore` and return its metadata.
pub(crate) fn store_completed_body<const W: usize, const R: usize>(
    slot_idx: usize,
    sender_tier: RepTier,
    body_transfer: &mut BodyTransferFsm,
    record_store: &mut ScopedRecordStore<W, R>,
    body_copy: &mut [u8; MAX_RECORD_BODY_BYTES],
) -> Option<CompletedBodyMeta> {
    let (event_id, index, total_len) = body_transfer.take_completed_body(slot_idx, body_copy)?;
    let policy = if index.is_latest_wins() {
        StorePolicy::LatestWins
    } else {
        StorePolicy::AppendOnly
    };
    let prio = if index.is_priority_p0() {
        Priority::P0Sos
    } else {
        Priority::P1Standard
    };
    let trusted =
        (sender_tier == RepTier::Allowlisted).then(TrustedRecordWitness::mint_for_verified_source);
    let tier = record_retention_tier(prio, &index, trusted);
    let _ = record_store.insert(index, &body_copy[..total_len], policy, tier);
    Some(CompletedBodyMeta {
        event_id,
        index,
        total_len,
        prio,
    })
}

/// Resolution of a `DataBundle` frame's chunking/reassembly state.
pub(crate) enum BundleReasmResolution<'a> {
    Ready(&'a [u8]),
    RefreshLeaseAndWait,
    Drop,
}

/// Resolve a `DataBundle` payload (single-frame direct or multi-chunk reassembly) in `body_fetch.rs`.
pub(crate) fn resolve_data_bundle_payload<'a>(
    body_transfer: &'a mut BodyTransferFsm,
    now_ms: u64,
    sender_uid: u32,
    bh: &crate::codec::DataBundleHeader,
    body: &'a [u8],
) -> BundleReasmResolution<'a> {
    if (bh.flags & crate::codec::FLAG_CHUNKED) == 0 {
        return BundleReasmResolution::Ready(&body[crate::codec::DATA_BUNDLE_HDR_LEN..]);
    }
    let Ok(ch) = crate::codec::ChunkHeader::decode(&body[crate::codec::DATA_BUNDLE_HDR_LEN..])
    else {
        return BundleReasmResolution::Drop;
    };
    let Some(wire_chunk) = ch.classify(bh.flags) else {
        return BundleReasmResolution::Drop;
    };
    if matches!(
        wire_chunk,
        crate::codec::WireChunk::Systematic { total: 1, .. }
    ) {
        return BundleReasmResolution::Ready(
            &body[crate::codec::DATA_BUNDLE_HDR_LEN + crate::codec::CHUNK_HDR_LEN..],
        );
    }
    match body_transfer.ingest_bundle_chunk(
        now_ms,
        sender_uid,
        ch.bundle_id,
        ch.chunk_idx,
        ch.total_chunks,
        body,
    ) {
        ReasmIngestOutcome::OrphanParityRejected | ReasmIngestOutcome::NeedMoreChunks => {
            BundleReasmResolution::RefreshLeaseAndWait
        }
        ReasmIngestOutcome::ProtectedTableFull | ReasmIngestOutcome::Error => {
            BundleReasmResolution::Drop
        }
        ReasmIngestOutcome::Completed { slot_idx, .. } => match body_transfer.reasm_bytes(slot_idx)
        {
            Some(bytes) => BundleReasmResolution::Ready(bytes),
            None => BundleReasmResolution::Drop,
        },
    }
}

/// Narrow-borrow `TimerId::BodyFetchTimeout` handler.
pub(crate) fn on_timer_body_fetch_timeout(
    now_ms: u64,
    slot_idx: usize,
    body_transfer: &mut BodyTransferFsm,
    sink: &mut impl ActionSink,
) {
    if let Some(missing_idx) =
        body_transfer.on_fetch_timeout(now_ms, slot_idx, BODY_FETCH_MAX_RETRIES)
    {
        let _ =
            sink.emit_output(crate::agent::NodeOutput::RecordBodyMissing { index: missing_idx });
    }
}

/// Read-only parameters for `handle_rx_body_chunk`.
#[derive(Clone, Copy)]
pub(crate) struct RxBodyChunkCtx {
    pub is_infra_role: bool,
    pub enable_uplink_ack: bool,
    pub enable_tpc: bool,
    pub is_concentrator: bool,
    pub now_ms: u64,
    pub snr_db_x4: i16,
    pub sender_tier: RepTier,
}

/// Post-`handle_rx_body_chunk` action plan for the thin caller glue in `rx.rs`.
pub(crate) enum RxBodyChunkPlan {
    Ignored,
    RequestNextChunk {
        slot_idx: usize,
        record_id: [u8; 16],
        next_chunk: u8,
    },
    Completed {
        meta: CompletedBodyMeta,
        ack_adr_tpc: Option<u8>,
    },
}

/// Narrow-borrow `BODY_CHUNK` RX handler (zero `&mut AnchorBeaconedAgent`).
pub(crate) fn handle_rx_body_chunk<const W: usize, const R: usize>(
    ctx: RxBodyChunkCtx,
    chunk: BodyChunk,
    chunk_data: &[u8],
    body_transfer: &mut BodyTransferFsm,
    record_store: &mut ScopedRecordStore<W, R>,
    body_copy: &mut [u8; MAX_RECORD_BODY_BYTES],
) -> RxBodyChunkPlan {
    match body_transfer.on_rx_body_chunk(ctx.now_ms, chunk, chunk_data) {
        BodyChunkOutcome::Ignored | BodyChunkOutcome::AcceptedPartial => RxBodyChunkPlan::Ignored,
        BodyChunkOutcome::RequestNextChunk {
            slot_idx,
            record_id,
            next_chunk,
        } => RxBodyChunkPlan::RequestNextChunk {
            slot_idx,
            record_id,
            next_chunk,
        },
        BodyChunkOutcome::Completed { slot_idx, .. } => {
            let Some(meta) = store_completed_body(
                slot_idx,
                ctx.sender_tier,
                body_transfer,
                record_store,
                body_copy,
            ) else {
                return RxBodyChunkPlan::Ignored;
            };
            let ack_adr_tpc = (ctx.is_infra_role && ctx.enable_uplink_ack).then(|| {
                if ctx.enable_tpc && !ctx.is_concentrator {
                    crate::agent::link_tpc::encode_single_radio_tpc_snr_byte(ctx.snr_db_x4)
                } else {
                    0
                }
            });
            RxBodyChunkPlan::Completed { meta, ack_adr_tpc }
        }
    }
}
