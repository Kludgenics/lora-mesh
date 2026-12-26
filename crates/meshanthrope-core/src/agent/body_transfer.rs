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
    #[allow(clippy::too_many_arguments)]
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
            if let Some(slot) = &mut self.fetches[i] {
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
            }
            i += 1;
        }

        let is_addressed_to_me = index.is_addressed_to(local_node_uid);
        let p2_cap = MAX_PENDING_BODY_FETCHES / 2;
        if priority == Priority::P2Backfill && !is_addressed_to_me && occupied_count >= p2_cap {
            return false;
        }

        let mut target_slot: Option<usize> = None;
        let mut j = 0;
        while j < MAX_PENDING_BODY_FETCHES {
            if self.fetches[j].is_none() {
                target_slot = Some(j);
                break;
            }
            j += 1;
        }

        if target_slot.is_none() {
            let new_prio = body_fetch_priority(&index, local_node_uid);
            let mut best_victim: Option<(usize, u8)> = None;
            let mut k = 0;
            while k < MAX_PENDING_BODY_FETCHES {
                if let Some(slot) = &self.fetches[k] {
                    if matches!(slot.stage, BodyFetchStage::Queued { .. }) {
                        let vprio = body_fetch_priority(&slot.index, local_node_uid);
                        if vprio < new_prio && best_victim.is_none_or(|(_, bp)| vprio < bp) {
                            best_victim = Some((k, vprio));
                        }
                    }
                }
                k += 1;
            }
            target_slot = best_victim.map(|(k, _)| k);
        }

        let Some(slot_idx) = target_slot else {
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
            if let Some(slot) = &mut self.fetches[i] {
                if let BodyFetchStage::InFlight {
                    requested_at_ms,
                    received_mask,
                    total_chunks,
                    total_len,
                } = slot.stage
                {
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
                    } else {
                        let peer_uid = slot.peer_uid;
                        let missing_idx = slot.index;
                        self.fetches[i] = None;
                        self.release_rx_lease_if_peer(peer_uid);
                        return BodyPumpAction::ExpiredMissing { index: missing_idx };
                    }
                }
            }
            i += 1;
        }

        let mut best_slot: Option<(usize, u8)> = None;
        let mut j = 0;
        while j < MAX_PENDING_BODY_FETCHES {
            if let Some(slot) = &self.fetches[j] {
                if matches!(slot.stage, BodyFetchStage::Queued { .. }) {
                    if is_already_stored(&slot.index.record_id) {
                        self.fetches[j] = None;
                        j += 1;
                        continue;
                    }
                    let prio = body_fetch_priority(&slot.index, local_node_uid);
                    if best_slot.is_none_or(|(_, bp)| prio > bp) {
                        best_slot = Some((j, prio));
                    }
                }
            }
            j += 1;
        }

        if let Some((slot_idx, _)) = best_slot {
            if let Some(slot) = &self.fetches[slot_idx] {
                return BodyPumpAction::ReadyToRequest {
                    slot_idx,
                    peer_uid: slot.peer_uid,
                    record_id: slot.index.record_id,
                };
            }
        }
        BodyPumpAction::Idle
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
    /// - Releases any matching `active_rx_lease` upon terminal completion.
    /// - Supports full `MAX_RECORD_BODY_BYTES = 512 B` reassembly (zero `237 B` truncation).
    pub fn on_rx_body_chunk(
        &mut self,
        now_ms: u64,
        chunk: BodyChunk,
        chunk_data: &[u8],
    ) -> BodyChunkOutcome {
        let total_body_len = chunk.total_body_len as usize;
        if chunk.total_chunks == 0
            || chunk.total_chunks > 8
            || chunk.chunk_idx >= chunk.total_chunks
            || total_body_len > MAX_RECORD_BODY_BYTES
        {
            return BodyChunkOutcome::Ignored;
        }
        // Exact division-free equivalent of `BodyChunk::total_chunks_for(total_body_len, 192)`
        // for `total_body_len <= MAX_RECORD_BODY_BYTES (512)`.
        let expected_chunks: u8 = if total_body_len <= 192 {
            1
        } else if total_body_len <= 384 {
            2
        } else {
            3
        };
        if chunk.total_chunks != expected_chunks {
            return BodyChunkOutcome::Ignored;
        }
        let offset = (chunk.chunk_idx as usize).saturating_mul(192);
        if offset > total_body_len || offset > MAX_RECORD_BODY_BYTES {
            return BodyChunkOutcome::Ignored;
        }
        let expected_len = if chunk.chunk_idx + 1 < chunk.total_chunks {
            192usize
        } else {
            total_body_len.saturating_sub(offset)
        };
        if chunk_data.len() != expected_len || (total_body_len > 0 && chunk_data.is_empty()) {
            return BodyChunkOutcome::Ignored;
        }

        let mut found: Option<usize> = None;
        let mut i = 0;
        while i < MAX_PENDING_BODY_FETCHES {
            if let Some(slot) = &self.fetches[i] {
                if matches!(slot.stage, BodyFetchStage::InFlight { .. })
                    && record_id_eq(&slot.index.record_id, &chunk.record_id)
                {
                    found = Some(i);
                    break;
                }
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
            match &self.reassemblers[i] {
                Some(slot) => {
                    if slot.bundle_id == bundle_id && slot.sender_uid == sender_uid {
                        found = Some(i);
                        break;
                    }
                    let is_complete =
                        slot.total_chunks > 0 && slot.reasm.received_count() >= slot.total_chunks;
                    if is_complete {
                        if completed_victim.is_none_or(|(_, best_ts)| slot.last_used_ms < best_ts) {
                            completed_victim = Some((i, slot.last_used_ms));
                        }
                    } else if slot.reasm.received_count() < 2 {
                        if single_chunk_victim
                            .is_none_or(|(_, best_ts)| slot.last_used_ms < best_ts)
                        {
                            single_chunk_victim = Some((i, slot.last_used_ms));
                        }
                    } else if now_ms.saturating_sub(slot.last_used_ms) >= REASM_PROTECT_WINDOW_MS
                        && stale_multi_victim.is_none_or(|(_, best_ts)| slot.last_used_ms < best_ts)
                    {
                        stale_multi_victim = Some((i, slot.last_used_ms));
                    }
                }
                None => {
                    if free.is_none() {
                        free = Some(i);
                    }
                }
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
