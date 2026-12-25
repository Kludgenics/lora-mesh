//! Airtime-aware DTN priority queue and token bucket (`P0 > P1 > P2`).
//! Enforces storm suppression (`P2` barred at `util >= 40%` or remaining `DC < 30%`)
//! and `P0` emergency reserve protection (`#![no_std]`, zero heap).
//!
//! Spec: `docs/01-architecture-and-reconciliation.md` §1.3, `docs/07-sram-budgets-and-memory-safety.md` §1.3
//! Formal: `formal/quint/lora_reconcile.qnt` (`Priority`, `inv_no_broadcast_storm`, `transmitQueuedFrame`),
//!         `kani_proofs.rs` (`proof_airtime_token_bucket_priority_conservation`)

pub const P2_UTIL_SUPPRESS_PCT: u8 = 40;
pub const DC_RESERVE_PCT: u32 = 30;
pub const P1_UTIL_SUPPRESS_PCT: u8 = 70;
pub const P1_DC_RESERVE_PCT: u32 = 10;

/// Transmission priority (synced 1-to-1 with Quint `Priority`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Priority {
    P0Sos = 0,
    P1Standard = 1,
    P2Backfill = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AirtimeBucket {
    pub tokens_ms: u32,
    pub capacity_ms: u32,
    pub p0_reserve_ms: u32,
}

impl AirtimeBucket {
    pub const fn new(capacity_ms: u32) -> Self {
        Self {
            tokens_ms: capacity_ms,
            capacity_ms,
            // Reserve 10% of capacity exclusively for P0 SOS traffic
            p0_reserve_ms: capacity_ms / 10,
        }
    }

    /// Refill bucket by `delta_ms` capped at `capacity_ms`.
    pub fn refill(&mut self, delta_ms: u32) {
        let next = self.tokens_ms.saturating_add(delta_ms);
        self.tokens_ms = if next > self.capacity_ms {
            self.capacity_ms
        } else {
            next
        };
    }

    /// Remaining duty-cycle percentage strictly clamped `0..=100` using pure integer math.
    pub const fn remaining_pct(&self) -> u8 {
        if self.capacity_ms == 0 {
            return 0;
        }
        let pct = ((self.tokens_ms as u64).saturating_mul(100)) / (self.capacity_ms as u64);
        if pct > 100 {
            100
        } else {
            pct as u8
        }
    }

    /// Admit a frame of priority `prio` and duration `toa_ms` given observed `util_pct`.
    pub fn admit(&mut self, prio: Priority, toa_ms: u32, util_pct: u8) -> bool {
        if toa_ms == 0 || toa_ms > self.capacity_ms || self.capacity_ms == 0 {
            return false;
        }
        match prio {
            Priority::P2Backfill => {
                if util_pct >= P2_UTIL_SUPPRESS_PCT {
                    return false;
                }
                let rem = match self.tokens_ms.checked_sub(toa_ms) {
                    Some(r) => r,
                    None => return false,
                };
                if (rem as u64).saturating_mul(100)
                    < (DC_RESERVE_PCT as u64).saturating_mul(self.capacity_ms as u64)
                {
                    return false;
                }
                if rem < self.p0_reserve_ms {
                    return false;
                }
                self.tokens_ms = rem;
                true
            }
            Priority::P1Standard => {
                if util_pct >= P1_UTIL_SUPPRESS_PCT {
                    return false;
                }
                if self.tokens_ms < toa_ms
                    || self.tokens_ms.saturating_sub(toa_ms) < self.p0_reserve_ms
                {
                    return false;
                }
                self.tokens_ms -= toa_ms;
                true
            }
            Priority::P0Sos => {
                if self.tokens_ms < toa_ms {
                    return false;
                }
                self.tokens_ms -= toa_ms;
                true
            }
        }
    }
}

/// Bounded zero-heap deferred DTN queue entry so shed `P2` items wait for recovery rather than dropping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DtnQueueItem {
    pub occupied: bool,
    pub prio: Priority,
    pub toa_ms: u16,
    pub event_id: u32,
    pub enqueued_ms: u64,
}

impl DtnQueueItem {
    pub const EMPTY: Self = Self {
        occupied: false,
        prio: Priority::P2Backfill,
        toa_ms: 0,
        event_id: 0,
        enqueued_ms: 0,
    };
}

/// Fixed-capacity priority-ordered DTN queue (`P0 > P1 > P2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DtnPriorityQueue<const CAP: usize> {
    items: [DtnQueueItem; CAP],
}

impl<const CAP: usize> DtnPriorityQueue<CAP> {
    pub const fn new() -> Self {
        Self {
            items: [DtnQueueItem::EMPTY; CAP],
        }
    }

    pub fn len(&self) -> usize {
        let mut c = 0;
        let mut i = 0;
        while i < CAP {
            if self.items[i].occupied {
                c += 1;
            }
            i += 1;
        }
        c
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn enqueue(
        &mut self,
        prio: Priority,
        toa_ms: u16,
        event_id: u32,
        enqueued_ms: u64,
    ) -> bool {
        let mut i = 0;
        while i < CAP {
            if !self.items[i].occupied {
                self.items[i] = DtnQueueItem {
                    occupied: true,
                    prio,
                    toa_ms,
                    event_id,
                    enqueued_ms,
                };
                return true;
            }
            i += 1;
        }
        // Evict lowest-priority (highest Priority discriminant), oldest entry if new item is strictly higher priority
        let mut victim: Option<usize> = None;
        let mut j = 0;
        while j < CAP {
            let cur = &self.items[j];
            if cur.prio > prio {
                let better = match victim {
                    None => true,
                    Some(v) => {
                        cur.prio > self.items[v].prio
                            || (cur.prio == self.items[v].prio
                                && cur.enqueued_ms < self.items[v].enqueued_ms)
                    }
                };
                if better {
                    victim = Some(j);
                }
            }
            j += 1;
        }
        if let Some(idx) = victim {
            self.items[idx] = DtnQueueItem {
                occupied: true,
                prio,
                toa_ms,
                event_id,
                enqueued_ms,
            };
            true
        } else {
            false
        }
    }

    /// Pop the highest-priority (`P0 > P1 > P2`) item that is admitted by `bucket` under `util_pct`.
    pub fn pop_admitted(
        &mut self,
        bucket: &mut AirtimeBucket,
        util_pct: u8,
    ) -> Option<DtnQueueItem> {
        let mut best: Option<usize> = None;
        let mut i = 0;
        while i < CAP {
            let cur = &self.items[i];
            if cur.occupied {
                // Dry-run check on a copy before mutating bucket
                let mut probe = *bucket;
                if probe.admit(cur.prio, cur.toa_ms as u32, util_pct) {
                    let take = match best {
                        None => true,
                        Some(b) => {
                            cur.prio < self.items[b].prio
                                || (cur.prio == self.items[b].prio
                                    && cur.enqueued_ms < self.items[b].enqueued_ms)
                        }
                    };
                    if take {
                        best = Some(i);
                    }
                }
            }
            i += 1;
        }
        if let Some(idx) = best {
            let item = self.items[idx];
            if bucket.admit(item.prio, item.toa_ms as u32, util_pct) {
                self.items[idx] = DtnQueueItem::EMPTY;
                return Some(item);
            }
        }
        None
    }
}

impl<const CAP: usize> Default for DtnPriorityQueue<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p2_barred_at_40_pct_util_and_30_pct_dc() {
        let mut b = AirtimeBucket::new(36_000);
        assert!(!b.admit(Priority::P2Backfill, 100, 40));
        assert!(b.admit(Priority::P2Backfill, 100, 39));
        // Drain down to 29% remaining
        b.tokens_ms = 10_500;
        assert!(!b.admit(Priority::P2Backfill, 100, 10));
        // P1 still works above 10% reserve
        assert!(b.admit(Priority::P1Standard, 100, 10));
        // P0 works even inside reserve
        b.tokens_ms = 2_000;
        assert!(!b.admit(Priority::P1Standard, 100, 10));
        assert!(b.admit(Priority::P0Sos, 100, 90));
    }

    #[test]
    fn remaining_pct_clamped_to_100() {
        let b = AirtimeBucket {
            tokens_ms: 99_999,
            capacity_ms: 100,
            p0_reserve_ms: 10,
        };
        assert_eq!(b.remaining_pct(), 100);
    }

    #[test]
    fn deferred_p2_drains_when_utilization_recovers() {
        let mut q = DtnPriorityQueue::<4>::new();
        assert!(q.enqueue(Priority::P2Backfill, 187, 10, 100));
        assert!(q.enqueue(Priority::P1Standard, 90, 11, 105));
        let mut b = AirtimeBucket::new(36_000);
        // At 45% util, P1 drains first; P2 stays deferred
        let first = q.pop_admitted(&mut b, 45).unwrap();
        assert_eq!(first.event_id, 11);
        assert!(q.pop_admitted(&mut b, 45).is_none());
        // Once util recovers < 40%, deferred P2 drains
        let second = q.pop_admitted(&mut b, 20).unwrap();
        assert_eq!(second.event_id, 10);
    }
}
