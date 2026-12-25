//! Dedicated `#![no_std]`, zero-heap latest-wins mutable state plane (`POSITION_APP` / `NODEINFO_APP`).
//!
//! Isolates high-frequency replaceable state from `MmrLog<W>` / `NegentropyStore<W>` so
//! position/nodeinfo churn can NEVER evict or delay immutable user messages (`SOS_ALERT`,
//! `BOARD_*`, `TEXT_MESSAGE_APP`, `DM_APP`, `OWNER_CONTROL`, `TELEMETRY_*`).
//!
//! Entries are keyed by `(origin_uid, kind_tag)` and partitioned into 16 content-defined
//! buckets (`origin_uid & 0x0F`) for anchor-agnostic partial sync.

/// Number of content-defined buckets (`origin_uid & 0x0F`).
pub const STATE_PLANE_BUCKETS: usize = 16;

/// One bounded slot in [`LatestStateTable`] (`32 B` compact `#![no_std]` layout).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LatestStateSlot {
    pub occupied: bool,
    pub dirty: bool,
    pub kind_tag: u8,
    pub priority_flags: u8,
    pub origin_uid: u32,
    pub event_id: u32,
    pub ts_delta_ms: u32,
    pub record_id: Option<[u8; 16]>,
}

impl LatestStateSlot {
    pub const EMPTY: Self = Self {
        occupied: false,
        dirty: false,
        kind_tag: 0,
        priority_flags: 0,
        origin_uid: 0,
        event_id: 0,
        ts_delta_ms: 0,
        record_id: None,
    };
}

/// Outcome of a [`LatestStateTable::upsert`] call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateUpsertOutcome {
    Inserted,
    Superseded,
    StaleOrDuplicate,
}

/// Deterministic 16-bucket index for an `origin_uid`.
#[inline]
pub const fn state_bucket_for_origin(origin_uid: u32) -> usize {
    (origin_uid & 0x0F) as usize
}

/// Lightweight deterministic 64-bit slot fingerprint for incremental `state_fp` XORing.
#[inline]
const fn slot_fingerprint(origin_uid: u32, kind_tag: u8, event_id: u32, ts_delta_ms: u32) -> u64 {
    let a = ((origin_uid as u64) << 32) | (event_id as u64);
    let b = ((ts_delta_ms as u64) << 8) | (kind_tag as u64);
    a.rotate_left(17) ^ b.rotate_left(7) ^ 0x9E37_79B9_7F4A_7C15
}

/// Bounded `#![no_std]` latest-wins state table keyed by `(origin_uid, kind_tag)`.
#[derive(Clone, Copy, Debug)]
pub struct LatestStateTable<const CAP: usize> {
    slots: [LatestStateSlot; CAP],
    len: usize,
    dirty_bucket_mask: u16,
    state_fp: u64,
}

impl<const CAP: usize> Default for LatestStateTable<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> LatestStateTable<CAP> {
    pub const fn new() -> Self {
        Self {
            slots: [LatestStateSlot::EMPTY; CAP],
            len: 0,
            dirty_bucket_mask: 0,
            state_fp: 0,
        }
    }

    /// Clear all volatile state atomically on `cold_boot()` / `reset()`.
    pub fn clear(&mut self) {
        self.slots = [LatestStateSlot::EMPTY; CAP];
        self.len = 0;
        self.dirty_bucket_mask = 0;
        self.state_fp = 0;
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub const fn has_dirty(&self) -> bool {
        self.dirty_bucket_mask != 0
    }

    pub const fn dirty_bucket_mask(&self) -> u16 {
        self.dirty_bucket_mask
    }

    /// Order-independent 64-bit XOR fingerprint of all live state slots (`0` when empty).
    pub const fn state_fp(&self) -> u64 {
        self.state_fp
    }

    /// Lookup an entry by `event_id`.
    pub fn lookup_by_event_id(&self, event_id: u32) -> Option<&LatestStateSlot> {
        let mut i = 0;
        while i < CAP {
            if self.slots[i].occupied && self.slots[i].event_id == event_id {
                return Some(&self.slots[i]);
            }
            i += 1;
        }
        None
    }

    /// Upsert a latest-wins state item keyed by `(origin_uid, kind_tag)`.
    ///
    /// - Strictly monotonic on `(ts_delta_ms, event_id)`: older or duplicate updates are
    ///   rejected with `StateUpsertOutcome::StaleOrDuplicate` and never overwrite newer state.
    /// - When `mark_dirty` is true, sets `dirty = true` and records `origin_uid & 0x0F` in
    ///   `dirty_bucket_mask` so the anchor broadcasts the updated entry once.
    #[allow(clippy::too_many_arguments)]
    pub fn upsert(
        &mut self,
        origin_uid: u32,
        kind_tag: u8,
        event_id: u32,
        ts_delta_ms: u32,
        priority_flags: u8,
        mark_dirty: bool,
    ) -> StateUpsertOutcome {
        self.upsert_with_record(
            origin_uid,
            kind_tag,
            event_id,
            ts_delta_ms,
            priority_flags,
            mark_dirty,
            None,
        )
    }

    /// Upsert a latest-wins state item keyed by `(origin_uid, kind_tag)` carrying its
    /// `ScopedRecordStore` `record_id` so `FLAG_BUNDLE_STATE_SYNC` bursts transmit full
    /// indexed records rather than metadata-only stubs.
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_with_record(
        &mut self,
        origin_uid: u32,
        kind_tag: u8,
        event_id: u32,
        ts_delta_ms: u32,
        priority_flags: u8,
        mark_dirty: bool,
        record_id: Option<[u8; 16]>,
    ) -> StateUpsertOutcome {
        if CAP == 0 {
            return StateUpsertOutcome::StaleOrDuplicate;
        }
        let mut free_idx: Option<usize> = None;
        let mut oldest_idx = 0usize;
        let mut i = 0;
        while i < CAP {
            let s = &self.slots[i];
            if s.occupied {
                if s.origin_uid == origin_uid && s.kind_tag == kind_tag {
                    let is_newer = ts_delta_ms > s.ts_delta_ms
                        || (ts_delta_ms == s.ts_delta_ms && event_id > s.event_id);
                    if !is_newer {
                        return StateUpsertOutcome::StaleOrDuplicate;
                    }
                    let old_fp =
                        slot_fingerprint(s.origin_uid, s.kind_tag, s.event_id, s.ts_delta_ms);
                    let new_fp = slot_fingerprint(origin_uid, kind_tag, event_id, ts_delta_ms);
                    self.state_fp ^= old_fp ^ new_fp;
                    self.slots[i] = LatestStateSlot {
                        occupied: true,
                        dirty: mark_dirty,
                        kind_tag,
                        priority_flags,
                        origin_uid,
                        event_id,
                        ts_delta_ms,
                        record_id,
                    };
                    if mark_dirty {
                        self.dirty_bucket_mask |= 1u16 << state_bucket_for_origin(origin_uid);
                    }
                    return StateUpsertOutcome::Superseded;
                }
                if s.ts_delta_ms < self.slots[oldest_idx].ts_delta_ms {
                    oldest_idx = i;
                }
            } else if free_idx.is_none() {
                free_idx = Some(i);
            }
            i += 1;
        }

        let new_fp = slot_fingerprint(origin_uid, kind_tag, event_id, ts_delta_ms);
        let target = if let Some(idx) = free_idx {
            self.len += 1;
            self.state_fp ^= new_fp;
            idx
        } else {
            let evicted = self.slots[oldest_idx];
            if evicted.occupied {
                let old_fp = slot_fingerprint(
                    evicted.origin_uid,
                    evicted.kind_tag,
                    evicted.event_id,
                    evicted.ts_delta_ms,
                );
                self.state_fp ^= old_fp;
            }
            self.state_fp ^= new_fp;
            oldest_idx
        };
        self.slots[target] = LatestStateSlot {
            occupied: true,
            dirty: mark_dirty,
            kind_tag,
            priority_flags,
            origin_uid,
            event_id,
            ts_delta_ms,
            record_id,
        };
        if mark_dirty {
            self.dirty_bucket_mask |= 1u16 << state_bucket_for_origin(origin_uid);
        }
        StateUpsertOutcome::Inserted
    }

    /// Collect up to `out.len()` dirty latest-wins entries (clearing their `dirty` flag),
    /// recomputing `dirty_bucket_mask` accurately so remaining dirty entries stay queued.
    pub fn drain_dirty_batch(&mut self, out: &mut [LatestStateSlot]) -> usize {
        let mut written = 0usize;
        let mut i = 0;
        while i < CAP && written < out.len() {
            if self.slots[i].occupied && self.slots[i].dirty {
                self.slots[i].dirty = false;
                out[written] = self.slots[i];
                written += 1;
            }
            i += 1;
        }
        // Recompute exact remaining dirty bucket mask.
        let mut rem_mask = 0u16;
        let mut j = 0;
        while j < CAP {
            if self.slots[j].occupied && self.slots[j].dirty {
                rem_mask |= 1u16 << state_bucket_for_origin(self.slots[j].origin_uid);
            }
            j += 1;
        }
        self.dirty_bucket_mask = rem_mask;
        written
    }

    /// Collect up to `out.len()` live entries whose `origin_uid & 0x0F` is set in `bucket_mask`.
    pub fn collect_bucket_entries(&self, bucket_mask: u16, out: &mut [LatestStateSlot]) -> usize {
        let mut written = 0usize;
        let mut i = 0;
        while i < CAP && written < out.len() {
            if self.slots[i].occupied {
                let bit = 1u16 << state_bucket_for_origin(self.slots[i].origin_uid);
                if (bucket_mask & bit) != 0 {
                    out[written] = self.slots[i];
                    written += 1;
                }
            }
            i += 1;
        }
        written
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latest_state_table_monotonic_dirty_drain_bucket_and_clear() {
        let mut t: LatestStateTable<8> = LatestStateTable::new();
        assert!(t.is_empty());
        assert_eq!(t.state_fp(), 0);

        // Insert two distinct kinds for same origin (0x12 -> bucket 2) and one for origin 0x25 (bucket 5)
        assert_eq!(
            t.upsert(0x12, 1, 10, 100, 0x05, true),
            StateUpsertOutcome::Inserted
        );
        assert_eq!(
            t.upsert(0x12, 2, 11, 100, 0x05, true),
            StateUpsertOutcome::Inserted
        );
        assert_eq!(
            t.upsert(0x25, 1, 12, 110, 0x05, true),
            StateUpsertOutcome::Inserted
        );
        assert_eq!(t.len(), 3);
        assert_eq!(t.dirty_bucket_mask(), (1 << 2) | (1 << 5));

        // Stale or duplicate must be rejected without modifying state_fp
        let fp_before = t.state_fp();
        assert_eq!(
            t.upsert(0x12, 1, 9, 99, 0x05, true),
            StateUpsertOutcome::StaleOrDuplicate
        );
        assert_eq!(
            t.upsert(0x12, 1, 10, 100, 0x05, true),
            StateUpsertOutcome::StaleOrDuplicate
        );
        assert_eq!(t.state_fp(), fp_before);

        // Strictly newer supersedes in place without growing len
        assert_eq!(
            t.upsert(0x12, 1, 20, 200, 0x05, true),
            StateUpsertOutcome::Superseded
        );
        assert_eq!(t.len(), 3);
        assert!(t.lookup_by_event_id(10).is_none());
        assert!(t.lookup_by_event_id(20).is_some());

        // Partial drain of 2 entries leaves 1 dirty entry in bucket 5
        let mut batch = [LatestStateSlot::EMPTY; 2];
        assert_eq!(t.drain_dirty_batch(&mut batch), 2);
        assert_eq!(t.dirty_bucket_mask(), 1 << 5);
        assert_eq!(t.drain_dirty_batch(&mut batch), 1);
        assert_eq!(t.dirty_bucket_mask(), 0);
        assert!(!t.has_dirty());

        // Bucket collection returns exact entries for bucket 2
        let mut b2 = [LatestStateSlot::EMPTY; 4];
        assert_eq!(t.collect_bucket_entries(1 << 2, &mut b2), 2);

        // Clear resets everything atomically
        t.clear();
        assert!(t.is_empty());
        assert_eq!(t.dirty_bucket_mask(), 0);
        assert_eq!(t.state_fp(), 0);
    }

    #[test]
    fn state_fp_is_order_independent() {
        let mut a: LatestStateTable<8> = LatestStateTable::new();
        let mut b: LatestStateTable<8> = LatestStateTable::new();
        a.upsert(1, 0, 100, 500, 0x05, true);
        a.upsert(2, 0, 200, 600, 0x05, true);
        b.upsert(2, 0, 200, 600, 0x05, true);
        b.upsert(1, 0, 100, 500, 0x05, true);
        assert_eq!(a.state_fp(), b.state_fp());
    }
}
