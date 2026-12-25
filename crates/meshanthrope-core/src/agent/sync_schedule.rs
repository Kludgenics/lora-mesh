//! Single-owner anchor-to-leaf `SyncCursorReq` coalescing schedule (`#![no_std]`, zero heap).
//!
//! Centralizes all coalescing timing constants and both sides of the schedule contract
//! (`plan_anchor_flush` on the hilltop anchor and `plan_leaf_cursor_wait` on the leaf) so
//! anchor broadcast time, leaf sleep-until-slot wake time, and `CursorSyncTimeout` can never
//! drift apart.

use crate::regulatory::SimRegime;

/// Legacy immediate coalescing delay (`350 ms` after first `SyncCursorReq`).
pub const IMMEDIATE_FLUSH_DELAY_MS: u64 = 350;
/// Short `MicroAnchor` coalescing delay (`250 ms`, fits inside leaf's `550 ms` pull RX window).
pub const MICRO_ANCHOR_COALESCE_DELAY_MS: u64 = 250;
/// Bounded per-flush item cap for coalesced `MicroAnchor` broadcast bursts.
pub const MICRO_ANCHOR_COALESCE_BURST_CAP: usize = 20;
/// Minimum periodic `MicroAnchorPull` cadence (US915 `25 s` default; EU868 `55 s` when `enable_ma_coalesce` is on).
pub const MICRO_PULL_MIN_INTERVAL_US915_MS: u64 = 25_000;
pub const MICRO_PULL_MIN_INTERVAL_EU868_MS: u64 = 55_000;
/// Legacy immediate leaf RX listen & timeout window (`1,800 ms`).
pub const IMMEDIATE_LEAF_TIMEOUT_MS: u64 = 1_800;
/// Non-TDMA / `MicroAnchor` leaf RX listen & timeout window (`1,200 ms`).
pub const DIRECT_PULL_TIMEOUT_MS: u64 = 1_200;

/// Number of post-beacon leaf cursor jitter slots (`slot_hash % 32`).
pub const POST_BEACON_JITTER_SLOTS: u64 = 32;
/// Per-slot leaf cursor jitter spacing (`60 ms` -> `31 * 60 = 1,860 ms` full spread).
pub const POST_BEACON_JITTER_STEP_MS: u64 = 60;
/// Collection window after post-beacon offset covering all 32 jitter slots (`1,860 + 190 = 2,050 ms`).
pub const POST_BEACON_COLLECT_MS: u64 = 2_050;
/// Post-beacon snoop offset before leaf cursor slots start (US915 vs EU868).
pub const POST_BEACON_OFFSET_US915_MS: u64 = 2_200;
pub const POST_BEACON_OFFSET_EU868_MS: u64 = 3_400;
pub const POST_BEACON_NO_BCAST_OFFSET_MS: u64 = 100;

/// Minimum / maximum clamp for an anchor's `PostBeaconSlot` flush timer relative to arrival.
pub const ANCHOR_SLOT_MIN_DELAY_MS: u64 = 120;
pub const ANCHOR_SLOT_MAX_DELAY_MS: u64 = 2_200;

/// Leaf sleep-until-slot thresholds and wake lead/window margins.
pub const LEAF_SLOT_MIN_SLEEP_MS: u64 = 200;
pub const LEAF_SLOT_MAX_WAIT_MS: u64 = ANCHOR_SLOT_MAX_DELAY_MS;
pub const LEAF_SLOT_PRE_WAKE_MS: u64 = 80;
pub const LEAF_SLOT_RX_WINDOW_MS: u64 = 1_500;
pub const LEAF_SLOT_TIMEOUT_GRACE_MS: u64 = 1_800;
pub const LEAF_NEXT_BEACON_TIMEOUT_GRACE_MS: u64 = 4_500;

const _: () =
    assert!(POST_BEACON_COLLECT_MS > (POST_BEACON_JITTER_SLOTS - 1) * POST_BEACON_JITTER_STEP_MS);
const _: () = assert!(LEAF_SLOT_PRE_WAKE_MS < LEAF_SLOT_MIN_SLEEP_MS);
const _: () = assert!(LEAF_SLOT_MAX_WAIT_MS <= ANCHOR_SLOT_MAX_DELAY_MS);
const _: () = assert!(LEAF_SLOT_RX_WINDOW_MS <= LEAF_SLOT_TIMEOUT_GRACE_MS);

/// Opt-in coalescing schedule for `HilltopAnchor` `SyncCursorReq` -> broadcast `DataBundle`.
///
/// Defaults to [`CoalesceSchedule::Immediate`] (featured off) for Optuna / campaign sweeps.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CoalesceSchedule {
    /// Default (featured off): anchor flushes `350 ms` after first `SyncCursorReq`; leaf stays
    /// awake `1,800 ms`.
    #[default]
    Immediate,
    /// Synchronized post-beacon broadcast slot covering all 32 leaf jitter slots; leaves sleep
    /// after TX and wake together `80 ms` before the broadcast slot.
    PostBeaconSlot,
    /// Full beacon-period (`30 s` US915 / `85 s` EU868) collection flushed inside the next
    /// Beacon's `PostBeaconBroadcast`; leaves sleep right after TX (`0` extra wakeups).
    NextBeaconEpoch,
}

impl CoalesceSchedule {
    /// Returns `true` when requests accumulated in `pending_coalesce` should be advertised
    /// with `FLAG_BEACON_POST_BCAST` and flushed inside `on_post_beacon_broadcast`.
    #[inline]
    pub const fn flushes_on_next_beacon(self) -> bool {
        matches!(self, Self::NextBeaconEpoch)
    }
}

/// Pure anchor-side flush decision returned by [`plan_anchor_flush`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnchorFlushPlan {
    /// Arm `TimerId::FlushCoalescedSync` at `at_ms`.
    FlushAt(u64),
    /// Hold in `pending_coalesce` until the next `on_post_beacon_broadcast`.
    DeferToNextBeacon,
    /// A flush timer is already armed for this window.
    AlreadyScheduled,
}

/// Pure leaf-side post-TX RX / sleep plan returned inside [`LeafCursorWaitPlan`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeafRxPlan {
    /// Keep `RxListen` open continuously until `until_ms`.
    StayAwakeUntil(u64),
    /// Sleep immediately after TX and arm `TIMER_TAG_SYNC_SLOT_WAKE` at `wake_at_ms`
    /// (which opens `RxListen` for [`LEAF_SLOT_RX_WINDOW_MS`]).
    SleepAndWakeAt { wake_at_ms: u64, rx_until_ms: u64 },
    /// Sleep immediately after TX; reply arrives in the next Beacon's `PostBeaconSnoop`.
    SleepUntilNextBeacon,
}

/// Combined leaf-side post-TX RX plan and `CursorSyncTimeout` deadline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeafCursorWaitPlan {
    pub rx_plan: LeafRxPlan,
    pub timeout_at_ms: u64,
}

/// Deterministic synchronized broadcast slot timestamp after a Beacon at `beacon_at_ms`.
#[inline]
pub const fn post_beacon_sync_slot_ms(
    beacon_at_ms: u64,
    had_post_bcast: bool,
    region: SimRegime,
) -> u64 {
    let base_off = if had_post_bcast {
        if matches!(region, SimRegime::Eu868) {
            POST_BEACON_OFFSET_EU868_MS
        } else {
            POST_BEACON_OFFSET_US915_MS
        }
    } else {
        POST_BEACON_NO_BCAST_OFFSET_MS
    };
    beacon_at_ms.saturating_add(base_off + POST_BEACON_COLLECT_MS)
}

/// Decide when a `MicroAnchor` should flush `pending_coalesce` upon receiving a `base_phy`
/// `SyncCursorReq` when `enable_ma_coalesce == true`.
#[inline]
pub const fn plan_micro_anchor_flush(now_ms: u64, queue_was_empty: bool) -> AnchorFlushPlan {
    if queue_was_empty {
        AnchorFlushPlan::FlushAt(now_ms.saturating_add(MICRO_ANCHOR_COALESCE_DELAY_MS))
    } else {
        AnchorFlushPlan::AlreadyScheduled
    }
}

/// Compute the periodic `MicroAnchorPull` interval in milliseconds.
#[inline]
pub const fn micro_anchor_pull_interval_ms(
    upstream_sync_interval_s: u64,
    region: SimRegime,
    enable_ma_coalesce: bool,
) -> u64 {
    let clamped_s = if upstream_sync_interval_s < 5 {
        5
    } else if upstream_sync_interval_s > 60 {
        60
    } else {
        upstream_sync_interval_s
    };
    let min_ms = if enable_ma_coalesce && matches!(region, SimRegime::Eu868) {
        MICRO_PULL_MIN_INTERVAL_EU868_MS
    } else {
        MICRO_PULL_MIN_INTERVAL_US915_MS
    };
    let raw_ms = clamped_s * 1_000;
    if raw_ms < min_ms {
        min_ms
    } else {
        raw_ms
    }
}

/// Decide when a `HilltopAnchor` should flush `pending_coalesce` upon receiving a `SyncCursorReq`.
pub const fn plan_anchor_flush(
    schedule: CoalesceSchedule,
    now_ms: u64,
    last_beacon_emitted_ms: u64,
    last_beacon_had_post_bcast: bool,
    region: SimRegime,
    queue_was_empty: bool,
) -> AnchorFlushPlan {
    match schedule {
        CoalesceSchedule::Immediate => {
            if queue_was_empty {
                AnchorFlushPlan::FlushAt(now_ms.saturating_add(IMMEDIATE_FLUSH_DELAY_MS))
            } else {
                AnchorFlushPlan::AlreadyScheduled
            }
        }
        CoalesceSchedule::PostBeaconSlot => {
            if !queue_was_empty {
                return AnchorFlushPlan::AlreadyScheduled;
            }
            let slot = post_beacon_sync_slot_ms(
                last_beacon_emitted_ms,
                last_beacon_had_post_bcast,
                region,
            );
            let min_at = now_ms.saturating_add(ANCHOR_SLOT_MIN_DELAY_MS);
            let max_at = now_ms.saturating_add(ANCHOR_SLOT_MAX_DELAY_MS);
            let clamped = if slot < min_at {
                min_at
            } else if slot > max_at {
                max_at
            } else {
                slot
            };
            AnchorFlushPlan::FlushAt(clamped)
        }
        CoalesceSchedule::NextBeaconEpoch => AnchorFlushPlan::DeferToNextBeacon,
    }
}

/// Decide a leaf's post-TX RX/sleep plan and `CursorSyncTimeout` deadline when a `SyncCursorReq`
/// actually hits the air (`TxPurpose::CursorSync`).
#[allow(clippy::too_many_arguments)]
pub const fn plan_leaf_cursor_wait(
    schedule: CoalesceSchedule,
    use_cell_tdma: bool,
    now_ms: u64,
    toa_ms: u64,
    last_beacon_at_ms: u64,
    last_beacon_had_post_bcast: bool,
    next_beacon_at_ms: u64,
    beacon_interval_s: u64,
    region: SimRegime,
) -> LeafCursorWaitPlan {
    if !use_cell_tdma {
        let timeout_at_ms = now_ms.saturating_add(DIRECT_PULL_TIMEOUT_MS);
        return LeafCursorWaitPlan {
            rx_plan: LeafRxPlan::StayAwakeUntil(
                now_ms
                    .saturating_add(toa_ms)
                    .saturating_add(DIRECT_PULL_TIMEOUT_MS),
            ),
            timeout_at_ms,
        };
    }
    match schedule {
        CoalesceSchedule::Immediate => {
            let timeout_at_ms = now_ms.saturating_add(IMMEDIATE_LEAF_TIMEOUT_MS);
            LeafCursorWaitPlan {
                rx_plan: LeafRxPlan::StayAwakeUntil(
                    now_ms
                        .saturating_add(toa_ms)
                        .saturating_add(IMMEDIATE_LEAF_TIMEOUT_MS),
                ),
                timeout_at_ms,
            }
        }
        CoalesceSchedule::PostBeaconSlot => {
            let slot =
                post_beacon_sync_slot_ms(last_beacon_at_ms, last_beacon_had_post_bcast, region);
            let min_sleep_at = now_ms
                .saturating_add(toa_ms)
                .saturating_add(LEAF_SLOT_MIN_SLEEP_MS);
            let max_wait_at = now_ms.saturating_add(LEAF_SLOT_MAX_WAIT_MS);
            if slot > min_sleep_at && slot <= max_wait_at {
                let wake_at_ms = slot.saturating_sub(LEAF_SLOT_PRE_WAKE_MS);
                LeafCursorWaitPlan {
                    rx_plan: LeafRxPlan::SleepAndWakeAt {
                        wake_at_ms,
                        rx_until_ms: wake_at_ms.saturating_add(LEAF_SLOT_RX_WINDOW_MS),
                    },
                    timeout_at_ms: slot.saturating_add(LEAF_SLOT_TIMEOUT_GRACE_MS),
                }
            } else {
                let timeout_at_ms = now_ms.saturating_add(IMMEDIATE_LEAF_TIMEOUT_MS);
                LeafCursorWaitPlan {
                    rx_plan: LeafRxPlan::StayAwakeUntil(
                        now_ms
                            .saturating_add(toa_ms)
                            .saturating_add(LEAF_SLOT_RX_WINDOW_MS),
                    ),
                    timeout_at_ms,
                }
            }
        }
        CoalesceSchedule::NextBeaconEpoch => {
            let fallback_interval = if beacon_interval_s < 5 {
                5_000
            } else {
                beacon_interval_s.saturating_mul(1_000)
            };
            let next_bcn = if next_beacon_at_ms > now_ms {
                next_beacon_at_ms
            } else {
                now_ms.saturating_add(fallback_interval)
            };
            LeafCursorWaitPlan {
                rx_plan: LeafRxPlan::SleepUntilNextBeacon,
                timeout_at_ms: next_bcn.saturating_add(LEAF_NEXT_BEACON_TIMEOUT_GRACE_MS),
            }
        }
    }
}
