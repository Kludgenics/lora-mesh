//! Single-owner anchor-to-leaf `SyncCursorReq` coalescing schedule (`#![no_std]`, zero heap).
//!
//! Centralizes all coalescing timing constants and both sides of the schedule contract
//! (`plan_anchor_flush` on the hilltop anchor and `plan_leaf_cursor_wait` on the leaf) so
//! anchor broadcast time, leaf sleep-until-slot wake time, and `CursorSyncTimeout` can never
//! drift apart.

use crate::regulatory::SimRegime;
use crate::toa::PhyModulation;

/// Single-owner fence for push-only / non-canceling timer queues (`SimEther`, Embassy).
///
/// Guarantees that at most ONE live periodic/singleton timer chain can execute at a time:
/// any stale in-flight timer left in the host queue after a phase transition, early
/// reschedule, or `reset()`/`cold_boot()` is rejected when it fires (`now_ms < armed_at_ms`
/// or disarmed), preventing zombie periodic timer chain multiplication.
///
/// ```compile_fail
/// use meshanthrope_core::agent::sync_schedule::SingleFlightTimer;
///
/// fn bypass_fence(t: &mut SingleFlightTimer) {
///     t.armed_at_ms = Some(1_000);
/// }
/// ```
///
/// ```
/// use meshanthrope_core::agent::sync_schedule::SingleFlightTimer;
///
/// let mut slot = SingleFlightTimer::new();
/// assert!(slot.replace_arm(10_000));
/// // Early reschedule supersedes 10_000:
/// assert!(slot.try_arm_earlier(1_000, 4_000));
/// // Early timer fires at 4_000 and re-arms next period at 14_000:
/// assert!(slot.try_fire(4_000));
/// assert!(slot.replace_arm(14_000));
/// // Stale 10_000 timer arrives later -> fenced!
/// assert!(!slot.try_fire(10_000));
/// assert_eq!(slot.armed_at_ms(), Some(14_000));
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SingleFlightTimer {
    armed_at_ms: Option<u64>,
}

impl SingleFlightTimer {
    pub const fn new() -> Self {
        Self { armed_at_ms: None }
    }

    #[inline]
    pub const fn armed_at_ms(&self) -> Option<u64> {
        self.armed_at_ms
    }

    #[inline]
    pub const fn is_armed_after(&self, now_ms: u64) -> bool {
        match self.armed_at_ms {
            Some(t) => t > now_ms,
            None => false,
        }
    }

    /// Arm at `at_ms` unless an earlier or equal future timer (`> now_ms` and `<= at_ms`)
    /// is already armed. Returns `true` iff the caller MUST emit `NodeOutput::SetTimer`.
    pub fn try_arm_earlier(&mut self, now_ms: u64, at_ms: u64) -> bool {
        if let Some(cur) = self.armed_at_ms {
            if cur > now_ms && cur <= at_ms {
                return false;
            }
        }
        self.armed_at_ms = Some(at_ms);
        true
    }

    /// Arm at `at_ms` only if no future timer (`> now_ms`) is currently armed.
    /// Returns `true` iff the caller MUST emit `NodeOutput::SetTimer`.
    pub fn try_arm_if_idle(&mut self, now_ms: u64, at_ms: u64) -> bool {
        if self.is_armed_after(now_ms) {
            return false;
        }
        self.armed_at_ms = Some(at_ms);
        true
    }

    /// Replace any armed target with `at_ms` (e.g., periodic re-arm or phase reset).
    /// Returns `true` iff the caller MUST emit `NodeOutput::SetTimer`.
    pub fn replace_arm(&mut self, at_ms: u64) -> bool {
        if self.armed_at_ms == Some(at_ms) {
            return false;
        }
        self.armed_at_ms = Some(at_ms);
        true
    }

    /// Disarm logical ownership; any stale in-flight timer is rejected by [`try_fire`].
    #[inline]
    pub fn disarm(&mut self) {
        self.armed_at_ms = None;
    }

    /// Strict firing gate: returns `true` (atomically disarming) iff armed for `t <= now_ms`.
    #[must_use]
    pub fn try_fire(&mut self, now_ms: u64) -> bool {
        if let Some(t) = self.armed_at_ms {
            if now_ms >= t {
                self.armed_at_ms = None;
                return true;
            }
        }
        false
    }

    /// Firing gate for externally-triggerable singletons (`DiscoveryScan`, `InterAnchorSync`,
    /// `DtnDrain`, `DiscoveryBeaconTick`, `FerrySync`): permits firing when unarmed (`None`,
    /// e.g., before `bootstrap()`), and strictly enforces `now_ms >= t` whenever armed.
    #[must_use]
    pub fn try_fire_or_unarmed(&mut self, now_ms: u64) -> bool {
        match self.armed_at_ms {
            Some(t) if now_ms < t => false,
            Some(_) => {
                self.armed_at_ms = None;
                true
            }
            None => true,
        }
    }
}

/// Two non-overlapping `125 kHz` EU868 `h1.7` (`869.400..=869.650 MHz`, `+27 dBm` ERP, `10%` DC)
/// channels used for optional `MicroAnchor` split-channel replies (`enable_eu_ma_split_ch`).
pub const EU868_MA_SPLIT_FREQ_A_HZ: u32 = 869_462_500;
pub const EU868_MA_SPLIT_FREQ_B_HZ: u32 = 869_587_500;

/// Tunable coalescing & leaf RX-window parameters extracted for Optuna sweeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncScheduleTuning {
    /// Delay before an anchor flushes `pending_coalesce` in `CoalesceSchedule::Immediate` (`50..=2_000 ms`).
    pub immediate_flush_delay_ms: u64,
    /// Delay before a `MicroAnchor` flushes `pending_coalesce` when `enable_ma_coalesce` is on (`50..=1_500 ms`).
    pub micro_anchor_coalesce_delay_ms: u64,
    /// Minimum periodic `MicroAnchorPull` cadence in ms (`0` = regional default: `25_000 ms` US915 / `55_000 ms` EU868 when `enable_ma_coalesce`).
    pub micro_pull_min_interval_ms: u64,
    /// Leaf RX listen window at a synchronized `PostBeaconSlot` wake (`400..=3_000 ms`).
    pub leaf_slot_rx_window_ms: u64,
    /// Minimum cooldown between consecutive `MicroAnchor` `DataBundle` replies (`0` = off, clamped `0..=30_000 ms`).
    pub ma_reply_cooldown_ms: u64,
}

impl SyncScheduleTuning {
    pub const DEFAULT: Self = Self {
        immediate_flush_delay_ms: IMMEDIATE_FLUSH_DELAY_MS,
        micro_anchor_coalesce_delay_ms: MICRO_ANCHOR_COALESCE_DELAY_MS,
        micro_pull_min_interval_ms: 0,
        leaf_slot_rx_window_ms: LEAF_SLOT_RX_WINDOW_MS,
        ma_reply_cooldown_ms: 0,
    };

    #[inline]
    pub const fn clamped_ma_reply_cooldown_ms(self) -> u64 {
        if self.ma_reply_cooldown_ms > 30_000 {
            30_000
        } else {
            self.ma_reply_cooldown_ms
        }
    }

    #[inline]
    pub const fn clamped_immediate_flush_delay_ms(self) -> u64 {
        if self.immediate_flush_delay_ms < 50 {
            50
        } else if self.immediate_flush_delay_ms > 2_000 {
            2_000
        } else {
            self.immediate_flush_delay_ms
        }
    }

    #[inline]
    pub const fn clamped_micro_anchor_coalesce_delay_ms(self) -> u64 {
        if self.micro_anchor_coalesce_delay_ms < 50 {
            50
        } else if self.micro_anchor_coalesce_delay_ms > 1_500 {
            1_500
        } else {
            self.micro_anchor_coalesce_delay_ms
        }
    }

    #[inline]
    pub const fn clamped_leaf_slot_rx_window_ms(self) -> u64 {
        if self.leaf_slot_rx_window_ms < 400 {
            400
        } else if self.leaf_slot_rx_window_ms > 3_000 {
            3_000
        } else {
            self.leaf_slot_rx_window_ms
        }
    }
}

/// Deterministic `MicroAnchor` reply frequency for EU868 `h1.7` dual-channel split.
///
/// Both the pulling leaf (minting `PhyLeaseToken::Pull`) and the `MicroAnchor` (minting
/// `PeerTxLease` or `MicroAnchorSplitChannel`) call this exact function with the `MicroAnchor`'s
/// `node_uid`, so both ends agree on `freq_hz` with zero wire-format changes.
/// `250 kHz` PHYs (e.g. `SHORT_FAST`) remain on `working_freq_hz` (`869.525 MHz`) because a
/// `250 kHz` channel occupies the full `h1.7` band (`869.400..=869.650 MHz`).
#[inline]
pub const fn micro_anchor_reply_freq_hz(
    region: SimRegime,
    working_freq_hz: u32,
    reply_phy: PhyModulation,
    micro_anchor_uid: u32,
    enable_eu_ma_split_ch: bool,
) -> u32 {
    if enable_eu_ma_split_ch && matches!(region, SimRegime::Eu868) && reply_phy.bw_khz() <= 125 {
        if (micro_anchor_uid & 1) == 0 {
            EU868_MA_SPLIT_FREQ_A_HZ
        } else {
            EU868_MA_SPLIT_FREQ_B_HZ
        }
    } else {
        working_freq_hz
    }
}

/// Per-cell home frequency for opt-in EU868 `h1.7` dual-channel reuse (`869.4625` / `869.5875 MHz`,
/// both legal `+27 dBm` ERP & `10%` duty cycle for `<= 125 kHz` BW).
/// `250 kHz` PHYs (`ShortFast`) occupy the full `869.400..=869.650 MHz` band and stay on `default_freq_hz`.
#[inline]
pub const fn eu868_cell_home_freq_hz(
    region: SimRegime,
    base_phy: PhyModulation,
    default_freq_hz: u32,
    cell_parity: u8,
    enable_dual_cell: bool,
) -> u32 {
    if enable_dual_cell && matches!(region, SimRegime::Eu868) && base_phy.bw_khz() <= 125 {
        if (cell_parity & 1) == 0 {
            EU868_MA_SPLIT_FREQ_A_HZ
        } else {
            EU868_MA_SPLIT_FREQ_B_HZ
        }
    } else {
        default_freq_hz
    }
}

/// 2-channel Jump-Stay inter-anchor sync frequency for EU868 `h1.7` dual-cell reuse (`<= 125 kHz` BW).
///
/// On even `sync_epoch`, `Ch0` (`869.4625 MHz`) stays home and `Ch1` (`869.5875 MHz`) jumps to
/// `Ch0` for a brief `Iblt20` + `DataBundle` exchange; on odd `sync_epoch`, `Ch1` stays home and
/// `Ch0` jumps to `Ch1`. Guarantees 2-slot cross-channel rendezvous with zero extra hardware.
#[inline]
pub const fn jump_stay_sync_freq_hz(
    home_freq_hz: u32,
    base_phy: PhyModulation,
    sync_epoch: u32,
    region: SimRegime,
    enable_dual_cell: bool,
) -> u32 {
    if !enable_dual_cell || !matches!(region, SimRegime::Eu868) || base_phy.bw_khz() > 125 {
        return home_freq_hz;
    }
    if (sync_epoch & 1) == 0 {
        EU868_MA_SPLIT_FREQ_A_HZ
    } else {
        EU868_MA_SPLIT_FREQ_B_HZ
    }
}

/// Returns `true` when `open_rx_listen_kind` MUST arm `TimerId::SleepLockReap` at `eff_until + 1`.
///
/// Always-on nodes (`MicroAnchor`, `HilltopAnchor`, `MobileFerry`) normally stay on
/// `(working_freq_hz, base_phy)`, so whenever they open a temporary off-PHY or off-frequency
/// `RxListen` (such as a `ShortFast` `RxPhyLease` or discovery window), they MUST arm
/// `SleepLockReap` so `settle_idle` restores `(working_freq_hz, base_phy)` upon lease expiry
/// instead of stranding the node off-PHY until its next TX.
#[inline]
pub const fn should_arm_rx_reap_timer(
    is_always_on: bool,
    phy: PhyModulation,
    base_phy: PhyModulation,
    freq_hz: u32,
    working_freq_hz: u32,
) -> bool {
    if !is_always_on || freq_hz != working_freq_hz {
        return true;
    }
    match (phy, base_phy) {
        (
            PhyModulation::Lora {
                sf: a_sf,
                bw: a_bw,
                cr_reg: a_cr,
                preamble_syms: a_pre,
            },
            PhyModulation::Lora {
                sf: b_sf,
                bw: b_bw,
                cr_reg: b_cr,
                preamble_syms: b_pre,
            },
        ) => {
            !(a_sf as u8 == b_sf as u8
                && a_bw as u16 == b_bw as u16
                && a_cr == b_cr
                && a_pre == b_pre)
        }
        (PhyModulation::Fsk { bitrate_bps: a }, PhyModulation::Fsk { bitrate_bps: b }) => a != b,
        _ => true,
    }
}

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

/// Pure Path-1 `MicroAnchorPull` suppression gate.
///
/// Suppresses `MicroAnchor` pulls when the leaf already has a healthy hilltop anchor, OR (when
/// `strict_hilltop_gate == true`) whenever the leaf has heard a hilltop beacon within `3×`
/// `beacon_interval_s` regardless of temporary `uplink_ewma` dips under congestion.
#[inline]
pub const fn should_suppress_micro_pull(
    strict_hilltop_gate: bool,
    has_healthy_hilltop: bool,
    has_recent_hilltop_beacon: bool,
) -> bool {
    has_healthy_hilltop || (strict_hilltop_gate && has_recent_hilltop_beacon)
}

/// Returns `true` when a `MicroAnchor` is still within `ma_reply_cooldown_ms` of its previous
/// `DataBundle` reply (preventing rooftop reply storms on single-channel EU868).
#[inline]
pub const fn is_ma_reply_in_cooldown(
    now_ms: u64,
    last_reply_ms: u64,
    tuning: SyncScheduleTuning,
) -> bool {
    let cd = tuning.clamped_ma_reply_cooldown_ms();
    cd > 0 && last_reply_ms > 0 && now_ms.saturating_sub(last_reply_ms) < cd
}

/// Decide when a `MicroAnchor` should flush `pending_coalesce` upon receiving a `base_phy`
/// `SyncCursorReq` when `enable_ma_coalesce == true`, respecting `ma_reply_cooldown_ms`.
#[inline]
pub const fn plan_micro_anchor_flush(
    now_ms: u64,
    queue_was_empty: bool,
    last_reply_ms: u64,
    tuning: SyncScheduleTuning,
) -> AnchorFlushPlan {
    if !queue_was_empty {
        return AnchorFlushPlan::AlreadyScheduled;
    }
    let min_at = now_ms.saturating_add(tuning.clamped_micro_anchor_coalesce_delay_ms());
    let cd = tuning.clamped_ma_reply_cooldown_ms();
    let cd_at = if cd > 0 && last_reply_ms > 0 {
        last_reply_ms.saturating_add(cd)
    } else {
        0
    };
    let at_ms = if cd_at > min_at { cd_at } else { min_at };
    AnchorFlushPlan::FlushAt(at_ms)
}

/// Pure CAD Listen-Before-Talk (LBT) applicability gate: applies to non-beacon TX when enabled,
/// keeping TDMA beacons locked to their crystal-scheduled slot.
#[inline]
pub const fn should_apply_lbt_cad(enable_lbt_cad: bool, is_beacon: bool) -> bool {
    enable_lbt_cad && !is_beacon
}

/// Pure integer CAD-LBT CSMA/CA backoff delay in milliseconds (`40..=clamped_max`).
///
/// Uses a deterministic splitmix-style hash of `(attempt, salt)` so concurrent contenders spread
/// uniformly across `[40, max_backoff_ms]` without floating-point or heap allocation.
#[inline]
pub const fn compute_lbt_backoff_ms(attempt: u8, max_backoff_ms: u16, seed_salt: u32) -> u64 {
    let clamped_max: u64 = if max_backoff_ms < 80 {
        80
    } else if max_backoff_ms > 2_000 {
        2_000
    } else {
        max_backoff_ms as u64
    };
    let min_ms: u64 = 40;
    let span = clamped_max - min_ms + 1;
    let mixed = seed_salt
        .wrapping_add((attempt as u32).wrapping_mul(0x9E37_79B9))
        .wrapping_mul(0x85EB_CA6B);
    let hashed = (mixed ^ (mixed >> 13)).wrapping_mul(0xC2B2_AE35);
    let jitter = ((hashed ^ (hashed >> 16)) as u64) % span;
    min_ms + jitter
}

/// Compute the periodic `MicroAnchorPull` interval in milliseconds.
#[inline]
pub const fn micro_anchor_pull_interval_ms(
    upstream_sync_interval_s: u64,
    region: SimRegime,
    enable_ma_coalesce: bool,
    tuning: SyncScheduleTuning,
) -> u64 {
    let clamped_s = if upstream_sync_interval_s < 5 {
        5
    } else if upstream_sync_interval_s > 60 {
        60
    } else {
        upstream_sync_interval_s
    };
    let min_ms = if tuning.micro_pull_min_interval_ms > 0 {
        if tuning.micro_pull_min_interval_ms < 5_000 {
            5_000
        } else if tuning.micro_pull_min_interval_ms > 120_000 {
            120_000
        } else {
            tuning.micro_pull_min_interval_ms
        }
    } else if enable_ma_coalesce && matches!(region, SimRegime::Eu868) {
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
    tuning: SyncScheduleTuning,
) -> AnchorFlushPlan {
    match schedule {
        CoalesceSchedule::Immediate => {
            if queue_was_empty {
                AnchorFlushPlan::FlushAt(
                    now_ms.saturating_add(tuning.clamped_immediate_flush_delay_ms()),
                )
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
    tuning: SyncScheduleTuning,
) -> LeafCursorWaitPlan {
    let slot_rx_win = tuning.clamped_leaf_slot_rx_window_ms();
    let imm_timeout = {
        let base = tuning
            .clamped_immediate_flush_delay_ms()
            .saturating_add(1_450);
        if base > IMMEDIATE_LEAF_TIMEOUT_MS {
            base
        } else {
            IMMEDIATE_LEAF_TIMEOUT_MS
        }
    };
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
            let timeout_at_ms = now_ms.saturating_add(imm_timeout);
            LeafCursorWaitPlan {
                rx_plan: LeafRxPlan::StayAwakeUntil(
                    now_ms.saturating_add(toa_ms).saturating_add(imm_timeout),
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
            let grace = if slot_rx_win > LEAF_SLOT_TIMEOUT_GRACE_MS {
                slot_rx_win
            } else {
                LEAF_SLOT_TIMEOUT_GRACE_MS
            };
            if slot > min_sleep_at && slot <= max_wait_at {
                let wake_at_ms = slot.saturating_sub(LEAF_SLOT_PRE_WAKE_MS);
                LeafCursorWaitPlan {
                    rx_plan: LeafRxPlan::SleepAndWakeAt {
                        wake_at_ms,
                        rx_until_ms: wake_at_ms.saturating_add(slot_rx_win),
                    },
                    timeout_at_ms: slot.saturating_add(grace),
                }
            } else {
                let timeout_at_ms = now_ms.saturating_add(imm_timeout);
                LeafCursorWaitPlan {
                    rx_plan: LeafRxPlan::StayAwakeUntil(
                        now_ms.saturating_add(toa_ms).saturating_add(slot_rx_win),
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
