//! Pure authoritative causal sleep gate, generation-fenced wake FSM, and catch-up
//! session owner for `mesh-sim` (`MA-46`, `Plan §3–§4`).
//!
//! Kept dependency-minimal and `#![forbid(unsafe_code)]` inside `mesh-sim-scoring` so
//! bounded `< 30 s` (`~1 s`) Kani CBMC proofs verify the exact production sleep-causality
//! invariants, generation fencing, sink-rejection rollback, target freezing, obsolete-byte
//! tracking, and right-censored `CatchUp95` rules directly.

use std::collections::BTreeMap;

use crate::{
    aoi_p95_rank_index, is_same_effective_version, is_version_newer_or_equal, VersionStamp,
};

/// Deterministic 2-hour offline absence window (`7_200_000 ms`, `Plan §3` / `MA-46`).
pub const TWO_HOUR_ABSENCE_MS: u64 = 7_200_000;
/// Companion scenario horizon enclosing a 2-hour absence (`10_800 s = 10_800_000 ms`).
pub const ABSENCE_SCENARIO_DURATION_MS: u64 = 10_800_000;

/// Configured sleep state a node returns to when an awake window expires cleanly.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SleepTarget {
    PowerDown = 0,
    DeepSleep = 1,
}

impl SleepTarget {
    #[inline]
    pub const fn to_state(self) -> CausalSleepState {
        match self {
            Self::PowerDown => CausalSleepState::PowerDown,
            Self::DeepSleep => CausalSleepState::DeepSleep,
        }
    }
}

/// Authoritative causal sleep/wake state for a simulated user device.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CausalSleepState {
    PowerDown = 0,
    DeepSleep = 1,
    ScheduledAwake = 2,
    AppOpenActive = 3,
}

impl CausalSleepState {
    #[inline]
    pub const fn is_sleeping(self) -> bool {
        matches!(self, Self::PowerDown | Self::DeepSleep)
    }

    #[inline]
    pub const fn is_awake(self) -> bool {
        !self.is_sleeping()
    }
}

/// Input event presented to [`CausalSleepGate::apply`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WakeTrigger {
    /// Unsolicited remote RF frame arrival (MUST NOT wake `PowerDown` or `DeepSleep`).
    RemoteRfBurst,
    /// Remote preamble/CAD activity (MUST NOT wake `PowerDown` or `DeepSleep`).
    RemoteCadActivity,
    /// Local RTC scheduled wake carrying a monotonic generation token (`>= 1`).
    ScheduledWake { gen: u32 },
    /// Local user app open carrying a monotonic generation token (`>= 1`).
    LocalAppOpen { gen: u32 },
    /// Expiration of the currently active awake window, fenced by `gen`.
    WindowExpired { gen: u32 },
    /// Atomic cold-boot/reset clearing all volatile wake, generation, and retry state.
    Reset,
}

/// Explicit outcome of [`CausalSleepGate::apply`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SleepGateDecision {
    /// Transition committed after sink acceptance (or atomic `Reset`).
    Accepted {
        next_state: CausalSleepState,
        active_gen: u32,
    },
    /// Remote wake trigger rejected because the node is powered down or in deep sleep.
    IgnoredRemoteWhileSleeping,
    /// Remote RF/CAD observed while already awake (zero state change).
    ObservedWhileAwake,
    /// Stale `WindowExpired` or non-monotonic/zero local wake generation fenced with zero mutation.
    FencedStaleGeneration,
    /// Sink rejected the transition output; state rolled back and pending work retained retryable.
    OutputRejectedRollback,
    /// Fresh `ScheduledWake` arrived during `AppOpenActive`; refused to downgrade active app window.
    AlreadyAwakeNoDowngrade,
}

/// Single authoritative owner for causal wake admission, generation fencing,
/// commit-after-acceptance rollback, and atomic reset (`MA-46`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CausalSleepGate {
    state: CausalSleepState,
    sleep_target: SleepTarget,
    active_gen: u32,
    high_water_gen: u32,
    pending_retry: Option<(CausalSleepState, u32)>,
}

impl CausalSleepGate {
    /// Construct a sleeping gate returning to `sleep_target` after awake windows close.
    #[inline]
    pub const fn new(sleep_target: SleepTarget) -> Self {
        Self {
            state: sleep_target.to_state(),
            sleep_target,
            active_gen: 0,
            high_water_gen: 0,
            pending_retry: None,
        }
    }

    /// Convenience constructor starting in `PowerDown`.
    #[inline]
    pub const fn new_power_down() -> Self {
        Self::new(SleepTarget::PowerDown)
    }

    /// Convenience constructor starting in `DeepSleep`.
    #[inline]
    pub const fn new_deep_sleep() -> Self {
        Self::new(SleepTarget::DeepSleep)
    }

    /// Construct an initially awake gate (`ScheduledAwake`) with a non-zero initial generation.
    #[inline]
    pub const fn new_initially_awake(sleep_target: SleepTarget, initial_gen: u32) -> Self {
        let gen = if initial_gen == 0 { 1 } else { initial_gen };
        Self {
            state: CausalSleepState::ScheduledAwake,
            sleep_target,
            active_gen: gen,
            high_water_gen: gen,
            pending_retry: None,
        }
    }

    #[inline]
    pub const fn state(&self) -> CausalSleepState {
        self.state
    }

    #[inline]
    pub const fn sleep_target(&self) -> SleepTarget {
        self.sleep_target
    }

    #[inline]
    pub const fn active_gen(&self) -> u32 {
        self.active_gen
    }

    #[inline]
    pub const fn high_water_gen(&self) -> u32 {
        self.high_water_gen
    }

    #[inline]
    pub const fn pending_retry(&self) -> Option<(CausalSleepState, u32)> {
        self.pending_retry
    }

    /// Mint the next strictly monotonic non-zero generation token, or `None` on `u32::MAX`.
    #[inline]
    pub const fn next_gen(&self) -> Option<u32> {
        self.high_water_gen.checked_add(1)
    }

    #[inline]
    pub const fn is_sleeping(&self) -> bool {
        self.state.is_sleeping()
    }

    #[inline]
    pub const fn is_awake(&self) -> bool {
        self.state.is_awake()
    }

    /// Structural representation invariant checked inductively by Kani.
    #[inline]
    pub const fn is_invariant_valid(&self) -> bool {
        let gen_matches_state = if self.state.is_sleeping() {
            self.active_gen == 0
        } else {
            self.active_gen > 0
        };
        let gen_ordered = self.active_gen <= self.high_water_gen;
        let retry_valid = match self.pending_retry {
            None => true,
            Some((_, g)) => g > 0,
        };
        gen_matches_state && gen_ordered && retry_valid
    }

    /// Apply one [`WakeTrigger`] with commit-after-acceptance output gating.
    #[inline]
    pub fn apply(&mut self, trigger: WakeTrigger, sink_accepted: bool) -> SleepGateDecision {
        match trigger {
            WakeTrigger::Reset => {
                // Atomic local reset clears all volatile wake, generation, and retry state.
                self.state = CausalSleepState::PowerDown;
                self.active_gen = 0;
                self.high_water_gen = 0;
                self.pending_retry = None;
                SleepGateDecision::Accepted {
                    next_state: CausalSleepState::PowerDown,
                    active_gen: 0,
                }
            }
            WakeTrigger::RemoteRfBurst | WakeTrigger::RemoteCadActivity => {
                if self.state.is_sleeping() {
                    SleepGateDecision::IgnoredRemoteWhileSleeping
                } else {
                    SleepGateDecision::ObservedWhileAwake
                }
            }
            WakeTrigger::ScheduledWake { gen } => {
                if gen == 0 || gen <= self.high_water_gen {
                    return SleepGateDecision::FencedStaleGeneration;
                }
                if self.state == CausalSleepState::AppOpenActive {
                    return SleepGateDecision::AlreadyAwakeNoDowngrade;
                }
                if !sink_accepted {
                    self.pending_retry = Some((CausalSleepState::ScheduledAwake, gen));
                    return SleepGateDecision::OutputRejectedRollback;
                }
                self.state = CausalSleepState::ScheduledAwake;
                self.active_gen = gen;
                self.high_water_gen = gen;
                self.pending_retry = None;
                SleepGateDecision::Accepted {
                    next_state: CausalSleepState::ScheduledAwake,
                    active_gen: gen,
                }
            }
            WakeTrigger::LocalAppOpen { gen } => {
                if gen == 0 || gen <= self.high_water_gen {
                    return SleepGateDecision::FencedStaleGeneration;
                }
                if !sink_accepted {
                    self.pending_retry = Some((CausalSleepState::AppOpenActive, gen));
                    return SleepGateDecision::OutputRejectedRollback;
                }
                self.state = CausalSleepState::AppOpenActive;
                self.active_gen = gen;
                self.high_water_gen = gen;
                self.pending_retry = None;
                SleepGateDecision::Accepted {
                    next_state: CausalSleepState::AppOpenActive,
                    active_gen: gen,
                }
            }
            WakeTrigger::WindowExpired { gen } => {
                if self.state.is_sleeping() || gen == 0 || gen != self.active_gen {
                    return SleepGateDecision::FencedStaleGeneration;
                }
                let target_state = self.sleep_target.to_state();
                if !sink_accepted {
                    self.pending_retry = Some((target_state, gen));
                    return SleepGateDecision::OutputRejectedRollback;
                }
                self.state = target_state;
                self.active_gen = 0;
                self.pending_retry = None;
                SleepGateDecision::Accepted {
                    next_state: target_state,
                    active_gen: 0,
                }
            }
        }
    }
}

/// Returns `true` iff `candidate` is strictly older than `reference` under the
/// repository's total preorder (`!>=` and not same effective version).
#[inline]
pub const fn is_strictly_superseded(candidate: VersionStamp, reference: VersionStamp) -> bool {
    !is_version_newer_or_equal(candidate, reference)
        && !is_same_effective_version(candidate, reference)
}

#[inline]
const fn satisfies_version(rx: Option<VersionStamp>, target: VersionStamp) -> bool {
    match rx {
        Some(stamp) => {
            is_same_effective_version(stamp, target) || is_version_newer_or_equal(stamp, target)
        }
        None => false,
    }
}

/// Outcome of observing one state update inside a catch-up session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateCatchUpEvent {
    /// Update was ignored (not a frozen key or outside the catch-up window).
    Ignored,
    /// Update met or exceeded the frozen target version and resolved this key.
    ResolvedTarget,
    /// Update carried a strictly superseded version relative to the target or best received state.
    SupersededObsolete { bytes: u64 },
    /// Duplicate or post-resolution non-obsolete version (neither newly resolves nor obsolete).
    DuplicateOrAlreadyResolved,
}

/// Authoritative per-key catch-up slot frozen at app-open time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateCatchUpSlot {
    pub key_id: u32,
    pub target: VersionStamp,
    pub pre_open_best: Option<VersionStamp>,
    pub best_received: Option<VersionStamp>,
    pub updated_during_offline: bool,
    pub needs_catchup: bool,
    pub resolved: bool,
}

impl StateCatchUpSlot {
    /// Construct a frozen state slot from the latest pre-open version and optional pre-open receipt.
    #[inline]
    pub const fn new_frozen(
        key_id: u32,
        target: VersionStamp,
        pre_open_best: Option<VersionStamp>,
    ) -> Self {
        Self::new_frozen_with_window(key_id, target, pre_open_best, 0)
    }

    /// Construct a frozen state slot scoped to offline updates with `tx_time_ms >= offline_since_ms`.
    #[inline]
    pub const fn new_frozen_with_window(
        key_id: u32,
        target: VersionStamp,
        pre_open_best: Option<VersionStamp>,
        offline_since_ms: u64,
    ) -> Self {
        let updated_during_offline = target.tx_time_ms >= offline_since_ms;
        let already_satisfied = satisfies_version(pre_open_best, target);
        let needs_catchup = updated_during_offline && !already_satisfied;
        Self {
            key_id,
            target,
            pre_open_best,
            best_received: pre_open_best,
            updated_during_offline,
            needs_catchup,
            resolved: !needs_catchup,
        }
    }

    /// Incorporate one pre-open (`tx_time_ms <= open_ms`) update into the frozen slot
    /// in an order-independent manner.
    #[inline]
    pub const fn merge_freeze_update(&mut self, stamp: VersionStamp, received_before_open: bool) {
        self.merge_freeze_update_with_window(stamp, received_before_open, 0);
    }

    /// Incorporate one pre-open (`tx_time_ms <= open_ms`) update into the frozen slot,
    /// marking `updated_during_offline` when `stamp.tx_time_ms >= offline_since_ms`.
    #[inline]
    pub const fn merge_freeze_update_with_window(
        &mut self,
        stamp: VersionStamp,
        received_before_open: bool,
        offline_since_ms: u64,
    ) {
        if stamp.tx_time_ms >= offline_since_ms {
            self.updated_during_offline = true;
        }
        if is_version_newer_or_equal(stamp, self.target) {
            self.target = stamp;
        }
        if received_before_open {
            self.pre_open_best = match self.pre_open_best {
                None => Some(stamp),
                Some(prev) => {
                    if is_version_newer_or_equal(stamp, prev) {
                        Some(stamp)
                    } else {
                        Some(prev)
                    }
                }
            };
        }
        let already_satisfied = satisfies_version(self.pre_open_best, self.target);
        self.needs_catchup = self.updated_during_offline && !already_satisfied;
        self.best_received = self.pre_open_best;
        self.resolved = !self.needs_catchup;
    }

    /// Observe one state update received during `[open_ms, horizon_ms)`.
    #[inline]
    pub const fn observe(&mut self, stamp: VersionStamp, payload_bytes: u64) -> StateCatchUpEvent {
        let high = match self.best_received {
            Some(best) if is_version_newer_or_equal(best, self.target) => best,
            _ => self.target,
        };
        if is_strictly_superseded(stamp, high) {
            return StateCatchUpEvent::SupersededObsolete {
                bytes: payload_bytes,
            };
        }
        self.best_received = match self.best_received {
            None => Some(stamp),
            Some(prev) => {
                if is_version_newer_or_equal(stamp, prev) {
                    Some(stamp)
                } else {
                    Some(prev)
                }
            }
        };
        if self.needs_catchup && !self.resolved {
            self.resolved = true;
            StateCatchUpEvent::ResolvedTarget
        } else {
            StateCatchUpEvent::DuplicateOrAlreadyResolved
        }
    }
}

/// Authoritative predicate determining whether an immutable message belongs to the
/// frozen unread, unexpired backlog at `open_ms`.
#[inline]
pub const fn is_unread_unexpired_msg_target(
    tx_time_ms: u64,
    expires_at_ms: Option<u64>,
    received_before_open: bool,
    open_ms: u64,
    horizon_ms: u64,
) -> bool {
    if tx_time_ms > open_ms || tx_time_ms >= horizon_ms || received_before_open {
        return false;
    }
    match expires_at_ms {
        Some(exp) => exp > open_ms,
        None => true,
    }
}

/// Offline-window-scoped variant excluding messages emitted strictly before `offline_since_ms`.
#[inline]
pub const fn is_unread_unexpired_msg_target_since(
    tx_time_ms: u64,
    expires_at_ms: Option<u64>,
    received_before_open: bool,
    offline_since_ms: u64,
    open_ms: u64,
    horizon_ms: u64,
) -> bool {
    tx_time_ms >= offline_since_ms
        && is_unread_unexpired_msg_target(
            tx_time_ms,
            expires_at_ms,
            received_before_open,
            open_ms,
            horizon_ms,
        )
}

/// Single frozen immutable message entry inside [`CatchUpSession`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsgCatchUpSlot {
    pub event_id: u32,
    pub tx_time_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub resolved: bool,
}

/// Pure scalar owner tracking separate state vs. unread-message catch-up completion
/// and obsolete superseded state bytes (`#![no_std]` / Kani-friendly).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CatchUpProgress {
    open_ms: u64,
    horizon_ms: u64,
    frozen: bool,
    state_target_count: u64,
    state_resolved_count: u64,
    max_state_rx_ms: u64,
    state_catchup_ms: Option<u64>,
    msg_target_count: u64,
    msg_resolved_count: u64,
    max_msg_rx_ms: u64,
    unread_msg_catchup_ms: Option<u64>,
    obsolete_bytes: u64,
}

impl CatchUpProgress {
    #[inline]
    pub const fn new(open_ms: u64, horizon_ms: u64) -> Self {
        Self {
            open_ms,
            horizon_ms,
            frozen: false,
            state_target_count: 0,
            state_resolved_count: 0,
            max_state_rx_ms: open_ms,
            state_catchup_ms: None,
            msg_target_count: 0,
            msg_resolved_count: 0,
            max_msg_rx_ms: open_ms,
            unread_msg_catchup_ms: None,
            obsolete_bytes: 0,
        }
    }

    /// Lock frozen target counts once before any post-open receipt is observed.
    /// Subsequent calls are ignored so post-open traffic cannot mutate the target.
    #[inline]
    pub const fn finalize_freeze(
        &mut self,
        state_target_count: u64,
        msg_target_count: u64,
    ) -> bool {
        if self.frozen {
            return false;
        }
        self.frozen = true;
        self.state_target_count = state_target_count;
        self.msg_target_count = msg_target_count;
        true
    }

    /// Record resolution of one frozen state key at `rx_time_ms`.
    #[inline]
    pub const fn record_state_resolved(&mut self, rx_time_ms: u64) -> bool {
        if !self.frozen
            || rx_time_ms < self.open_ms
            || rx_time_ms >= self.horizon_ms
            || self.state_resolved_count >= self.state_target_count
        {
            return false;
        }
        self.state_resolved_count = self.state_resolved_count.saturating_add(1);
        if rx_time_ms > self.max_state_rx_ms {
            self.max_state_rx_ms = rx_time_ms;
        }
        if self.state_resolved_count == self.state_target_count {
            self.state_catchup_ms = Some(self.max_state_rx_ms.saturating_sub(self.open_ms));
        }
        true
    }

    /// Record delivery of one frozen unread, unexpired immutable message at `rx_time_ms`.
    #[inline]
    pub const fn record_msg_resolved(&mut self, rx_time_ms: u64) -> bool {
        if !self.frozen
            || rx_time_ms < self.open_ms
            || rx_time_ms >= self.horizon_ms
            || self.msg_resolved_count >= self.msg_target_count
        {
            return false;
        }
        self.msg_resolved_count = self.msg_resolved_count.saturating_add(1);
        if rx_time_ms > self.max_msg_rx_ms {
            self.max_msg_rx_ms = rx_time_ms;
        }
        if self.msg_resolved_count == self.msg_target_count {
            self.unread_msg_catchup_ms = Some(self.max_msg_rx_ms.saturating_sub(self.open_ms));
        }
        true
    }

    /// Accumulate bytes of a strictly superseded state update received during catch-up.
    #[inline]
    pub const fn add_obsolete_bytes(&mut self, rx_time_ms: u64, bytes: u64) -> bool {
        if !self.frozen || rx_time_ms < self.open_ms || rx_time_ms >= self.horizon_ms {
            return false;
        }
        self.obsolete_bytes = self.obsolete_bytes.saturating_add(bytes);
        true
    }

    #[inline]
    pub const fn open_ms(&self) -> u64 {
        self.open_ms
    }

    #[inline]
    pub const fn horizon_ms(&self) -> u64 {
        self.horizon_ms
    }

    #[inline]
    pub const fn is_frozen(&self) -> bool {
        self.frozen
    }

    #[inline]
    pub const fn state_target_count(&self) -> u64 {
        self.state_target_count
    }

    #[inline]
    pub const fn state_resolved_count(&self) -> u64 {
        self.state_resolved_count
    }

    #[inline]
    pub const fn state_catchup_ms(&self) -> Option<u64> {
        self.state_catchup_ms
    }

    #[inline]
    pub const fn msg_target_count(&self) -> u64 {
        self.msg_target_count
    }

    #[inline]
    pub const fn msg_resolved_count(&self) -> u64 {
        self.msg_resolved_count
    }

    #[inline]
    pub const fn unread_msg_catchup_ms(&self) -> Option<u64> {
        self.unread_msg_catchup_ms
    }

    #[inline]
    pub const fn obsolete_bytes(&self) -> u64 {
        self.obsolete_bytes
    }

    /// Structural invariant checked inductively by Kani.
    #[inline]
    pub const fn is_invariant_valid(&self) -> bool {
        let counts_ok = self.state_resolved_count <= self.state_target_count
            && self.msg_resolved_count <= self.msg_target_count;
        let state_done_ok = match self.state_catchup_ms {
            Some(_) => {
                self.frozen
                    && self.state_target_count > 0
                    && self.state_resolved_count == self.state_target_count
            }
            None => {
                !self.frozen
                    || self.state_target_count == 0
                    || self.state_resolved_count < self.state_target_count
            }
        };
        let msg_done_ok = match self.unread_msg_catchup_ms {
            Some(_) => {
                self.frozen
                    && self.msg_target_count > 0
                    && self.msg_resolved_count == self.msg_target_count
            }
            None => {
                !self.frozen
                    || self.msg_target_count == 0
                    || self.msg_resolved_count < self.msg_target_count
            }
        };
        counts_ok && state_done_ok && msg_done_ok
    }
}

/// Authoritative catch-up session owner for a single `(node_idx, open_ms)` app open (`MA-46`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatchUpSession {
    node_idx: u16,
    offline_since_ms: u64,
    progress: CatchUpProgress,
    state_slots: Vec<StateCatchUpSlot>,
    state_pos_by_key: BTreeMap<u32, usize>,
    msg_slots: Vec<MsgCatchUpSlot>,
    msg_pos_by_event: BTreeMap<u32, usize>,
}

impl CatchUpSession {
    pub fn new(node_idx: u16, open_ms: u64, horizon_ms: u64) -> Self {
        Self::new_with_offline_start(node_idx, 0, open_ms, horizon_ms)
    }

    pub fn new_with_offline_start(
        node_idx: u16,
        offline_since_ms: u64,
        open_ms: u64,
        horizon_ms: u64,
    ) -> Self {
        Self {
            node_idx,
            offline_since_ms,
            progress: CatchUpProgress::new(open_ms, horizon_ms),
            state_slots: Vec::new(),
            state_pos_by_key: BTreeMap::new(),
            msg_slots: Vec::new(),
            msg_pos_by_event: BTreeMap::new(),
        }
    }

    #[inline]
    pub fn node_idx(&self) -> u16 {
        self.node_idx
    }

    #[inline]
    pub fn offline_since_ms(&self) -> u64 {
        self.offline_since_ms
    }

    #[inline]
    pub fn progress(&self) -> CatchUpProgress {
        self.progress
    }

    #[inline]
    pub fn open_ms(&self) -> u64 {
        self.progress.open_ms()
    }

    #[inline]
    pub fn horizon_ms(&self) -> u64 {
        self.progress.horizon_ms()
    }

    #[inline]
    pub fn state_catchup_ms(&self) -> Option<u64> {
        self.progress.state_catchup_ms()
    }

    #[inline]
    pub fn unread_msg_catchup_ms(&self) -> Option<u64> {
        self.progress.unread_msg_catchup_ms()
    }

    #[inline]
    pub fn state_target_count(&self) -> u64 {
        self.progress.state_target_count()
    }

    #[inline]
    pub fn msg_target_count(&self) -> u64 {
        self.progress.msg_target_count()
    }

    #[inline]
    pub fn obsolete_bytes(&self) -> u64 {
        self.progress.obsolete_bytes()
    }

    /// Add one pre-open (`tx_time_ms <= open_ms && tx_time_ms < horizon_ms`) state update
    /// to the session's frozen target before calling [`Self::finalize_freeze`].
    pub fn freeze_state_update(
        &mut self,
        key_id: u32,
        stamp: VersionStamp,
        received_before_open: bool,
    ) -> bool {
        if self.progress.is_frozen()
            || stamp.tx_time_ms > self.progress.open_ms()
            || stamp.tx_time_ms >= self.progress.horizon_ms()
        {
            return false;
        }
        if let Some(&pos) = self.state_pos_by_key.get(&key_id) {
            self.state_slots[pos].merge_freeze_update_with_window(
                stamp,
                received_before_open,
                self.offline_since_ms,
            );
        } else {
            let pre_open_best = received_before_open.then_some(stamp);
            let pos = self.state_slots.len();
            self.state_slots
                .push(StateCatchUpSlot::new_frozen_with_window(
                    key_id,
                    stamp,
                    pre_open_best,
                    self.offline_since_ms,
                ));
            self.state_pos_by_key.insert(key_id, pos);
        }
        true
    }

    /// Add one pre-open unread, unexpired immutable message to the frozen target.
    pub fn freeze_msg(
        &mut self,
        event_id: u32,
        tx_time_ms: u64,
        expires_at_ms: Option<u64>,
        received_before_open: bool,
    ) -> bool {
        if self.progress.is_frozen()
            || !is_unread_unexpired_msg_target_since(
                tx_time_ms,
                expires_at_ms,
                received_before_open,
                self.offline_since_ms,
                self.progress.open_ms(),
                self.progress.horizon_ms(),
            )
            || self.msg_pos_by_event.contains_key(&event_id)
        {
            return false;
        }
        let pos = self.msg_slots.len();
        self.msg_slots.push(MsgCatchUpSlot {
            event_id,
            tx_time_ms,
            expires_at_ms,
            resolved: false,
        });
        self.msg_pos_by_event.insert(event_id, pos);
        true
    }

    /// Freeze both target sets before observing post-open receipts.
    pub fn finalize_freeze(&mut self) -> bool {
        if self.progress.is_frozen() {
            return false;
        }
        let state_target = self.state_slots.iter().filter(|s| s.needs_catchup).count() as u64;
        let msg_target = self.msg_slots.len() as u64;
        self.progress.finalize_freeze(state_target, msg_target)
    }

    /// Observe one state update delivered at `rx_time_ms`.
    pub fn observe_state_rx(
        &mut self,
        key_id: u32,
        stamp: VersionStamp,
        rx_time_ms: u64,
        payload_bytes: u64,
    ) -> StateCatchUpEvent {
        if !self.progress.is_frozen() {
            self.finalize_freeze();
        }
        if rx_time_ms < self.progress.open_ms() || rx_time_ms >= self.progress.horizon_ms() {
            return StateCatchUpEvent::Ignored;
        }
        let Some(&pos) = self.state_pos_by_key.get(&key_id) else {
            return StateCatchUpEvent::Ignored;
        };
        let ev = self.state_slots[pos].observe(stamp, payload_bytes);
        match ev {
            StateCatchUpEvent::ResolvedTarget => {
                let _ = self.progress.record_state_resolved(rx_time_ms);
            }
            StateCatchUpEvent::SupersededObsolete { bytes } => {
                let _ = self.progress.add_obsolete_bytes(rx_time_ms, bytes);
            }
            StateCatchUpEvent::Ignored | StateCatchUpEvent::DuplicateOrAlreadyResolved => {}
        }
        ev
    }

    /// Observe one immutable message delivered at `rx_time_ms`.
    pub fn observe_msg_rx(&mut self, event_id: u32, rx_time_ms: u64) -> bool {
        if !self.progress.is_frozen() {
            self.finalize_freeze();
        }
        if rx_time_ms < self.progress.open_ms() || rx_time_ms >= self.progress.horizon_ms() {
            return false;
        }
        let Some(&pos) = self.msg_pos_by_event.get(&event_id) else {
            return false;
        };
        let slot = &mut self.msg_slots[pos];
        if slot.resolved {
            return false;
        }
        slot.resolved = true;
        self.progress.record_msg_resolved(rx_time_ms)
    }
}

/// Aggregated right-censored catch-up summary across sessions (`MA-46`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CatchUpSummary {
    pub state_catchup_p95_ms: Option<u64>,
    pub unread_msg_catchup_p95_ms: Option<u64>,
    pub completed_state_sessions: u64,
    pub unfinished_state_sessions: u64,
    pub completed_msg_sessions: u64,
    pub unfinished_msg_sessions: u64,
    pub obsolete_bytes: u64,
}

/// Compute right-censored p95 catch-up latency (ms) reusing [`aoi_p95_rank_index`].
///
/// `completed_sorted_ms` must be sorted ascending and exclude unfinished sessions (which
/// MUST be counted explicitly in `unfinished_count`). Returns `None` whenever total sessions
/// is `0`, `len + unfinished_count` overflows `u64`, or `unfinished_count` censors the 95th
/// percentile (`rank >= completed_sorted_ms.len()`). Never silently drops incomplete sessions.
#[inline]
pub fn catchup_p95_ms(completed_sorted_ms: &[u64], unfinished_count: u64) -> Option<u64> {
    let total = (completed_sorted_ms.len() as u64).checked_add(unfinished_count)?;
    let idx = aoi_p95_rank_index(total, completed_sorted_ms.len())?;
    completed_sorted_ms.get(idx).copied()
}

/// Aggregate separate state and unread-message catch-up distributions across sessions.
pub fn summarize_catchup_sessions(sessions: &[CatchUpSession]) -> CatchUpSummary {
    let mut state_done = Vec::new();
    let mut unfinished_state = 0u64;
    let mut msg_done = Vec::new();
    let mut unfinished_msg = 0u64;
    let mut obsolete_bytes = 0u64;

    for session in sessions {
        let p = session.progress();
        obsolete_bytes = obsolete_bytes.saturating_add(p.obsolete_bytes());
        if p.state_target_count() > 0 {
            if let Some(ms) = p.state_catchup_ms() {
                state_done.push(ms);
            } else {
                unfinished_state = unfinished_state.saturating_add(1);
            }
        }
        if p.msg_target_count() > 0 {
            if let Some(ms) = p.unread_msg_catchup_ms() {
                msg_done.push(ms);
            } else {
                unfinished_msg = unfinished_msg.saturating_add(1);
            }
        }
    }

    state_done.sort_unstable();
    msg_done.sort_unstable();

    CatchUpSummary {
        state_catchup_p95_ms: catchup_p95_ms(&state_done, unfinished_state),
        unread_msg_catchup_p95_ms: catchup_p95_ms(&msg_done, unfinished_msg),
        completed_state_sessions: state_done.len() as u64,
        unfinished_state_sessions: unfinished_state,
        completed_msg_sessions: msg_done.len() as u64,
        unfinished_msg_sessions: unfinished_msg,
        obsolete_bytes,
    }
}
