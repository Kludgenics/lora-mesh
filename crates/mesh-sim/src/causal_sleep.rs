//! Protocol-neutral causal sleep scheduling, thin `CausalSleepAgent` wrapper,
//! and post-hoc catch-up session reporting (`MA-46`, `Plan §3–§4`).
//!
//! All wake-causality invariants, generation fencing, sink-rejection rollback,
//! frozen catch-up targets, obsolete superseded-byte accounting, and right-censored
//! `CatchUp95` calculation delegate strictly to Kani-verified
//! [`mesh_sim_scoring::catchup`] and [`mesh_sim_scoring::metrics`].

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use mesh_sim_scoring::catchup::{
    summarize_catchup_sessions, CatchUpSession, CausalSleepGate, CausalSleepState,
    SleepGateDecision, SleepTarget, WakeTrigger,
};
use mesh_sim_scoring::{
    bit_has, classify_event, classify_recipient, is_chat_deadline_event, ChatDeadlineCounts,
    EventClassInput, EventScoreClass, RecipientCheckInput, RecipientDisposition, VersionStamp,
    CHAT_DEADLINES_MS,
};
use meshanthrope_apps::{KIND_NODE_INFO, KIND_POSITION};
use meshanthrope_core::agent::{
    AgentStats, NodeAgent, NodeInput, NodeOutput, OutputSink, RadioMode, TimerId, TxId, TxTelemetry,
};
use meshanthrope_core::toa::PhyModulation;
use serde::{Deserialize, Serialize};

use crate::agents::{NodeBrainSnapshot, RadioAdmission, SimProtocolAgent};
use crate::protocols::SimConfig;
use crate::scoped_scoring::{
    AudienceMetadata, ChatDeadlineWindowReport, ScopedAudienceIndex, SCOPE_PUBLIC,
};
use crate::workload::{NodeRole, Scenario};

pub use mesh_sim_scoring::catchup::{ABSENCE_SCENARIO_DURATION_MS, TWO_HOUR_ABSENCE_MS};

/// Disjoint private `TimerId::Custom` tags owned by [`CausalSleepAgent`].
pub const TAG_CAUSAL_ACTION: u16 = 0xCA01;
pub const TAG_CAUSAL_WINDOW_EXPIRE: u16 = 0xCA02;
pub const TAG_CAUSAL_RESET: u16 = 0xCA03;

const MAX_MISSED_TIMERS: usize = 32;

/// Protocol-neutral user/power action applied identically across all simulated protocols.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum UserActionKind {
    /// Local RTC scheduled wake lasting `duration_ms`.
    ScheduledWake { duration_ms: u64 },
    /// Local user app open lasting `duration_ms` (triggers catch-up freeze at `at_ms`).
    LocalAppOpen { duration_ms: u64 },
    /// User closes the active app window (fenced by active generation).
    CloseApp,
    /// User puts the device offline for `duration_ms` (radio forced to `RadioMode::Sleep`).
    AbsenceWindow { duration_ms: u64 },
}

/// One timestamped action bound to a scenario node index.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserAction {
    pub node_idx: usize,
    pub at_ms: u64,
    pub kind: UserActionKind,
}

/// Immutable, protocol-neutral schedule of user actions shared verbatim across
/// `ManagedFlooding`, `MeshCore`, and `AnchorBeaconed`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserActionSchedule {
    actions: Vec<UserAction>,
    initial_sleep: BTreeMap<usize, u8>,
    msg_expiry_ms: Option<u64>,
}

impl UserActionSchedule {
    /// Construct a deterministically sorted schedule.
    pub fn new(
        actions: Vec<UserAction>,
        initial_sleep: BTreeMap<usize, SleepTarget>,
        msg_expiry_ms: Option<u64>,
    ) -> Self {
        let mut keyed: Vec<(u64, usize, usize, UserAction)> = actions
            .into_iter()
            .enumerate()
            .map(|(ord, act)| (act.at_ms, act.node_idx, ord, act))
            .collect();
        keyed.sort_by_key(|&(at_ms, node_idx, ord, _)| (at_ms, node_idx, ord));
        let actions = keyed.into_iter().map(|(_, _, _, act)| act).collect();
        let initial_sleep = initial_sleep
            .into_iter()
            .map(|(k, v)| (k, v as u8))
            .collect();
        Self {
            actions,
            initial_sleep,
            msg_expiry_ms,
        }
    }

    /// Deterministic 2-hour absence (`7_200_000 ms`) helper (`Plan §3` / `MA-46`).
    ///
    /// Puts `node_idx` into `AbsenceWindow { duration_ms: TWO_HOUR_ABSENCE_MS }` at
    /// `absence_start_ms`, inserts any optional `(offset_ms, wake_duration_ms)` scheduled wakes,
    /// opens the app at `absence_start_ms + TWO_HOUR_ABSENCE_MS` for `open_duration_ms`,
    /// and schedules `CloseApp` at the end of that open window.
    pub fn two_hour_absence(
        node_idx: usize,
        absence_start_ms: u64,
        scheduled_wakes: &[(u64, u64)],
        open_duration_ms: u64,
        msg_expiry_ms: Option<u64>,
    ) -> Self {
        let mut actions = Vec::with_capacity(scheduled_wakes.len() + 3);
        actions.push(UserAction {
            node_idx,
            at_ms: absence_start_ms,
            kind: UserActionKind::AbsenceWindow {
                duration_ms: TWO_HOUR_ABSENCE_MS,
            },
        });
        for &(offset_ms, wake_dur_ms) in scheduled_wakes {
            actions.push(UserAction {
                node_idx,
                at_ms: absence_start_ms.saturating_add(offset_ms),
                kind: UserActionKind::ScheduledWake {
                    duration_ms: wake_dur_ms,
                },
            });
        }
        let open_ms = absence_start_ms.saturating_add(TWO_HOUR_ABSENCE_MS);
        actions.push(UserAction {
            node_idx,
            at_ms: open_ms,
            kind: UserActionKind::LocalAppOpen {
                duration_ms: open_duration_ms,
            },
        });
        actions.push(UserAction {
            node_idx,
            at_ms: open_ms.saturating_add(open_duration_ms),
            kind: UserActionKind::CloseApp,
        });
        Self::new(actions, BTreeMap::new(), msg_expiry_ms)
    }

    pub fn actions(&self) -> &[UserAction] {
        &self.actions
    }

    pub fn msg_expiry_ms(&self) -> Option<u64> {
        self.msg_expiry_ms
    }

    pub fn initial_sleep_for(&self, node_idx: usize) -> Option<SleepTarget> {
        match self.initial_sleep.get(&node_idx).copied() {
            Some(0) => Some(SleepTarget::PowerDown),
            Some(1) => Some(SleepTarget::DeepSleep),
            _ => None,
        }
    }

    pub fn targeted_nodes(&self) -> BTreeSet<usize> {
        let mut nodes: BTreeSet<usize> = self.initial_sleep.keys().copied().collect();
        for act in &self.actions {
            nodes.insert(act.node_idx);
        }
        nodes
    }

    pub fn actions_for_node(&self, node_idx: usize) -> Vec<UserAction> {
        self.actions
            .iter()
            .copied()
            .filter(|a| a.node_idx == node_idx)
            .collect()
    }

    pub fn app_opens(&self) -> impl Iterator<Item = (usize, u64, u64)> + '_ {
        self.actions.iter().filter_map(|act| match act.kind {
            UserActionKind::LocalAppOpen { duration_ms } => {
                Some((act.node_idx, act.at_ms, duration_ms))
            }
            _ => None,
        })
    }

    /// Return the start timestamp (`at_ms`) of the latest `AbsenceWindow` for `node_idx`
    /// covering `open_ms`, or `0` if no preceding `AbsenceWindow` encloses `open_ms`.
    pub fn offline_start_before(&self, node_idx: usize, open_ms: u64) -> u64 {
        self.actions
            .iter()
            .filter_map(|act| match act.kind {
                UserActionKind::AbsenceWindow { duration_ms }
                    if act.node_idx == node_idx
                        && act.at_ms <= open_ms
                        && act.at_ms.saturating_add(duration_ms) >= open_ms =>
                {
                    Some(act.at_ms)
                }
                _ => None,
            })
            .max()
            .unwrap_or(0)
    }
}

/// Read-only causal sleep diagnostics snapshot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CausalSleepCounters {
    pub ignored_remote_bursts: u64,
    pub ignored_remote_cad: u64,
    pub fenced_stale_timers: u64,
    pub rejected_outputs: u64,
    pub retried_outputs_accepted: u64,
    pub resets: u64,
    pub local_scheduled_wakes: u64,
    pub local_app_opens: u64,
}

impl CausalSleepCounters {
    pub fn merge(&mut self, other: Self) {
        self.ignored_remote_bursts = self
            .ignored_remote_bursts
            .saturating_add(other.ignored_remote_bursts);
        self.ignored_remote_cad = self
            .ignored_remote_cad
            .saturating_add(other.ignored_remote_cad);
        self.fenced_stale_timers = self
            .fenced_stale_timers
            .saturating_add(other.fenced_stale_timers);
        self.rejected_outputs = self.rejected_outputs.saturating_add(other.rejected_outputs);
        self.retried_outputs_accepted = self
            .retried_outputs_accepted
            .saturating_add(other.retried_outputs_accepted);
        self.resets = self.resets.saturating_add(other.resets);
        self.local_scheduled_wakes = self
            .local_scheduled_wakes
            .saturating_add(other.local_scheduled_wakes);
        self.local_app_opens = self.local_app_opens.saturating_add(other.local_app_opens);
    }
}

/// Shared lock-free counter handle read post-hoc by `SimEther` without altering `SimProtocolAgent`.
#[derive(Debug, Default)]
pub struct AtomicCausalSleepCounters {
    ignored_remote_bursts: AtomicU64,
    ignored_remote_cad: AtomicU64,
    fenced_stale_timers: AtomicU64,
    rejected_outputs: AtomicU64,
    retried_outputs_accepted: AtomicU64,
    resets: AtomicU64,
    local_scheduled_wakes: AtomicU64,
    local_app_opens: AtomicU64,
}

impl AtomicCausalSleepCounters {
    pub fn snapshot(&self) -> CausalSleepCounters {
        CausalSleepCounters {
            ignored_remote_bursts: self.ignored_remote_bursts.load(Ordering::Relaxed),
            ignored_remote_cad: self.ignored_remote_cad.load(Ordering::Relaxed),
            fenced_stale_timers: self.fenced_stale_timers.load(Ordering::Relaxed),
            rejected_outputs: self.rejected_outputs.load(Ordering::Relaxed),
            retried_outputs_accepted: self.retried_outputs_accepted.load(Ordering::Relaxed),
            resets: self.resets.load(Ordering::Relaxed),
            local_scheduled_wakes: self.local_scheduled_wakes.load(Ordering::Relaxed),
            local_app_opens: self.local_app_opens.load(Ordering::Relaxed),
        }
    }
}

/// Post-hoc catch-up report exported optionally on [`crate::protocols::ProtocolRunResult`] (`MA-46`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CatchUpReport {
    pub state_catchup_p95_ms: Option<u64>,
    pub unread_msg_catchup_p95_ms: Option<u64>,
    pub completed_state_sessions: u64,
    pub completed_msg_sessions: u64,
    pub unfinished_state_sessions: u64,
    pub unfinished_msg_sessions: u64,
    pub obsolete_bytes: u64,
    pub battery_mah_delta: Option<f64>,
    pub concurrent_chat_deadline_pdr: Vec<ChatDeadlineWindowReport>,
    pub causal_counters: CausalSleepCounters,
}

/// Sink that records outputs from `inner` during `bootstrap` so sleeping nodes never leak `RxListen`/`RadioTx`.
struct CaptureSink {
    outputs: Vec<NodeOutput>,
}

impl OutputSink for CaptureSink {
    fn push(&mut self, output: NodeOutput) -> bool {
        self.outputs.push(output);
        true
    }
}

/// Sink forwarded to `inner` while the wrapped node is physically asleep (only preserves `SetTimer`).
struct SleepSuppressSink<'a> {
    missed_timers: &'a mut Vec<TimerId>,
}

impl OutputSink for SleepSuppressSink<'_> {
    fn push(&mut self, output: NodeOutput) -> bool {
        if let NodeOutput::SetTimer { timer_id, .. } = output {
            record_missed_timer(self.missed_timers, timer_id);
        }
        true
    }
}

/// Sink forwarded to `inner` while the wrapped node is awake.
///
/// Faithfully forwards `inner`'s radio mode transitions (`RxListen`, `Sleep`, `Cad`) so each
/// protocol retains sole ownership of its radio duty-cycling during awake windows (`Plan §2`).
struct AwakeForwardSink<'a> {
    out: &'a mut dyn OutputSink,
    last_rx_mode: &'a mut Option<RadioMode>,
    counters: &'a AtomicCausalSleepCounters,
}

impl OutputSink for AwakeForwardSink<'_> {
    fn push(&mut self, output: NodeOutput) -> bool {
        if let NodeOutput::SetRadioMode(mode @ RadioMode::RxListen { .. }) = output {
            *self.last_rx_mode = Some(mode);
        }
        let ok = self.out.push(output);
        if !ok {
            self.counters
                .rejected_outputs
                .fetch_add(1, Ordering::Relaxed);
        }
        ok
    }
}

#[inline]
fn record_missed_timer(missed: &mut Vec<TimerId>, timer_id: TimerId) {
    if missed.contains(&timer_id) {
        return;
    }
    if missed.len() >= MAX_MISSED_TIMERS {
        missed.remove(0);
    }
    missed.push(timer_id);
}

#[inline]
fn is_causal_tag(timer_id: TimerId) -> bool {
    matches!(
        timer_id,
        TimerId::Custom {
            tag: TAG_CAUSAL_ACTION | TAG_CAUSAL_WINDOW_EXPIRE | TAG_CAUSAL_RESET,
            ..
        }
    )
}

/// Thin causal sleep/wake wrapper around any [`SimProtocolAgent`] (`ManagedFlooding`,
/// `MeshCore`, `AnchorBeaconed`).
///
/// While [`CausalSleepGate::is_sleeping`] is true, `RadioRx` and `CadActivity` are
/// strictly ignored (zero call to `inner`, zero radio wake), keeping the physical radio
/// in `RadioMode::Sleep` inside `SimEther`.
pub struct CausalSleepAgent {
    inner: Box<dyn SimProtocolAgent>,
    gate: CausalSleepGate,
    working_freq_hz: u32,
    base_phy: PhyModulation,
    sim_duration_ms: u64,
    actions: Vec<UserAction>,
    active_window_until_ms: Option<u64>,
    last_rx_mode: Option<RadioMode>,
    deferred_outputs: Vec<NodeOutput>,
    pending_local_wake: Option<(WakeTrigger, u64)>,
    pending_window_expire: Option<u32>,
    missed_timers: Vec<TimerId>,
    counters: Arc<AtomicCausalSleepCounters>,
}

impl CausalSleepAgent {
    /// Wrap `inner` with an explicit initial sleep target (or initially awake when `None`).
    pub fn new(
        inner: Box<dyn SimProtocolAgent>,
        initial_sleep: Option<SleepTarget>,
        working_freq_hz: u32,
        base_phy: PhyModulation,
        sim_duration_ms: u64,
        actions: Vec<UserAction>,
    ) -> Self {
        let gate = match initial_sleep {
            Some(target) => CausalSleepGate::new(target),
            None => CausalSleepGate::new_initially_awake(SleepTarget::DeepSleep, 1),
        };
        Self {
            inner,
            gate,
            working_freq_hz,
            base_phy,
            sim_duration_ms,
            actions,
            active_window_until_ms: None,
            last_rx_mode: None,
            deferred_outputs: Vec::new(),
            pending_local_wake: None,
            pending_window_expire: None,
            missed_timers: Vec::new(),
            counters: Arc::new(AtomicCausalSleepCounters::default()),
        }
    }

    pub fn counters_handle(&self) -> Arc<AtomicCausalSleepCounters> {
        Arc::clone(&self.counters)
    }

    pub fn counters_snapshot(&self) -> CausalSleepCounters {
        self.counters.snapshot()
    }

    pub fn sleep_state(&self) -> CausalSleepState {
        self.gate.state()
    }

    pub fn active_gen(&self) -> u32 {
        self.gate.active_gen()
    }

    pub fn has_pending_retry(&self) -> bool {
        !self.deferred_outputs.is_empty()
            || self.pending_local_wake.is_some()
            || self.pending_window_expire.is_some()
    }

    fn wake_rx_mode(&self, window_end_ms: u64) -> RadioMode {
        match self.last_rx_mode {
            Some(RadioMode::RxListen { freq_hz, phy, .. }) => RadioMode::RxListen {
                freq_hz,
                phy,
                until_ms: window_end_ms,
            },
            _ => RadioMode::RxListen {
                freq_hz: self.working_freq_hz,
                phy: self.base_phy,
                until_ms: window_end_ms,
            },
        }
    }

    fn push_or_defer(&mut self, output: NodeOutput, out: &mut dyn OutputSink) -> bool {
        if out.push(output) {
            true
        } else {
            self.counters
                .rejected_outputs
                .fetch_add(1, Ordering::Relaxed);
            self.deferred_outputs.push(output);
            false
        }
    }

    fn flush_deferred_and_retries(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        let mut idx = 0usize;
        while idx < self.deferred_outputs.len() {
            let item = self.deferred_outputs[idx];
            if out.push(item) {
                self.counters
                    .retried_outputs_accepted
                    .fetch_add(1, Ordering::Relaxed);
                idx += 1;
            } else {
                self.counters
                    .rejected_outputs
                    .fetch_add(1, Ordering::Relaxed);
                break;
            }
        }
        if idx > 0 {
            self.deferred_outputs.drain(0..idx);
        }
        if !self.deferred_outputs.is_empty() {
            return;
        }

        if let Some((trigger, window_end)) = self.pending_local_wake {
            let dec = self.commit_local_wake_internal(now_ms, trigger, window_end, true, out);
            if matches!(dec, SleepGateDecision::Accepted { .. }) {
                self.counters
                    .retried_outputs_accepted
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        if let Some(gen) = self.pending_window_expire {
            let dec = self.apply_window_expire_internal(gen, true, out);
            if matches!(dec, SleepGateDecision::Accepted { .. }) {
                self.counters
                    .retried_outputs_accepted
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn replay_missed_timers(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        if self.missed_timers.is_empty() {
            return;
        }
        let timers = std::mem::take(&mut self.missed_timers);
        for timer_id in timers {
            if is_causal_tag(timer_id) {
                continue;
            }
            let mut sink = AwakeForwardSink {
                out,
                last_rx_mode: &mut self.last_rx_mode,
                counters: &self.counters,
            };
            self.inner
                .step(NodeInput::Timer { now_ms, timer_id }, &mut sink);
        }
    }

    fn commit_local_wake_internal(
        &mut self,
        now_ms: u64,
        trigger: WakeTrigger,
        window_end_ms: u64,
        is_retry: bool,
        out: &mut dyn OutputSink,
    ) -> SleepGateDecision {
        // Probe validity without mutating the gate before sink acceptance.
        let mut probe = self.gate;
        let probe_dec = probe.apply(trigger, true);
        let SleepGateDecision::Accepted { active_gen, .. } = probe_dec else {
            if probe_dec == SleepGateDecision::FencedStaleGeneration {
                self.counters
                    .fenced_stale_timers
                    .fetch_add(1, Ordering::Relaxed);
            }
            if is_retry {
                self.pending_local_wake = None;
            }
            return self.gate.apply(trigger, true);
        };

        let wake_mode = self.wake_rx_mode(window_end_ms);
        if !out.push(NodeOutput::SetRadioMode(wake_mode)) {
            self.counters
                .rejected_outputs
                .fetch_add(1, Ordering::Relaxed);
            self.pending_local_wake = Some((trigger, window_end_ms));
            return self.gate.apply(trigger, false);
        }

        let dec = self.gate.apply(trigger, true);
        self.pending_local_wake = None;
        self.pending_window_expire = None;
        self.active_window_until_ms = Some(window_end_ms);
        match trigger {
            WakeTrigger::ScheduledWake { .. } => {
                self.counters
                    .local_scheduled_wakes
                    .fetch_add(1, Ordering::Relaxed);
            }
            WakeTrigger::LocalAppOpen { .. } => {
                self.counters
                    .local_app_opens
                    .fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
        let expire_timer = NodeOutput::SetTimer {
            at_ms: window_end_ms,
            timer_id: TimerId::Custom {
                tag: TAG_CAUSAL_WINDOW_EXPIRE,
                arg: u64::from(active_gen),
            },
        };
        let _ = self.push_or_defer(expire_timer, out);
        self.replay_missed_timers(now_ms, out);
        dec
    }

    fn apply_window_expire_internal(
        &mut self,
        gen: u32,
        is_retry: bool,
        out: &mut dyn OutputSink,
    ) -> SleepGateDecision {
        let mut probe = self.gate;
        let probe_dec = probe.apply(WakeTrigger::WindowExpired { gen }, true);
        if !matches!(probe_dec, SleepGateDecision::Accepted { .. }) {
            self.counters
                .fenced_stale_timers
                .fetch_add(1, Ordering::Relaxed);
            if is_retry {
                self.pending_window_expire = None;
            }
            return self.gate.apply(WakeTrigger::WindowExpired { gen }, true);
        }
        if !out.push(NodeOutput::SetRadioMode(RadioMode::Sleep)) {
            self.counters
                .rejected_outputs
                .fetch_add(1, Ordering::Relaxed);
            self.pending_window_expire = Some(gen);
            return self.gate.apply(WakeTrigger::WindowExpired { gen }, false);
        }
        self.pending_window_expire = None;
        self.pending_local_wake = None;
        self.active_window_until_ms = None;
        self.gate.apply(WakeTrigger::WindowExpired { gen }, true)
    }

    /// Directly apply a local wake/expire/reset trigger (used by tests and scheduled actions).
    pub fn apply_local_trigger(
        &mut self,
        now_ms: u64,
        trigger: WakeTrigger,
        duration_ms: u64,
        out: &mut dyn OutputSink,
    ) -> SleepGateDecision {
        match trigger {
            WakeTrigger::Reset => {
                self.reset(now_ms, out);
                SleepGateDecision::Accepted {
                    next_state: CausalSleepState::PowerDown,
                    active_gen: 0,
                }
            }
            WakeTrigger::WindowExpired { gen } => {
                self.apply_window_expire_internal(gen, false, out)
            }
            WakeTrigger::ScheduledWake { .. } | WakeTrigger::LocalAppOpen { .. } => {
                let window_end = now_ms
                    .saturating_add(duration_ms)
                    .min(self.sim_duration_ms.max(now_ms));
                self.commit_local_wake_internal(now_ms, trigger, window_end, false, out)
            }
            WakeTrigger::RemoteRfBurst => {
                let dec = self.gate.apply(trigger, false);
                if dec == SleepGateDecision::IgnoredRemoteWhileSleeping {
                    self.counters
                        .ignored_remote_bursts
                        .fetch_add(1, Ordering::Relaxed);
                }
                dec
            }
            WakeTrigger::RemoteCadActivity => {
                let dec = self.gate.apply(trigger, false);
                if dec == SleepGateDecision::IgnoredRemoteWhileSleeping {
                    self.counters
                        .ignored_remote_cad
                        .fetch_add(1, Ordering::Relaxed);
                }
                dec
            }
        }
    }

    /// Explicitly retry any pending deferred output or rolled-back wake/expire transition.
    pub fn retry_pending(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        self.flush_deferred_and_retries(now_ms, out);
    }

    /// Atomically clear all volatile wake, generation, timer, and deferred-output state.
    pub fn reset(&mut self, _now_ms: u64, out: &mut dyn OutputSink) {
        let _ = self.gate.apply(WakeTrigger::Reset, true);
        self.active_window_until_ms = None;
        self.last_rx_mode = None;
        self.deferred_outputs.clear();
        self.pending_local_wake = None;
        self.pending_window_expire = None;
        self.missed_timers.clear();
        self.counters.resets.fetch_add(1, Ordering::Relaxed);
        let _ = self.push_or_defer(NodeOutput::SetRadioMode(RadioMode::Sleep), out);
    }

    fn dispatch_action(&mut self, now_ms: u64, action_idx: usize, out: &mut dyn OutputSink) {
        let Some(action) = self.actions.get(action_idx).copied() else {
            return;
        };
        match action.kind {
            UserActionKind::AbsenceWindow { .. } => {
                if self.gate.is_awake() {
                    let active_gen = self.gate.active_gen();
                    let _ = self.apply_window_expire_internal(active_gen, false, out);
                } else {
                    let _ = self.push_or_defer(NodeOutput::SetRadioMode(RadioMode::Sleep), out);
                }
            }
            UserActionKind::ScheduledWake { duration_ms } => {
                if duration_ms == 0 {
                    return;
                }
                let Some(gen) = self.gate.next_gen() else {
                    self.counters
                        .fenced_stale_timers
                        .fetch_add(1, Ordering::Relaxed);
                    return;
                };
                let _ = self.apply_local_trigger(
                    now_ms,
                    WakeTrigger::ScheduledWake { gen },
                    duration_ms,
                    out,
                );
            }
            UserActionKind::LocalAppOpen { duration_ms } => {
                if duration_ms == 0 {
                    return;
                }
                let Some(gen) = self.gate.next_gen() else {
                    self.counters
                        .fenced_stale_timers
                        .fetch_add(1, Ordering::Relaxed);
                    return;
                };
                let _ = self.apply_local_trigger(
                    now_ms,
                    WakeTrigger::LocalAppOpen { gen },
                    duration_ms,
                    out,
                );
            }
            UserActionKind::CloseApp => {
                // Only expire if still awake so simultaneous `TAG_CAUSAL_WINDOW_EXPIRE` + `CloseApp`
                // at `open_ms + open_duration_ms` does not double-count `fenced_stale_timers`.
                if self.gate.is_awake() {
                    let gen = self.gate.active_gen();
                    let _ = self.apply_window_expire_internal(gen, false, out);
                }
            }
        }
    }
}

impl NodeAgent for CausalSleepAgent {
    fn step(&mut self, input: NodeInput<'_>, out: &mut dyn OutputSink) {
        // Hard causality invariant: while sleeping, remote RF bursts and CAD MUST be
        // ignored immediately without flushing any pending local wake or invoking `inner`.
        if self.gate.is_sleeping() {
            match input {
                NodeInput::RadioRx { .. } => {
                    let _ = self.gate.apply(WakeTrigger::RemoteRfBurst, false);
                    self.counters
                        .ignored_remote_bursts
                        .fetch_add(1, Ordering::Relaxed);
                    return;
                }
                NodeInput::CadActivity { .. } | NodeInput::ClockSourceUpdated { .. } => {
                    let _ = self.gate.apply(WakeTrigger::RemoteCadActivity, false);
                    self.counters
                        .ignored_remote_cad
                        .fetch_add(1, Ordering::Relaxed);
                    return;
                }
                _ => {}
            }
        }

        match input {
            NodeInput::ClockSourceUpdated { .. } => {
                self.inner.step(input, out);
            }
            NodeInput::RadioRx { .. } | NodeInput::CadActivity { .. } => {
                self.flush_deferred_and_retries(
                    match input {
                        NodeInput::RadioRx { now_ms, .. }
                        | NodeInput::CadActivity { now_ms, .. } => now_ms,
                        _ => 0,
                    },
                    out,
                );
                let mut sink = AwakeForwardSink {
                    out,
                    last_rx_mode: &mut self.last_rx_mode,
                    counters: &self.counters,
                };
                self.inner.step(input, &mut sink);
            }
            NodeInput::TxDone { now_ms, .. } => {
                self.flush_deferred_and_retries(now_ms, out);
                if self.gate.is_sleeping() {
                    // Drain completion into `inner` without waking the physical radio so an
                    // in-flight TX cut off by `AbsenceWindow` cannot wedge `inner.active_tx`.
                    let mut sink = SleepSuppressSink {
                        missed_timers: &mut self.missed_timers,
                    };
                    self.inner.step(input, &mut sink);
                } else {
                    let mut sink = AwakeForwardSink {
                        out,
                        last_rx_mode: &mut self.last_rx_mode,
                        counters: &self.counters,
                    };
                    self.inner.step(input, &mut sink);
                }
            }
            NodeInput::AppTx { now_ms, .. } | NodeInput::RecordTx { now_ms, .. } => {
                self.flush_deferred_and_retries(now_ms, out);
                if self.gate.is_sleeping() {
                    return;
                }
                let mut sink = AwakeForwardSink {
                    out,
                    last_rx_mode: &mut self.last_rx_mode,
                    counters: &self.counters,
                };
                self.inner.step(input, &mut sink);
            }
            NodeInput::Timer { now_ms, timer_id } => {
                self.flush_deferred_and_retries(now_ms, out);
                match timer_id {
                    TimerId::Custom {
                        tag: TAG_CAUSAL_ACTION,
                        arg,
                    } => {
                        self.dispatch_action(now_ms, arg as usize, out);
                    }
                    TimerId::Custom {
                        tag: TAG_CAUSAL_WINDOW_EXPIRE,
                        arg,
                    } => {
                        let _ = self.apply_window_expire_internal(arg as u32, false, out);
                    }
                    TimerId::Custom {
                        tag: TAG_CAUSAL_RESET,
                        ..
                    } => {
                        self.reset(now_ms, out);
                    }
                    other => {
                        if self.gate.is_sleeping() {
                            record_missed_timer(&mut self.missed_timers, other);
                        } else {
                            let mut sink = AwakeForwardSink {
                                out,
                                last_rx_mode: &mut self.last_rx_mode,
                                counters: &self.counters,
                            };
                            self.inner.step(input, &mut sink);
                        }
                    }
                }
            }
        }
    }

    fn last_tx_telemetry(&self) -> Option<TxTelemetry> {
        self.inner.last_tx_telemetry()
    }

    fn telemetry_stats(&self) -> AgentStats {
        self.inner.telemetry_stats()
    }
}

impl SimProtocolAgent for CausalSleepAgent {
    fn bootstrap(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        self.last_rx_mode = None;
        self.deferred_outputs.clear();
        self.missed_timers.clear();
        self.active_window_until_ms = None;

        let mut cap = CaptureSink {
            outputs: Vec::new(),
        };
        self.inner.bootstrap(now_ms, &mut cap);

        for output in cap.outputs {
            if let NodeOutput::SetRadioMode(mode @ RadioMode::RxListen { .. }) = output {
                self.last_rx_mode = Some(mode);
            }
            if self.gate.is_sleeping() {
                if let NodeOutput::SetTimer { timer_id, .. } = output {
                    record_missed_timer(&mut self.missed_timers, timer_id);
                }
            } else {
                let _ = self.push_or_defer(output, out);
            }
        }

        if self.gate.is_sleeping() {
            let _ = self.push_or_defer(NodeOutput::SetRadioMode(RadioMode::Sleep), out);
        }

        let to_schedule: Vec<(usize, u64)> = self
            .actions
            .iter()
            .enumerate()
            .filter_map(|(idx, act)| (act.at_ms < self.sim_duration_ms).then_some((idx, act.at_ms)))
            .collect();
        for (idx, at_ms) in to_schedule {
            let _ = self.push_or_defer(
                NodeOutput::SetTimer {
                    at_ms: at_ms.max(now_ms),
                    timer_id: TimerId::Custom {
                        tag: TAG_CAUSAL_ACTION,
                        arg: idx as u64,
                    },
                },
                out,
            );
        }
    }

    fn participates_in_workload(&self) -> bool {
        self.inner.participates_in_workload()
    }

    fn channel_utilization(&mut self, percent: u8) {
        self.inner.channel_utilization(percent);
    }

    fn radio_admission(
        &mut self,
        now_ms: u64,
        tx_id: TxId,
        result: RadioAdmission,
        out: &mut dyn OutputSink,
    ) {
        if self.gate.is_sleeping() {
            let mut sink = SleepSuppressSink {
                missed_timers: &mut self.missed_timers,
            };
            self.inner.radio_admission(now_ms, tx_id, result, &mut sink);
        } else {
            let mut sink = AwakeForwardSink {
                out,
                last_rx_mode: &mut self.last_rx_mode,
                counters: &self.counters,
            };
            self.inner.radio_admission(now_ms, tx_id, result, &mut sink);
        }
    }

    fn inspect_brain(&self) -> NodeBrainSnapshot {
        self.inner.inspect_brain()
    }
}

/// Shared optional counter handles aligned by node index.
pub type SleepCounterHandles = Vec<Option<Arc<AtomicCausalSleepCounters>>>;

/// Return value of [`wrap_agents_with_schedule`].
pub type WrappedScheduleAgents = (Vec<Box<dyn SimProtocolAgent>>, SleepCounterHandles);

/// Wrap only nodes referenced by `schedule` with [`CausalSleepAgent`], leaving all other
/// agents untouched. Identical across `ManagedFlooding`, `MeshCore`, and `AnchorBeaconed`.
pub fn wrap_agents_with_schedule(
    agents: Vec<Box<dyn SimProtocolAgent>>,
    scenario: &Scenario,
    cfg: &SimConfig,
    schedule: &UserActionSchedule,
) -> WrappedScheduleAgents {
    let targeted = schedule.targeted_nodes();
    let working_freq_hz = cfg.region.default_freq_hz();
    let base_phy = cfg.phy.to_modulation();
    let mut wrapped = Vec::with_capacity(agents.len());
    let mut counters = Vec::with_capacity(agents.len());
    for (idx, agent) in agents.into_iter().enumerate() {
        if targeted.contains(&idx) {
            let wrapper = CausalSleepAgent::new(
                agent,
                schedule.initial_sleep_for(idx),
                working_freq_hz,
                base_phy,
                scenario.duration_ms,
                schedule.actions_for_node(idx),
            );
            counters.push(Some(wrapper.counters_handle()));
            wrapped.push(Box::new(wrapper) as Box<dyn SimProtocolAgent>);
        } else {
            counters.push(None);
            wrapped.push(agent);
        }
    }
    (wrapped, counters)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_catchup_report(
    scenario: &Scenario,
    audience_meta: Option<&AudienceMetadata>,
    scoped_audience: Option<&ScopedAudienceIndex>,
    is_leaf_node: &[bool],
    schedule: &UserActionSchedule,
    node_rx_bits: &[u64],
    ev_words: usize,
    scoped_rx_times: &HashMap<(usize, usize), u64>,
    sleep_counters: &[Option<Arc<AtomicCausalSleepCounters>>],
    battery_mah_delta: Option<f64>,
) -> CatchUpReport {
    let mut merged_counters = CausalSleepCounters::default();
    for c in sleep_counters.iter().flatten() {
        merged_counters.merge(c.snapshot());
    }

    let app_opens: Vec<(usize, u64, u64)> = schedule
        .app_opens()
        .filter(|&(u, open_ms, _)| u < scenario.nodes.len() && open_ms < scenario.duration_ms)
        .collect();
    if app_opens.is_empty() {
        return CatchUpReport {
            battery_mah_delta,
            causal_counters: merged_counters,
            ..CatchUpReport::default()
        };
    }

    struct CatchUpEventMeta {
        score_class: EventScoreClass,
        state_info: Option<(u32, VersionStamp)>,
    }

    // Build deterministic logical state-key IDs across both position & non-position latest-wins state.
    let mut key_map: BTreeMap<(usize, u32, u8, Option<u32>), u32> = BTreeMap::new();
    let mut event_meta: Vec<CatchUpEventMeta> = Vec::with_capacity(scenario.events.len());
    let mut chat_flags: Vec<bool> = Vec::with_capacity(scenario.events.len());

    for (ev_idx, ev) in scenario.events.iter().enumerate() {
        let origin_role = scenario.nodes[ev.origin_idx].role;
        let origin_is_adversary = origin_role == NodeRole::Spammer;
        let scope_id = audience_meta.map_or(SCOPE_PUBLIC, |m| m.scope_for_event(ev_idx, ev));
        let score_class = classify_event(EventClassInput {
            tx_time_ms: ev.tx_time_ms,
            horizon_ms: scenario.duration_ms,
            origin_is_adversary,
            record_kind: ev.record_index.map(|r| r.kind),
            record_flags: ev.record_index.map_or(0, |r| r.flags),
            fallback_is_position: ev.portnum == "POSITION_APP" || ev.is_pli,
            fallback_is_nodeinfo: ev.portnum == "NODEINFO_APP",
        });
        let is_chat =
            is_chat_deadline_event(score_class, ev.record_index.map(|r| r.kind), &ev.portnum);
        chat_flags.push(is_chat);

        let state_info = match score_class {
            EventScoreClass::LatestWinsPosition | EventScoreClass::LatestWinsNonPosition => {
                let keyed = ev.record_index.filter(|r| r.has_key());
                let kind = ev.record_index.map_or(
                    if score_class == EventScoreClass::LatestWinsPosition {
                        KIND_POSITION
                    } else {
                        KIND_NODE_INFO
                    },
                    |r| r.kind,
                );
                let lkey = (ev.origin_idx, scope_id, kind, keyed.map(|r| r.key));
                let next_id = key_map.len() as u32;
                let key_id = *key_map.entry(lkey).or_insert(next_id);
                let stamp = VersionStamp {
                    record_version: keyed.map(|r| r.version),
                    tx_time_ms: ev.tx_time_ms,
                    ev_order: ev_idx as u32,
                };
                Some((key_id, stamp))
            }
            EventScoreClass::Excluded | EventScoreClass::ImmutableMessage => None,
        };
        event_meta.push(CatchUpEventMeta {
            score_class,
            state_info,
        });
    }

    let is_eligible_for = |ev_idx: usize, node_idx: usize| -> bool {
        if let Some(aud) = scoped_audience {
            return aud
                .events()
                .get(ev_idx)
                .and_then(|ea| ea.recipients().get(node_idx))
                == Some(&RecipientDisposition::Eligible);
        }
        let ev = &scenario.events[ev_idx];
        let dest_u16 = ev.dest_idx.map(|d| {
            if d < scenario.nodes.len() {
                d as u16
            } else {
                u16::MAX
            }
        });
        let disp = classify_recipient(RecipientCheckInput {
            origin_idx: ev.origin_idx as u16,
            candidate_idx: node_idx as u16,
            dest_idx: dest_u16,
            tx_time_ms: ev.tx_time_ms,
            horizon_ms: scenario.duration_ms,
            origin_is_adversary: scenario.nodes[ev.origin_idx].role == NodeRole::Spammer,
            candidate_is_app_leaf: is_leaf_node.get(node_idx).copied().unwrap_or(false),
            candidate_is_subscribed: true,
            candidate_join_time_ms: scenario.nodes[node_idx].join_time_ms,
        });
        disp == RecipientDisposition::Eligible
    };

    let mut sessions = Vec::with_capacity(app_opens.len());
    for &(node_idx, open_ms, _dur_ms) in &app_opens {
        let offline_since_ms = schedule.offline_start_before(node_idx, open_ms);
        let mut session = CatchUpSession::new_with_offline_start(
            node_idx as u16,
            offline_since_ms,
            open_ms,
            scenario.duration_ms,
        );
        let mut post_open_rx: Vec<(u64, usize)> = Vec::new();

        for (ev_idx, ev) in scenario.events.iter().enumerate() {
            let CatchUpEventMeta {
                score_class,
                state_info,
            } = event_meta[ev_idx];
            if score_class == EventScoreClass::Excluded || !is_eligible_for(ev_idx, node_idx) {
                continue;
            }
            let rx_opt = if bit_has(node_rx_bits, ev_words, node_idx, ev_idx) {
                scoped_rx_times.get(&(node_idx, ev_idx)).copied()
            } else {
                None
            };
            let rx_before_open = rx_opt.is_some_and(|t| t < open_ms);
            if let Some(rx_ms) = rx_opt {
                if rx_ms >= open_ms && rx_ms < scenario.duration_ms {
                    post_open_rx.push((rx_ms, ev_idx));
                }
            }
            match score_class {
                EventScoreClass::LatestWinsPosition | EventScoreClass::LatestWinsNonPosition => {
                    if let Some((key_id, stamp)) = state_info {
                        let _ = session.freeze_state_update(key_id, stamp, rx_before_open);
                    }
                }
                EventScoreClass::ImmutableMessage => {
                    let expires_at_ms = schedule
                        .msg_expiry_ms()
                        .map(|ttl| ev.tx_time_ms.saturating_add(ttl));
                    let _ = session.freeze_msg(
                        ev.event_id,
                        ev.tx_time_ms,
                        expires_at_ms,
                        rx_before_open,
                    );
                }
                EventScoreClass::Excluded => {}
            }
        }
        session.finalize_freeze();
        post_open_rx.sort_unstable();
        for (rx_ms, ev_idx) in post_open_rx {
            let ev = &scenario.events[ev_idx];
            let CatchUpEventMeta {
                score_class,
                state_info,
            } = event_meta[ev_idx];
            match score_class {
                EventScoreClass::LatestWinsPosition | EventScoreClass::LatestWinsNonPosition => {
                    if let Some((key_id, stamp)) = state_info {
                        let _ =
                            session.observe_state_rx(key_id, stamp, rx_ms, ev.payload_bytes as u64);
                    }
                }
                EventScoreClass::ImmutableMessage => {
                    let _ = session.observe_msg_rx(ev.event_id, rx_ms);
                }
                EventScoreClass::Excluded => {}
            }
        }
        sessions.push(session);
    }

    let summary = summarize_catchup_sessions(&sessions);

    // Concurrent chat deadlines during any `LocalAppOpen` window (`[open_ms, open_ms + dur_ms)`).
    let open_intervals: Vec<(u64, u64)> = app_opens
        .iter()
        .map(|&(_, open_ms, dur_ms)| {
            (
                open_ms,
                open_ms.saturating_add(dur_ms).min(scenario.duration_ms),
            )
        })
        .collect();
    let mut deadline_counters = [
        ChatDeadlineCounts::new(CHAT_DEADLINES_MS[0]),
        ChatDeadlineCounts::new(CHAT_DEADLINES_MS[1]),
        ChatDeadlineCounts::new(CHAT_DEADLINES_MS[2]),
    ];
    for (ev_idx, ev) in scenario.events.iter().enumerate() {
        if !chat_flags[ev_idx] || ev.tx_time_ms >= scenario.duration_ms {
            continue;
        }
        let concurrent = open_intervals
            .iter()
            .any(|&(s, e)| ev.tx_time_ms >= s && ev.tx_time_ms < e);
        if !concurrent {
            continue;
        }
        for dc in &mut deadline_counters {
            dc.observe_event(ev.tx_time_ms, scenario.duration_ms);
        }
        for u in 0..scenario.nodes.len() {
            if !is_eligible_for(ev_idx, u) {
                continue;
            }
            let rx_opt = if bit_has(node_rx_bits, ev_words, u, ev_idx) {
                scoped_rx_times.get(&(u, ev_idx)).copied()
            } else {
                None
            };
            for dc in &mut deadline_counters {
                dc.observe_pair(ev.tx_time_ms, scenario.duration_ms, rx_opt);
            }
        }
    }
    let concurrent_chat_deadline_pdr = deadline_counters
        .iter()
        .map(|dc| {
            let w = dc.to_window();
            ChatDeadlineWindowReport {
                deadline_ms: w.deadline_ms,
                delivered_within: w.delivered_within,
                eligible_in_window: w.eligible_in_window,
                censored_pairs: w.censored_pairs,
                eligible_events: w.eligible_events,
                censored_events: w.censored_events,
                pct: w.pct,
            }
        })
        .collect();

    CatchUpReport {
        state_catchup_p95_ms: summary.state_catchup_p95_ms,
        unread_msg_catchup_p95_ms: summary.unread_msg_catchup_p95_ms,
        completed_state_sessions: summary.completed_state_sessions,
        completed_msg_sessions: summary.completed_msg_sessions,
        unfinished_state_sessions: summary.unfinished_state_sessions,
        unfinished_msg_sessions: summary.unfinished_msg_sessions,
        obsolete_bytes: summary.obsolete_bytes,
        battery_mah_delta,
        concurrent_chat_deadline_pdr,
        causal_counters: merged_counters,
    }
}
