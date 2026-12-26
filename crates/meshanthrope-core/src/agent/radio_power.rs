//! Unified half-duplex radio-power state machine (`RadioPowerState` & `RadioController`).
//!
//! Spec: `docs/06-power-sleep-locks-amnesia-ulp-and-boards.md` §1.2.1
//! Formal: `formal/quint/node_agent.qnt` (`inv_agent_radio_mode_power_valid`),
//!         `formal/quint/lora_reconcile.qnt` (`inv_sleep_lock_min_needed_now`),
//!         `crates/meshanthrope-core/src/kani_proofs.rs`
//!         (`proof_radio_controller_unified_state_and_rejection_atomicity`,
//!          `proof_node_agent_radio_mode_and_sleep_lock_valid`,
//!          `proof_cad_wake_preserves_locks_and_cooldown`)
//!
//! Separates the two orthogonal MCU power domains:
//! 1. **Domain A (`RadioPowerState<TxMeta, RxMeta>`):** Mutually exclusive half-duplex transceiver
//!    state (`Sleep | CadArmed | Rx(RxWindow) | Tx { .. }`).
//! 2. **Domain B (`aux_locks: SleepLockTable<4>`):** Concurrent non-radio locks
//!    (`CryptoHandshake`, `SramSessionRetention`, `PeripheralDisplayOrBle`).
//!
//! `PowerState`, wire `RadioMode`, and the formal `SleepLockTable<8>` view are pure projections
//! from `(RadioPowerState, aux_locks, idle_floor)`, making radio-mode vs. sleep-lock desync
//! unrepresentable at compile time.

use crate::agent::{NodeOutput, OutputSink, RadioMode, TxId};
use crate::boards::McuSleepCapabilities;
use crate::mission_sleep::{resolve_mission_power_state, MissionSleepInputs};
use crate::power::{PowerState, SleepLockError, SleepLockKind, SleepLockTable};
use crate::toa::PhyModulation;

/// Explicit post-TX radio disposition committed atomically inside
/// [`RadioController::commit_tx_started`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PostTxRxPlan<RxMeta = ()> {
    /// No post-TX RX override beyond preserving any unexpired non-CAD pre-TX `RxWindow`
    /// (`AlwaysOn`, `Discovery`, `PostBeaconSnoop`, or `Ordinary`) as `resume_rx`.
    PreservePrior,
    /// Atomically open or extend an RX window when TX commits, merging with any active
    /// same-channel non-`AlwaysOn` `RxWindow` (keeping the later `until_ms` and preserving
    /// `PostBeaconSnoop`/`Discovery` when the override is `Ordinary`) or replacing an
    /// off-channel `resume_rx`.
    OpenOrExtend {
        freq_hz: u32,
        phy: PhyModulation,
        until_ms: u64,
        kind: RxKind,
        meta: RxMeta,
    },
}

/// Merge a requested RX window into `cur_win` using the single authoritative rule shared by
/// [`RadioController::try_open_rx`] and [`RadioController::commit_tx_started`].
fn compute_merged_rx_window<RxMeta: Copy>(
    now_ms: u64,
    cur_win: Option<RxWindow<RxMeta>>,
    freq_hz: u32,
    phy: PhyModulation,
    until_ms: u64,
    kind: RxKind,
    meta_update: impl FnOnce(Option<RxMeta>) -> RxMeta,
) -> RxWindow<RxMeta> {
    let target_until = until_ms.max(now_ms);
    // Never merge a temporary window's duration onto an AlwaysOn sentinel (`sim_duration_ms`).
    // Preserve `PostBeaconSnoop` / `Discovery` ONLY when the incoming `Ordinary` request fits
    // strictly inside the existing deadline (`target_until <= cur.until_ms`). Letting `Ordinary`
    // requests extend `PostBeaconSnoop` past its original deadline creates an infinite uplink-
    // deferral livelock (`BODY_REQ` loop pinning `PostBeaconSnoop` forever).
    let (eff_until, eff_kind) = match cur_win {
        Some(cur)
            if cur.freq_hz == freq_hz
                && cur.phy == phy
                && cur.until_ms >= now_ms
                && cur.kind != RxKind::AlwaysOn =>
        {
            let eff_until = cur.until_ms.max(target_until);
            let eff_kind = if kind == RxKind::Ordinary
                && matches!(cur.kind, RxKind::PostBeaconSnoop | RxKind::Discovery)
                && target_until <= cur.until_ms
            {
                cur.kind
            } else {
                kind
            };
            (eff_until, eff_kind)
        }
        _ => (target_until, kind),
    };
    let next_meta = meta_update(cur_win.map(|w| w.meta));
    RxWindow::new(now_ms, freq_hz, phy, eff_until, eff_kind, next_meta)
}

/// Error returned when a radio transition is rejected by the bounded `OutputSink`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RadioTransitionError {
    OutputRejected,
}

/// Non-radio MCU/peripheral sleep lock categories that may overlap freely with any
/// `RadioPowerState` (including Meshtastic/MeshCore BLE companion & display wake windows).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuxSleepLockKind {
    CryptoHandshake,
    SramSessionRetention,
    PeripheralDisplayOrBle,
}

impl AuxSleepLockKind {
    pub const fn to_sleep_lock_kind(self) -> SleepLockKind {
        match self {
            Self::CryptoHandshake => SleepLockKind::CryptoHandshake,
            Self::SramSessionRetention => SleepLockKind::SramSessionRetention,
            Self::PeripheralDisplayOrBle => SleepLockKind::PeripheralDisplayOrBle,
        }
    }
}

/// Purpose and power-floor classification of an active RX listen window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RxKind {
    /// Ordinary scheduled / ACK / reply / light-sleep RX window (`RadioRxWindow`, `Active`).
    Ordinary,
    /// Unkeyed discovery dwell or channel scan (`DiscoveryDwell`, `Active`).
    Discovery,
    /// Post-beacon broadcast snoop window (`RadioRxWindow`, `Active`).
    PostBeaconSnoop,
    /// Hardware CAD/WoR preamble wake window (`CadWorArmed`, `WarmSleep` ULP boundary).
    CadWake,
    /// Continuous RX for mains-powered anchors and always-on Meshtastic/MeshCore routers (`Active`).
    AlwaysOn,
}

impl RxKind {
    pub const fn sleep_lock_kind(self) -> Option<SleepLockKind> {
        match self {
            Self::Ordinary | Self::PostBeaconSnoop => Some(SleepLockKind::RadioRxWindow),
            Self::Discovery => Some(SleepLockKind::DiscoveryDwell),
            Self::CadWake => Some(SleepLockKind::CadWorArmed),
            Self::AlwaysOn => None,
        }
    }

    pub const fn min_power_state(self) -> PowerState {
        match self {
            Self::Ordinary | Self::Discovery | Self::PostBeaconSnoop | Self::AlwaysOn => {
                PowerState::Active
            }
            Self::CadWake => PowerState::WarmSleep,
        }
    }
}

/// Authoritative parameters of an active or post-TX-resumable RX listen window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RxWindow<RxMeta = ()> {
    pub freq_hz: u32,
    pub phy: PhyModulation,
    pub until_ms: u64,
    pub lock_expires_at_ms: u64,
    pub kind: RxKind,
    pub meta: RxMeta,
}

impl<RxMeta: Copy> RxWindow<RxMeta> {
    pub fn new(
        now_ms: u64,
        freq_hz: u32,
        phy: PhyModulation,
        until_ms: u64,
        kind: RxKind,
        meta: RxMeta,
    ) -> Self {
        let target_until = until_ms.max(now_ms);
        let lock_expires_at_ms = match kind.sleep_lock_kind() {
            Some(lock_kind) => {
                let dur = target_until
                    .saturating_sub(now_ms)
                    .max(1)
                    .min(lock_kind.max_ttl_ms() as u64);
                now_ms.saturating_add(dur)
            }
            None => target_until,
        };
        Self {
            freq_hz,
            phy,
            until_ms: target_until,
            lock_expires_at_ms,
            kind,
            meta,
        }
    }

    pub const fn wire_mode(&self) -> RadioMode {
        RadioMode::RxListen {
            freq_hz: self.freq_hz,
            phy: self.phy,
            until_ms: self.until_ms,
        }
    }

    pub const fn is_lock_active(&self, now_ms: u64) -> bool {
        now_ms < self.lock_expires_at_ms
    }

    pub const fn is_window_open(&self, now_ms: u64) -> bool {
        now_ms < self.until_ms
    }
}

/// Mutually exclusive half-duplex transceiver state (single source of truth).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RadioPowerState<TxMeta = (), RxMeta = ()> {
    Sleep,
    CadArmed {
        expires_at_ms: u64,
    },
    Rx(RxWindow<RxMeta>),
    Tx {
        tx_id: TxId,
        started_at_ms: u64,
        lock_until_ms: u64,
        meta: TxMeta,
        /// Active RX window interrupted by TX (e.g., `DiscoveryDwell` before `JOIN_REQ`)
        /// or pre-programmed during TX (e.g., ACK / P2P fallback RX window).
        resume_rx: Option<RxWindow<RxMeta>>,
    },
}

/// Private capability token proving the radio is currently armed in `RadioPowerState::CadArmed`
/// (never in `Tx`, `Rx`, or `Sleep`).
pub struct CadWakeToken(());

/// Context needed to evaluate MCU `PowerState` and idle settlement policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PowerEvalContext {
    pub is_always_on: bool,
    pub uses_cad_wor: bool,
    pub caps: McuSleepCapabilities,
    pub warm_cache_retained: bool,
    pub rtc_armed: bool,
    pub unpersisted_work_pending: bool,
    pub eu868_duty_cycle_debt_active: bool,
    pub rtc_regulatory_ledger_retained: bool,
}

/// Idle target chosen by `settle_idle` for always-on nodes (e.g. working vs. discovery channel).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlwaysOnIdleRx<RxMeta = ()> {
    pub freq_hz: u32,
    pub phy: PhyModulation,
    pub until_ms: u64,
    pub meta: RxMeta,
}

/// Outcome of `RadioController::on_tx_done`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompletedTx<TxMeta, RxMeta> {
    pub meta: TxMeta,
    pub resume_rx: Option<RxWindow<RxMeta>>,
}

/// Unified radio-power controller enforcing single-source-of-truth state and
/// commit-after-acceptance semantics (`docs/06` §1.2.1, `AGENTS.md` §5.1 & §5.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RadioController<TxMeta = (), RxMeta = ()> {
    state: RadioPowerState<TxMeta, RxMeta>,
    aux_locks: SleepLockTable<4>,
    power_state: PowerState,
    last_eval_ms: u64,
}

impl<TxMeta: Copy, RxMeta: Copy + Default> RadioController<TxMeta, RxMeta> {
    pub const fn new_sleep() -> Self {
        Self::new_sleep_with_power(PowerState::DeepSleep)
    }

    pub const fn new_sleep_with_power(power_state: PowerState) -> Self {
        Self {
            state: RadioPowerState::Sleep,
            aux_locks: SleepLockTable::new(),
            power_state,
            last_eval_ms: 0,
        }
    }

    pub fn new_initial(
        now_ms: u64,
        is_always_on: bool,
        working_freq_hz: u32,
        base_phy: PhyModulation,
        until_ms: u64,
    ) -> Self {
        if is_always_on {
            Self {
                state: RadioPowerState::Rx(RxWindow::new(
                    now_ms,
                    working_freq_hz,
                    base_phy,
                    until_ms,
                    RxKind::AlwaysOn,
                    RxMeta::default(),
                )),
                aux_locks: SleepLockTable::new(),
                power_state: PowerState::Active,
                last_eval_ms: now_ms,
            }
        } else {
            Self::new_sleep()
        }
    }

    pub const fn state(&self) -> &RadioPowerState<TxMeta, RxMeta> {
        &self.state
    }

    pub const fn power_state(&self) -> PowerState {
        self.power_state
    }

    pub const fn tx_active(&self) -> bool {
        matches!(self.state, RadioPowerState::Tx { .. })
    }

    pub const fn active_tx_id(&self) -> Option<TxId> {
        match self.state {
            RadioPowerState::Tx { tx_id, .. } => Some(tx_id),
            _ => None,
        }
    }

    /// Wire `RadioMode` projection (the driver's programmed standby/RX/CAD/Sleep target).
    pub const fn radio_mode(&self) -> RadioMode {
        match self.state {
            RadioPowerState::Sleep => RadioMode::Sleep,
            RadioPowerState::CadArmed { .. } => RadioMode::Cad,
            RadioPowerState::Rx(ref win) => win.wire_mode(),
            RadioPowerState::Tx {
                resume_rx: Some(ref win),
                ..
            } => win.wire_mode(),
            RadioPowerState::Tx {
                resume_rx: None, ..
            } => RadioMode::Sleep,
        }
    }

    /// Current active or post-TX-resumable RX window, if any.
    pub const fn rx_window(&self) -> Option<&RxWindow<RxMeta>> {
        match self.state {
            RadioPowerState::Rx(ref win) => Some(win),
            RadioPowerState::Tx {
                resume_rx: Some(ref win),
                ..
            } => Some(win),
            _ => None,
        }
    }

    pub const fn rx_until_ms(&self) -> u64 {
        match self.rx_window() {
            Some(win) => win.until_ms,
            None => 0,
        }
    }

    pub const fn rx_kind(&self) -> Option<RxKind> {
        match self.rx_window() {
            Some(win) => Some(win.kind),
            None => None,
        }
    }

    pub const fn rx_meta(&self) -> Option<&RxMeta> {
        match self.rx_window() {
            Some(win) => Some(&win.meta),
            None => None,
        }
    }

    pub fn rx_meta_mut(&mut self) -> Option<&mut RxMeta> {
        match self.state {
            RadioPowerState::Rx(ref mut win) => Some(&mut win.meta),
            RadioPowerState::Tx {
                resume_rx: Some(ref mut win),
                ..
            } => Some(&mut win.meta),
            _ => None,
        }
    }

    pub fn set_rx_kind(&mut self, now_ms: u64, kind: RxKind, ctx: PowerEvalContext) {
        let mut changed = false;
        match self.state {
            RadioPowerState::Rx(ref mut win) => {
                win.kind = kind;
                changed = true;
            }
            RadioPowerState::Tx {
                resume_rx: Some(ref mut win),
                ..
            } => {
                win.kind = kind;
                changed = true;
            }
            _ => {}
        }
        if changed {
            self.recompute_power_state(now_ms, ctx);
        }
    }

    /// Mints a `CadWakeToken` only when `uses_cad_wor` is enabled and the radio is
    /// strictly in `RadioPowerState::CadArmed` (impossible during `Tx`, `Rx`, or `Sleep`).
    pub const fn try_mint_cad_wake_token(&self, uses_cad_wor: bool) -> Option<CadWakeToken> {
        if uses_cad_wor && matches!(self.state, RadioPowerState::CadArmed { .. }) {
            Some(CadWakeToken(()))
        } else {
            None
        }
    }

    /// Pure on-read projection of `(RadioPowerState, aux_locks)` into `SleepLockTable<8>`.
    /// Zero stored radio-lock mirror — drift is structurally impossible.
    pub fn sleep_locks(&self) -> SleepLockTable<8> {
        let mut table = SleepLockTable::<8>::new();
        let now_ms = self.last_eval_ms;
        // Copy non-radio locks
        for kind in [
            AuxSleepLockKind::CryptoHandshake,
            AuxSleepLockKind::SramSessionRetention,
            AuxSleepLockKind::PeripheralDisplayOrBle,
        ] {
            let sk = kind.to_sleep_lock_kind();
            if self.aux_locks.has_lock(sk) {
                let _ = table.acquire(sk, now_ms, 1, false);
            }
        }
        // Project radio-owned lock(s) directly from RadioPowerState
        match self.state {
            RadioPowerState::Sleep => {}
            RadioPowerState::CadArmed { expires_at_ms } => {
                if now_ms < expires_at_ms {
                    let rem = expires_at_ms
                        .saturating_sub(now_ms)
                        .min(SleepLockKind::CadWorArmed.max_ttl_ms() as u64)
                        as u32;
                    let _ = table.acquire(SleepLockKind::CadWorArmed, now_ms, rem.max(1), false);
                }
            }
            RadioPowerState::Rx(ref win) => {
                if let Some(lock_kind) = win.kind.sleep_lock_kind() {
                    if win.is_lock_active(now_ms) {
                        let rem = win
                            .lock_expires_at_ms
                            .saturating_sub(now_ms)
                            .min(lock_kind.max_ttl_ms() as u64)
                            as u32;
                        let _ = table.acquire(lock_kind, now_ms, rem.max(1), false);
                    }
                }
            }
            RadioPowerState::Tx {
                lock_until_ms,
                ref resume_rx,
                ..
            } => {
                if now_ms < lock_until_ms {
                    let rem = lock_until_ms
                        .saturating_sub(now_ms)
                        .min(SleepLockKind::RadioTxActive.max_ttl_ms() as u64)
                        as u32;
                    let _ = table.acquire(SleepLockKind::RadioTxActive, now_ms, rem.max(1), false);
                }
                if let Some(win) = resume_rx {
                    if let Some(lock_kind) = win.kind.sleep_lock_kind() {
                        if win.is_lock_active(now_ms) {
                            let rem = win
                                .lock_expires_at_ms
                                .saturating_sub(now_ms)
                                .min(lock_kind.max_ttl_ms() as u64)
                                as u32;
                            let _ = table.acquire(lock_kind, now_ms, rem.max(1), false);
                        }
                    }
                }
            }
        }
        table
    }

    pub fn has_sleep_lock(&self, kind: SleepLockKind) -> bool {
        let now_ms = self.last_eval_ms;
        match kind {
            SleepLockKind::CryptoHandshake
            | SleepLockKind::SramSessionRetention
            | SleepLockKind::PeripheralDisplayOrBle => self.aux_locks.has_lock(kind),
            SleepLockKind::RadioTxActive => matches!(
                self.state,
                RadioPowerState::Tx { lock_until_ms, .. } if now_ms < lock_until_ms
            ),
            SleepLockKind::RadioRxWindow => self.rx_window().is_some_and(|w| {
                matches!(w.kind, RxKind::Ordinary | RxKind::PostBeaconSnoop)
                    && w.is_lock_active(now_ms)
            }),
            SleepLockKind::DiscoveryDwell => self
                .rx_window()
                .is_some_and(|w| w.kind == RxKind::Discovery && w.is_lock_active(now_ms)),
            SleepLockKind::CadWorArmed => match self.state {
                RadioPowerState::CadArmed { expires_at_ms } => now_ms < expires_at_ms,
                RadioPowerState::Rx(ref w) => w.kind == RxKind::CadWake && w.is_lock_active(now_ms),
                _ => false,
            },
        }
    }

    pub fn has_active_tx_or_rx_lock(&self) -> bool {
        self.has_active_tx_or_rx_lock_at(self.last_eval_ms)
    }

    fn has_active_tx_or_rx_lock_at(&self, now_ms: u64) -> bool {
        let tx_active = matches!(
            self.state,
            RadioPowerState::Tx { lock_until_ms, .. } if now_ms < lock_until_ms
        );
        let rx_active = self.rx_window().is_some_and(|w| {
            matches!(
                w.kind,
                RxKind::Ordinary | RxKind::PostBeaconSnoop | RxKind::Discovery
            ) && w.is_lock_active(now_ms)
        });
        tx_active || rx_active
    }

    /// Acquire a non-radio MCU/peripheral sleep lock (e.g., BLE, display, crypto handshake).
    pub fn acquire_aux_lock(
        &mut self,
        kind: AuxSleepLockKind,
        now_ms: u64,
        ttl_ms: u32,
        active_override: bool,
        ctx: PowerEvalContext,
    ) -> Result<(), SleepLockError> {
        self.aux_locks
            .acquire(kind.to_sleep_lock_kind(), now_ms, ttl_ms, active_override)?;
        self.recompute_power_state(now_ms, ctx);
        Ok(())
    }

    /// Release a non-radio MCU/peripheral sleep lock.
    pub fn release_aux_lock(
        &mut self,
        kind: AuxSleepLockKind,
        now_ms: u64,
        ctx: PowerEvalContext,
    ) -> Result<(), SleepLockError> {
        self.aux_locks.release(kind.to_sleep_lock_kind())?;
        self.recompute_power_state(now_ms, ctx);
        Ok(())
    }

    fn radio_power_floor(&self, now_ms: u64) -> Option<PowerState> {
        match self.state {
            RadioPowerState::Sleep => None,
            RadioPowerState::CadArmed { expires_at_ms } => {
                if now_ms < expires_at_ms {
                    Some(PowerState::WarmSleep)
                } else {
                    None
                }
            }
            RadioPowerState::Rx(ref win) => {
                if win.kind == RxKind::AlwaysOn {
                    Some(PowerState::Active)
                } else if win.is_lock_active(now_ms) {
                    Some(win.kind.min_power_state())
                } else {
                    None
                }
            }
            RadioPowerState::Tx {
                lock_until_ms,
                ref resume_rx,
                ..
            } => {
                let mut floor: Option<PowerState> = if now_ms < lock_until_ms {
                    Some(PowerState::Active)
                } else {
                    None
                };
                if let Some(win) = resume_rx {
                    if win.kind == RxKind::AlwaysOn || win.is_lock_active(now_ms) {
                        let rx_floor = win.kind.min_power_state();
                        floor = Some(match floor {
                            Some(cur) if cur >= rx_floor => cur,
                            _ => rx_floor,
                        });
                    }
                }
                floor
            }
        }
    }

    /// Reap expired locks and compute the exact `minimum-needed-now` `PowerState` via
    /// [`resolve_mission_power_state`]. Returns the newly computed `PowerState`.
    pub fn recompute_power_state(&mut self, now_ms: u64, ctx: PowerEvalContext) -> PowerState {
        self.last_eval_ms = now_ms;
        let _ = self.aux_locks.reap_expired(now_ms);
        let radio_floor = self.radio_power_floor(now_ms);
        let aux_floor = if self.aux_locks.active_count() > 0 {
            Some(self.aux_locks.min_required_power_state())
        } else {
            None
        };
        let radio_cad_or_autonomous_rx = match self.state {
            RadioPowerState::CadArmed { expires_at_ms } => now_ms < expires_at_ms,
            RadioPowerState::Rx(ref w) => w.kind == RxKind::CadWake && w.is_lock_active(now_ms),
            _ => false,
        };
        let next = resolve_mission_power_state(MissionSleepInputs {
            is_always_on: ctx.is_always_on,
            caps: ctx.caps,
            radio_floor,
            rail_or_aux_floor: aux_floor,
            radio_cad_or_autonomous_rx,
            timer_armed: ctx.rtc_armed,
            unpersisted_work_pending: ctx.unpersisted_work_pending,
            eu868_duty_cycle_debt_active: ctx.eu868_duty_cycle_debt_active,
            rtc_regulatory_ledger_retained: ctx.rtc_regulatory_ledger_retained,
            retain_warm_sram_session: ctx.warm_cache_retained,
        });
        self.power_state = next;
        next
    }

    /// Commit a `RadioMode` change to `out` only if accepted; returns `false` on sink rejection.
    fn push_mode_if_changed(&self, next_mode: RadioMode, out: &mut dyn OutputSink) -> bool {
        if self.radio_mode() == next_mode {
            return true;
        }
        out.push(NodeOutput::SetRadioMode(next_mode))
    }

    /// Bootstrap an always-on radio into continuous RX (commit-after-acceptance).
    pub fn try_bootstrap_always_on(
        &mut self,
        now_ms: u64,
        freq_hz: u32,
        phy: PhyModulation,
        until_ms: u64,
        out: &mut dyn OutputSink,
    ) -> bool {
        let mode = RadioMode::RxListen {
            freq_hz,
            phy,
            until_ms,
        };
        if !out.push(NodeOutput::SetRadioMode(mode)) {
            return false;
        }
        self.state = RadioPowerState::Rx(RxWindow::new(
            now_ms,
            freq_hz,
            phy,
            until_ms,
            RxKind::AlwaysOn,
            RxMeta::default(),
        ));
        self.last_eval_ms = now_ms;
        self.power_state = PowerState::Active;
        true
    }

    /// Open or extend an RX listen window (commit-after-acceptance).
    ///
    /// If currently in `Tx`, updates `Tx.resume_rx` and pre-programs the driver's post-TX RX mode.
    /// Returns `Ok(eff_until_ms)` on acceptance, or `Err(())` if `out` rejected `SetRadioMode`.
    #[allow(clippy::too_many_arguments)]
    pub fn try_open_rx(
        &mut self,
        now_ms: u64,
        freq_hz: u32,
        phy: PhyModulation,
        until_ms: u64,
        kind: RxKind,
        meta_update: impl FnOnce(Option<RxMeta>) -> RxMeta,
        ctx: PowerEvalContext,
        out: &mut dyn OutputSink,
    ) -> Result<u64, RadioTransitionError> {
        let cur_win = self.rx_window().copied();
        let next_win =
            compute_merged_rx_window(now_ms, cur_win, freq_hz, phy, until_ms, kind, meta_update);
        let eff_until = next_win.until_ms;
        if !self.push_mode_if_changed(next_win.wire_mode(), out) {
            return Err(RadioTransitionError::OutputRejected);
        }

        match self.state {
            RadioPowerState::Tx {
                ref mut resume_rx, ..
            } => {
                *resume_rx = Some(next_win);
            }
            _ => {
                self.state = RadioPowerState::Rx(next_win);
            }
        }
        self.recompute_power_state(now_ms, ctx);
        Ok(eff_until)
    }

    /// Commit transition into `RadioPowerState::Tx` **after** `NodeOutput::RadioTx` has been
    /// accepted by `OutputSink`, atomically applying `plan` (`PostTxRxPlan`).
    ///
    /// Captures any unexpired non-CAD `RxWindow` into `resume_rx` so `on_tx_done` can cleanly
    /// resume interrupted discovery/working RX windows. `CadArmed` and `RxKind::CadWake` are
    /// explicitly dropped so `RadioTxActive` and `CadWorArmed` can never coexist.
    ///
    /// If `plan` is `PostTxRxPlan::OpenOrExtend` and `OutputSink` rejects `SetRadioMode`,
    /// the TX itself still commits (because `RadioTx` was already accepted on air) and
    /// `resume_rx` falls back to `prior_resume_rx`, returning `Err(OutputRejected)`.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_tx_started(
        &mut self,
        now_ms: u64,
        tx_id: TxId,
        toa_ms: u64,
        meta: TxMeta,
        plan: PostTxRxPlan<RxMeta>,
        ctx: PowerEvalContext,
        out: &mut dyn OutputSink,
    ) -> Result<Option<u64>, RadioTransitionError> {
        let lock_ttl = (toa_ms as u32)
            .saturating_add(2)
            .min(SleepLockKind::RadioTxActive.max_ttl_ms());
        let lock_until_ms = now_ms.saturating_add(lock_ttl.max(1) as u64);
        let prior_resume_rx = match self.state {
            RadioPowerState::Rx(win)
                if win.kind != RxKind::CadWake
                    && (win.kind == RxKind::AlwaysOn || win.until_ms > now_ms) =>
            {
                Some(win)
            }
            RadioPowerState::Tx { resume_rx, .. } => resume_rx,
            _ => None,
        };
        let (resume_rx, result) = match plan {
            PostTxRxPlan::PreservePrior => (prior_resume_rx, Ok(None)),
            PostTxRxPlan::OpenOrExtend {
                freq_hz,
                phy,
                until_ms,
                kind,
                meta: rx_meta,
            } => {
                let merged = compute_merged_rx_window(
                    now_ms,
                    prior_resume_rx,
                    freq_hz,
                    phy,
                    until_ms,
                    kind,
                    |_| rx_meta,
                );
                if self.push_mode_if_changed(merged.wire_mode(), out) {
                    (Some(merged), Ok(Some(merged.until_ms)))
                } else {
                    (prior_resume_rx, Err(RadioTransitionError::OutputRejected))
                }
            }
        };
        self.state = RadioPowerState::Tx {
            tx_id,
            started_at_ms: now_ms,
            lock_until_ms,
            meta,
            resume_rx,
        };
        self.recompute_power_state(now_ms, ctx);
        result
    }

    /// Handle `NodeInput::TxDone`: validates `tx_id` and `now_ms >= started_at_ms`, consumes `Tx`,
    /// and returns `(meta, resume_rx)`. Restores an unexpired `resume_rx` directly into `Rx`, or
    /// sets `Sleep` (caller should then open any deferred `then_listen` lease or call `settle_idle`).
    pub fn complete_tx(
        &mut self,
        now_ms: u64,
        tx_id: TxId,
        ctx: PowerEvalContext,
    ) -> Option<CompletedTx<TxMeta, RxMeta>> {
        let RadioPowerState::Tx {
            tx_id: active,
            started_at_ms,
            meta,
            resume_rx,
            ..
        } = self.state
        else {
            return None;
        };
        if active != tx_id || now_ms < started_at_ms {
            return None;
        }
        self.state = match resume_rx {
            Some(win) => RadioPowerState::Rx(win),
            None => RadioPowerState::Sleep,
        };
        self.recompute_power_state(now_ms, ctx);
        Some(CompletedTx { meta, resume_rx })
    }

    /// End a matching `RxKind` window early and settle to idle (`CadArmed` or `Sleep`),
    /// committing state and `power_state` strictly AFTER `OutputSink` accepts `SetRadioMode`
    /// (zero mutation on rejection).
    pub fn end_rx_and_settle(
        &mut self,
        now_ms: u64,
        kind: RxKind,
        ctx: PowerEvalContext,
        always_on_idle: Option<AlwaysOnIdleRx<RxMeta>>,
        out: &mut dyn OutputSink,
    ) -> bool {
        let RadioPowerState::Rx(win) = self.state else {
            return false;
        };
        if win.kind != kind {
            return false;
        }
        if ctx.is_always_on {
            if win.kind != RxKind::AlwaysOn && now_ms < win.until_ms {
                self.recompute_power_state(now_ms, ctx);
                return true;
            }
            return self.settle_idle(now_ms, ctx, always_on_idle, out);
        }
        let target_mode = if ctx.uses_cad_wor {
            RadioMode::Cad
        } else {
            RadioMode::Sleep
        };
        if !self.push_mode_if_changed(target_mode, out) {
            return false;
        }
        self.state = if ctx.uses_cad_wor {
            RadioPowerState::CadArmed {
                expires_at_ms: now_ms
                    .saturating_add(SleepLockKind::CadWorArmed.max_ttl_ms() as u64),
            }
        } else {
            RadioPowerState::Sleep
        };
        self.recompute_power_state(now_ms, ctx);
        true
    }

    /// Explicitly restore an always-on node to its `RxKind::AlwaysOn` idle window — e.g., when
    /// releasing a finished off-PHY `RxPhyLease` early (`leased_response && at_head`) or ending
    /// a scheduled backbone window — while keeping `settle_idle` / `end_rx_and_settle`
    /// unexpired-window protection intact for ambient idle checks.
    pub fn restore_always_on_idle(
        &mut self,
        now_ms: u64,
        ctx: PowerEvalContext,
        idle: AlwaysOnIdleRx<RxMeta>,
        out: &mut dyn OutputSink,
    ) -> bool {
        if !ctx.is_always_on {
            return false;
        }
        let next_mode = RadioMode::RxListen {
            freq_hz: idle.freq_hz,
            phy: idle.phy,
            until_ms: idle.until_ms,
        };
        if !self.push_mode_if_changed(next_mode, out) {
            return false;
        }
        let next_win = RxWindow::new(
            now_ms,
            idle.freq_hz,
            idle.phy,
            idle.until_ms,
            RxKind::AlwaysOn,
            idle.meta,
        );
        match self.state {
            RadioPowerState::Tx {
                ref mut resume_rx, ..
            } => {
                *resume_rx = Some(next_win);
            }
            _ => {
                self.state = RadioPowerState::Rx(next_win);
            }
        }
        self.recompute_power_state(now_ms, ctx);
        true
    }

    /// Single idle settlement gate (replaces `maybe_enter_sleep`).
    ///
    /// - For always-on nodes, transitions to `always_on_idle` RX if wire mode changed.
    /// - For battery nodes, does nothing while in `Tx` or an unexpired `Rx` window;
    ///   otherwise arms `CadArmed` (if `uses_cad_wor`) or enters `Sleep`, committing state
    ///   and `power_state` strictly AFTER `OutputSink` accepts `SetRadioMode` (zero mutation
    ///   on sink rejection).
    ///
    /// Returns `true` if `SetRadioMode` was either unnecessary or accepted; `false` if rejected.
    pub fn settle_idle(
        &mut self,
        now_ms: u64,
        ctx: PowerEvalContext,
        always_on_idle: Option<AlwaysOnIdleRx<RxMeta>>,
        out: &mut dyn OutputSink,
    ) -> bool {
        if ctx.is_always_on {
            // Never overwrite an unexpired temporary non-AlwaysOn window (e.g. off-PHY
            // RxPhyLease, backbone window, Discovery dwell, or PostBeaconSnoop).
            if let Some(win) = self.rx_window() {
                if win.kind != RxKind::AlwaysOn && now_ms < win.until_ms {
                    self.recompute_power_state(now_ms, ctx);
                    return true;
                }
            }
            if let Some(idle) = always_on_idle {
                let next_mode = RadioMode::RxListen {
                    freq_hz: idle.freq_hz,
                    phy: idle.phy,
                    until_ms: idle.until_ms,
                };
                if !self.push_mode_if_changed(next_mode, out) {
                    return false;
                }
                let next_win = RxWindow::new(
                    now_ms,
                    idle.freq_hz,
                    idle.phy,
                    idle.until_ms,
                    RxKind::AlwaysOn,
                    idle.meta,
                );
                match self.state {
                    RadioPowerState::Tx {
                        ref mut resume_rx, ..
                    } => {
                        *resume_rx = Some(next_win);
                    }
                    _ => {
                        self.state = RadioPowerState::Rx(next_win);
                    }
                }
            }
            self.recompute_power_state(now_ms, ctx);
            return true;
        }

        if self.tx_active()
            || self.has_active_tx_or_rx_lock_at(now_ms)
            || now_ms < self.rx_until_ms()
        {
            self.recompute_power_state(now_ms, ctx);
            return true;
        }

        if ctx.uses_cad_wor {
            if !self.push_mode_if_changed(RadioMode::Cad, out) {
                return false;
            }
            self.state = RadioPowerState::CadArmed {
                expires_at_ms: now_ms
                    .saturating_add(SleepLockKind::CadWorArmed.max_ttl_ms() as u64),
            };
            self.recompute_power_state(now_ms, ctx);
            true
        } else {
            if !self.push_mode_if_changed(RadioMode::Sleep, out) {
                return false;
            }
            self.state = RadioPowerState::Sleep;
            self.recompute_power_state(now_ms, ctx);
            true
        }
    }

    /// Wake from `CadArmed` into an `RxKind::CadWake` window using a minted `CadWakeToken`.
    #[allow(clippy::too_many_arguments)]
    pub fn wake_from_cad(
        &mut self,
        _token: CadWakeToken,
        now_ms: u64,
        freq_hz: u32,
        phy: PhyModulation,
        until_ms: u64,
        ctx: PowerEvalContext,
        out: &mut dyn OutputSink,
    ) -> Result<u64, RadioTransitionError> {
        self.try_open_rx(
            now_ms,
            freq_hz,
            phy,
            until_ms,
            RxKind::CadWake,
            |_| RxMeta::default(),
            ctx,
            out,
        )
    }

    /// Seed an active `Tx` session directly for bounded Kani proofs.
    #[cfg(kani)]
    pub(crate) fn seed_tx_for_proof(&mut self, tx_id: TxId, started_at_ms: u64, meta: TxMeta) {
        self.state = RadioPowerState::Tx {
            tx_id,
            started_at_ms,
            lock_until_ms: started_at_ms.saturating_add(1_000),
            meta,
            resume_rx: None,
        };
        self.last_eval_ms = started_at_ms;
        self.power_state = PowerState::Active;
    }

    /// Seed an arbitrary valid pre-TX `RadioPowerState` directly for bounded Kani proofs.
    #[cfg(kani)]
    pub(crate) fn seed_state_for_proof(
        &mut self,
        state: RadioPowerState<TxMeta, RxMeta>,
        now_ms: u64,
        ctx: PowerEvalContext,
    ) {
        self.state = state;
        self.recompute_power_state(now_ms, ctx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::AgentOutputBuf;

    #[test]
    fn generic_radio_controller_handles_aux_locks_tx_resume_cad_and_rejection() {
        let mut ctrl = RadioController::<(), ()>::new_sleep();
        let ctx_cad = PowerEvalContext {
            is_always_on: false,
            uses_cad_wor: true,
            caps: McuSleepCapabilities::for_board(crate::boards::BoardTarget::LilyGoTBeam),
            warm_cache_retained: false,
            rtc_armed: true,
            unpersisted_work_pending: false,
            eu868_duty_cycle_debt_active: false,
            rtc_regulatory_ledger_retained: true,
        };
        let mut full = AgentOutputBuf::<0>::new();
        let mut out = AgentOutputBuf::<8>::new();

        // 1. Rejected CAD settle leaves controller in Sleep with no CadWorArmed lock.
        assert!(!ctrl.settle_idle(100, ctx_cad, None, &mut full));
        assert_eq!(ctrl.radio_mode(), RadioMode::Sleep);
        assert!(!ctrl.has_sleep_lock(SleepLockKind::CadWorArmed));
        assert!(ctrl.try_mint_cad_wake_token(true).is_none());

        // 2. Accepted CAD settle arms CadArmed + WarmSleep + mints CadWakeToken.
        assert!(ctrl.settle_idle(100, ctx_cad, None, &mut out));
        assert_eq!(ctrl.radio_mode(), RadioMode::Cad);
        assert_eq!(ctrl.power_state(), PowerState::WarmSleep);
        assert!(ctrl.has_sleep_lock(SleepLockKind::CadWorArmed));
        let token = ctrl
            .try_mint_cad_wake_token(true)
            .expect("CadArmed mints token");

        // 3. Wake from CAD -> RxKind::CadWake (WarmSleep), then aux BLE lock with active override escalates to Active.
        assert!(ctrl
            .wake_from_cad(
                token,
                200,
                906_875_000,
                PhyModulation::SHORT_FAST,
                600,
                ctx_cad,
                &mut out,
            )
            .is_ok());
        assert_eq!(ctrl.power_state(), PowerState::WarmSleep);
        assert!(ctrl.try_mint_cad_wake_token(true).is_none());
        ctrl.acquire_aux_lock(
            AuxSleepLockKind::PeripheralDisplayOrBle,
            250,
            1_000,
            true,
            ctx_cad,
        )
        .unwrap();
        assert_eq!(ctrl.power_state(), PowerState::Active);
        assert!(ctrl
            .sleep_locks()
            .has_lock(SleepLockKind::PeripheralDisplayOrBle));
        assert!(ctrl.sleep_locks().has_lock(SleepLockKind::CadWorArmed));
        ctrl.release_aux_lock(AuxSleepLockKind::PeripheralDisplayOrBle, 260, ctx_cad)
            .unwrap();
        assert_eq!(ctrl.power_state(), PowerState::WarmSleep);

        // 4. Open Discovery RX, interrupt with TX -> resume_rx preserves Discovery across TxDone.
        assert!(ctrl
            .try_open_rx(
                300,
                906_875_000,
                PhyModulation::SHORT_FAST,
                1_300,
                RxKind::Discovery,
                |_| (),
                ctx_cad,
                &mut out,
            )
            .is_ok());
        assert_eq!(ctrl.power_state(), PowerState::Active);
        assert!(ctrl.has_sleep_lock(SleepLockKind::DiscoveryDwell));
        assert!(!ctrl.has_sleep_lock(SleepLockKind::CadWorArmed));

        let tx_id = TxId::from_sequence(1);
        assert!(ctrl
            .commit_tx_started(
                320,
                tx_id,
                80,
                (),
                PostTxRxPlan::PreservePrior,
                ctx_cad,
                &mut out,
            )
            .is_ok());
        assert!(ctrl.tx_active());
        assert!(ctrl.has_sleep_lock(SleepLockKind::RadioTxActive));
        assert!(ctrl.has_sleep_lock(SleepLockKind::DiscoveryDwell));
        assert!(!ctrl.has_sleep_lock(SleepLockKind::CadWorArmed));
        assert!(matches!(
            ctrl.radio_mode(),
            RadioMode::RxListen {
                until_ms: 1_300,
                ..
            }
        ));

        // Complete TX at 400 ms -> resumes Discovery RX cleanly.
        let done = ctrl
            .complete_tx(400, tx_id, ctx_cad)
            .expect("matching TxDone");
        assert!(done.resume_rx.is_some());
        assert!(!ctrl.tx_active());
        assert!(ctrl.has_sleep_lock(SleepLockKind::DiscoveryDwell));
        assert_eq!(ctrl.power_state(), PowerState::Active);

        // After 1300 ms, settle_idle re-arms CadArmed cleanly.
        assert!(ctrl.settle_idle(1_301, ctx_cad, None, &mut out));
        assert_eq!(ctrl.radio_mode(), RadioMode::Cad);
        assert_eq!(ctrl.power_state(), PowerState::WarmSleep);
        assert!(ctrl.has_sleep_lock(SleepLockKind::CadWorArmed));
        assert!(!ctrl.has_sleep_lock(SleepLockKind::DiscoveryDwell));
    }
}
