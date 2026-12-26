//! Layer-1 `RadioSession` kernel & `ActionSink` seam (`MA-61` Slice `5c-1`).
//!
//! Centralizes the single authoritative RF admission, `DeepSleepRetained` wake/rollback,
//! `OutputSink` rejection rollback, `CtrlTxQueue` priority reservation, and `TxDone`
//! correlation paths so protocol-action modules (`join`, `beacon`, `cursor_sync`, `uplink`,
//! `body_fetch`, `direct_p2p`, `inter_anchor`) never duplicate admission plumbing or borrow
//! `&mut AnchorBeaconedAgent`.
//!
//! Zero heap, zero floats, `#![forbid(unsafe_code)]`, `0 B` net SRAM increase.

use super::radio_power::{CompletedTx, PostTxRxPlan, RadioController, RadioTransitionError};
use super::regulatory_gate::{RegTxRequest, RegulatoryGate};
use super::sync_schedule::{
    should_arm_rx_reap_timer, EU868_MA_SPLIT_FREQ_A_HZ, EU868_MA_SPLIT_FREQ_B_HZ,
};
use super::tx_scheduler::{TxRejectReason, TxSubmitOutcome};
use super::{
    AgentStats, AnchorAgentConfig, AnchorTxMeta, NodeOutput, OutputSink, PhyLeaseToken,
    QueuedCtrlTx, ReadyTxFrame, TimerId, TxId, TxPurpose, TxReceipt, VolatileRadioState,
};
use crate::codec::MAX_INNER_MTU;
use crate::reconcile::NodeRoleKind;
use crate::regulatory::SimRegime;
use crate::toa::PhyModulation;

/// Explicit TX queueing disposition replacing positional `queue_if_busy: bool`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxAdmissionMode {
    /// Fail immediately with [`TxRejectReason::RadioBusy`] when a TX is in flight.
    ImmediateOnly,
    /// Defer into the priority-reserved `CtrlTxQueue` when a TX is in flight.
    QueueIfBusy,
}

/// Typed transmission request passed to [`ActionSink::submit_tx`] and the Layer-1
/// `RadioSession` admission kernel.
pub(crate) struct TxRequest<'a> {
    pub purpose: TxPurpose,
    pub frame: ReadyTxFrame<'a>,
    pub mode: TxAdmissionMode,
}

impl<'a> TxRequest<'a> {
    #[inline]
    pub const fn new(purpose: TxPurpose, frame: ReadyTxFrame<'a>, mode: TxAdmissionMode) -> Self {
        Self {
            purpose,
            frame,
            mode,
        }
    }
}

/// Post-acceptance TPC bookkeeping decision computed before RF admission and committed
/// strictly after `OutputSink::push` acceptance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TpcCommitPlan {
    SafetyBypass,
    Unicast,
    SwitchAndUnicast { peer: u32, is_concentrator: bool },
}

/// Snapshot captured prior to `RegulatoryGate::admit_tx` so any block or `OutputSink`
/// rejection restores `DeepSleepRetained` atomically.
#[derive(Clone, Copy, Debug)]
pub(super) struct DeepSleepWakeCtx {
    pub waking_from_amnesia: bool,
    pub rtc_valid: bool,
    pub node_idx: usize,
    pub dtn_cap: u32,
}

/// Immutable RF parameters for one single-frame admission attempt inside [`RadioSession`].
#[derive(Clone, Copy, Debug)]
pub(super) struct EmitAttempt {
    pub now_ms: u64,
    pub region: SimRegime,
    pub phy: PhyModulation,
    pub is_discovery: bool,
    pub is_p2_traffic: bool,
    pub nominal_freq_hz: u32,
    pub concentrator_freq_hz: Option<u32>,
    pub effective_tx_power_cb: i32,
    pub antenna_gain_cb: i32,
    pub util_pct: u8,
    pub is_spammer: bool,
    pub wake: DeepSleepWakeCtx,
}

/// Arguments for [`RadioSession::commit_tx_started`].
pub(super) struct TxStartCommit {
    pub now_ms: u64,
    pub emitted: AdmittedEmit,
    pub meta: AnchorTxMeta,
    pub post_tx_plan: PostTxRxPlan<()>,
    pub ctx: super::radio_power::PowerEvalContext,
}

/// Proof returned by [`RadioSession::admit_and_emit`] after `OutputSink` acceptance and
/// `RegulatoryGate` commit.
#[derive(Clone, Copy, Debug)]
pub(super) struct AdmittedEmit {
    pub tx_id: TxId,
    pub toa_ms: u64,
    pub waking_from_amnesia: bool,
    pub restored_retained_was_none: bool,
}

/// Narrow Layer-1 action sink passed to vertical Layer-2 protocol-action modules
/// (`join`, `beacon`, `cursor_sync`, `uplink`, `body_fetch`, `direct_p2p`, `inter_anchor`)
/// so protocol actions never borrow `&mut AnchorBeaconedAgent`.
#[allow(dead_code)]
pub(crate) trait ActionSink {
    /// Submit a prepared frame for immediate transmission or control-queue deferral.
    fn submit_tx(&mut self, req: TxRequest<'_>, now_ms: u64) -> TxSubmitOutcome;

    /// Arm a protocol timer via the underlying `OutputSink`.
    fn set_timer(&mut self, at_ms: u64, timer_id: TimerId) -> bool;

    /// Emit a non-TX protocol output (`RecordDeliver`, `HistoryGap`, `UplinkStatus`, etc.).
    fn emit_output(&mut self, output: NodeOutput) -> bool;

    /// Current ambient channel utilization percentage (`0..=100`).
    fn util_pct(&self) -> u8;

    /// Current monotonic node clock in milliseconds.
    fn now_ms(&self) -> u64;

    /// Returns `true` iff the radio transceiver currently has a TX in flight.
    fn tx_active(&self) -> bool;
}

/// Concrete Layer-1 [`ActionSink`] adapter bridging [`AnchorBeaconedAgent`] and
/// `&mut dyn OutputSink` for vertical Layer-2 protocol-action modules.
#[allow(dead_code)]
pub(crate) struct AgentActionSink<
    'a,
    const W: usize,
    H: crate::identity::CryptoHash + crate::identity::CryptoVerifier + crate::crypto::AeadCipher,
    const R: usize,
> {
    agent: &'a mut super::AnchorBeaconedAgent<W, H, R>,
    out: &'a mut dyn OutputSink,
    now_ms: u64,
}

impl<
        'a,
        const W: usize,
        H: crate::identity::CryptoHash + crate::identity::CryptoVerifier + crate::crypto::AeadCipher,
        const R: usize,
    > AgentActionSink<'a, W, H, R>
{
    #[allow(dead_code)]
    #[inline]
    pub fn new(
        agent: &'a mut super::AnchorBeaconedAgent<W, H, R>,
        out: &'a mut dyn OutputSink,
        now_ms: u64,
    ) -> Self {
        Self { agent, out, now_ms }
    }
}

impl<
        const W: usize,
        H: crate::identity::CryptoHash + crate::identity::CryptoVerifier + crate::crypto::AeadCipher,
        const R: usize,
    > ActionSink for AgentActionSink<'_, W, H, R>
{
    fn submit_tx(&mut self, req: TxRequest<'_>, now_ms: u64) -> TxSubmitOutcome {
        self.agent.transmit_tx_request(now_ms, req, self.out)
    }

    fn set_timer(&mut self, at_ms: u64, timer_id: TimerId) -> bool {
        self.out.push(NodeOutput::SetTimer { at_ms, timer_id })
    }

    fn emit_output(&mut self, output: NodeOutput) -> bool {
        self.out.push(output)
    }

    fn util_pct(&self) -> u8 {
        self.agent.util_pct
    }

    fn now_ms(&self) -> u64 {
        self.now_ms
    }

    fn tx_active(&self) -> bool {
        self.agent.radio.tx_active()
    }
}

/// Cohesive Layer-1 radio session kernel borrowing only the transceiver, regulatory gate,
/// TX ID counter, and TX-admission stats (`0 B` net SRAM overhead).
pub(super) struct RadioSession<'a> {
    pub reg: &'a mut RegulatoryGate,
    pub radio: &'a mut VolatileRadioState,
    pub next_tx_id: &'a mut TxId,
    pub stats: &'a mut AgentStats,
}

impl<'a> RadioSession<'a> {
    #[inline]
    pub fn new(
        reg: &'a mut RegulatoryGate,
        radio: &'a mut VolatileRadioState,
        next_tx_id: &'a mut TxId,
        stats: &'a mut AgentStats,
    ) -> Self {
        Self {
            reg,
            radio,
            next_tx_id,
            stats,
        }
    }

    /// Resolve the authorized physical modulation for `phy_token` and `dst_uid`, failing
    /// closed if the lease is absent, expired, mismatched, or forbidden by role/channel plan.
    pub fn resolve_authorized_phy(
        cfg: &AnchorAgentConfig,
        discovery_phy: PhyModulation,
        backbone_phy: PhyModulation,
        backbone_window_active: bool,
        phy_token: PhyLeaseToken,
        dst_uid: Option<super::NodeUid>,
        now_ms: u64,
    ) -> Option<PhyModulation> {
        match phy_token {
            PhyLeaseToken::Base => Some(cfg.base_phy),
            PhyLeaseToken::Pull { peer, .. } if dst_uid == Some(peer) => Some(cfg.base_phy),
            PhyLeaseToken::Discovery => Some(discovery_phy),
            PhyLeaseToken::Peer(lease) => lease.authorized_phy(dst_uid, now_ms),
            PhyLeaseToken::MicroAnchorSplitChannel { freq_hz }
                if cfg.role == NodeRoleKind::MicroAnchor
                    && cfg.channel_plan.is_eu_ma_split_ch()
                    && cfg.region == SimRegime::Eu868
                    && cfg.base_phy.bw_khz() <= 125
                    && (freq_hz == EU868_MA_SPLIT_FREQ_A_HZ
                        || freq_hz == EU868_MA_SPLIT_FREQ_B_HZ) =>
            {
                Some(cfg.base_phy)
            }
            PhyLeaseToken::ScheduledSyncHop { freq_hz }
                if cfg.role == NodeRoleKind::HilltopAnchor
                    && cfg.channel_plan.is_eu_h17_dual_cell()
                    && cfg.region == SimRegime::Eu868
                    && cfg.base_phy.bw_khz() <= 125
                    && (freq_hz == EU868_MA_SPLIT_FREQ_A_HZ
                        || freq_hz == EU868_MA_SPLIT_FREQ_B_HZ) =>
            {
                Some(cfg.base_phy)
            }
            PhyLeaseToken::ScheduledBackbone { phy }
                if cfg.enable_fast_backbone
                    && cfg.role == NodeRoleKind::HilltopAnchor
                    && backbone_window_active
                    && phy == backbone_phy =>
            {
                Some(phy)
            }
            PhyLeaseToken::ConcentratorUplink { phy, .. } => Some(phy),
            PhyLeaseToken::ConcentratorRx1 { phy, .. } if cfg.is_concentrator => Some(phy),
            _ => None,
        }
    }

    /// Enqueue a control frame into the priority-reserved `CtrlTxQueue`, reserving 1 slot
    /// exclusively for `Beacon` / `LinkAck` entries (`AGENTS.md` §5.6).
    pub fn enqueue_ctrl_tx(&mut self, entry: QueuedCtrlTx) -> bool {
        if self.radio.ctrl_queue.push(entry, 1, |e: &QueuedCtrlTx| {
            e.purpose.is_reserved_priority()
        }) {
            return true;
        }
        self.stats.ctrl_queue_full_drops = self.stats.ctrl_queue_full_drops.saturating_add(1);
        false
    }

    fn rollback_deep_sleep_retained(
        &mut self,
        retained_before: Option<crate::persistence::RtcRegulatoryLedger>,
        wake: DeepSleepWakeCtx,
    ) {
        if let Some(ledger) = retained_before {
            self.reg
                .restore_deep_sleep_retained(ledger, wake.node_idx, wake.dtn_cap);
        }
    }

    /// Single authoritative admission, `DeepSleepRetained` wake/rollback, and
    /// commit-after-acceptance `OutputSink::push` path.
    pub fn admit_and_emit(
        &mut self,
        attempt: EmitAttempt,
        frame_bytes: &[u8],
        out: &mut dyn OutputSink,
    ) -> Result<AdmittedEmit, TxRejectReason> {
        let len = frame_bytes.len();
        let retained_before = attempt
            .wake
            .waking_from_amnesia
            .then(|| self.reg.in_deep_sleep_retained().copied())
            .flatten();
        if attempt.wake.waking_from_amnesia && !attempt.wake.rtc_valid {
            self.reg.wake_from_deep_sleep(attempt.now_ms, false);
        }

        let admitted = match self.reg.admit_tx(RegTxRequest {
            now_ms: attempt.now_ms,
            region: attempt.region,
            phy: attempt.phy,
            frame_len: len,
            is_discovery: attempt.is_discovery,
            is_p2_traffic: attempt.is_p2_traffic,
            nominal_freq_hz: attempt.nominal_freq_hz,
            concentrator_freq_hz: attempt.concentrator_freq_hz,
            effective_tx_power_cb: attempt.effective_tx_power_cb,
            antenna_gain_cb: attempt.antenna_gain_cb,
            util_pct: attempt.util_pct,
        }) {
            Ok(tok) => tok,
            Err(_) => {
                self.rollback_deep_sleep_retained(retained_before, attempt.wake);
                self.stats.legal_tx_blocked = self.stats.legal_tx_blocked.saturating_add(1);
                if attempt.is_spammer {
                    self.stats.spam_rejected = self.stats.spam_rejected.saturating_add(1);
                }
                return Err(TxRejectReason::RegulatoryBlocked);
            }
        };

        let mut bytes = [0u8; MAX_INNER_MTU];
        bytes[..len].copy_from_slice(frame_bytes);
        let tx_id = *self.next_tx_id;
        let toa_ms = admitted.toa_ms();
        let pushed = out.push(NodeOutput::RadioTx {
            tx_id,
            freq_hz: admitted.phys_freq_hz(),
            phy: attempt.phy,
            tx_power_cb: admitted.tx_power_cb(),
            bytes,
            len,
        });
        if !pushed {
            admitted.rollback(self.reg);
            self.rollback_deep_sleep_retained(retained_before, attempt.wake);
            self.stats.radio_output_rejected = self.stats.radio_output_rejected.saturating_add(1);
            return Err(TxRejectReason::OutputRejected);
        }
        admitted.commit();
        *self.next_tx_id = tx_id.next();

        Ok(AdmittedEmit {
            tx_id,
            toa_ms,
            waking_from_amnesia: attempt.wake.waking_from_amnesia,
            restored_retained_was_none: retained_before.is_none(),
        })
    }

    /// Commit post-acceptance radio power state and arm `SleepLockReap` when an off-base
    /// or non-always-on RX window was opened.
    pub fn commit_tx_started(
        &mut self,
        commit: TxStartCommit,
        cfg: &AnchorAgentConfig,
        out: &mut dyn OutputSink,
    ) {
        let res = self.radio.ctrl.commit_tx_started(
            commit.now_ms,
            commit.emitted.tx_id,
            commit.emitted.toa_ms,
            commit.meta,
            commit.post_tx_plan,
            commit.ctx,
            out,
        );
        let eff_until = match res {
            Ok(Some(until)) => until,
            Ok(None) => return,
            Err(RadioTransitionError::OutputRejected) => {
                self.stats.radio_output_rejected =
                    self.stats.radio_output_rejected.saturating_add(1);
                return;
            }
        };
        let PostTxRxPlan::OpenOrExtend {
            freq_hz: plan_freq,
            phy: plan_phy,
            ..
        } = commit.post_tx_plan
        else {
            return;
        };
        if should_arm_rx_reap_timer(
            matches!(cfg.power_source, super::PowerSource::Mains),
            plan_phy,
            cfg.base_phy,
            plan_freq,
            cfg.working_freq_hz,
        ) {
            let _ = out.push(NodeOutput::SetTimer {
                at_ms: eff_until.saturating_add(1),
                timer_id: TimerId::SleepLockReap,
            });
        }
    }

    /// Correlate a hardware `TxDone` completion token against the active TX in `RadioController`.
    #[inline]
    pub fn complete_tx_done(
        ctrl: &mut RadioController<AnchorTxMeta, ()>,
        now_ms: u64,
        tx_id: TxId,
        ctx: super::radio_power::PowerEvalContext,
    ) -> Option<CompletedTx<AnchorTxMeta, ()>> {
        ctrl.complete_tx(now_ms, tx_id, ctx)
    }
}

/// Convert a [`TxSubmitOutcome`] from an immediate-only request into `Result<TxReceipt, TxRejectReason>`.
#[inline]
pub(super) const fn immediate_outcome_to_result(
    outcome: TxSubmitOutcome,
) -> Result<TxReceipt, TxRejectReason> {
    match outcome {
        TxSubmitOutcome::Sent(receipt) => Ok(receipt),
        TxSubmitOutcome::QueuedCtrl => Err(TxRejectReason::RadioBusy),
        TxSubmitOutcome::Rejected(reason) => Err(reason),
    }
}
