use super::radio_session::{
    immediate_outcome_to_result, DeepSleepWakeCtx, EmitAttempt, RadioSession, TpcCommitPlan,
    TxAdmissionMode, TxRequest,
};
use super::*;

impl<const W: usize, H: CryptoHash + CryptoVerifier + AeadCipher, const R: usize>
    AnchorBeaconedAgent<W, H, R>
{
    /// Transmit immediately using a compile-time [`TxIdlePermit`] proving `!tx_active()`.
    /// Never touches `ctrl_queue`.
    pub(super) fn try_transmit_immediate_frame(
        &mut self,
        _idle_permit: TxIdlePermit,
        now_ms: u64,
        frame: ReadyTxFrame<'_>,
        out: &mut dyn OutputSink,
    ) -> Result<TxReceipt, TxRejectReason> {
        debug_assert!(!self.radio.tx_active());
        self.try_transmit_no_queue(now_ms, frame, out)
    }

    /// Attempt to transmit immediately without falling back to `ctrl_queue`, atomically
    /// committing `frame.post_tx_rx()` inside `RadioController::commit_tx_started` upon acceptance.
    pub(super) fn try_transmit_no_queue(
        &mut self,
        now_ms: u64,
        frame: ReadyTxFrame<'_>,
        out: &mut dyn OutputSink,
    ) -> Result<TxReceipt, TxRejectReason> {
        let req = TxRequest::new(
            TxPurpose::Traffic(frame.class()),
            frame,
            TxAdmissionMode::ImmediateOnly,
        );
        immediate_outcome_to_result(self.transmit_tx_request(now_ms, req, out))
    }

    /// Transmit immediately if idle, or enqueue into `ctrl_queue` if `tx_active == true`.
    pub(super) fn try_transmit_or_queue_ctrl(
        &mut self,
        now_ms: u64,
        frame: ReadyTxFrame<'_>,
        out: &mut dyn OutputSink,
    ) -> TxSubmitOutcome {
        let req = TxRequest::new(
            TxPurpose::Traffic(frame.class()),
            frame,
            TxAdmissionMode::QueueIfBusy,
        );
        self.transmit_tx_request(now_ms, req, out)
    }

    /// Transmit a `SyncCursorReq` immediately or queue it into `ctrl_queue`, carrying the
    /// `TxPurpose::CursorSync` obligation so `pending_cursor_tx` and `CursorSyncTimeout`
    /// are armed identically at the moment the frame hits the air (immediate OR deferred).
    pub(super) fn try_transmit_or_queue_cursor_sync(
        &mut self,
        now_ms: u64,
        phy_token: PhyLeaseToken,
        peer_uid: u32,
        meta: CursorSyncTxMeta,
        frame_bytes: &[u8],
        out: &mut dyn OutputSink,
    ) -> TxSubmitOutcome {
        let Ok(frame) = ReadyTxFrame::new(
            phy_token,
            TxTrafficClass::ControlSync,
            Some(peer_uid),
            PostTxRxIntent::PreservePrior,
            frame_bytes,
        ) else {
            return TxSubmitOutcome::Rejected(TxRejectReason::InvalidFrame);
        };
        let req = TxRequest::new(
            TxPurpose::CursorSync(meta),
            frame,
            TxAdmissionMode::QueueIfBusy,
        );
        self.transmit_tx_request(now_ms, req, out)
    }

    pub(super) fn send_beacon_frame(
        &mut self,
        now_ms: u64,
        bytes: &[u8],
        broadcast_base_seq: Option<u32>,
        out: &mut dyn OutputSink,
    ) {
        if let Ok(frame) = ReadyTxFrame::new(
            PhyLeaseToken::Base,
            TxTrafficClass::Beacon,
            None,
            PostTxRxIntent::PreservePrior,
            bytes,
        ) {
            let req = TxRequest::new(
                TxPurpose::Beacon { broadcast_base_seq },
                frame,
                TxAdmissionMode::QueueIfBusy,
            );
            let _ = self.transmit_tx_request(now_ms, req, out);
        }
    }

    fn make_open_or_extend_plan(
        &self,
        freq_hz: u32,
        phy: PhyModulation,
        until_ms: u64,
    ) -> PostTxRxPlan<()> {
        PostTxRxPlan::OpenOrExtend {
            freq_hz,
            phy,
            until_ms,
            kind: RxKind::Ordinary,
            meta: (),
        }
    }

    fn check_phy_mtu(&mut self, phy: PhyModulation, frame_bytes: &[u8]) -> bool {
        let len = frame_bytes.len();
        let phy_cap = self.tx_mtu(phy);
        // `phy_cap == 0` (unknown region) is left to the fail-closed `check_tx_legal` gate.
        if phy_cap == 0 || len <= phy_cap {
            return true;
        }
        self.stats.oversize_for_phy = self.stats.oversize_for_phy.saturating_add(1);
        if let Some(&b0) = frame_bytes.first() {
            let t = if matches!(len, BEACON_MIN_LEN | BEACON_STD_LEN | BEACON_EXT_LEN)
                && (b0 & 0xF0) == 0x10
                && BeaconFrame::decode(frame_bytes).is_ok()
            {
                MsgType::Beacon as usize
            } else {
                crate::codec::unpack_ver_type(b0).2 as usize
            };
            self.stats.oversize_by_msg_type[t] =
                self.stats.oversize_by_msg_type[t].saturating_add(1);
        }
        self.stats.legal_tx_blocked = self.stats.legal_tx_blocked.saturating_add(1);
        false
    }

    fn resolve_nominal_freq(&self, phy_token: PhyLeaseToken, is_discovery: bool) -> u32 {
        if is_discovery {
            return self.cfg.discovery_freq_hz;
        }
        match phy_token {
            PhyLeaseToken::Peer(lease) => lease.freq_hz(),
            PhyLeaseToken::MicroAnchorSplitChannel { freq_hz }
            | PhyLeaseToken::ScheduledSyncHop { freq_hz } => freq_hz,
            _ => self.cfg.working_freq_hz,
        }
    }

    fn resolve_tpc_tx_power(
        &mut self,
        phy_token: PhyLeaseToken,
        phy: PhyModulation,
        purpose: TxPurpose,
        dst_uid: Option<NodeUid>,
        frame_bytes: &[u8],
        nominal_freq: u32,
    ) -> (Centibel, Option<TpcCommitPlan>) {
        let is_discovery = matches!(phy_token, PhyLeaseToken::Discovery);
        let configured_power = Centibel(self.cfg.tx_power_cb);
        let antenna_gain = Centibel(self.cfg.antenna_gain_cb);
        let is_concentrator_uplink = matches!(
            phy_token,
            PhyLeaseToken::ConcentratorUplink { .. } | PhyLeaseToken::ConcentratorRx1 { .. }
        );
        if self.cfg.region == SimRegime::Eu868 && (is_discovery || is_concentrator_uplink) {
            return (configured_power.eu868_discovery_power(antenna_gain), None);
        }
        if matches!(phy_token, PhyLeaseToken::ConcentratorUplink { .. })
            && self.concentrator_adr_backoff_2db > 0
        {
            let backoff_cb = (self.concentrator_adr_backoff_2db.min(10) as i32) * 200;
            return (
                Centibel(configured_power.0.saturating_sub(backoff_cb).max(200)),
                None,
            );
        }
        if !self.cfg.enable_tpc {
            return (configured_power, None);
        }

        let subband_reg_max_cb = crate::regulatory::max_legal_conducted_power_cb(
            self.cfg.region,
            nominal_freq,
            phy,
            antenna_gain.0,
        );
        let _ = self.link_tpc.update_reg_ceiling(subband_reg_max_cb);
        let subband_full_cb = self
            .link_tpc
            .config()
            .full_legal_power_cb_for(subband_reg_max_cb);
        let is_safety_bypass = is_discovery
            || dst_uid.is_none()
            || dst_uid == Some(NodeUid(u32::MAX))
            || matches!(
                purpose,
                TxPurpose::Beacon { .. }
                    | TxPurpose::Traffic(
                        TxTrafficClass::Beacon | TxTrafficClass::Discovery | TxTrafficClass::P0
                    )
            );
        if is_safety_bypass {
            return (
                Centibel(subband_full_cb as i32),
                Some(TpcCommitPlan::SafetyBypass),
            );
        }
        let is_fast_leased_phy = matches!(phy_token, PhyLeaseToken::Peer(_))
            && phy != self.cfg.base_phy
            && self.link_tpc.adr_tier() != TPC_ADR_TIER_FAST
            && !self.link_tpc.lease_override_active();
        let is_concentrator_token = matches!(
            phy_token,
            PhyLeaseToken::ConcentratorUplink { .. }
                | PhyLeaseToken::ConcentratorRx1 { .. }
                | PhyLeaseToken::ScheduledBackbone { .. }
        );
        if is_fast_leased_phy || is_concentrator_token {
            return (Centibel(subband_full_cb as i32), None);
        }
        let Some(NodeUid(dst)) = dst_uid else {
            return (Centibel(subband_full_cb as i32), None);
        };
        self.resolve_tpc_peer_plan(dst, frame_bytes, subband_full_cb)
    }

    fn resolve_tpc_peer_plan(
        &self,
        dst: u32,
        frame_bytes: &[u8],
        subband_full_cb: i16,
    ) -> (Centibel, Option<TpcCommitPlan>) {
        let (expects_link_ack, is_direct_data) =
            match crate::wire_intent::decode_raw_wire_frame(frame_bytes) {
                WireDecodeOutcome::Decoded(DecodedWireFrame::AppUplink(up)) => (
                    self.cfg.enable_uplink_ack
                        && !self.is_infra_role()
                        && matches!(u8_to_priority(up.header.prio_flags), Priority::P1Standard),
                    false,
                ),
                WireDecodeOutcome::Decoded(DecodedWireFrame::DirectData(_)) => (true, true),
                _ => (false, false),
            };
        if dst == self.link_tpc.active_peer() {
            let commit = expects_link_ack.then_some(TpcCommitPlan::Unicast);
            let pwr = self
                .link_tpc
                .effective_tx_power_cb(TxPowerClass::Unicast)
                .min(subband_full_cb);
            return (Centibel(pwr as i32), commit);
        }
        let anchor_info = self.cursor_handoff.anchor_cell_and_concentrator_by_uid(dst);
        let is_concentrator = anchor_info.is_some_and(|(_, is_conc)| is_conc);
        let preferred_upstream_cell = match self.cfg.role {
            NodeRoleKind::MicroAnchor => self.micro_upstream_cell_id,
            _ => self.leaf_sync.primary_cell_id(),
        };
        let is_preferred_upstream =
            anchor_info.is_some_and(|(cell_id, _)| preferred_upstream_cell == Some(cell_id));
        if expects_link_ack
            && (self.link_tpc.active_peer() == 0
                || is_preferred_upstream
                || (is_direct_data && preferred_upstream_cell.is_none()))
        {
            return (
                Centibel(subband_full_cb as i32),
                Some(TpcCommitPlan::SwitchAndUnicast {
                    peer: dst,
                    is_concentrator,
                }),
            );
        }
        (Centibel(subband_full_cb as i32), None)
    }

    fn apply_tpc_commit(&mut self, commit: Option<TpcCommitPlan>) {
        let Some(plan) = commit else { return };
        match plan {
            TpcCommitPlan::SafetyBypass => {
                let _ = self.link_tpc.commit_safety_bypass_tx();
            }
            TpcCommitPlan::Unicast => {
                let _ = self.link_tpc.commit_unicast_tx();
            }
            TpcCommitPlan::SwitchAndUnicast {
                peer,
                is_concentrator,
            } => {
                let _ = self.link_tpc.switch_peer(peer, is_concentrator);
                let _ = self.link_tpc.commit_unicast_tx();
            }
        }
    }

    fn build_post_tx_disposition(
        &mut self,
        now_ms: u64,
        emitted: super::radio_session::AdmittedEmit,
        phy_token: PhyLeaseToken,
        purpose: TxPurpose,
        post_tx_rx: PostTxRxIntent,
        out: &mut dyn OutputSink,
    ) -> (TxTrafficClass, Option<PostBeaconPlan>, PostTxRxPlan<()>) {
        let toa_ms = emitted.toa_ms;
        let tx_id = emitted.tx_id;
        match purpose {
            TxPurpose::Traffic(class) => {
                let plan = match post_tx_rx.target_until_ms(now_ms, toa_ms) {
                    Some((freq_hz, rx_phy, until_ms)) => {
                        self.make_open_or_extend_plan(freq_hz, rx_phy, until_ms)
                    }
                    None => PostTxRxPlan::PreservePrior,
                };
                (class, None, plan)
            }
            TxPurpose::LinkAck => {
                let plan = match post_tx_rx.target_until_ms(now_ms, toa_ms) {
                    Some((freq_hz, rx_phy, until_ms)) => {
                        self.make_open_or_extend_plan(freq_hz, rx_phy, until_ms)
                    }
                    None => PostTxRxPlan::PreservePrior,
                };
                (TxTrafficClass::ControlSync, None, plan)
            }
            TxPurpose::Beacon { broadcast_base_seq } => {
                self.beacons_emitted = self.beacons_emitted.saturating_add(1);
                self.next_beacon_seq = self.next_beacon_seq.wrapping_add(1);
                let post_beacon = broadcast_base_seq.map(|base_seq| PostBeaconPlan {
                    beacon_tx: tx_id,
                    base_seq,
                    at_ms: now_ms.saturating_add(toa_ms).saturating_add(80),
                });
                (
                    TxTrafficClass::Beacon,
                    post_beacon,
                    PostTxRxPlan::PreservePrior,
                )
            }
            TxPurpose::CursorSync(meta) => {
                let plan = self.commit_cursor_sync_tx(now_ms, emitted, phy_token, meta, out);
                (TxTrafficClass::ControlSync, None, plan)
            }
        }
    }

    fn commit_cursor_sync_tx(
        &mut self,
        now_ms: u64,
        emitted: super::radio_session::AdmittedEmit,
        phy_token: PhyLeaseToken,
        meta: CursorSyncTxMeta,
        out: &mut dyn OutputSink,
    ) -> PostTxRxPlan<()> {
        let beacon_ctx = self.cursor_handoff.on_cursor_sync_tx_committed(
            meta.peer_cell_id,
            emitted.tx_id,
            meta.known_seq,
            meta.target_seq,
        );
        let wait_plan = plan_leaf_cursor_wait(
            self.cfg.coalesce_schedule,
            !meta.is_micro_anchor_pull && self.cfg.enable_cell_tdma,
            now_ms,
            emitted.toa_ms,
            beacon_ctx.0,
            beacon_ctx.1,
            beacon_ctx.2,
            self.cfg.beacon_interval_s,
            self.cfg.region,
            self.cfg.sync_schedule_tuning(),
        );
        let _ = out.push(NodeOutput::SetTimer {
            at_ms: wait_plan.timeout_at_ms,
            timer_id: TimerId::CursorSyncTimeout {
                peer_cell: CellId(meta.peer_cell_id),
                request_tx: emitted.tx_id,
                attempt: meta.attempt,
            },
        });
        if self.is_always_on() || !matches!(phy_token, PhyLeaseToken::Base) {
            return PostTxRxPlan::PreservePrior;
        }
        let non_tdma_until = (meta.is_micro_anchor_pull || !self.cfg.enable_cell_tdma).then(|| {
            let rx_win_ms: u64 = if meta.is_micro_anchor_pull {
                550
            } else {
                1_500
            };
            now_ms.saturating_add(rx_win_ms)
        });
        let slot_until = match wait_plan.rx_plan {
            LeafRxPlan::StayAwakeUntil(rx_until) => Some(rx_until),
            LeafRxPlan::SleepAndWakeAt { wake_at_ms, .. } => {
                let _ = out.push(NodeOutput::SetTimer {
                    at_ms: wake_at_ms,
                    timer_id: TimerId::SyncSlotWake { wake_at_ms },
                });
                None
            }
            LeafRxPlan::SleepUntilNextBeacon => None,
        };
        let eff_until = match (non_tdma_until, slot_until) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(u), None) | (None, Some(u)) => Some(u),
            (None, None) => None,
        };
        match eff_until {
            Some(until_ms) => {
                self.make_open_or_extend_plan(self.cfg.working_freq_hz, self.cfg.base_phy, until_ms)
            }
            None => PostTxRxPlan::PreservePrior,
        }
    }

    fn build_then_listen_lease(
        &self,
        now_ms: u64,
        toa_ms: u64,
        phy_token: PhyLeaseToken,
    ) -> Option<RxPhyLease> {
        let start = now_ms.saturating_add(toa_ms);
        let hard_ceiling_ms = if !self.is_always_on() {
            start.saturating_add(MAX_BATTERY_RX_LEASE_HOLD_MS)
        } else {
            u64::MAX
        };
        match phy_token {
            PhyLeaseToken::Pull {
                peer,
                reply_phy,
                reply_freq_hz,
            } => Some(RxPhyLease {
                freq_hz: reply_freq_hz,
                phy: reply_phy,
                peer,
                started_at_ms: start,
                until_ms: start.saturating_add(lease_window_ms(reply_phy)),
                hard_ceiling_ms,
            }),
            PhyLeaseToken::ScheduledSyncHop { freq_hz } => Some(RxPhyLease {
                freq_hz,
                phy: self.cfg.base_phy,
                peer: NodeUid(u32::MAX),
                started_at_ms: start,
                until_ms: start.saturating_add(1_600),
                hard_ceiling_ms,
            }),
            _ => None,
        }
    }

    fn defer_ctrl_if_busy(
        &mut self,
        purpose: TxPurpose,
        frame: &ReadyTxFrame<'_>,
        mode: TxAdmissionMode,
    ) -> TxSubmitOutcome {
        if matches!(mode, TxAdmissionMode::ImmediateOnly) {
            return TxSubmitOutcome::Rejected(TxRejectReason::RadioBusy);
        }
        let frame_bytes = frame.bytes();
        let mut bytes = [0u8; MAX_INNER_MTU];
        bytes[..frame_bytes.len()].copy_from_slice(frame_bytes);
        let queued = QueuedCtrlTx {
            len: frame_bytes.len() as u8,
            phy_token: frame.phy_token(),
            purpose,
            post_tx_rx: frame.post_tx_rx(),
            dst_uid: frame.dst_uid(),
            bytes,
        };
        let ok = RadioSession::new(
            &mut self.reg,
            &mut self.radio,
            &mut self.next_tx_id,
            &mut self.stats,
        )
        .enqueue_ctrl_tx(queued);
        if ok {
            TxSubmitOutcome::QueuedCtrl
        } else {
            TxSubmitOutcome::Rejected(TxRejectReason::CtrlQueueFull)
        }
    }

    fn finalize_admitted_tx(
        &mut self,
        now_ms: u64,
        emitted: super::radio_session::AdmittedEmit,
        tpc_commit: Option<TpcCommitPlan>,
        purpose: TxPurpose,
        frame: &ReadyTxFrame<'_>,
        out: &mut dyn OutputSink,
    ) -> TxSubmitOutcome {
        if emitted.waking_from_amnesia {
            self.restore_on_deep_sleep_wake(now_ms, emitted.restored_retained_was_none, true);
        }
        self.apply_tpc_commit(tpc_commit);
        let phy_token = frame.phy_token();
        let (class, post_beacon, post_tx_plan) = self.build_post_tx_disposition(
            now_ms,
            emitted,
            phy_token,
            purpose,
            frame.post_tx_rx(),
            out,
        );
        let then_listen = self.build_then_listen_lease(now_ms, emitted.toa_ms, phy_token);
        let _ = self.leaf_sync.reap_expired_lease(
            self.rtc_valid,
            now_ms / 1_000,
            self.is_always_on(),
            &mut self.ulp_cache,
        );
        let ctx = self.power_eval_context_at(now_ms);
        RadioSession::new(
            &mut self.reg,
            &mut self.radio,
            &mut self.next_tx_id,
            &mut self.stats,
        )
        .commit_tx_started(
            super::radio_session::TxStartCommit {
                now_ms,
                emitted,
                meta: AnchorTxMeta {
                    then_listen,
                    post_beacon,
                },
                post_tx_plan,
                ctx,
            },
            &self.cfg,
            out,
        );
        let is_discovery = frame.is_discovery();
        self.last_telemetry = Some(TxTelemetry {
            class,
            dst_uid: frame.dst_uid().map(|uid| uid.0),
            is_discovery,
        });
        if !(is_discovery && self.cfg.region == SimRegime::Eu868) {
            self.record_airtime_for_util(now_ms, emitted.toa_ms);
        }
        TxSubmitOutcome::Sent(TxReceipt {
            tx_id: emitted.tx_id,
            toa_ms: emitted.toa_ms,
        })
    }

    /// Flat Layer-1 TX dispatcher delegating admission, wake/rollback, and `OutputSink`
    /// rejection handling to [`RadioSession`].
    pub(super) fn transmit_tx_request(
        &mut self,
        now_ms: u64,
        req: TxRequest<'_>,
        out: &mut dyn OutputSink,
    ) -> TxSubmitOutcome {
        let TxRequest {
            purpose,
            frame,
            mode,
        } = req;
        let phy_token = frame.phy_token();
        let Some(phy) = RadioSession::resolve_authorized_phy(
            &self.cfg,
            self.discovery_phy(),
            self.backbone_phy(),
            self.is_backbone_window_active(now_ms),
            phy_token,
            frame.dst_uid(),
            now_ms,
        ) else {
            self.stats.phy_lease_rejected = self.stats.phy_lease_rejected.saturating_add(1);
            return TxSubmitOutcome::Rejected(TxRejectReason::PhyLeaseRejected);
        };
        if !self.check_phy_mtu(phy, frame.bytes()) {
            return TxSubmitOutcome::Rejected(TxRejectReason::RegulatoryBlocked);
        }
        if self.radio.tx_active() {
            return self.defer_ctrl_if_busy(purpose, &frame, mode);
        }

        let concentrator_freq_hz = match phy_token {
            PhyLeaseToken::ConcentratorUplink { freq_hz, .. }
            | PhyLeaseToken::ConcentratorRx1 { freq_hz, .. } => Some(freq_hz),
            _ => None,
        };
        let nominal_freq_hz = self.resolve_nominal_freq(phy_token, frame.is_discovery());
        let (eff_power, tpc_commit) = self.resolve_tpc_tx_power(
            phy_token,
            phy,
            purpose,
            frame.dst_uid(),
            frame.bytes(),
            nominal_freq_hz,
        );
        let waking_from_amnesia = !self.is_always_on()
            && crate::mission_sleep::power_state_triggers_amnesia(self.power_state());
        let attempt = EmitAttempt {
            now_ms,
            region: self.cfg.region,
            phy,
            is_discovery: frame.is_discovery(),
            is_p2_traffic: frame.is_p2_traffic(),
            nominal_freq_hz,
            concentrator_freq_hz,
            effective_tx_power_cb: eff_power.0,
            antenna_gain_cb: self.cfg.antenna_gain_cb,
            util_pct: self.util_pct,
            is_spammer: self.cfg.sim.is_spammer,
            wake: DeepSleepWakeCtx {
                waking_from_amnesia,
                rtc_valid: self.rtc_valid,
                node_idx: self.cfg.node_idx as usize,
                dtn_cap: self.regional_dtn_cap(),
            },
        };
        let emitted = match RadioSession::new(
            &mut self.reg,
            &mut self.radio,
            &mut self.next_tx_id,
            &mut self.stats,
        )
        .admit_and_emit(attempt, frame.bytes(), out)
        {
            Ok(e) => e,
            Err(reason) => {
                self.link_tpc.reject_tx_attempt();
                return TxSubmitOutcome::Rejected(reason);
            }
        };
        self.finalize_admitted_tx(now_ms, emitted, tpc_commit, purpose, &frame, out)
    }

    fn schedule_rejected_cursor_retry(
        &self,
        now_ms: u64,
        meta: CursorSyncTxMeta,
        out: &mut dyn OutputSink,
    ) {
        if meta.attempt >= self.cfg.uplink_retry_limit {
            return;
        }
        let timer_id = if meta.is_micro_anchor_pull {
            TimerId::MicroAnchorPull {
                peer_cell: CellId(meta.peer_cell_id),
                attempt: meta.attempt + 1,
                periodic: false,
            }
        } else {
            TimerId::LeafCursorSync {
                peer_cell: CellId(meta.peer_cell_id),
                attempt: meta.attempt + 1,
            }
        };
        let _ = out.push(NodeOutput::SetTimer {
            at_ms: now_ms.saturating_add(800),
            timer_id,
        });
    }

    pub(super) fn pump_queues(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        if self.radio.tx_active() {
            return;
        }
        // 1. Control queue first (with reserved priority slot for Beacon / LinkAck)
        let Some((idx, item)) = self
            .radio
            .ctrl_queue
            .first_prioritized(|e| e.purpose.is_reserved_priority())
        else {
            // 2. Active DataBundle burst
            if self.radio.pending_burst.is_some() {
                self.pump_burst_frame(now_ms, out);
            }
            return;
        };
        let class = match item.purpose {
            TxPurpose::Traffic(c) => c,
            TxPurpose::Beacon { .. } => TxTrafficClass::Beacon,
            TxPurpose::LinkAck | TxPurpose::CursorSync(_) => TxTrafficClass::ControlSync,
        };
        let Ok(frame) = ReadyTxFrame::new(
            item.phy_token,
            class,
            item.dst_uid.map(|uid| uid.0),
            item.post_tx_rx,
            &item.bytes[..item.len as usize],
        ) else {
            self.radio.ctrl_queue.remove(idx);
            return;
        };
        let req = TxRequest::new(item.purpose, frame, TxAdmissionMode::ImmediateOnly);
        let result = self.transmit_tx_request(now_ms, req, out);
        if matches!(
            result,
            TxSubmitOutcome::Rejected(TxRejectReason::OutputRejected)
        ) {
            return;
        }
        self.radio.ctrl_queue.remove(idx);
        if let (TxSubmitOutcome::Rejected(_), TxPurpose::CursorSync(meta)) = (result, item.purpose)
        {
            self.schedule_rejected_cursor_retry(now_ms, meta, out);
        }
    }

    pub(super) fn send_join_req_on_channel(
        &mut self,
        now_ms: u64,
        target_uid: u32,
        on_discovery_ch: bool,
        solicit_micro_anchor: bool,
        out: &mut dyn OutputSink,
    ) {
        let ctx = self.join_tx_ctx();
        let req = join::JoinReqTx {
            target_uid,
            on_discovery_ch,
            solicit_micro_anchor,
        };
        let Some((frame, len, phy_token, dst)) =
            join::encode_join_req(&ctx, req, self.util_pct, &self.crypto)
        else {
            return;
        };
        let mut sink = radio_session::AgentActionSink::new(self, out, now_ms);
        join::submit_encoded_join_req(&frame[..len], phy_token, dst, &mut sink);
    }

    pub(super) fn emit_join_ack(
        &mut self,
        now_ms: u64,
        dst_uid: u32,
        channel: JoinAckChannel,
        out: &mut dyn OutputSink,
    ) {
        let ctx = self.join_tx_ctx();
        let mmr_head_seq = self.mmr.head_seq;
        let mut sink = radio_session::AgentActionSink::new(self, out, now_ms);
        join::emit_join_ack(&ctx, dst_uid, channel, mmr_head_seq, &mut sink);
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_record_tx(
        &mut self,
        now_ms: u64,
        event_id: u32,
        priority: Priority,
        dst: Option<u32>,
        index: RecordIndex,
        body: &[u8],
        out: &mut dyn OutputSink,
    ) {
        self.handle_record_tx_attempt(
            now_ms,
            uplink::RecordTxAttempt {
                event_id,
                existing_gen: None,
                priority,
                dst,
                index,
                body,
                attempt: 0,
            },
            out,
        );
    }

    fn uplink_orig_ctx(
        &self,
        now_ms: u64,
        req: &uplink::RecordTxAttempt<'_>,
        is_direct_p2p: bool,
        uplink_tok: PhyLeaseToken,
        rx1_phy: PhyModulation,
    ) -> uplink::UplinkOrigCtx {
        let target_uid = if is_direct_p2p || self.is_infra_role() {
            req.dst.unwrap_or(u32::MAX)
        } else {
            self.best_healthy_anchor_uid(now_ms)
        };
        uplink::UplinkOrigCtx {
            now_ms,
            join_time_ms: self.cfg.join_time_ms,
            node_uid: self.cfg.node_uid,
            node_idx: self.cfg.node_idx,
            active_epoch: self.active_epoch,
            role: self.cfg.role,
            region: self.cfg.region,
            is_infra_role: self.is_infra_role(),
            is_always_on: self.is_always_on(),
            is_spammer: self.cfg.sim.is_spammer,
            enable_uplink_ack: self.cfg.enable_uplink_ack,
            enable_cell_tdma: self.cfg.enable_cell_tdma,
            uplink_retry_limit: self.cfg.uplink_retry_limit,
            p2_defer_backoff_ms: self.cfg.p2_defer_backoff_ms,
            p2_suppress_util_pct: self.cfg.p2_suppress_util_pct,
            working_freq_hz: self.cfg.working_freq_hz,
            base_phy: self.cfg.base_phy,
            util_pct: self.util_pct,
            rtc_valid: self.rtc_valid,
            in_post_beacon_snoop: self.radio.ctrl.rx_kind() == Some(RxKind::PostBeaconSnoop)
                && now_ms < self.radio.rx_until_ms(),
            rx_until_ms: self.radio.rx_until_ms(),
            is_direct_p2p,
            uplink_tok,
            phy_mtu: self.tx_mtu(rx1_phy),
            target_uid,
            scope_key: self.lookup_scope_key(req.index.scope_id),
            in_amnesia_sleep: crate::mission_sleep::power_state_triggers_amnesia(
                self.power_state(),
            ),
        }
    }

    pub(super) fn handle_record_tx_attempt(
        &mut self,
        now_ms: u64,
        req: uplink::RecordTxAttempt<'_>,
        out: &mut dyn OutputSink,
    ) {
        let is_direct_p2p = self.is_direct_p2p_eligible(req.dst, now_ms);
        let uplink_tok = self.select_uplink_phy_token(is_direct_p2p, req.event_id, req.attempt);
        let (_, rx1_phy) =
            uplink::uplink_rx1_freq_phy(uplink_tok, self.cfg.working_freq_hz, self.cfg.base_phy);
        let orig_ctx = self.uplink_orig_ctx(now_ms, &req, is_direct_p2p, uplink_tok, rx1_phy);
        let mut frame = [0u8; MAX_INNER_MTU];
        let mut sink =
            join::OutputSinkActionAdapter::new(out, now_ms, self.util_pct, self.radio.tx_active());
        let prep = match uplink::prepare_uplink_tx(
            &orig_ctx,
            &req,
            &mut uplink::UplinkOrigState {
                uplinks: &mut self.uplinks,
                deferred_records: &mut self.deferred_records,
                record_store: &mut self.record_store,
                reg: &mut self.reg,
                nonce_guard: &self.nonce_guard,
                stats: &mut self.stats,
                dtn_drain_timer: &mut self.radio.dtn_drain_timer,
            },
            &self.crypto,
            &mut frame,
            &mut sink,
        ) {
            Err(uplink::UplinkPrepAbort::WakeFromAmnesia) => {
                self.restore_on_deep_sleep_wake(now_ms, true, true);
                self.reap_and_eval_power(now_ms);
                return;
            }
            Err(uplink::UplinkPrepAbort::Silent) => return,
            Ok(p) => p,
        };
        let tx_result = match ReadyTxFrame::new(
            uplink_tok,
            uplink::priority_to_tx_class(req.priority),
            (prep.encoded.dst_uid_wire != u32::MAX).then_some(prep.encoded.dst_uid_wire),
            prep.post_tx_rx,
            &frame[..prep.encoded.tx_len],
        ) {
            Ok(ready) => self.try_transmit_no_queue(now_ms, ready, out),
            Err(()) => Err(TxRejectReason::InvalidFrame),
        };
        let index = prep.index;
        let mut sink =
            join::OutputSinkActionAdapter::new(out, now_ms, self.util_pct, self.radio.tx_active());
        if !uplink::complete_uplink_tx(
            &orig_ctx,
            &req,
            prep,
            tx_result,
            uplink::UplinkCompleteState {
                reg: &mut self.reg,
                nonce_guard: &mut self.nonce_guard,
                uplinks: &mut self.uplinks,
            },
            &mut sink,
        ) {
            return;
        }
        self.emit_record_deliver(req.event_id, index, req.body, out);
        if !self.is_always_on() && self.cfg.active_chat_hold_ms > 0 {
            self.enter_active_chat(now_ms, self.cfg.active_chat_hold_ms as u64, out);
        }
        if self.is_infra_role() || self.cfg.role == NodeRoleKind::MobileFerry {
            self.record_item_in_mmr_with_record(
                req.event_id,
                index.origin_uid,
                index.ts_delta_ms,
                req.priority,
                false,
                Some(index.record_id),
            );
        }
    }

    // -------------------------------------------------------------------------
    // Shared Record Uplink Helpers
    // -------------------------------------------------------------------------

    fn is_direct_p2p_eligible(&self, dst: Option<u32>, now_ms: u64) -> bool {
        dst.is_some_and(|dst_uid| {
            self.lookup_neighbor_snr_x4(dst_uid, now_ms)
                .is_some_and(|snr| {
                    snr >= demod_snr_x4(self.cfg.base_phy)
                        .saturating_add(self.cfg.direct_p2p_snr_margin_db_x4.max(24))
                })
        })
    }

    fn select_uplink_phy_token(
        &self,
        is_direct_p2p: bool,
        event_id: u32,
        attempt: u8,
    ) -> PhyLeaseToken {
        if !self.is_infra_role() && !is_direct_p2p {
            self.negotiated_concentrator_uplink_token(event_id.wrapping_add(attempt as u32))
        } else {
            PhyLeaseToken::Base
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn send_link_ack(
        &mut self,
        now_ms: u64,
        dst_uid: u32,
        event_id: u32,
        head_seq: u32,
        is_direct_p2p: bool,
        rx1_token: PhyLeaseToken,
        adr_tpc_byte: u8,
        out: &mut dyn OutputSink,
    ) {
        let ctx = uplink::LinkAckTxCtx {
            node_uid: self.cfg.node_uid,
            active_epoch: self.active_epoch,
            is_concentrator: self.cfg.is_concentrator,
        };
        let tx = uplink::LinkAckTx {
            dst_uid,
            event_id,
            head_seq,
            is_direct_p2p,
            rx1_token,
            adr_tpc_byte,
        };
        let mut sink = radio_session::AgentActionSink::new(self, out, now_ms);
        uplink::send_link_ack(&ctx, tx, &mut sink);
    }
}
