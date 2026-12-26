use super::regulatory_gate::RegTxRequest;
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

    /// Attempt to transmit immediately without falling back to `ctrl_queue`.
    ///
    /// Use for callers that own their own retry timer or coalescing queue
    /// (`handle_record_tx`, `serve_sync_cursor_req` single-chunk replies)
    /// so a busy radio (`TxRejectReason::RadioBusy`) never duplicates frames into `ctrl_queue`.
    pub(super) fn try_transmit_no_queue(
        &mut self,
        now_ms: u64,
        frame: ReadyTxFrame<'_>,
        out: &mut dyn OutputSink,
    ) -> Result<TxReceipt, TxRejectReason> {
        self.try_transmit_no_queue_with_rx(now_ms, frame, out)
    }

    /// Attempt to transmit immediately without falling back to `ctrl_queue`, atomically
    /// committing `frame.post_tx_rx()` inside `RadioController::commit_tx_started` upon acceptance.
    pub(super) fn try_transmit_no_queue_with_rx(
        &mut self,
        now_ms: u64,
        frame: ReadyTxFrame<'_>,
        out: &mut dyn OutputSink,
    ) -> Result<TxReceipt, TxRejectReason> {
        match self.transmit_mtu_frame(now_ms, TxPurpose::Traffic(frame.class()), frame, false, out)
        {
            TxSubmitOutcome::Sent(receipt) => Ok(receipt),
            TxSubmitOutcome::QueuedCtrl => Err(TxRejectReason::RadioBusy),
            TxSubmitOutcome::Rejected(reason) => Err(reason),
        }
    }

    /// Transmit immediately if idle, or enqueue into `ctrl_queue` if `tx_active == true`.
    ///
    /// Returns [`TxSubmitOutcome`] so callers explicitly distinguish `Sent`, `QueuedCtrl`,
    /// and `Rejected` and never schedule duplicate retries for a `QueuedCtrl` frame.
    pub(super) fn try_transmit_or_queue_ctrl(
        &mut self,
        now_ms: u64,
        frame: ReadyTxFrame<'_>,
        out: &mut dyn OutputSink,
    ) -> TxSubmitOutcome {
        self.try_transmit_or_queue_ctrl_with(now_ms, TxPurpose::Traffic(frame.class()), frame, out)
    }

    /// Transmit immediately or enqueue into `ctrl_queue` with an explicit [`TxPurpose`],
    /// preserving priority reservation and post-TX continuation.
    pub(super) fn try_transmit_or_queue_ctrl_with(
        &mut self,
        now_ms: u64,
        purpose: TxPurpose,
        frame: ReadyTxFrame<'_>,
        out: &mut dyn OutputSink,
    ) -> TxSubmitOutcome {
        self.transmit_mtu_frame(now_ms, purpose, frame, true, out)
    }

    /// Transmit a `SyncCursorReq` immediately or queue it into `ctrl_queue`, carrying the
    /// `TxPurpose::CursorSync` obligation so `pending_cursor_tx` and `CursorSyncTimeout`
    /// are armed identically at the moment the frame hits the air (immediate OR deferred).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn try_transmit_or_queue_cursor_sync(
        &mut self,
        now_ms: u64,
        phy_token: PhyLeaseToken,
        peer_uid: u32,
        peer_cell_id: u32,
        known_seq: u32,
        target_seq: u32,
        attempt: u8,
        is_micro_anchor_pull: bool,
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
        self.transmit_mtu_frame(
            now_ms,
            TxPurpose::CursorSync {
                peer_cell_id,
                known_seq,
                target_seq,
                attempt,
                is_micro_anchor_pull,
            },
            frame,
            true,
            out,
        )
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
            let _ = self.transmit_mtu_frame(
                now_ms,
                TxPurpose::Beacon { broadcast_base_seq },
                frame,
                true,
                out,
            );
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

    fn transmit_mtu_frame(
        &mut self,
        now_ms: u64,
        purpose: TxPurpose,
        frame: ReadyTxFrame<'_>,
        queue_if_busy: bool,
        out: &mut dyn OutputSink,
    ) -> TxSubmitOutcome {
        let phy_token = frame.phy_token();
        let is_discovery = frame.is_discovery();
        let is_p2_traffic = frame.is_p2_traffic();
        let post_tx_rx = frame.post_tx_rx();
        let dst_uid = frame.dst_uid();
        let frame_bytes = frame.bytes();
        let phy = match phy_token {
            PhyLeaseToken::Base => Some(self.cfg.base_phy),
            PhyLeaseToken::Pull { peer, .. } if dst_uid == Some(peer) => Some(self.cfg.base_phy),
            PhyLeaseToken::Discovery => Some(self.discovery_phy()),
            PhyLeaseToken::Peer(lease) => lease.authorized_phy(dst_uid, now_ms),
            PhyLeaseToken::MicroAnchorSplitChannel { freq_hz }
                if self.cfg.role == NodeRoleKind::MicroAnchor
                    && self.cfg.channel_plan.is_eu_ma_split_ch()
                    && self.cfg.region == SimRegime::Eu868
                    && self.cfg.base_phy.bw_khz() <= 125
                    && (freq_hz == EU868_MA_SPLIT_FREQ_A_HZ
                        || freq_hz == EU868_MA_SPLIT_FREQ_B_HZ) =>
            {
                Some(self.cfg.base_phy)
            }
            PhyLeaseToken::ScheduledSyncHop { freq_hz }
                if self.cfg.role == NodeRoleKind::HilltopAnchor
                    && self.cfg.channel_plan.is_eu_h17_dual_cell()
                    && self.cfg.region == SimRegime::Eu868
                    && self.cfg.base_phy.bw_khz() <= 125
                    && (freq_hz == EU868_MA_SPLIT_FREQ_A_HZ
                        || freq_hz == EU868_MA_SPLIT_FREQ_B_HZ) =>
            {
                Some(self.cfg.base_phy)
            }
            PhyLeaseToken::ScheduledBackbone { phy }
                if self.cfg.enable_fast_backbone
                    && self.cfg.role == NodeRoleKind::HilltopAnchor
                    && self.is_backbone_window_active(now_ms)
                    && phy == self.backbone_phy() =>
            {
                Some(phy)
            }
            PhyLeaseToken::ConcentratorUplink { phy, .. } => Some(phy),
            PhyLeaseToken::ConcentratorRx1 { phy, .. } if self.cfg.is_concentrator => Some(phy),
            _ => None,
        };
        let Some(phy) = phy else {
            self.stats.phy_lease_rejected = self.stats.phy_lease_rejected.saturating_add(1);
            return TxSubmitOutcome::Rejected(TxRejectReason::PhyLeaseRejected);
        };
        let len = frame_bytes.len();
        let phy_cap = self.tx_mtu(phy);
        // `phy_cap == 0` (unknown region) is left to the fail-closed `check_tx_legal` gate below.
        if phy_cap > 0 && len > phy_cap {
            // Never emit a frame that can never be legal on this PHY; surface it loudly.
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
            // An oversize frame is a legality block; `oversize_for_phy` is the detailed subset.
            self.stats.legal_tx_blocked = self.stats.legal_tx_blocked.saturating_add(1);
            return TxSubmitOutcome::Rejected(TxRejectReason::RegulatoryBlocked);
        }
        if self.radio.tx_active() {
            if !queue_if_busy {
                return TxSubmitOutcome::Rejected(TxRejectReason::RadioBusy);
            }
            let mut bytes = [0u8; MAX_INNER_MTU];
            bytes[..len].copy_from_slice(frame_bytes);
            return if self.enqueue_ctrl_tx(QueuedCtrlTx {
                len: len as u8,
                phy_token,
                purpose,
                post_tx_rx,
                dst_uid,
                bytes,
            }) {
                TxSubmitOutcome::QueuedCtrl
            } else {
                TxSubmitOutcome::Rejected(TxRejectReason::CtrlQueueFull)
            };
        }

        let concentrator_freq = match phy_token {
            PhyLeaseToken::ConcentratorUplink { freq_hz, .. }
            | PhyLeaseToken::ConcentratorRx1 { freq_hz, .. } => Some(freq_hz),
            _ => None,
        };
        let nominal_freq = if is_discovery {
            self.cfg.discovery_freq_hz
        } else {
            match phy_token {
                PhyLeaseToken::Peer(lease) => lease.freq_hz(),
                PhyLeaseToken::MicroAnchorSplitChannel { freq_hz }
                | PhyLeaseToken::ScheduledSyncHop { freq_hz } => freq_hz,
                _ => self.cfg.working_freq_hz,
            }
        };

        let configured_power = Centibel(self.cfg.tx_power_cb);
        let antenna_gain = Centibel(self.cfg.antenna_gain_cb);
        #[derive(Clone, Copy)]
        enum TpcCommit {
            SafetyBypass,
            Unicast,
            SwitchAndUnicast { peer: u32, is_concentrator: bool },
        }
        let mut tpc_commit: Option<TpcCommit> = None;
        let eff_power = if self.cfg.region == SimRegime::Eu868
            && (is_discovery || concentrator_freq.is_some())
        {
            configured_power.eu868_discovery_power(antenna_gain)
        } else if matches!(phy_token, PhyLeaseToken::ConcentratorUplink { .. })
            && self.concentrator_adr_backoff_2db > 0
        {
            let backoff_cb = (self.concentrator_adr_backoff_2db.min(10) as i32) * 200;
            Centibel(configured_power.0.saturating_sub(backoff_cb).max(200))
        } else if self.cfg.enable_tpc {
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
            if is_safety_bypass {
                tpc_commit = Some(TpcCommit::SafetyBypass);
                Centibel(subband_full_cb as i32)
            } else if is_fast_leased_phy || is_concentrator_token {
                // Fast leased PHYs (ShortTurbo/FSK_50K) must not inherit base_phy stepped-down
                // power unless ADR_TIER_FAST or an explicit PhyLease power override is active.
                Centibel(subband_full_cb as i32)
            } else if let Some(NodeUid(dst)) = dst_uid {
                let (expects_link_ack, is_direct_data) =
                    match crate::wire_intent::decode_raw_wire_frame(frame_bytes) {
                        WireDecodeOutcome::Decoded(DecodedWireFrame::AppUplink(up)) => (
                            self.cfg.enable_uplink_ack
                                && !self.is_infra_role()
                                && matches!(
                                    u8_to_priority(up.header.prio_flags),
                                    Priority::P1Standard
                                ),
                            false,
                        ),
                        WireDecodeOutcome::Decoded(DecodedWireFrame::DirectData(_)) => (true, true),
                        _ => (false, false),
                    };
                let anchor_idx = self.find_anchor_idx_by_uid(dst);
                let is_concentrator = anchor_idx
                    .and_then(|i| self.cursor_handoff.slot(i))
                    .is_some_and(|a| a.is_concentrator);
                let preferred_upstream_cell = match self.cfg.role {
                    NodeRoleKind::MicroAnchor => self.micro_upstream_cell_id,
                    _ => self.leaf_sync.primary_cell_id(),
                };
                let is_preferred_upstream = anchor_idx
                    .and_then(|i| self.cursor_handoff.slot(i))
                    .is_some_and(|a| preferred_upstream_cell == Some(a.cell_id));
                if dst == self.link_tpc.active_peer() {
                    if expects_link_ack {
                        tpc_commit = Some(TpcCommit::Unicast);
                    }
                    let pwr = self
                        .link_tpc
                        .effective_tx_power_cb(TxPowerClass::Unicast)
                        .min(subband_full_cb);
                    Centibel(pwr as i32)
                } else if expects_link_ack
                    && (self.link_tpc.active_peer() == 0
                        || is_preferred_upstream
                        || (is_direct_data && preferred_upstream_cell.is_none()))
                {
                    tpc_commit = Some(TpcCommit::SwitchAndUnicast {
                        peer: dst,
                        is_concentrator,
                    });
                    Centibel(subband_full_cb as i32)
                } else {
                    Centibel(subband_full_cb as i32)
                }
            } else {
                Centibel(subband_full_cb as i32)
            }
        } else {
            configured_power
        };

        let waking_from_amnesia = !self.is_always_on()
            && crate::mission_sleep::power_state_triggers_amnesia(self.power_state());
        let retained_before = if waking_from_amnesia {
            self.reg.in_deep_sleep_retained().copied()
        } else {
            None
        };
        if waking_from_amnesia && !self.rtc_valid {
            self.reg.wake_from_deep_sleep(now_ms, false);
        }

        let admitted = match self.reg.admit_tx(RegTxRequest {
            now_ms,
            region: self.cfg.region,
            phy,
            frame_len: len,
            is_discovery,
            is_p2_traffic,
            nominal_freq_hz: nominal_freq,
            concentrator_freq_hz: concentrator_freq,
            effective_tx_power_cb: eff_power.0,
            antenna_gain_cb: antenna_gain.0,
            util_pct: self.util_pct,
        }) {
            Ok(tok) => tok,
            Err(_) => {
                if let Some(ledger) = retained_before {
                    self.reg.restore_deep_sleep_retained(
                        ledger,
                        self.cfg.node_idx as usize,
                        self.regional_dtn_cap(),
                    );
                }
                self.link_tpc.reject_tx_attempt();
                self.stats.legal_tx_blocked = self.stats.legal_tx_blocked.saturating_add(1);
                if self.cfg.sim.is_spammer {
                    self.stats.spam_rejected = self.stats.spam_rejected.saturating_add(1);
                }
                return TxSubmitOutcome::Rejected(TxRejectReason::RegulatoryBlocked);
            }
        };

        let phys_freq_hz = admitted.phys_freq_hz();
        let tx_power_cb = admitted.tx_power_cb();
        let toa_ms = admitted.toa_ms();
        let mut bytes = [0u8; MAX_INNER_MTU];
        bytes[..len].copy_from_slice(frame_bytes);
        let tx_id = self.next_tx_id;
        if !out.push(NodeOutput::RadioTx {
            tx_id,
            freq_hz: phys_freq_hz,
            phy,
            tx_power_cb,
            bytes,
            len,
        }) {
            admitted.rollback(&mut self.reg);
            if let Some(ledger) = retained_before {
                self.reg.restore_deep_sleep_retained(
                    ledger,
                    self.cfg.node_idx as usize,
                    self.regional_dtn_cap(),
                );
            }
            self.link_tpc.reject_tx_attempt();
            self.stats.radio_output_rejected = self.stats.radio_output_rejected.saturating_add(1);
            return TxSubmitOutcome::Rejected(TxRejectReason::OutputRejected);
        }
        admitted.commit();

        if waking_from_amnesia {
            self.restore_on_deep_sleep_wake(now_ms, retained_before.is_none(), true);
        }
        if let Some(commit) = tpc_commit {
            match commit {
                TpcCommit::SafetyBypass => {
                    let _ = self.link_tpc.commit_safety_bypass_tx();
                }
                TpcCommit::Unicast => {
                    let _ = self.link_tpc.commit_unicast_tx();
                }
                TpcCommit::SwitchAndUnicast {
                    peer,
                    is_concentrator,
                } => {
                    let _ = self.link_tpc.switch_peer(peer, is_concentrator);
                    let _ = self.link_tpc.commit_unicast_tx();
                }
            }
        }
        let (class, post_beacon, post_tx_plan) = match purpose {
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
                (
                    TxTrafficClass::Beacon,
                    broadcast_base_seq.map(|base_seq| PostBeaconPlan {
                        beacon_tx: tx_id,
                        base_seq,
                        at_ms: now_ms.saturating_add(toa_ms).saturating_add(80),
                    }),
                    PostTxRxPlan::PreservePrior,
                )
            }
            TxPurpose::CursorSync {
                peer_cell_id,
                known_seq,
                target_seq,
                attempt,
                is_micro_anchor_pull,
            } => {
                let beacon_ctx = self.cursor_handoff.on_cursor_sync_tx_committed(
                    peer_cell_id,
                    tx_id,
                    known_seq,
                    target_seq,
                );
                let wait_plan = plan_leaf_cursor_wait(
                    self.cfg.coalesce_schedule,
                    !is_micro_anchor_pull && self.cfg.enable_cell_tdma,
                    now_ms,
                    toa_ms,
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
                        peer_cell: CellId(peer_cell_id),
                        request_tx: tx_id,
                        attempt,
                    },
                });
                let plan = if !self.is_always_on() && matches!(phy_token, PhyLeaseToken::Base) {
                    let non_tdma_until =
                        (is_micro_anchor_pull || !self.cfg.enable_cell_tdma).then(|| {
                            let rx_win_ms: u64 = if is_micro_anchor_pull { 550 } else { 1_500 };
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
                        Some(until_ms) => self.make_open_or_extend_plan(
                            self.cfg.working_freq_hz,
                            self.cfg.base_phy,
                            until_ms,
                        ),
                        None => PostTxRxPlan::PreservePrior,
                    }
                } else {
                    PostTxRxPlan::PreservePrior
                };
                (TxTrafficClass::ControlSync, None, plan)
            }
        };
        let then_listen = match phy_token {
            PhyLeaseToken::Pull {
                peer,
                reply_phy,
                reply_freq_hz,
            } => {
                let start = now_ms.saturating_add(toa_ms);
                let dur = lease_window_ms(reply_phy);
                Some(RxPhyLease {
                    freq_hz: reply_freq_hz,
                    phy: reply_phy,
                    peer,
                    started_at_ms: start,
                    until_ms: start.saturating_add(dur),
                    hard_ceiling_ms: if !self.is_always_on() {
                        start.saturating_add(MAX_BATTERY_RX_LEASE_HOLD_MS)
                    } else {
                        u64::MAX
                    },
                })
            }
            PhyLeaseToken::ScheduledSyncHop { freq_hz } => {
                let start = now_ms.saturating_add(toa_ms);
                Some(RxPhyLease {
                    freq_hz,
                    phy: self.cfg.base_phy,
                    peer: NodeUid(u32::MAX),
                    started_at_ms: start,
                    until_ms: start.saturating_add(1_600),
                    hard_ceiling_ms: if !self.is_always_on() {
                        start.saturating_add(MAX_BATTERY_RX_LEASE_HOLD_MS)
                    } else {
                        u64::MAX
                    },
                })
            }
            _ => None,
        };
        self.next_tx_id = tx_id.next();
        let now_s = now_ms / 1_000;
        let _ = self.leaf_sync.reap_expired_lease(
            self.rtc_valid,
            now_s,
            self.is_always_on(),
            &mut self.ulp_cache,
        );
        let ctx = self.power_eval_context_at(now_ms);
        match self.radio.ctrl.commit_tx_started(
            now_ms,
            tx_id,
            toa_ms,
            AnchorTxMeta {
                then_listen,
                post_beacon,
            },
            post_tx_plan,
            ctx,
            out,
        ) {
            Ok(Some(eff_until)) => {
                if let PostTxRxPlan::OpenOrExtend {
                    freq_hz: plan_freq,
                    phy: plan_phy,
                    ..
                } = post_tx_plan
                {
                    if should_arm_rx_reap_timer(
                        self.is_always_on(),
                        plan_phy,
                        self.cfg.base_phy,
                        plan_freq,
                        self.cfg.working_freq_hz,
                    ) {
                        let _ = out.push(NodeOutput::SetTimer {
                            at_ms: eff_until.saturating_add(1),
                            timer_id: TimerId::SleepLockReap,
                        });
                    }
                }
            }
            Ok(None) => {}
            Err(RadioTransitionError::OutputRejected) => {
                self.stats.radio_output_rejected =
                    self.stats.radio_output_rejected.saturating_add(1);
            }
        }
        self.last_telemetry = Some(TxTelemetry {
            class,
            dst_uid: dst_uid.map(|uid| uid.0),
            is_discovery,
        });
        if !(is_discovery && self.cfg.region == SimRegime::Eu868) {
            self.record_airtime_for_util(now_ms, toa_ms);
        }

        TxSubmitOutcome::Sent(TxReceipt { tx_id, toa_ms })
    }

    fn enqueue_ctrl_tx(&mut self, entry: QueuedCtrlTx) -> bool {
        // Reserve 1 slot exclusively for high-priority `Beacon` / `LinkAck` entries so
        // inbound request floods cannot crowd them out (`AGENTS.md` §5.9).
        if self.radio.ctrl_queue.push(entry, 1, |e: &QueuedCtrlTx| {
            e.purpose.is_reserved_priority()
        }) {
            return true;
        }
        self.stats.ctrl_queue_full_drops = self.stats.ctrl_queue_full_drops.saturating_add(1);
        false
    }

    pub(super) fn pump_queues(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        if self.radio.tx_active() {
            return;
        }
        // 1. Control queue first (with reserved priority slot for Beacon / LinkAck)
        if let Some((idx, item)) = self
            .radio
            .ctrl_queue
            .first_prioritized(|e| e.purpose.is_reserved_priority())
        {
            let len = item.len as usize;
            let class = match item.purpose {
                TxPurpose::Traffic(c) => c,
                TxPurpose::Beacon { .. } => TxTrafficClass::Beacon,
                TxPurpose::LinkAck | TxPurpose::CursorSync { .. } => TxTrafficClass::ControlSync,
            };
            let Ok(frame) = ReadyTxFrame::new(
                item.phy_token,
                class,
                item.dst_uid.map(|uid| uid.0),
                item.post_tx_rx,
                &item.bytes[..len],
            ) else {
                self.radio.ctrl_queue.remove(idx);
                return;
            };
            let result = self.transmit_mtu_frame(now_ms, item.purpose, frame, false, out);
            if !matches!(
                result,
                TxSubmitOutcome::Rejected(TxRejectReason::OutputRejected)
            ) {
                self.radio.ctrl_queue.remove(idx);
                if matches!(result, TxSubmitOutcome::Rejected(_)) {
                    if let TxPurpose::CursorSync {
                        peer_cell_id,
                        attempt,
                        is_micro_anchor_pull,
                        ..
                    } = item.purpose
                    {
                        if attempt < self.cfg.uplink_retry_limit {
                            let retry_timer = if is_micro_anchor_pull {
                                TimerId::MicroAnchorPull {
                                    peer_cell: CellId(peer_cell_id),
                                    attempt: attempt + 1,
                                    periodic: false,
                                }
                            } else {
                                TimerId::LeafCursorSync {
                                    peer_cell: CellId(peer_cell_id),
                                    attempt: attempt + 1,
                                }
                            };
                            let _ = out.push(NodeOutput::SetTimer {
                                at_ms: now_ms.saturating_add(800),
                                timer_id: retry_timer,
                            });
                        }
                    }
                }
            }
            return;
        }
        // 2. Active DataBundle burst
        if self.radio.pending_burst.is_some() {
            self.pump_burst_frame(now_ms, out);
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
        let cap_bitmap = if solicit_micro_anchor {
            0x0F | crate::discovery::CAP_JOIN_NEEDS_MICRO_ANCHOR
        } else {
            0x0F
        };
        let mut req = JoinReq {
            repeater_id: target_uid,
            src_pubkey: self.cold.device_id.0,
            cert_digest: self.cold.cert_serial_hash,
            epoch_challenge: [1, 2, 3],
            pow_nonce: 0,
            cap_bitmap,
        };
        if !self.cfg.sim.skip_join_pow {
            let pow_bits = required_pow_bits(self.util_pct);
            #[cfg(kani)]
            const POW_SOLVE_MAX_ITERS: u32 = 4;
            #[cfg(not(kani))]
            const POW_SOLVE_MAX_ITERS: u32 = 4_096;
            let _ = solve_join_pow(&mut req, pow_bits, POW_SOLVE_MAX_ITERS, &self.crypto);
        }

        let mut body = [0u8; JOIN_REQ_WITH_ROLE_LEN];
        req.encode_with_role(self.cfg.role as u8, &mut body);

        let hdr = FrameHeader {
            msg_type: MsgType::JoinReq as u8,
            proto_ver: PROTO_VER_BASELINE,
            src_node: self.cfg.node_uid,
            dst_node: if target_uid != 0 {
                target_uid
            } else {
                u32::MAX
            },
            epoch: self.active_epoch,
            flags_suite: 0x01,
            scope_id: None,
        };
        let mut frame = [0u8; MAX_INNER_MTU];
        if let Ok(len) = encode_frame(HeaderProfile::Baseline, &hdr, &body, &mut frame) {
            let phy_token = if on_discovery_ch {
                PhyLeaseToken::Discovery
            } else {
                PhyLeaseToken::Base
            };
            if let Ok(ready) = ReadyTxFrame::new(
                phy_token,
                TxTrafficClass::Discovery,
                if target_uid != 0 {
                    Some(target_uid)
                } else {
                    None
                },
                PostTxRxIntent::PreservePrior,
                &frame[..len],
            ) {
                let _ = self.try_transmit_or_queue_ctrl(now_ms, ready, out);
            }
        }
    }

    pub(super) fn emit_join_ack(
        &mut self,
        now_ms: u64,
        dst_uid: u32,
        channel: JoinAckChannel,
        out: &mut dyn OutputSink,
    ) {
        let interval_ms = self.cfg.beacon_interval_s.clamp(30, 600) * 1_000;
        let ms_until_bcn =
            if self.cfg.role == NodeRoleKind::HilltopAnchor && self.next_beacon_at_ms > now_ms {
                self.next_beacon_at_ms - now_ms
            } else {
                interval_ms
            };
        let ack = JoinAck {
            repeater_id: self.cell_id.0,
            working_freq_hz: self.cfg.working_freq_hz,
            working_phy: phy_to_code(self.cfg.base_phy) as u16,
            tdma_phase_ms: ms_until_bcn.min(u32::MAX as u64) as u32,
            active_epoch: self.active_epoch,
            lease_ttl_s: crate::persistence::MAX_WORKING_CELL_TTL_S,
        };
        let mut ack_body = [0u8; JOIN_ACK_WITH_HEAD_SEQ_LEN];
        ack.encode_with_head_seq(self.mmr.head_seq, &mut ack_body);

        let flags_suite = if self.cfg.role == NodeRoleKind::MicroAnchor {
            0x01 | FLAG_SYNC_SENDER_MICRO_ANCHOR
        } else {
            0x01
        };
        let ack_hdr = FrameHeader {
            msg_type: MsgType::JoinAck as u8,
            proto_ver: PROTO_VER_BASELINE,
            src_node: self.cfg.node_uid,
            dst_node: dst_uid,
            epoch: self.active_epoch,
            flags_suite,
            scope_id: None,
        };
        let mut frame = [0u8; MAX_INNER_MTU];
        if let Ok(len) = encode_frame(HeaderProfile::Baseline, &ack_hdr, &ack_body, &mut frame) {
            let phy_token = match channel {
                JoinAckChannel::DiscoveryChannel => PhyLeaseToken::Discovery,
                JoinAckChannel::WorkingChannel => PhyLeaseToken::Base,
            };
            if let Ok(ready) = ReadyTxFrame::new(
                phy_token,
                TxTrafficClass::Discovery,
                Some(dst_uid),
                PostTxRxIntent::PreservePrior,
                &frame[..len],
            ) {
                let _ = self.try_transmit_or_queue_ctrl(now_ms, ready, out);
            }
        }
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
        self.handle_record_tx_attempt(now_ms, event_id, None, priority, dst, index, body, 0, out);
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_record_tx_attempt(
        &mut self,
        now_ms: u64,
        event_id: u32,
        existing_gen: Option<u32>,
        priority: Priority,
        dst: Option<u32>,
        mut index: RecordIndex,
        body: &[u8],
        attempt: u8,
        out: &mut dyn OutputSink,
    ) {
        if now_ms < self.cfg.join_time_ms {
            return;
        }
        // Refuse payloads exceeding `MAX_RECORD_BODY_BYTES` before mutating any state:
        // never silently truncate an application record body.
        if body.len() > MAX_RECORD_BODY_BYTES {
            self.stats.app_payload_exceeds_mtu =
                self.stats.app_payload_exceeds_mtu.saturating_add(1);
            if let Some(gen) = existing_gen {
                self.uplinks.mark_attempt_failed(event_id, gen, attempt);
                self.uplinks.flush_obligations(out);
            }
            return;
        }
        let is_direct_p2p = self.is_direct_p2p_eligible(dst, now_ms);
        let wants_uplink_ack = !self.is_infra_role()
            && !self.cfg.sim.is_spammer
            && self.cfg.enable_uplink_ack
            && matches!(priority, Priority::P0Sos | Priority::P1Standard);
        let needs_tracking = !self.cfg.sim.is_spammer && (is_direct_p2p || wants_uplink_ack);

        // Admission backpressure (`AGENTS.md` §5.5 / Astra P0 #1): never mutate `record_store`,
        // nonces, DTN reservations, or radio state if all 8 uplink slots carry live/unemitted obligations.
        if existing_gen.is_none() && needs_tracking && !self.uplinks.can_admit_new() {
            self.stats.ctrl_queue_full_drops = self.stats.ctrl_queue_full_drops.saturating_add(1);
            return;
        }

        // Preflight minimum `IndexOnly` wire fit against the selected uplink PHY MTU BEFORE
        // mutating `record_store`, `uplinks`, or `dtn` (`AGENTS.md` §5.5 / §5.9).
        let uplink_tok = self.select_uplink_phy_token(is_direct_p2p, event_id, attempt);
        let (rx1_freq, rx1_phy) =
            Self::uplink_rx1_freq_phy(uplink_tok, self.cfg.working_freq_hz, self.cfg.base_phy);
        let phy_mtu = self.tx_mtu(rx1_phy);
        if phy_mtu > 0 {
            let profile = if is_direct_p2p
                && index.is_encrypted()
                && self.lookup_scope_key(index.scope_id).is_some()
            {
                HeaderProfile::ScopedAead
            } else {
                HeaderProfile::Baseline
            };
            let hdr_off = if is_direct_p2p {
                crate::codec::DIRECT_P2P_DATA_HDR_LEN
            } else {
                crate::codec::APP_UPLINK_HDR_LEN
            };
            let max_body_payload = profile
                .max_payload()
                .min(phy_mtu.saturating_sub(profile.header_len()))
                .min(MAX_INNER_MTU);
            if max_body_payload < hdr_off + 1 + index.wire_len() {
                self.stats.app_payload_exceeds_mtu =
                    self.stats.app_payload_exceeds_mtu.saturating_add(1);
                if let Some(gen) = existing_gen {
                    self.uplinks.mark_attempt_failed(event_id, gen, attempt);
                    self.uplinks.flush_obligations(out);
                }
                return;
            }
        }

        if index.origin_uid == 0 {
            index.origin_uid = self.cfg.node_uid;
        }
        if index.ts_delta_ms == 0 {
            index.ts_delta_ms = (now_ms as u32).min(MAX_EPOCH_TS_DELTA_MS.saturating_sub(1));
        }
        if index.record_id == [0u8; 16] {
            index.record_id = RecordIndex::compute_record_id(
                index.origin_uid,
                index.kind,
                index.scope_id,
                index.key,
                index.version,
                &self.crypto,
            );
        }
        index.body_len = body.len().min(u16::MAX as usize) as u16;
        if body.len() <= INLINE_BODY_MAX_LEN {
            index.flags |= RECORD_FLAG_INLINE_BODY;
        }
        if existing_gen.is_none() {
            let policy = if index.is_latest_wins() {
                StorePolicy::LatestWins
            } else {
                StorePolicy::AppendOnly
            };
            let tier = record_retention_tier(
                priority,
                &index,
                Some(crate::records::TrustedRecordWitness::mint_for_verified_source()),
            );
            let _ = self.record_store.insert(index, body, policy, tier);
        }

        // TDMA PostBeaconSnoop deferral for leaves listening to anchor post-beacon broadcasts.
        if self.cfg.enable_cell_tdma
            && self.cfg.role == NodeRoleKind::BatteryLeaf
            && !self.cfg.sim.is_spammer
            && self.radio.ctrl.rx_kind() == Some(RxKind::PostBeaconSnoop)
            && now_ms < self.radio.rx_until_ms()
        {
            let jitter = ((self.cfg.node_idx as u64).wrapping_mul(43)
                + (attempt as u64).wrapping_mul(97))
                % 240;
            let retry_at = self
                .radio
                .rx_until_ms()
                .saturating_add(40)
                .saturating_add(jitter);
            let _ = self.uplinks.record_retry_scheduled(
                event_id,
                existing_gen,
                priority,
                dst,
                attempt,
                index.record_id,
                retry_at,
            );
            self.uplinks.flush_obligations(out);
            return;
        }

        // DTN AirtimeBucket admission & P2 deferral (zero raw-byte duplication; body stays in `record_store`).
        let approx_len = (body.len() + index.wire_len() + 36).min(MAX_INNER_MTU);
        let toa_ms = phy_toa_ms_ceil(self.cfg.base_phy, approx_len);
        let Some(dtn_res) = self.admit_origin_dtn(now_ms, priority, approx_len) else {
            if !self.cfg.sim.is_spammer
                && priority == Priority::P2Backfill
                && existing_gen.is_none()
                && self
                    .reg
                    .enqueue_dtn(self.rtc_valid, priority, toa_ms as u16, event_id, now_ms)
            {
                let _ = self
                    .deferred_records
                    .push(event_id, priority, dst, index.record_id);
                let drain_at = now_ms.saturating_add(self.cfg.p2_defer_backoff_ms);
                if self.radio.dtn_drain_timer.try_arm_earlier(now_ms, drain_at) {
                    let _ = out.push(NodeOutput::SetTimer {
                        at_ms: drain_at,
                        timer_id: TimerId::DtnDrain,
                    });
                }
                if !self.is_always_on()
                    && crate::mission_sleep::power_state_triggers_amnesia(self.power_state())
                {
                    self.restore_on_deep_sleep_wake(now_ms, true, true);
                    self.reap_and_eval_power(now_ms);
                }
            } else if let Some(gen) = existing_gen {
                // Active retry slot hit transient DTN exhaustion: re-arm or terminate so it never strands.
                if attempt < self.cfg.uplink_retry_limit {
                    let next_attempt = attempt.saturating_add(1);
                    let backoff =
                        350 + ((self.cfg.node_idx as u64 * 131 + attempt as u64 * 257) % 1_100);
                    let _ = self.uplinks.record_retry_scheduled(
                        event_id,
                        Some(gen),
                        priority,
                        dst,
                        next_attempt,
                        index.record_id,
                        now_ms.saturating_add(backoff),
                    );
                } else {
                    self.uplinks.mark_attempt_failed(event_id, gen, attempt);
                }
                self.uplinks.flush_obligations(out);
            }
            return;
        };

        let mut frame = [0u8; MAX_INNER_MTU];
        let Some((tx_len, dst_uid_wire, sent_index_only, pending_wire_nonce)) = self
            .encode_record_uplink_frame(
                now_ms,
                event_id,
                priority,
                dst,
                is_direct_p2p,
                rx1_phy,
                &index,
                body,
                &mut frame,
            )
        else {
            dtn_res.rollback(&mut self.reg);
            self.stats.app_payload_exceeds_mtu =
                self.stats.app_payload_exceeds_mtu.saturating_add(1);
            if let Some(gen) = existing_gen {
                self.uplinks.mark_attempt_failed(event_id, gen, attempt);
                self.uplinks.flush_obligations(out);
            }
            return;
        };

        let needs_body_serve_rx = !self.is_always_on() && sent_index_only;
        let post_tx_rx = if self.is_always_on() {
            PostTxRxIntent::PreservePrior
        } else if is_direct_p2p {
            if needs_body_serve_rx {
                PostTxRxIntent::fixed(
                    self.cfg.working_freq_hz,
                    self.cfg.base_phy,
                    BODY_SERVE_RX_LISTEN_MS,
                )
            } else {
                PostTxRxIntent::OpenWorking {
                    freq_hz: self.cfg.working_freq_hz,
                    phy: self.cfg.base_phy,
                    min_duration_ms: 0,
                    toa_plus_ms: Some(450),
                }
            }
        } else if needs_body_serve_rx {
            PostTxRxIntent::fixed(
                self.cfg.working_freq_hz,
                self.cfg.base_phy,
                BODY_SERVE_RX_LISTEN_MS,
            )
        } else if wants_uplink_ack {
            PostTxRxIntent::OpenWorking {
                freq_hz: rx1_freq,
                phy: rx1_phy,
                min_duration_ms: self.compute_record_ack_wait_ms(uplink_tok, rx1_phy, tx_len),
                toa_plus_ms: Some(450),
            }
        } else {
            PostTxRxIntent::PreservePrior
        };
        let tx_result = match ReadyTxFrame::new(
            uplink_tok,
            Self::priority_to_tx_class(priority),
            (dst_uid_wire != u32::MAX).then_some(dst_uid_wire),
            post_tx_rx,
            &frame[..tx_len],
        ) {
            Ok(ready) => self.try_transmit_no_queue_with_rx(now_ms, ready, out),
            Err(()) => Err(TxRejectReason::InvalidFrame),
        };
        match tx_result {
            Err(TxRejectReason::OutputRejected) if existing_gen.is_none() => {
                // OutputSink rejected initial RadioTx: rollback cleanly without committing state (`AGENTS.md` §5.5).
                dtn_res.rollback(&mut self.reg);
            }
            Err(reason) => {
                dtn_res.rollback(&mut self.reg);
                let retryable = !self.cfg.sim.is_spammer
                    && (reason != TxRejectReason::RegulatoryBlocked || existing_gen.is_some());
                if retryable && (needs_tracking || existing_gen.is_some()) {
                    // Grant 1 extra bounded attempt when local half-duplex `RadioBusy` prevents
                    // transmission so a busy local TX never silently drops a user uplink.
                    let effective_limit = self
                        .cfg
                        .uplink_retry_limit
                        .saturating_add(u8::from(reason == TxRejectReason::RadioBusy));
                    if attempt < effective_limit {
                        let next_attempt = if existing_gen.is_none() {
                            // Busy radio before first TX stays at attempt 0 (`DeferredInitial`) if desired,
                            // or advances `attempt + 1` to bound busy-radio retries strictly by `uplink_retry_limit`.
                            attempt.saturating_add(1)
                        } else {
                            attempt.saturating_add(1)
                        };
                        let backoff =
                            350 + ((self.cfg.node_idx as u64 * 131 + attempt as u64 * 257) % 1_100);
                        let _ = self.uplinks.record_retry_scheduled(
                            event_id,
                            existing_gen,
                            priority,
                            dst,
                            next_attempt,
                            index.record_id,
                            now_ms.saturating_add(backoff),
                        );
                        self.uplinks.flush_obligations(out);
                    } else if let Some(gen) = existing_gen {
                        self.uplinks.mark_attempt_failed(event_id, gen, attempt);
                        self.uplinks.flush_obligations(out);
                    }
                }
            }
            Ok(TxReceipt {
                toa_ms: actual_toa, ..
            }) => {
                if let Some(next_counter) = pending_wire_nonce {
                    self.nonce_guard.commit_wire_nonce(next_counter);
                }
                dtn_res.commit();
                self.emit_record_deliver(event_id, index, body, out);
                if !self.is_always_on() && self.cfg.active_chat_hold_ms > 0 {
                    self.enter_active_chat(now_ms, self.cfg.active_chat_hold_ms as u64, out);
                }
                if self.is_infra_role() || self.cfg.role == NodeRoleKind::MobileFerry {
                    self.record_item_in_mmr_with_record(
                        event_id,
                        index.origin_uid,
                        index.ts_delta_ms,
                        priority,
                        false,
                        Some(index.record_id),
                    );
                }

                // Post-TX RX listen was committed atomically inside `commit_tx_started` when
                // `NodeOutput::RadioTx` was accepted (zero RX leak on rejected/busy TX).
                if is_direct_p2p {
                    let fallback_at_ms = now_ms.saturating_add(actual_toa).saturating_add(450);
                    let _ = self.uplinks.record_direct_p2p_sent(
                        event_id,
                        existing_gen,
                        priority,
                        dst_uid_wire,
                        index.record_id,
                        fallback_at_ms,
                    );
                    self.uplinks.flush_obligations(out);
                } else {
                    let ack_wait_ms = if needs_body_serve_rx {
                        actual_toa.saturating_add(2_600)
                    } else {
                        self.compute_record_ack_wait_ms(uplink_tok, rx1_phy, tx_len)
                            .max(actual_toa.saturating_add(450))
                    };
                    if wants_uplink_ack {
                        let _ = self.uplinks.record_anchor_sent(
                            event_id,
                            existing_gen,
                            priority,
                            dst,
                            attempt,
                            index.record_id,
                            now_ms.saturating_add(ack_wait_ms),
                        );
                        self.uplinks.flush_obligations(out);
                    } else if let Some(gen) = existing_gen {
                        self.uplinks.release_untracked_slot(event_id, gen);
                    }
                }
            }
        }
    }

    // -------------------------------------------------------------------------
    // Shared Record Uplink Helpers
    // -------------------------------------------------------------------------

    fn priority_to_tx_class(priority: Priority) -> TxTrafficClass {
        match priority {
            Priority::P0Sos => TxTrafficClass::P0,
            Priority::P1Standard => TxTrafficClass::P1,
            Priority::P2Backfill => TxTrafficClass::P2,
        }
    }

    fn admit_origin_dtn(
        &mut self,
        now_ms: u64,
        priority: Priority,
        approx_len: usize,
    ) -> Option<DtnReservation> {
        let toa_ms = phy_toa_ms_ceil(self.cfg.base_phy, approx_len);
        let effective_util =
            if self.util_pct >= self.cfg.p2_suppress_util_pct.min(P2_UTIL_SUPPRESS_PCT) {
                P2_UTIL_SUPPRESS_PCT
            } else {
                self.util_pct
            };
        let res = self
            .reg
            .admit_dtn(now_ms, self.rtc_valid, priority, toa_ms, effective_util);
        if res.is_none() && self.cfg.sim.is_spammer {
            self.stats.spam_rejected = self.stats.spam_rejected.saturating_add(1);
        }
        res
    }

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

    fn uplink_rx1_freq_phy(
        uplink_tok: PhyLeaseToken,
        working_freq_hz: u32,
        base_phy: PhyModulation,
    ) -> (u32, PhyModulation) {
        match uplink_tok {
            PhyLeaseToken::ConcentratorUplink { phy, freq_hz } => (freq_hz, phy),
            _ => (working_freq_hz, base_phy),
        }
    }

    fn compute_record_ack_wait_ms(
        &self,
        uplink_tok: PhyLeaseToken,
        rx1_phy: PhyModulation,
        tx_len: usize,
    ) -> u64 {
        let rx1_bundle_toa = phy_toa_ms_ceil(rx1_phy, MAX_INNER_MTU);
        if matches!(uplink_tok, PhyLeaseToken::ConcentratorUplink { .. }) {
            let extra_bundle = if rx1_bundle_toa <= 400 {
                u64::from(rx1_bundle_toa)
            } else {
                0
            };
            u64::from(phy_toa_ms_ceil(rx1_phy, tx_len))
                .saturating_add(u64::from(phy_toa_ms_ceil(rx1_phy, 32)))
                .saturating_add(extra_bundle)
                .saturating_add(180)
                .max(350)
        } else if self.cfg.region == SimRegime::Eu868 {
            u64::from(rx1_bundle_toa)
                .saturating_mul(2)
                .saturating_add(300)
                .max(650)
        } else {
            650
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn encode_record_uplink_frame(
        &mut self,
        now_ms: u64,
        event_id: u32,
        priority: Priority,
        dst: Option<u32>,
        is_direct_p2p: bool,
        uplink_phy: PhyModulation,
        index: &RecordIndex,
        body: &[u8],
        frame: &mut [u8; MAX_INNER_MTU],
    ) -> Option<(usize, u32, bool, Option<u32>)> {
        let phy_mtu = self.tx_mtu(uplink_phy);
        if is_direct_p2p {
            let d_uid = dst.unwrap_or(u32::MAX);
            let use_scoped_aead =
                index.is_encrypted() && self.lookup_scope_key(index.scope_id).is_some();
            let mut p2p_body = [0u8; MAX_INNER_MTU];
            let profile = if use_scoped_aead {
                HeaderProfile::ScopedAead
            } else {
                HeaderProfile::Baseline
            };
            let max_body_payload = if phy_mtu > 0 {
                profile
                    .max_payload()
                    .min(phy_mtu.saturating_sub(profile.header_len()))
            } else {
                profile.max_payload()
            }
            .min(p2p_body.len());
            let hdr_off = crate::codec::DIRECT_P2P_DATA_HDR_LEN;
            if max_body_payload < hdr_off + 1 + index.wire_len() {
                return None;
            }
            p2p_body[0] = DIRECT_P2P_SUBTYPE_DATA;
            p2p_body[1..5].copy_from_slice(&event_id.to_le_bytes());
            let pf = priority_to_u8(priority);
            p2p_body[5..9]
                .copy_from_slice(&crate::codec::pack_ts_prio(index.ts_delta_ms, pf).to_le_bytes());
            let max_inline_slice = max_body_payload
                .saturating_sub(hdr_off)
                .saturating_sub(1 + index.wire_len())
                .min(INLINE_BODY_MAX_LEN);
            let sent_index_only = body.len() > max_inline_slice;
            let inline_slice: &[u8] = if sent_index_only { &[] } else { body };
            let rec_len = encode_inline_record(
                index,
                inline_slice,
                &mut p2p_body[hdr_off..max_body_payload],
            )
            .ok()?;
            let total_body = hdr_off + rec_len;
            if use_scoped_aead {
                let key = self.lookup_scope_key(index.scope_id)?;
                let (next_counter, nonce) = self.nonce_guard.peek_next_wire_nonce().ok()?;
                let hdr = FrameHeader {
                    msg_type: MsgType::DirectP2p as u8,
                    proto_ver: PROTO_VER_SCOPED_AEAD,
                    src_node: self.cfg.node_uid,
                    dst_node: d_uid,
                    epoch: self.active_epoch,
                    flags_suite: CipherSuite::X25519ChaCha20Poly1305 as u8,
                    scope_id: Some(index.scope_id),
                };
                let flen = seal_frame_header(
                    HeaderProfile::ScopedAead,
                    &hdr,
                    nonce,
                    &key,
                    &p2p_body[..total_body],
                    frame,
                    &self.crypto,
                )
                .ok()?;
                Some((flen, d_uid, sent_index_only, Some(next_counter)))
            } else {
                let hdr = FrameHeader {
                    msg_type: MsgType::DirectP2p as u8,
                    proto_ver: PROTO_VER_BASELINE,
                    src_node: self.cfg.node_uid,
                    dst_node: d_uid,
                    epoch: self.active_epoch,
                    flags_suite: 0x01,
                    scope_id: None,
                };
                let flen = encode_frame(
                    HeaderProfile::Baseline,
                    &hdr,
                    &p2p_body[..total_body],
                    frame,
                )
                .ok()?;
                Some((flen, d_uid, sent_index_only, None))
            }
        } else {
            let target_uid = if self.is_infra_role() {
                dst.unwrap_or(u32::MAX)
            } else {
                self.best_healthy_anchor_uid(now_ms)
            };
            let mut up_body = [0u8; MAX_INNER_MTU];
            let max_up_body = if phy_mtu > 0 {
                HeaderProfile::Baseline
                    .max_payload()
                    .min(phy_mtu.saturating_sub(HeaderProfile::Baseline.header_len()))
            } else {
                HeaderProfile::Baseline.max_payload()
            }
            .min(up_body.len());
            let hdr_off = crate::codec::APP_UPLINK_HDR_LEN;
            if max_up_body < hdr_off + 1 + index.wire_len() {
                return None;
            }
            let mut up_hdr = [0u8; crate::codec::APP_UPLINK_HDR_LEN];
            crate::codec::AppUplinkHeader {
                event_id,
                ts_delta_ms: index.ts_delta_ms,
                prio_flags: priority_to_u8(priority),
            }
            .encode(&mut up_hdr);
            up_body[..crate::codec::APP_UPLINK_HDR_LEN].copy_from_slice(&up_hdr);
            let max_inline_slice = max_up_body
                .saturating_sub(hdr_off)
                .saturating_sub(1 + index.wire_len())
                .min(INLINE_BODY_MAX_LEN);
            let sent_index_only = body.len() > max_inline_slice;
            let inline_slice: &[u8] = if sent_index_only { &[] } else { body };
            let rec_len =
                encode_inline_record(index, inline_slice, &mut up_body[hdr_off..max_up_body])
                    .ok()?;
            let flags_suite = if !self.is_infra_role() {
                0x01 | FLAG_BUNDLE_UPLINK
            } else {
                0x01
            };
            let hdr = FrameHeader {
                msg_type: MsgType::AppUplink as u8,
                proto_ver: PROTO_VER_BASELINE,
                src_node: self.cfg.node_uid,
                dst_node: target_uid,
                epoch: self.active_epoch,
                flags_suite,
                scope_id: None,
            };
            let flen = encode_frame(
                HeaderProfile::Baseline,
                &hdr,
                &up_body[..hdr_off + rec_len],
                frame,
            )
            .ok()?;
            Some((flen, target_uid, sent_index_only, None))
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
        // 21 B FrameHeader + 9 B (single-radio) or 10 B (concentrator ADR/TPC) body
        let mut body = [0u8; 10];
        body[0] = DIRECT_P2P_SUBTYPE_LINK_ACK;
        body[1..5].copy_from_slice(&event_id.to_le_bytes());
        body[5..9].copy_from_slice(&head_seq.to_le_bytes());
        body[9] = adr_tpc_byte;
        let body_len = if self.cfg.is_concentrator || adr_tpc_byte != 0 {
            10
        } else {
            9
        };
        let hdr = FrameHeader {
            msg_type: MsgType::DirectP2p as u8,
            proto_ver: 1,
            src_node: self.cfg.node_uid,
            dst_node: dst_uid,
            epoch: self.active_epoch,
            flags_suite: if is_direct_p2p { 0x01 } else { 0x00 },
            scope_id: None,
        };
        let mut frame = [0u8; MAX_INNER_MTU];
        if let Ok(len) = encode_frame(HeaderProfile::Baseline, &hdr, &body[..body_len], &mut frame)
        {
            if let Ok(ready) = ReadyTxFrame::new(
                rx1_token,
                TxTrafficClass::ControlSync,
                Some(dst_uid),
                PostTxRxIntent::PreservePrior,
                &frame[..len],
            ) {
                let _ =
                    self.try_transmit_or_queue_ctrl_with(now_ms, TxPurpose::LinkAck, ready, out);
            }
        }
    }
}
