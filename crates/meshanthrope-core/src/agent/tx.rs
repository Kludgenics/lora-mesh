use super::regulatory_gate::RegTxRequest;
use super::*;

impl<const W: usize, H: CryptoHash + CryptoVerifier + AeadCipher, const R: usize>
    AnchorBeaconedAgent<W, H, R>
{
    /// Transmit immediately using a compile-time [`TxIdlePermit`] proving `!tx_active()`.
    /// Never touches `ctrl_queue`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn try_transmit_immediate_frame(
        &mut self,
        _idle_permit: TxIdlePermit,
        now_ms: u64,
        phy_token: PhyLeaseToken,
        is_discovery: bool,
        is_p2_traffic: bool,
        class: TxTrafficClass,
        dst_uid: Option<u32>,
        frame_bytes: &[u8],
        out: &mut dyn OutputSink,
    ) -> Result<TxReceipt, TxRejectReason> {
        debug_assert!(!self.radio.tx_active());
        self.try_transmit_no_queue(
            now_ms,
            phy_token,
            is_discovery,
            is_p2_traffic,
            class,
            dst_uid,
            frame_bytes,
            out,
        )
    }

    /// Attempt to transmit immediately without falling back to `ctrl_queue`.
    ///
    /// Use for callers that own their own retry timer or coalescing queue
    /// (`handle_record_tx`, `handle_app_tx`, `serve_sync_cursor_req` single-chunk replies)
    /// so a busy radio (`TxRejectReason::RadioBusy`) never duplicates frames into `ctrl_queue`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn try_transmit_no_queue(
        &mut self,
        now_ms: u64,
        phy_token: PhyLeaseToken,
        is_discovery: bool,
        is_p2_traffic: bool,
        class: TxTrafficClass,
        dst_uid: Option<u32>,
        frame_bytes: &[u8],
        out: &mut dyn OutputSink,
    ) -> Result<TxReceipt, TxRejectReason> {
        let frame = MtuFrame::new(frame_bytes).map_err(|()| TxRejectReason::InvalidFrame)?;
        match self.transmit_mtu_frame(
            now_ms,
            phy_token,
            is_discovery,
            is_p2_traffic,
            TxPurpose::Traffic(class),
            dst_uid.map(NodeUid),
            frame,
            false,
            out,
        ) {
            TxSubmitOutcome::Sent(receipt) => Ok(receipt),
            TxSubmitOutcome::QueuedCtrl => Err(TxRejectReason::RadioBusy),
            TxSubmitOutcome::Rejected(reason) => Err(reason),
        }
    }

    /// Transmit immediately if idle, or enqueue into `ctrl_queue` if `tx_active == true`.
    ///
    /// Returns [`TxSubmitOutcome`] so callers explicitly distinguish `Sent`, `QueuedCtrl`,
    /// and `Rejected` and never schedule duplicate retries for a `QueuedCtrl` frame.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn try_transmit_or_queue_ctrl(
        &mut self,
        now_ms: u64,
        phy_token: PhyLeaseToken,
        is_discovery: bool,
        is_p2_traffic: bool,
        class: TxTrafficClass,
        dst_uid: Option<u32>,
        frame_bytes: &[u8],
        out: &mut dyn OutputSink,
    ) -> TxSubmitOutcome {
        let Ok(frame) = MtuFrame::new(frame_bytes) else {
            return TxSubmitOutcome::Rejected(TxRejectReason::InvalidFrame);
        };
        self.transmit_mtu_frame(
            now_ms,
            phy_token,
            is_discovery,
            is_p2_traffic,
            TxPurpose::Traffic(class),
            dst_uid.map(NodeUid),
            frame,
            true,
            out,
        )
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
        let Ok(frame) = MtuFrame::new(frame_bytes) else {
            return TxSubmitOutcome::Rejected(TxRejectReason::InvalidFrame);
        };
        self.transmit_mtu_frame(
            now_ms,
            phy_token,
            false,
            false,
            TxPurpose::CursorSync {
                peer_cell_id,
                known_seq,
                target_seq,
                attempt,
                is_micro_anchor_pull,
            },
            Some(NodeUid(peer_uid)),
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
        if let Ok(frame) = MtuFrame::new(bytes) {
            let _ = self.transmit_mtu_frame(
                now_ms,
                PhyLeaseToken::Base,
                false,
                false,
                TxPurpose::Beacon { broadcast_base_seq },
                None,
                frame,
                true,
                out,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn transmit_mtu_frame(
        &mut self,
        now_ms: u64,
        phy_token: PhyLeaseToken,
        is_discovery: bool,
        is_p2_traffic: bool,
        purpose: TxPurpose,
        dst_uid: Option<NodeUid>,
        frame: MtuFrame<'_>,
        queue_if_busy: bool,
        out: &mut dyn OutputSink,
    ) -> TxSubmitOutcome {
        let phy = match (phy_token, is_discovery) {
            (PhyLeaseToken::Base, false) => Some(self.cfg.base_phy),
            (PhyLeaseToken::Pull { peer, .. }, false) if dst_uid == Some(peer) => {
                Some(self.cfg.base_phy)
            }
            (PhyLeaseToken::Discovery, true) => Some(self.discovery_phy()),
            (PhyLeaseToken::Peer(lease), false) => lease.authorized_phy(dst_uid, now_ms),
            (PhyLeaseToken::MicroAnchorSplitChannel { freq_hz }, false)
                if self.cfg.role == NodeRoleKind::MicroAnchor
                    && self.cfg.channel_plan.is_eu_ma_split_ch()
                    && self.cfg.region == SimRegime::Eu868
                    && self.cfg.base_phy.bw_khz() <= 125
                    && (freq_hz == EU868_MA_SPLIT_FREQ_A_HZ
                        || freq_hz == EU868_MA_SPLIT_FREQ_B_HZ) =>
            {
                Some(self.cfg.base_phy)
            }
            (PhyLeaseToken::ScheduledSyncHop { freq_hz }, false)
                if self.cfg.role == NodeRoleKind::HilltopAnchor
                    && self.cfg.channel_plan.is_eu_h17_dual_cell()
                    && self.cfg.region == SimRegime::Eu868
                    && self.cfg.base_phy.bw_khz() <= 125
                    && (freq_hz == EU868_MA_SPLIT_FREQ_A_HZ
                        || freq_hz == EU868_MA_SPLIT_FREQ_B_HZ) =>
            {
                Some(self.cfg.base_phy)
            }
            (PhyLeaseToken::ScheduledBackbone { phy }, false)
                if self.cfg.enable_fast_backbone
                    && self.cfg.role == NodeRoleKind::HilltopAnchor
                    && self.is_backbone_window_active(now_ms)
                    && phy == self.backbone_phy() =>
            {
                Some(phy)
            }
            (PhyLeaseToken::ConcentratorUplink { phy, .. }, false) => Some(phy),
            (PhyLeaseToken::ConcentratorRx1 { phy, .. }, false) if self.cfg.is_concentrator => {
                Some(phy)
            }
            _ => None,
        };
        let Some(phy) = phy else {
            self.stats.phy_lease_rejected = self.stats.phy_lease_rejected.saturating_add(1);
            return TxSubmitOutcome::Rejected(TxRejectReason::PhyLeaseRejected);
        };
        let frame_bytes = frame.0;
        let len = frame_bytes.len();
        if self.radio.tx_active() {
            if !queue_if_busy {
                return TxSubmitOutcome::Rejected(TxRejectReason::RadioBusy);
            }
            return if self.enqueue_ctrl_tx(
                frame,
                phy_token,
                is_discovery,
                is_p2_traffic,
                purpose,
                dst_uid,
            ) {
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
        let eff_power = if self.cfg.region == SimRegime::Eu868
            && (is_discovery || concentrator_freq.is_some())
        {
            configured_power.eu868_discovery_power(antenna_gain)
        } else if matches!(phy_token, PhyLeaseToken::ConcentratorUplink { .. })
            && self.concentrator_adr_backoff_2db > 0
        {
            let backoff_cb = (self.concentrator_adr_backoff_2db.min(10) as i32) * 200;
            Centibel(configured_power.0.saturating_sub(backoff_cb).max(200))
        } else {
            configured_power
        };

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
                self.stats.legal_tx_blocked = self.stats.legal_tx_blocked.saturating_add(1);
                if self.cfg.sim.is_spammer {
                    self.stats.spam_rejected = self.stats.spam_rejected.saturating_add(1);
                }
                return TxSubmitOutcome::Rejected(TxRejectReason::RegulatoryBlocked);
            }
        };

        let phys_freq_hz = admitted.phys_freq_hz();
        let toa_ms = admitted.toa_ms();
        let mut bytes = [0u8; MAX_INNER_MTU];
        bytes[..len].copy_from_slice(frame_bytes);
        let tx_id = self.next_tx_id;
        if !out.push(NodeOutput::RadioTx {
            tx_id,
            freq_hz: phys_freq_hz,
            phy,
            bytes,
            len,
        }) {
            admitted.rollback(&mut self.reg);
            self.stats.radio_output_rejected = self.stats.radio_output_rejected.saturating_add(1);
            return TxSubmitOutcome::Rejected(TxRejectReason::OutputRejected);
        }
        admitted.commit();

        if !self.is_always_on()
            && matches!(
                self.power_state(),
                PowerState::DeepSleep | PowerState::PowerDown
            )
        {
            let rec = restore_after_wake(
                &mut self.cold,
                &mut self.warm,
                WakeKind::DeepSleepWake,
                self.rtc_valid,
                now_ms / 1_000,
            );
            self.rendezvous.phase = rec.next_phase;
        }
        let (class, post_beacon) = match purpose {
            TxPurpose::Traffic(class) => (class, None),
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
                )
            }
            TxPurpose::CursorSync {
                peer_cell_id,
                known_seq,
                target_seq,
                attempt,
                is_micro_anchor_pull,
            } => {
                let mut beacon_ctx = (0u64, false, 0u64);
                if let Some(a_idx) = self.find_anchor_idx(CellId(peer_cell_id)) {
                    self.tracked_anchors[a_idx].pending_cursor_tx = Some(tx_id);
                    self.tracked_anchors[a_idx].pending_cursor_start_seq = known_seq;
                    self.tracked_anchors[a_idx].pending_cursor_target_seq = target_seq;
                    beacon_ctx = (
                        self.tracked_anchors[a_idx].last_beacon_at_ms,
                        self.tracked_anchors[a_idx].last_beacon_had_post_bcast,
                        self.tracked_anchors[a_idx].next_beacon_at_ms,
                    );
                }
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
                if !self.is_always_on() && matches!(phy_token, PhyLeaseToken::Base) {
                    match wait_plan.rx_plan {
                        LeafRxPlan::StayAwakeUntil(rx_until) => {
                            let _ = self.open_rx_listen(
                                now_ms,
                                self.cfg.working_freq_hz,
                                self.cfg.base_phy,
                                rx_until,
                                false,
                                out,
                            );
                        }
                        LeafRxPlan::SleepAndWakeAt { wake_at_ms, .. } => {
                            let _ = out.push(NodeOutput::SetTimer {
                                at_ms: wake_at_ms,
                                timer_id: TimerId::Custom {
                                    tag: TIMER_TAG_SYNC_SLOT_WAKE,
                                    arg: wake_at_ms,
                                },
                            });
                        }
                        LeafRxPlan::SleepUntilNextBeacon => {}
                    }
                }
                (TxTrafficClass::ControlSync, None)
            }
        };
        let then_listen = match phy_token {
            PhyLeaseToken::Pull {
                peer,
                reply_phy,
                reply_freq_hz,
            } => Some(RxPhyLease {
                freq_hz: reply_freq_hz,
                phy: reply_phy,
                peer,
                until_ms: now_ms
                    .saturating_add(toa_ms)
                    .saturating_add(lease_window_ms(reply_phy)),
            }),
            PhyLeaseToken::ScheduledSyncHop { freq_hz } => Some(RxPhyLease {
                freq_hz,
                phy: self.cfg.base_phy,
                peer: NodeUid(u32::MAX),
                until_ms: now_ms.saturating_add(toa_ms).saturating_add(1_600),
            }),
            _ => None,
        };
        self.next_tx_id = tx_id.next();
        let now_s = now_ms / 1_000;
        self.warm.reap_expired(self.rtc_valid, now_s);
        let ctx = self.power_eval_context();
        self.radio.ctrl.commit_tx_started(
            now_ms,
            tx_id,
            toa_ms,
            AnchorTxMeta {
                then_listen,
                post_beacon,
            },
            ctx,
        );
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

    fn enqueue_ctrl_tx(
        &mut self,
        frame: MtuFrame<'_>,
        phy_token: PhyLeaseToken,
        is_discovery: bool,
        is_p2: bool,
        purpose: TxPurpose,
        dst_uid: Option<NodeUid>,
    ) -> bool {
        let frame_bytes = frame.0;
        let mut bytes = [0u8; MAX_INNER_MTU];
        bytes[..frame_bytes.len()].copy_from_slice(frame_bytes);
        if self.radio.ctrl_queue.push(QueuedCtrlTx {
            len: frame_bytes.len() as u8,
            phy_token,
            is_discovery,
            is_p2,
            purpose,
            dst_uid,
            bytes,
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
        // 1. Control queue first
        if let Some((idx, item)) = self.radio.ctrl_queue.first_occupied() {
            let len = item.len as usize;
            let frame = MtuFrame(&item.bytes[..len]);
            let result = self.transmit_mtu_frame(
                now_ms,
                item.phy_token,
                item.is_discovery,
                item.is_p2,
                item.purpose,
                item.dst_uid,
                frame,
                false,
                out,
            );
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
            cert_digest: self.cold.device_cert.serial_hash,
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
            let (phy_token, is_discovery) = if on_discovery_ch {
                (PhyLeaseToken::Discovery, true)
            } else {
                (PhyLeaseToken::Base, false)
            };
            let _ = self.try_transmit_or_queue_ctrl(
                now_ms,
                phy_token,
                is_discovery,
                false,
                TxTrafficClass::Discovery,
                if target_uid != 0 {
                    Some(target_uid)
                } else {
                    None
                },
                &frame[..len],
                out,
            );
        }
    }

    pub(super) fn emit_join_ack(
        &mut self,
        now_ms: u64,
        dst_uid: u32,
        on_discovery_ch: bool,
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
            lease_ttl_s: MAX_WORKING_CELL_TTL_S,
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
            let (phy_token, is_discovery) = if on_discovery_ch {
                (PhyLeaseToken::Discovery, true)
            } else {
                (PhyLeaseToken::Base, false)
            };
            let _ = self.try_transmit_or_queue_ctrl(
                now_ms,
                phy_token,
                is_discovery,
                false,
                TxTrafficClass::Discovery,
                Some(dst_uid),
                &frame[..len],
                out,
            );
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
        self.handle_record_tx_attempt(now_ms, event_id, priority, dst, index, body, 0, out);
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_record_tx_attempt(
        &mut self,
        now_ms: u64,
        event_id: u32,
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
        let policy = if index.is_latest_wins() {
            StorePolicy::LatestWins
        } else {
            StorePolicy::AppendOnly
        };
        let _ = self.record_store.insert(index, body, policy);

        let approx_len = (body.len() + index.wire_len() + 36).min(MAX_INNER_MTU);
        let Some(dtn_res) = self.admit_origin_dtn(priority, approx_len) else {
            return;
        };

        let is_direct_p2p = self.is_direct_p2p_eligible(dst, now_ms);
        let mut frame = [0u8; MAX_INNER_MTU];
        let Some((tx_len, dst_uid_wire)) = self.encode_record_uplink_frame(
            now_ms,
            event_id,
            priority,
            dst,
            is_direct_p2p,
            &index,
            body,
            &mut frame,
        ) else {
            dtn_res.rollback(&mut self.reg);
            return;
        };

        let needs_body_serve_rx = !self.is_always_on() && body.len() > 160;
        let wants_uplink_ack = !self.is_always_on()
            && self.cfg.enable_uplink_ack
            && matches!(priority, Priority::P0Sos | Priority::P1Standard);
        let uplink_tok = self.select_uplink_phy_token(is_direct_p2p, event_id, attempt);
        let (rx1_freq, rx1_phy) =
            Self::uplink_rx1_freq_phy(uplink_tok, self.cfg.working_freq_hz, self.cfg.base_phy);
        if needs_body_serve_rx {
            self.open_rx_listen(
                now_ms,
                self.cfg.working_freq_hz,
                self.cfg.base_phy,
                now_ms.saturating_add(BODY_SERVE_RX_LISTEN_MS),
                false,
                out,
            );
        } else if wants_uplink_ack {
            let ack_wait_ms = self.compute_record_ack_wait_ms(uplink_tok, rx1_phy, tx_len);
            self.open_rx_listen(
                now_ms,
                rx1_freq,
                rx1_phy,
                now_ms.saturating_add(ack_wait_ms),
                false,
                out,
            );
        }

        let payload_desc = UplinkPayload::StoredRecord {
            record_id: index.record_id,
        };
        let tx_result = self.try_transmit_no_queue(
            now_ms,
            uplink_tok,
            false,
            priority == Priority::P2Backfill,
            Self::priority_to_tx_class(priority),
            (dst_uid_wire != u32::MAX).then_some(dst_uid_wire),
            &frame[..tx_len],
            out,
        );
        if matches!(tx_result, Err(TxRejectReason::OutputRejected)) {
            dtn_res.rollback(&mut self.reg);
            return;
        }
        if tx_result.is_err() {
            dtn_res.rollback(&mut self.reg);
            if attempt < self.cfg.uplink_retry_limit {
                let next_attempt = attempt.saturating_add(1);
                let backoff =
                    350 + ((self.cfg.node_idx as u64 * 131 + attempt as u64 * 257) % 1_100);
                self.uplinks.record_retry_scheduled(
                    event_id,
                    priority,
                    dst,
                    next_attempt,
                    payload_desc,
                );
                let _ = out.push(NodeOutput::SetTimer {
                    at_ms: now_ms.saturating_add(backoff),
                    timer_id: TimerId::AppOriginRetry {
                        event_id,
                        attempt: next_attempt,
                    },
                });
            }
            return;
        }
        dtn_res.commit();
        if let Ok(TxReceipt {
            toa_ms: actual_toa, ..
        }) = tx_result
        {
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
            let ack_check_delay = if needs_body_serve_rx { 2_600 } else { 450 };
            self.arm_post_tx_uplink_tracking(
                now_ms,
                event_id,
                priority,
                dst,
                dst_uid_wire,
                is_direct_p2p,
                wants_uplink_ack,
                attempt,
                actual_toa,
                actual_toa.saturating_add(ack_check_delay),
                false,
                uplink_tok,
                payload_desc,
                out,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_app_tx(
        &mut self,
        now_ms: u64,
        event_id: u32,
        priority: Priority,
        dst: Option<u32>,
        payload: &[u8],
        attempt: u8,
        out: &mut dyn OutputSink,
    ) {
        if now_ms < self.cfg.join_time_ms {
            return;
        }
        let is_pli = payload.starts_with(APP_PAYLOAD_PLI_PREFIX);
        let payload_desc = UplinkPayload::Legacy {
            is_pli,
            bytes: BoundedUplinkBytes::from_slice_truncated(payload),
        };

        // TDMA snoop deferral for leaves listening to PostBeaconBroadcast
        if self.cfg.enable_cell_tdma
            && self.cfg.role == NodeRoleKind::BatteryLeaf
            && !self.cfg.sim.is_spammer
            && self.radio.ctrl.rx_kind() == Some(RxKind::PostBeaconSnoop)
            && now_ms < self.radio.rx_until_ms()
        {
            self.uplinks
                .record_retry_scheduled(event_id, priority, dst, attempt, payload_desc);
            let jitter = ((self.cfg.node_idx as u64).wrapping_mul(43)
                + (attempt as u64).wrapping_mul(97))
                % 240;
            let _ = out.push(NodeOutput::SetTimer {
                at_ms: self
                    .radio
                    .rx_until_ms()
                    .saturating_add(40)
                    .saturating_add(jitter),
                timer_id: TimerId::AppOriginRetry { event_id, attempt },
            });
            return;
        }

        // DTN AirtimeBucket admission & P2 deferral (always on base_phy; non-base_phy requires peer lease)
        let approx_len = (payload.len() + 42).min(MAX_INNER_MTU);
        let toa_ms = phy_toa_ms_ceil(self.cfg.base_phy, approx_len);
        let Some(dtn_res) = self.admit_origin_dtn(priority, approx_len) else {
            if !self.cfg.sim.is_spammer
                && priority == Priority::P2Backfill
                && self
                    .reg
                    .enqueue_dtn(priority, toa_ms as u16, event_id, now_ms)
            {
                let _ = self
                    .deferred_items
                    .push(event_id, priority, dst, is_pli, payload);
                let drain_at = now_ms.saturating_add(self.cfg.p2_defer_backoff_ms);
                if self.radio.dtn_drain_timer.try_arm_earlier(now_ms, drain_at) {
                    let _ = out.push(NodeOutput::SetTimer {
                        at_ms: drain_at,
                        timer_id: TimerId::DtnDrain,
                    });
                }
            }
            return;
        };

        let is_direct_p2p = self.is_direct_p2p_eligible(dst, now_ms);
        let mut frame = [0u8; MAX_INNER_MTU];
        let Some((tx_len, dst_uid_wire)) = self.encode_legacy_uplink_frame(
            now_ms,
            event_id,
            priority,
            dst,
            is_direct_p2p,
            is_pli,
            payload,
            &mut frame,
        ) else {
            dtn_res.rollback(&mut self.reg);
            return;
        };

        let class = Self::priority_to_tx_class(priority);
        let dst_opt = (dst_uid_wire != u32::MAX).then_some(dst_uid_wire);
        let uplink_tok = self.select_uplink_phy_token(is_direct_p2p, event_id, attempt);
        let wants_uplink_ack = !self.is_infra_role()
            && !self.cfg.sim.is_spammer
            && self.cfg.enable_uplink_ack
            && matches!(priority, Priority::P0Sos | Priority::P1Standard);
        let will_retry_on_busy =
            wants_uplink_ack && !is_direct_p2p && attempt < self.cfg.uplink_retry_limit;
        let tx_outcome = if will_retry_on_busy {
            match self.try_transmit_no_queue(
                now_ms,
                uplink_tok,
                false,
                priority == Priority::P2Backfill,
                class,
                dst_opt,
                &frame[..tx_len],
                out,
            ) {
                Ok(receipt) => TxSubmitOutcome::Sent(receipt),
                Err(reason) => TxSubmitOutcome::Rejected(reason),
            }
        } else {
            self.try_transmit_or_queue_ctrl(
                now_ms,
                uplink_tok,
                false,
                priority == Priority::P2Backfill,
                class,
                dst_opt,
                &frame[..tx_len],
                out,
            )
        };
        if matches!(
            tx_outcome,
            TxSubmitOutcome::Rejected(TxRejectReason::OutputRejected)
        ) {
            dtn_res.rollback(&mut self.reg);
        } else {
            dtn_res.commit();
        }
        if let TxSubmitOutcome::QueuedCtrl = tx_outcome {
            self.emit_app_deliver_once(event_id, out);
            if self.is_infra_role() || self.cfg.role == NodeRoleKind::MobileFerry {
                let ts_d = (now_ms as u32).min(MAX_EPOCH_TS_DELTA_MS.saturating_sub(1));
                self.record_item_in_mmr(event_id, self.cfg.node_uid, ts_d, priority, is_pli);
            }
        } else if let TxSubmitOutcome::Sent(TxReceipt {
            toa_ms: actual_toa, ..
        }) = tx_outcome
        {
            self.emit_app_deliver_once(event_id, out);
            if self.is_infra_role() || self.cfg.role == NodeRoleKind::MobileFerry {
                let ts_d = (now_ms as u32).min(MAX_EPOCH_TS_DELTA_MS.saturating_sub(1));
                self.record_item_in_mmr(event_id, self.cfg.node_uid, ts_d, priority, is_pli);
            }
            let legacy_wait_ms = match uplink_tok {
                PhyLeaseToken::ConcentratorUplink { phy, .. } => {
                    let bundle_toa = phy_toa_ms_ceil(phy, MAX_INNER_MTU);
                    let extra_bundle = if bundle_toa <= 400 {
                        u64::from(bundle_toa)
                    } else {
                        0
                    };
                    actual_toa
                        .saturating_add(u64::from(phy_toa_ms_ceil(phy, 32)))
                        .saturating_add(extra_bundle)
                        .saturating_add(180)
                        .max(350)
                }
                _ => actual_toa.saturating_add(250),
            };
            self.arm_post_tx_uplink_tracking(
                now_ms,
                event_id,
                priority,
                dst,
                dst_uid_wire,
                is_direct_p2p,
                wants_uplink_ack,
                attempt,
                actual_toa,
                legacy_wait_ms,
                true,
                uplink_tok,
                payload_desc,
                out,
            );
        } else if will_retry_on_busy && (self.stats.legal_tx_blocked == 0 || self.radio.tx_active())
        {
            let next_attempt = attempt.saturating_add(1);
            self.uplinks.record_retry_scheduled(
                event_id,
                priority,
                dst,
                next_attempt,
                payload_desc,
            );
            let jitter = ((self.cfg.node_idx as u64).wrapping_mul(97)) % 900;
            let _ = out.push(NodeOutput::SetTimer {
                at_ms: now_ms.saturating_add(450).saturating_add(jitter),
                timer_id: TimerId::AppOriginRetry {
                    event_id,
                    attempt: next_attempt,
                },
            });
        }
    }

    // -------------------------------------------------------------------------
    // Shared Uplink Pipeline Helpers (unified across AppTx and RecordTx)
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
        let res = self.reg.admit_dtn(priority, toa_ms, effective_util);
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
        index: &RecordIndex,
        body: &[u8],
        frame: &mut [u8; MAX_INNER_MTU],
    ) -> Option<(usize, u32)> {
        if is_direct_p2p {
            let d_uid = dst.unwrap_or(u32::MAX);
            let use_scoped_aead =
                index.is_encrypted() && self.lookup_scope_key(index.scope_id).is_some();
            let mut p2p_body = [0u8; MAX_INNER_MTU];
            let max_body_payload = if use_scoped_aead {
                HeaderProfile::ScopedAead.max_payload()
            } else {
                HeaderProfile::Baseline.max_payload()
            }
            .min(p2p_body.len());
            p2p_body[0] = DIRECT_P2P_SUBTYPE_DATA;
            p2p_body[1..5].copy_from_slice(&event_id.to_le_bytes());
            let pf = priority_to_u8(priority);
            p2p_body[5..9]
                .copy_from_slice(&crate::codec::pack_ts_prio(index.ts_delta_ms, pf).to_le_bytes());
            let hdr_off = crate::codec::DIRECT_P2P_DATA_HDR_LEN;
            let max_inline_slice = max_body_payload
                .saturating_sub(hdr_off)
                .saturating_sub(1 + index.wire_len());
            let inline_slice: &[u8] = if body.len() <= max_inline_slice {
                body
            } else {
                &[]
            };
            let rec_len = encode_inline_record(
                index,
                inline_slice,
                &mut p2p_body[hdr_off..max_body_payload],
            )
            .ok()?;
            let total_body = hdr_off + rec_len;
            if use_scoped_aead {
                let key = self.lookup_scope_key(index.scope_id)?;
                let nonce = self.nonce_guard.next_wire_nonce().ok()?;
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
                Some((flen, d_uid))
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
                Some((flen, d_uid))
            }
        } else {
            let target_uid = if self.is_infra_role() {
                dst.unwrap_or(u32::MAX)
            } else {
                self.best_healthy_anchor_uid(now_ms)
            };
            let mut up_body = [0u8; 216];
            let mut up_hdr = [0u8; crate::codec::APP_UPLINK_HDR_LEN];
            crate::codec::AppUplinkHeader {
                event_id,
                ts_delta_ms: index.ts_delta_ms,
                prio_flags: priority_to_u8(priority),
            }
            .encode(&mut up_hdr);
            up_body[..crate::codec::APP_UPLINK_HDR_LEN].copy_from_slice(&up_hdr);
            let hdr_off = crate::codec::APP_UPLINK_HDR_LEN;
            let max_inline_slice = up_body
                .len()
                .saturating_sub(hdr_off)
                .saturating_sub(1 + index.wire_len());
            let inline_slice: &[u8] = if body.len() <= max_inline_slice {
                body
            } else {
                &[]
            };
            let rec_len =
                encode_inline_record(index, inline_slice, &mut up_body[hdr_off..]).ok()?;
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
            Some((flen, target_uid))
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn encode_legacy_uplink_frame(
        &self,
        now_ms: u64,
        event_id: u32,
        priority: Priority,
        dst: Option<u32>,
        is_direct_p2p: bool,
        is_pli: bool,
        payload: &[u8],
        frame: &mut [u8; MAX_INNER_MTU],
    ) -> Option<(usize, u32)> {
        let ts_d = (now_ms as u32).min(MAX_EPOCH_TS_DELTA_MS.saturating_sub(1));
        let mut pf = priority_to_u8(priority);
        if is_pli {
            pf |= ITEM_FLAG_IS_PLI;
        }
        let mut body = [0u8; 216];
        if is_direct_p2p {
            let d_uid = dst.unwrap_or(u32::MAX);
            body[0] = DIRECT_P2P_SUBTYPE_DATA;
            body[1..5].copy_from_slice(&event_id.to_le_bytes());
            body[5..9].copy_from_slice(&crate::codec::pack_ts_prio(ts_d, pf).to_le_bytes());
            let app_copy = payload
                .len()
                .min(216 - crate::codec::DIRECT_P2P_DATA_HDR_LEN);
            body[crate::codec::DIRECT_P2P_DATA_HDR_LEN
                ..crate::codec::DIRECT_P2P_DATA_HDR_LEN + app_copy]
                .copy_from_slice(&payload[..app_copy]);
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
                &body[..crate::codec::DIRECT_P2P_DATA_HDR_LEN + app_copy],
                frame,
            )
            .ok()?;
            Some((flen, d_uid))
        } else {
            let target_uid = if self.is_infra_role() {
                dst.unwrap_or(u32::MAX)
            } else {
                self.best_healthy_anchor_uid(now_ms)
            };
            let mut up_hdr = [0u8; crate::codec::APP_UPLINK_HDR_LEN];
            crate::codec::AppUplinkHeader {
                event_id,
                ts_delta_ms: ts_d,
                prio_flags: pf,
            }
            .encode(&mut up_hdr);
            body[..crate::codec::APP_UPLINK_HDR_LEN].copy_from_slice(&up_hdr);
            let app_copy = payload.len().min(216 - crate::codec::APP_UPLINK_HDR_LEN);
            body[crate::codec::APP_UPLINK_HDR_LEN..crate::codec::APP_UPLINK_HDR_LEN + app_copy]
                .copy_from_slice(&payload[..app_copy]);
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
                &body[..crate::codec::APP_UPLINK_HDR_LEN + app_copy],
                frame,
            )
            .ok()?;
            Some((flen, target_uid))
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn arm_post_tx_uplink_tracking(
        &mut self,
        now_ms: u64,
        event_id: u32,
        priority: Priority,
        dst: Option<u32>,
        dst_uid_wire: u32,
        is_direct_p2p: bool,
        wants_uplink_ack: bool,
        attempt: u8,
        actual_toa: u64,
        ack_check_wait_ms: u64,
        open_rx_on_anchor_ack: bool,
        uplink_tok: PhyLeaseToken,
        payload_desc: UplinkPayload,
        out: &mut dyn OutputSink,
    ) {
        if is_direct_p2p {
            self.uplinks
                .record_direct_p2p_sent(event_id, priority, dst_uid_wire, payload_desc);
            let until_ms = now_ms.saturating_add(actual_toa).saturating_add(450);
            self.open_rx_listen(
                now_ms,
                self.cfg.working_freq_hz,
                self.cfg.base_phy,
                until_ms,
                false,
                out,
            );
            let _ = out.push(NodeOutput::SetTimer {
                at_ms: until_ms,
                timer_id: TimerId::P2pFallbackCheck { event_id },
            });
        } else if wants_uplink_ack {
            self.uplinks
                .record_anchor_sent(event_id, priority, dst, attempt, payload_desc);
            if open_rx_on_anchor_ack {
                let (rx1_freq, rx1_phy) = Self::uplink_rx1_freq_phy(
                    uplink_tok,
                    self.cfg.working_freq_hz,
                    self.cfg.base_phy,
                );
                self.open_rx_listen(
                    now_ms,
                    rx1_freq,
                    rx1_phy,
                    now_ms.saturating_add(ack_check_wait_ms),
                    false,
                    out,
                );
            }
            let _ = out.push(NodeOutput::SetTimer {
                at_ms: now_ms.saturating_add(ack_check_wait_ms),
                timer_id: TimerId::UplinkAckCheck { event_id, attempt },
            });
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
        let body_len = if self.cfg.is_concentrator { 10 } else { 9 };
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
            let _ = self.try_transmit_or_queue_ctrl(
                now_ms,
                rx1_token,
                false,
                false,
                TxTrafficClass::ControlSync,
                Some(dst_uid),
                &frame[..len],
                out,
            );
        }
    }
}
