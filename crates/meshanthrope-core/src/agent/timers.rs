use super::*;

/// Pure decision owner for `TimerId::CursorSyncTimeout`:
/// distinguishes zero-progress timeout (penalize EWMA + consume retry attempt)
/// from forward-progress partial catchup (do NOT penalize EWMA or falsely
/// trigger alligator failover; continue pulling remaining tail).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CursorTimeoutDecision {
    AlreadyCaughtUp,
    ContinueCatchup { next_attempt: u8 },
    PenalizeAndRetry { next_attempt: u8 },
    PenalizeAndGiveUp,
}

/// Evaluate how a leaf should respond when `CursorSyncTimeout` fires.
pub const fn evaluate_cursor_sync_timeout(
    known_seq: u32,
    start_seq: u32,
    target_seq: u32,
    is_micro_anchor: bool,
    is_always_on: bool,
    attempt: u8,
    retry_limit: u8,
) -> CursorTimeoutDecision {
    if known_seq >= target_seq && target_seq > 0 {
        return CursorTimeoutDecision::AlreadyCaughtUp;
    }
    if known_seq > start_seq {
        // Anchor responded and advanced our cursor; never penalize EWMA or
        // trigger false alligator failover during a multi-burst catchup, while
        // keeping retries bounded by `retry_limit`.
        if !is_micro_anchor && !is_always_on && known_seq < target_seq && attempt < retry_limit {
            return CursorTimeoutDecision::ContinueCatchup {
                next_attempt: attempt.saturating_add(1),
            };
        }
        return CursorTimeoutDecision::AlreadyCaughtUp;
    }
    if !is_micro_anchor && !is_always_on && known_seq < target_seq && attempt < retry_limit {
        CursorTimeoutDecision::PenalizeAndRetry {
            next_attempt: attempt.saturating_add(1),
        }
    } else {
        CursorTimeoutDecision::PenalizeAndGiveUp
    }
}

impl<const W: usize, H: CryptoHash + CryptoVerifier + AeadCipher, const R: usize>
    AnchorBeaconedAgent<W, H, R>
{
    pub(super) fn handle_timer(
        &mut self,
        now_ms: u64,
        timer_id: TimerId,
        out: &mut dyn OutputSink,
    ) {
        match timer_id {
            TimerId::BeaconTick => self.on_beacon_tick(now_ms, out),
            TimerId::PostBeaconBroadcast { beacon_tx } => {
                if let Some(PostBeaconState::Scheduled(plan)) = self.radio.post_beacon {
                    if plan.beacon_tx == beacon_tx && now_ms >= plan.at_ms {
                        self.radio.post_beacon = None;
                        self.on_post_beacon_broadcast(now_ms, plan.base_seq, out);
                    }
                }
            }
            TimerId::FlushCoalescedSync => self.on_flush_coalesced_sync(now_ms, out),
            TimerId::DiscoveryBeaconTick => self.on_discovery_beacon_tick(now_ms, out),
            TimerId::DiscoveryScan => {
                if self.leaf_sync.on_discovery_scan_fired(now_ms)
                    && !self.is_always_on()
                    && self.leaf_sync.phase() != RendezvousPhase::LocalWorkingSlot
                {
                    self.start_discovery_scan(now_ms, out);
                }
            }
            TimerId::LeafCursorSync { peer_cell, attempt } => {
                if let Some(a_idx) = self.find_anchor_idx(peer_cell) {
                    let Some(anchor) = self.cursor_handoff.slot(a_idx) else {
                        return;
                    };
                    if anchor.is_micro_anchor && self.should_suppress_micro_pull_now(now_ms) {
                        return;
                    }
                    let known = anchor.leaf_cursor();
                    let target = anchor.pending_cursor_target_seq;
                    // Sibling DataBundle overhearing suppression!
                    if known >= target && target > 0 {
                        return;
                    }
                    self.send_sync_cursor_req(now_ms, a_idx, target, attempt, false, out);
                }
            }
            TimerId::CursorSyncTimeout {
                peer_cell,
                request_tx,
                attempt,
            } => {
                let Some(outcome) = self.cursor_handoff.on_cursor_sync_timeout(
                    peer_cell.0,
                    request_tx,
                    attempt,
                    self.cfg.uplink_retry_limit,
                    self.is_always_on(),
                    now_ms,
                    self.cfg.alligator_cooldown_ms,
                ) else {
                    return;
                };
                self.stats.cursor_timeouts = self.stats.cursor_timeouts.saturating_add(1);
                let active_tpc_peer = self.link_tpc.active_peer();
                if self.cfg.enable_tpc
                    && outcome.penalized_ewma
                    && active_tpc_peer != 0
                    && (outcome.peer_uid == active_tpc_peer || peer_cell.0 == active_tpc_peer)
                {
                    let _ = self.link_tpc.timeout_restore();
                }
                if outcome.trigger_failover {
                    self.failover_from_alligator(
                        peer_cell.0,
                        !outcome.has_buffered_batches,
                        now_ms,
                    );
                }
                // Redirect stalled idle-leaf cursor retries away from an alligator anchor after
                // failover (non-CAD leaves only: CAD-wake leaves wake passively on preambles),
                // while leaving active-chat/in-flight uplink leaves undisturbed.
                let failed_over_away = self.cfg.enable_cell_tdma
                    && !self.cfg.enable_cad_wake
                    && outcome.trigger_failover
                    && self.leaf_sync.best_anchor_cell_id() != Some(peer_cell.0)
                    && self.active_chat_until_ms.is_none_or(|u| now_ms >= u)
                    && !self.uplinks.has_awaiting_rx_ack();
                let failover_target_cell = if failed_over_away && !self.cfg.enable_fsk_local {
                    self.leaf_sync.best_anchor_cell_id().and_then(|new_cid| {
                        let idx = self.find_anchor_idx(CellId(new_cid))?;
                        let a = self.cursor_handoff.slot(idx)?;
                        let beacon_far_or_unknown = a.next_beacon_at_ms == 0
                            || a.next_beacon_at_ms.saturating_sub(now_ms) > 10_000;
                        (a.pending_cursor_tx.is_none()
                            && a.last_known_head_seq > a.leaf_cursor()
                            && beacon_far_or_unknown)
                            .then_some(CellId(new_cid))
                    })
                } else {
                    None
                };
                match outcome.decision {
                    CursorTimeoutDecision::AlreadyCaughtUp => {}
                    CursorTimeoutDecision::ContinueCatchup { next_attempt }
                    | CursorTimeoutDecision::PenalizeAndRetry { next_attempt } => {
                        let target_cell = if failed_over_away {
                            failover_target_cell.or(Some(peer_cell))
                        } else {
                            Some(peer_cell)
                        };
                        let redirected_to_new = failed_over_away && failover_target_cell.is_some();
                        if let Some(target_cell) = target_cell {
                            if redirected_to_new {
                                if let Some(a_idx) = self.find_anchor_idx(target_cell) {
                                    if let Some(anchor) = self.cursor_handoff.slot_mut(a_idx) {
                                        if anchor.last_known_head_seq
                                            > anchor.pending_cursor_target_seq
                                        {
                                            anchor.pending_cursor_target_seq =
                                                anchor.last_known_head_seq;
                                        }
                                    }
                                }
                            }
                            let r_backoff = 900
                                + (((self.cfg.node_idx as u64)
                                    .wrapping_mul(173)
                                    .wrapping_add(now_ms))
                                    % 1_600);
                            let _ = out.push(NodeOutput::SetTimer {
                                at_ms: now_ms.saturating_add(r_backoff),
                                timer_id: TimerId::LeafCursorSync {
                                    peer_cell: target_cell,
                                    attempt: next_attempt,
                                },
                            });
                        }
                    }
                    CursorTimeoutDecision::PenalizeAndGiveUp => {}
                }
            }
            TimerId::MicroAnchorPull {
                peer_cell,
                attempt,
                periodic,
            } => {
                if let Some((a_idx, target)) = beacon::on_timer_micro_anchor_pull(
                    &self.cfg,
                    now_ms,
                    peer_cell,
                    periodic,
                    &mut self.leaf_sync,
                    &self.cursor_handoff,
                    out,
                ) {
                    self.send_sync_cursor_req(now_ms, a_idx, target, attempt, true, out);
                }
            }
            TimerId::MicroAnchorUpstreamSync => {
                if self.cfg.role != NodeRoleKind::MicroAnchor {
                    return;
                }
                let Some(up_cid) = self.micro_upstream_cell_id else {
                    return;
                };
                if let Some(a_idx) = self.find_anchor_idx(CellId(up_cid)) {
                    if let Some(anchor) = self.cursor_handoff.slot(a_idx) {
                        let known = anchor.leaf_cursor();
                        let head = anchor.last_known_head_seq;
                        if head > known {
                            self.send_sync_cursor_req(now_ms, a_idx, head, 0, false, out);
                        }
                    }
                }
            }
            TimerId::InterAnchorSync => self.on_inter_anchor_sync(now_ms, out),
            TimerId::FerrySync => self.on_ferry_sync(now_ms, out),
            TimerId::AppOriginRetry {
                event_id,
                attempt,
                gen,
            } => {
                let mut sink = join::OutputSinkActionAdapter::new(
                    out,
                    now_ms,
                    self.util_pct,
                    self.radio.tx_active(),
                );
                let mut body_buf = [0u8; crate::records::MAX_RECORD_BODY_BYTES];
                if let Some(p) = uplink::on_timer_app_origin_retry(
                    event_id,
                    attempt,
                    gen,
                    &mut self.uplinks,
                    &self.record_store,
                    &mut body_buf,
                    &mut sink,
                ) {
                    self.handle_record_tx_attempt(
                        now_ms,
                        uplink::RecordTxAttempt {
                            event_id: p.event_id,
                            existing_gen: p.existing_gen,
                            priority: p.priority,
                            dst: p.dst_uid,
                            index: p.index,
                            body: &body_buf[..p.body_len],
                            attempt: p.attempt,
                        },
                        out,
                    );
                }
            }
            TimerId::UplinkAckCheck {
                event_id,
                attempt,
                gen,
            } => {
                let mut sink = join::OutputSinkActionAdapter::new(
                    out,
                    now_ms,
                    self.util_pct,
                    self.radio.tx_active(),
                );
                if uplink::on_timer_uplink_ack_check(
                    uplink::AckCheckTimerCtx {
                        event_id,
                        attempt,
                        gen,
                        now_ms,
                        node_idx: self.cfg.node_idx,
                        uplink_retry_limit: self.cfg.uplink_retry_limit,
                        enable_tpc: self.cfg.enable_tpc,
                    },
                    &mut self.uplinks,
                    &mut self.link_tpc,
                    &mut sink,
                ) {
                    if let Some(cid) = self.leaf_sync.best_anchor_cell_id() {
                        self.penalize_uplink_ewma(cid, now_ms, false);
                    }
                }
                if now_ms >= self.radio.rx_until_ms() {
                    self.maybe_enter_sleep(now_ms, out);
                }
            }
            TimerId::P2pFallbackCheck { event_id, gen } => {
                let mut sink = join::OutputSinkActionAdapter::new(
                    out,
                    now_ms,
                    self.util_pct,
                    self.radio.tx_active(),
                );
                let mut body_buf = [0u8; crate::records::MAX_RECORD_BODY_BYTES];
                match uplink::on_timer_p2p_fallback_check(
                    uplink::P2pFallbackTimerCtx {
                        event_id,
                        gen,
                        now_ms,
                        node_idx: self.cfg.node_idx,
                        enable_tpc: self.cfg.enable_tpc,
                    },
                    &mut self.uplinks,
                    &mut self.link_tpc,
                    &self.record_store,
                    &mut body_buf,
                    &mut sink,
                ) {
                    uplink::P2pFallbackTimerOutcome::FinishRxListen => {
                        self.finish_rx_listen(now_ms, out);
                    }
                    uplink::P2pFallbackTimerOutcome::Retry(p) => {
                        self.handle_record_tx_attempt(
                            now_ms,
                            uplink::RecordTxAttempt {
                                event_id: p.event_id,
                                existing_gen: p.existing_gen,
                                priority: p.priority,
                                dst: p.dst_uid,
                                index: p.index,
                                body: &body_buf[..p.body_len],
                                attempt: p.attempt,
                            },
                            out,
                        );
                    }
                    uplink::P2pFallbackTimerOutcome::EvictedTerminal => {}
                }
            }
            TimerId::DtnDrain => {
                let mut sink = join::OutputSinkActionAdapter::new(
                    out,
                    now_ms,
                    self.util_pct,
                    self.radio.tx_active(),
                );
                let mut body_buf = [0u8; crate::records::MAX_RECORD_BODY_BYTES];
                if let Some(p) = uplink::on_timer_dtn_drain(
                    uplink::DtnDrainCtx {
                        now_ms,
                        p2_defer_backoff_ms: self.cfg.p2_defer_backoff_ms,
                        sim_duration_ms: self.cfg.sim.sim_duration_ms,
                    },
                    &mut self.radio.dtn_drain_timer,
                    &mut self.reg,
                    &mut self.deferred_records,
                    &self.record_store,
                    &mut body_buf,
                    &mut sink,
                ) {
                    self.handle_record_tx_attempt(
                        now_ms,
                        uplink::RecordTxAttempt {
                            event_id: p.event_id,
                            existing_gen: p.existing_gen,
                            priority: p.priority,
                            dst: p.dst_uid,
                            index: p.index,
                            body: &body_buf[..p.body_len],
                            attempt: p.attempt,
                        },
                        out,
                    );
                }
            }
            TimerId::SleepLockReap => {
                self.maybe_enter_sleep(now_ms, out);
            }
            TimerId::CadPoll { wake_until_ms } => {
                if now_ms >= wake_until_ms {
                    self.maybe_enter_sleep(now_ms, out);
                }
            }
            TimerId::ActiveChatEnd { until_ms } => {
                if self.active_chat_until_ms == Some(until_ms) && now_ms >= until_ms {
                    self.active_chat_until_ms = None;
                    self.maybe_enter_sleep(now_ms, out);
                }
            }
            TimerId::LocalGroupWake { scope_id } => {
                let clock = self.effective_clock_source();
                if let Some(sched) = self.local_group_schedule(scope_id) {
                    let guard = sched.guard_ms(clock, now_ms) as u64;
                    let win_until = now_ms
                        .saturating_add(sched.slot_duration_ms as u64)
                        .saturating_add(guard.saturating_mul(2));
                    if !self.is_always_on() {
                        self.open_rx_listen_kind(
                            now_ms,
                            self.cfg.working_freq_hz,
                            self.cfg.base_phy,
                            win_until,
                            RxKind::Ordinary,
                            out,
                        );
                    }
                    let (next_wake, _) = sched.next_wake_window(clock, win_until);
                    if self.cfg.sim.sim_duration_ms == 0 || next_wake < self.cfg.sim.sim_duration_ms
                    {
                        let _ = out.push(NodeOutput::SetTimer {
                            at_ms: next_wake,
                            timer_id: TimerId::LocalGroupWake { scope_id },
                        });
                    }
                }
            }
            TimerId::BurstPump { burst } => {
                if self
                    .radio
                    .pending_burst
                    .as_ref()
                    .is_some_and(|pending| pending.id == burst)
                {
                    self.pump_burst_frame(now_ms, out);
                }
            }
            TimerId::EndDiscoveryWindow { until_ms } => {
                if self.radio.discovery_until_ms() == Some(until_ms) && now_ms >= until_ms {
                    self.maybe_enter_sleep(now_ms, out);
                }
            }
            TimerId::CtrlPump => self.pump_queues(now_ms, out),
            TimerId::BodyFetchTimeout { slot_idx } => {
                self.on_body_fetch_timeout(now_ms, slot_idx as usize, out)
            }
            TimerId::BackboneStart { .. } => self.on_backbone_window_start(now_ms, out),
            TimerId::BackboneEnd { until_ms } => self.on_backbone_window_end(now_ms, until_ms, out),
            TimerId::SyncSlotWake { .. } => {
                if !self.is_always_on()
                    && self.leaf_sync.phase() == RendezvousPhase::LocalWorkingSlot
                {
                    let rx_win = self
                        .cfg
                        .sync_schedule_tuning()
                        .clamped_leaf_slot_rx_window_ms();
                    self.open_rx_listen_kind(
                        now_ms,
                        self.cfg.working_freq_hz,
                        self.cfg.base_phy,
                        now_ms.saturating_add(rx_win),
                        RxKind::Ordinary,
                        out,
                    );
                }
            }
            TimerId::PendingJoinAck(token) => {
                let tx_ctx = self.join_tx_ctx();
                let mmr_head_seq = self.mmr.head_seq;
                if let Some(pending) = self.discovery_join.take_due_join_ack(token, now_ms) {
                    let mut sink = radio_session::AgentActionSink::new(self, out, now_ms);
                    join::emit_join_ack(
                        &tx_ctx,
                        pending.dst_uid,
                        pending.channel,
                        mmr_head_seq,
                        &mut sink,
                    );
                }
            }
            TimerId::Custom { .. } => {}
        }
    }

    pub(super) fn should_suppress_micro_pull_now(&self, now_ms: u64) -> bool {
        beacon::should_suppress_micro_pull_now(
            &self.cfg,
            now_ms,
            &self.leaf_sync,
            &self.cursor_handoff,
        )
    }

    fn on_beacon_tick(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        match self.cfg.role {
            NodeRoleKind::BatteryLeaf => self.on_leaf_beacon_tick(now_ms, out),
            NodeRoleKind::HilltopAnchor => self.on_hilltop_beacon_tick(now_ms, out),
            NodeRoleKind::MicroAnchor | NodeRoleKind::MobileFerry => {}
        }
    }

    fn on_leaf_beacon_tick(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        let ctx = beacon::LeafBeaconTickCtx {
            now_ms,
            last_sync_ms: self.last_sync_ms,
            beacon_interval_s: self.cfg.beacon_interval_s,
            base_phy: self.cfg.base_phy,
            node_idx: self.cfg.node_idx,
            sleep_clock_ppm: self.effective_sleep_clock_ppm(now_ms),
        };
        let outcome =
            beacon::on_timer_leaf_beacon_tick(&ctx, &mut self.leaf_sync, &mut self.cursor_handoff);
        if matches!(outcome, beacon::LeafBeaconTickOutcome::Ignored) {
            return;
        }
        self.reap_and_eval_power(now_ms);
        match outcome {
            beacon::LeafBeaconTickOutcome::Ignored => return,
            beacon::LeafBeaconTickOutcome::FailoverToDiscovery => {
                self.stats.drift_sync_losses = self.stats.drift_sync_losses.saturating_add(1);
                self.start_discovery_scan(now_ms, out);
                return;
            }
            beacon::LeafBeaconTickOutcome::Listen {
                win_ms,
                proactive_sync_timer,
            } => {
                self.open_rx_listen_kind(
                    now_ms,
                    self.cfg.working_freq_hz,
                    self.cfg.base_phy,
                    now_ms.saturating_add(win_ms),
                    RxKind::Ordinary,
                    out,
                );
                if let Some((cell_id, at_ms)) = proactive_sync_timer {
                    let mut sink = radio_session::AgentActionSink::new(self, out, now_ms);
                    beacon::arm_proactive_sync_timer(cell_id, at_ms, &mut sink);
                }
            }
        }
        self.schedule_next_slotted_beacon_wake(now_ms, out);
    }

    fn on_hilltop_beacon_tick(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        let interval_ms = self.cfg.beacon_interval_s.clamp(30, 600) * 1_000;
        self.next_beacon_at_ms = now_ms.saturating_add(interval_ms);
        if self.cfg.sim.sim_duration_ms == 0
            || now_ms.saturating_add(interval_ms) < self.cfg.sim.sim_duration_ms
        {
            let _ = out.push(NodeOutput::SetTimer {
                at_ms: now_ms.saturating_add(interval_ms),
                timer_id: TimerId::BeaconTick,
            });
        }
        if self.cfg.sim.max_beacons_in_sim > 0
            && self.beacons_emitted >= self.cfg.sim.max_beacons_in_sim
        {
            return;
        }
        let bctx = beacon::AnchorBeaconCtx {
            region: self.cfg.region,
            cell_id: self.cell_id.0,
            next_beacon_seq: self.next_beacon_seq,
            active_epoch: self.active_epoch,
            util_pct: self.util_pct,
            is_concentrator: self.cfg.is_concentrator,
            enable_cell_tdma: self.cfg.enable_cell_tdma,
            enable_sync_circuit: self.cfg.enable_sync_circuit,
            tdma_overlap_beacons: self.cfg.tdma_overlap_beacons,
            bundle_burst_cap: self.cfg.bundle_burst_cap,
            coalesce_schedule: self.cfg.coalesce_schedule,
            head_seq: self.mmr.head_seq,
            mmr_state_fp: self.mmr.state_fp,
            state_plane_fp: self.state_plane.state_fp(),
            state_plane_empty: self.state_plane.is_empty(),
            coalesce_empty: self.cursor_handoff.is_coalesce_empty(),
            bcast_hist: self.bcast_hist,
            mailbox_bloom: self.mailbox_bloom.0,
            cell_interest_bloom: self.cell_interest_bloom.0,
        };
        let encoded = beacon::encode_anchor_beacon(&bctx);
        self.last_beacon_emitted_ms = now_ms;
        self.last_beacon_had_post_bcast = encoded.bcast_base_seq.is_some();
        self.send_beacon_frame(
            now_ms,
            &encoded.buf[..encoded.len],
            encoded.bcast_base_seq,
            out,
        );
    }

    fn on_discovery_beacon_tick(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        let Some(plan) =
            join::on_timer_discovery_beacon_tick(&self.cfg, now_ms, &mut self.discovery_join, out)
        else {
            return;
        };

        // Single-radio EU868 discovery time-sharing on h1.5 (868.1 MHz).
        // SX1302 concentrators already monitor 868.1 MHz simultaneously across their 8-ch bank!
        if let Some(dwell) = plan.eu_disc_listen_dwell_ms {
            let disc_phy = self.discovery_phy();
            let until_ms = now_ms.saturating_add(dwell);
            if self.open_rx_listen_kind(
                now_ms,
                self.cfg.discovery_freq_hz,
                disc_phy,
                until_ms,
                RxKind::Discovery,
                out,
            ) {
                let end_at = self.radio.discovery_until_ms().unwrap_or(until_ms);
                let _ = out.push(NodeOutput::SetTimer {
                    at_ms: end_at,
                    timer_id: TimerId::EndDiscoveryWindow { until_ms: end_at },
                });
            }
        }

        // Only HilltopAnchor emits periodic DiscoveryAdvert; MicroAnchor listens for JoinReq
        if plan.emit_signed_advert {
            let tx_ctx = self.join_tx_ctx();
            let util_pct = self.util_pct;
            let mut sink = radio_session::AgentActionSink::new(self, out, now_ms);
            join::emit_signed_advert(&tx_ctx, util_pct, &mut sink);
        }
    }
}
