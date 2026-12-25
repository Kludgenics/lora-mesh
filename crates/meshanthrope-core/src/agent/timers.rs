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
                self.leaf_sync.on_discovery_scan_fired(now_ms);
                if !self.is_always_on()
                    && self.rendezvous.phase != RendezvousPhase::LocalWorkingSlot
                {
                    self.start_discovery_scan(now_ms, out);
                }
            }
            TimerId::LeafCursorSync { peer_cell, attempt } => {
                if let Some(a_idx) = self.find_anchor_idx(peer_cell) {
                    if self.tracked_anchors[a_idx].is_micro_anchor
                        && self.should_suppress_micro_pull_now(now_ms)
                    {
                        return;
                    }
                    let known = self.tracked_anchors[a_idx].leaf_cursor;
                    let target = self.tracked_anchors[a_idx].pending_cursor_target_seq;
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
                if let Some(a_idx) = self.find_anchor_idx(peer_cell) {
                    if self.tracked_anchors[a_idx].pending_cursor_tx != Some(request_tx) {
                        return;
                    }
                    self.tracked_anchors[a_idx].pending_cursor_tx = None;
                    self.stats.cursor_timeouts = self.stats.cursor_timeouts.saturating_add(1);
                    let is_ma = self.tracked_anchors[a_idx].is_micro_anchor;
                    let known = self.tracked_anchors[a_idx].leaf_cursor;
                    let start = self.tracked_anchors[a_idx].pending_cursor_start_seq;
                    let target = self.tracked_anchors[a_idx].pending_cursor_target_seq;
                    let seen_head = self.tracked_anchors[a_idx].last_known_head_seq;
                    if is_ma && seen_head <= known && known > 0 {
                        return;
                    }
                    let decision = evaluate_cursor_sync_timeout(
                        known,
                        start,
                        target,
                        is_ma,
                        self.is_always_on(),
                        attempt,
                        self.cfg.uplink_retry_limit,
                    );
                    match decision {
                        CursorTimeoutDecision::AlreadyCaughtUp => {}
                        CursorTimeoutDecision::ContinueCatchup { next_attempt } => {
                            self.tracked_anchors[a_idx].sync_retry_count = next_attempt;
                            let r_backoff = 900
                                + (((self.cfg.node_idx as u64)
                                    .wrapping_mul(173)
                                    .wrapping_add(now_ms))
                                    % 1_600);
                            let latest_target = if seen_head > 0 { seen_head } else { target };
                            self.tracked_anchors[a_idx].pending_cursor_target_seq = latest_target;
                            let _ = out.push(NodeOutput::SetTimer {
                                at_ms: now_ms.saturating_add(r_backoff),
                                timer_id: TimerId::LeafCursorSync {
                                    peer_cell,
                                    attempt: next_attempt,
                                },
                            });
                        }
                        CursorTimeoutDecision::PenalizeAndRetry { next_attempt } => {
                            self.penalize_uplink_ewma(peer_cell.0, now_ms, true);
                            self.tracked_anchors[a_idx].sync_retry_count = next_attempt;
                            let r_backoff = 900
                                + (((self.cfg.node_idx as u64)
                                    .wrapping_mul(173)
                                    .wrapping_add(now_ms))
                                    % 1_600);
                            let latest_target = if seen_head > 0 { seen_head } else { target };
                            self.tracked_anchors[a_idx].pending_cursor_target_seq = latest_target;
                            let _ = out.push(NodeOutput::SetTimer {
                                at_ms: now_ms.saturating_add(r_backoff),
                                timer_id: TimerId::LeafCursorSync {
                                    peer_cell,
                                    attempt: next_attempt,
                                },
                            });
                        }
                        CursorTimeoutDecision::PenalizeAndGiveUp => {
                            self.penalize_uplink_ewma(peer_cell.0, now_ms, true);
                        }
                    }
                }
            }
            TimerId::MicroAnchorPull {
                peer_cell,
                attempt,
                periodic,
            } => {
                if !self
                    .leaf_sync
                    .try_consume_micro_pull(now_ms, peer_cell.0, periodic)
                {
                    return;
                }
                if periodic {
                    let ma_ms = micro_anchor_pull_interval_ms(
                        self.cfg.upstream_sync_interval_s,
                        self.cfg.region,
                        self.cfg.enable_ma_coalesce,
                        self.cfg.sync_schedule_tuning(),
                    );
                    let at_ms = now_ms.saturating_add(ma_ms);
                    if (self.cfg.sim.sim_duration_ms == 0 || at_ms < self.cfg.sim.sim_duration_ms)
                        && out.push(NodeOutput::SetTimer {
                            at_ms,
                            timer_id: TimerId::MicroAnchorPull {
                                peer_cell,
                                attempt: 0,
                                periodic: true,
                            },
                        })
                    {
                        self.leaf_sync
                            .set_scheduled_micro_pull(Some(ScheduledMicroPull {
                                cell_id: peer_cell.0,
                                at_ms,
                            }));
                    }
                }
                if self.should_suppress_micro_pull_now(now_ms) {
                    return;
                }
                if let Some(a_idx) = self.find_anchor_idx(peer_cell) {
                    let target = self.tracked_anchors[a_idx]
                        .last_known_head_seq
                        .max(self.tracked_anchors[a_idx].leaf_cursor.saturating_add(1));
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
                    let known = self.tracked_anchors[a_idx].leaf_cursor;
                    let head = self.tracked_anchors[a_idx].last_known_head_seq;
                    if head > known {
                        self.send_sync_cursor_req(now_ms, a_idx, head, 0, false, out);
                    }
                }
            }
            TimerId::InterAnchorSync => self.on_inter_anchor_sync(now_ms, out),
            TimerId::FerrySync => self.on_ferry_sync(now_ms, out),
            TimerId::AppOriginRetry { event_id, attempt } => {
                if let Some(up) = self.take_pending_uplink(event_id) {
                    if up.acked {
                        return;
                    }
                    if let Some(rid) = up.record_id {
                        let fetched = self.record_store.get(&rid).map(|(idx, body)| {
                            let mut buf = [0u8; MAX_INNER_MTU];
                            let n = body.len().min(MAX_INNER_MTU);
                            buf[..n].copy_from_slice(&body[..n]);
                            (*idx, buf, n)
                        });
                        if let Some((idx, buf, n)) = fetched {
                            self.handle_record_tx_attempt(
                                now_ms,
                                event_id,
                                up.priority,
                                up.dst_uid,
                                idx,
                                &buf[..n],
                                attempt,
                                out,
                            );
                        }
                        return;
                    }
                    let mut p = [0u8; 64];
                    let plen = (up.payload_len as usize).min(64);
                    p[..plen].copy_from_slice(&up.payload[..plen]);
                    self.handle_app_tx(
                        now_ms,
                        event_id,
                        up.priority,
                        up.dst_uid,
                        &p[..plen],
                        attempt,
                        out,
                    );
                }
            }
            TimerId::UplinkAckCheck { event_id, attempt } => {
                if now_ms >= self.radio.rx_until_ms() {
                    self.maybe_enter_sleep(now_ms, out);
                }
                let Some(up) = self.take_pending_uplink(event_id) else {
                    return;
                };
                if up.acked {
                    return;
                }
                if let Some(cid) = self.leaf_sync.best_anchor_cell_id() {
                    self.penalize_uplink_ewma(cid, now_ms, false);
                }
                if attempt < self.cfg.uplink_retry_limit {
                    let next_attempt = attempt.saturating_add(1);
                    let backoff =
                        350 + ((self.cfg.node_idx as u64 * 131 + attempt as u64 * 257) % 1_100);
                    if let Some(rid) = up.record_id {
                        self.store_pending_record_uplink(
                            event_id,
                            up.priority,
                            up.dst_uid,
                            next_attempt,
                            rid,
                        );
                    } else {
                        self.store_pending_uplink(
                            event_id,
                            up.priority,
                            up.dst_uid,
                            false,
                            next_attempt,
                            up.is_pli,
                            &up.payload[..(up.payload_len as usize).min(64)],
                        );
                    }
                    let _ = out.push(NodeOutput::SetTimer {
                        at_ms: now_ms.saturating_add(backoff),
                        timer_id: TimerId::AppOriginRetry {
                            event_id,
                            attempt: next_attempt,
                        },
                    });
                } else {
                    let _ = out.push(NodeOutput::UplinkStatus {
                        event_id,
                        status: UplinkDeliveryStatus::Failed,
                    });
                }
            }
            TimerId::P2pFallbackCheck { event_id } => {
                let Some(up) = self.take_pending_uplink(event_id) else {
                    self.finish_rx_listen(now_ms, out);
                    return;
                };
                if up.acked {
                    self.finish_rx_listen(now_ms, out);
                    return;
                }
                // 1-attempt fallback to anchor (send without DirectP2p)
                self.mark_uplink_acked(event_id); // prevent further P2P retries
                if let Some(rid) = up.record_id {
                    let fetched = self.record_store.get(&rid).map(|(idx, body)| {
                        let mut buf = [0u8; MAX_INNER_MTU];
                        let n = body.len().min(MAX_INNER_MTU);
                        buf[..n].copy_from_slice(&body[..n]);
                        (*idx, buf, n)
                    });
                    if let Some((idx, buf, n)) = fetched {
                        self.handle_record_tx_attempt(
                            now_ms,
                            event_id,
                            up.priority,
                            None,
                            idx,
                            &buf[..n],
                            0,
                            out,
                        );
                    }
                    return;
                }
                let plen = (up.payload_len as usize).min(64);
                let mut p = [0u8; 64];
                p[..plen].copy_from_slice(&up.payload[..plen]);
                self.handle_app_tx(
                    now_ms,
                    event_id,
                    up.priority,
                    None,
                    &p[..plen],
                    self.cfg.uplink_retry_limit,
                    out,
                );
            }
            TimerId::DtnDrain => {
                if !self.radio.dtn_drain_timer.try_fire_or_unarmed(now_ms) {
                    return;
                }
                if let Some(item) = self.reg.pop_dtn_admitted(self.util_pct) {
                    let mut found: Option<PendingUplink> = None;
                    let mut i = 0;
                    while i < self.deferred_items.len() {
                        if self.deferred_items[i].occupied
                            && self.deferred_items[i].event_id == item.event_id
                        {
                            found = Some(self.deferred_items[i]);
                            self.deferred_items[i].occupied = false;
                            break;
                        }
                        i += 1;
                    }
                    if let Some(def) = found {
                        let plen = (def.payload_len as usize).min(64);
                        self.handle_app_tx(
                            now_ms,
                            def.event_id,
                            def.priority,
                            def.dst_uid,
                            &def.payload[..plen],
                            0,
                            out,
                        );
                    }
                } else if !self.reg.dtn_queue_is_empty()
                    && (self.cfg.sim.sim_duration_ms == 0
                        || now_ms.saturating_add(self.cfg.p2_defer_backoff_ms)
                            < self.cfg.sim.sim_duration_ms)
                {
                    let next_at = now_ms.saturating_add(self.cfg.p2_defer_backoff_ms);
                    if self.radio.dtn_drain_timer.try_arm_earlier(now_ms, next_at) {
                        let _ = out.push(NodeOutput::SetTimer {
                            at_ms: next_at,
                            timer_id: TimerId::DtnDrain,
                        });
                    }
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
                        self.open_rx_listen(
                            now_ms,
                            self.cfg.working_freq_hz,
                            self.cfg.base_phy,
                            win_until,
                            false,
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
                if self.radio.discovery_until_ms == Some(until_ms) && now_ms >= until_ms {
                    self.maybe_enter_sleep(now_ms, out);
                }
            }
            TimerId::Custom {
                tag: TIMER_TAG_CTRL_PUMP,
                ..
            } => self.pump_queues(now_ms, out),
            TimerId::Custom {
                tag: TIMER_TAG_BODY_FETCH_TIMEOUT,
                arg,
            } => self.on_body_fetch_timeout(now_ms, arg as usize, out),
            TimerId::Custom {
                tag: TIMER_TAG_BACKBONE_START,
                ..
            } => self.on_backbone_window_start(now_ms, out),
            TimerId::Custom {
                tag: TIMER_TAG_BACKBONE_END,
                arg,
            } => self.on_backbone_window_end(now_ms, arg, out),
            TimerId::Custom {
                tag: TIMER_TAG_SYNC_SLOT_WAKE,
                ..
            } => {
                if !self.is_always_on()
                    && self.rendezvous.phase == RendezvousPhase::LocalWorkingSlot
                {
                    let rx_win = self
                        .cfg
                        .sync_schedule_tuning()
                        .clamped_leaf_slot_rx_window_ms();
                    self.open_rx_listen(
                        now_ms,
                        self.cfg.working_freq_hz,
                        self.cfg.base_phy,
                        now_ms.saturating_add(rx_win),
                        false,
                        out,
                    );
                }
            }
            TimerId::Custom {
                tag: TIMER_TAG_JOIN_ACK_REPLY,
                arg,
            } => {
                let dst_uid = arg as u32;
                let mut found = None;
                let mut i = 0;
                while i < self.radio.pending_join_acks.len() {
                    if let Some(p) = self.radio.pending_join_acks[i] {
                        if p.dst_uid == dst_uid {
                            found = Some(p);
                            self.radio.pending_join_acks[i] = None;
                            break;
                        }
                    }
                    i += 1;
                }
                if let Some(pending) = found {
                    self.emit_join_ack(now_ms, pending.dst_uid, pending.is_discovery, out);
                }
            }
            TimerId::Custom { .. } => {}
        }
    }

    pub(super) fn should_suppress_micro_pull_now(&self, now_ms: u64) -> bool {
        let bcn_interval_ms = self.cfg.beacon_interval_s.clamp(30, 600) * 1_000;
        let has_active_or_terminal_wake = self.leaf_sync.is_beacon_wake_armed(now_ms)
            || (self.cfg.sim.sim_duration_ms > 0
                && now_ms.saturating_add(bcn_interval_ms) >= self.cfg.sim.sim_duration_ms);
        let has_healthy_hilltop = self.leaf_sync.best_anchor_cell_id().is_some_and(|cid| {
            self.find_anchor_idx(CellId(cid)).is_some_and(|idx| {
                crate::discovery::is_hilltop_sync_healthy(
                    has_active_or_terminal_wake,
                    self.tracked_anchors[idx].last_heard_ms,
                    now_ms,
                    bcn_interval_ms,
                    self.tracked_anchors[idx].uplink_ewma_permille,
                    self.tracked_anchors[idx].alligator_cooldown_until_ms,
                )
            })
        });
        let has_recent_hilltop_beacon = self.leaf_sync.best_anchor_cell_id().is_some_and(|cid| {
            self.find_anchor_idx(CellId(cid)).is_some_and(|idx| {
                self.tracked_anchors[idx].last_heard_ms > 0
                    && now_ms.saturating_sub(self.tracked_anchors[idx].last_heard_ms)
                        <= bcn_interval_ms.saturating_mul(3)
            })
        });
        should_suppress_micro_pull(
            self.cfg.ma_suppress_when_hilltop_heard,
            has_healthy_hilltop,
            has_recent_hilltop_beacon,
        )
    }

    fn on_beacon_tick(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        if self.cfg.role == NodeRoleKind::BatteryLeaf {
            let Some(prev_bcn_wake_ms) = self.leaf_sync.try_consume_beacon_wake(now_ms) else {
                return;
            };
            let ppm = self.effective_sleep_clock_ppm(now_ms);
            let decision = self.rendezvous.evaluate_leaf_beacon_wake(
                now_ms,
                self.last_sync_ms,
                prev_bcn_wake_ms,
                self.cfg.beacon_interval_s,
                ppm,
            );
            self.reap_and_eval_power(now_ms);
            let (miss_expand_ms, proactive_sync) = match decision {
                crate::discovery::LeafBeaconWakeDecision::FailoverToDiscovery => {
                    self.stats.drift_sync_losses = self.stats.drift_sync_losses.saturating_add(1);
                    self.start_discovery_scan(now_ms, out);
                    return;
                }
                crate::discovery::LeafBeaconWakeDecision::Listen {
                    extra_window_ms,
                    proactive_cursor_sync,
                } => (extra_window_ms, proactive_cursor_sync),
            };
            let guard = (self.rendezvous.max_guard_ms as u64).min(MAX_SLOTTED_BEACON_GUARD_MS);
            let bcn_toa = phy_toa_ms_ceil(self.cfg.base_phy, BEACON_EXT_LEN) as u64;
            let win = bcn_toa
                .saturating_add(guard * 2)
                .saturating_add(120)
                .saturating_add(miss_expand_ms);
            self.open_rx_listen(
                now_ms,
                self.cfg.working_freq_hz,
                self.cfg.base_phy,
                now_ms.saturating_add(win),
                false,
                out,
            );
            if proactive_sync {
                if let Some(best_cid) = self.leaf_sync.best_anchor_cell_id() {
                    if let Some(a_idx) = self.find_anchor_idx(CellId(best_cid)) {
                        let in_cooldown =
                            self.tracked_anchors[a_idx].alligator_cooldown_until_ms > now_ms;
                        if !in_cooldown {
                            let known = self.tracked_anchors[a_idx].leaf_cursor;
                            let target = self.tracked_anchors[a_idx]
                                .last_known_head_seq
                                .max(known.saturating_add(1));
                            self.tracked_anchors[a_idx].pending_cursor_target_seq = target;
                            self.tracked_anchors[a_idx].sync_retry_count = 0;
                            let jitter = 80 + ((self.cfg.node_idx as u64 * 97) % 350);
                            let _ = out.push(NodeOutput::SetTimer {
                                at_ms: now_ms.saturating_add(win).saturating_add(jitter),
                                timer_id: TimerId::LeafCursorSync {
                                    peer_cell: CellId(best_cid),
                                    attempt: 0,
                                },
                            });
                        }
                    }
                }
            }
            self.schedule_next_slotted_beacon_wake(now_ms, out);
            return;
        }

        // MicroAnchor NEVER emits beacons!
        if self.cfg.role != NodeRoleKind::HilltopAnchor {
            return;
        }

        // Schedule next periodic BeaconTick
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

        let head_seq = self.mmr.head_seq;
        let allow_overlap = match self.cfg.region {
            SimRegime::Us915 => true,
            SimRegime::Eu868 => self.util_pct < 25,
            SimRegime::Unknown => false,
        };
        let overlap_idx = if allow_overlap {
            (self.cfg.tdma_overlap_beacons.clamp(1, 3) - 1) as usize
        } else {
            0
        };
        let latest_bcast = self.bcast_hist[0];
        let raw_base = self.bcast_hist[overlap_idx];
        let has_state_work = !self.state_plane.is_empty();
        let has_deferred_coalesce = !self.radio.pending_coalesce.is_empty()
            && self.cfg.coalesce_schedule.flushes_on_next_beacon();
        let bcast_base_seq = if self.cfg.enable_cell_tdma
            && (head_seq > latest_bcast
                || (allow_overlap && latest_bcast > raw_base)
                || has_deferred_coalesce)
        {
            Some(raw_base.max(head_seq.saturating_sub(self.cfg.bundle_burst_cap as u32)))
        } else if has_state_work {
            Some(head_seq)
        } else {
            None
        };
        self.last_beacon_emitted_ms = now_ms;
        self.last_beacon_had_post_bcast = bcast_base_seq.is_some();

        let mut ver_flags = if bcast_base_seq.is_some() {
            0x10 | FLAG_BEACON_POST_BCAST
        } else {
            0x10
        };
        if self.cfg.is_concentrator {
            ver_flags |= FLAG_BEACON_CONCENTRATOR;
        }
        let beacon = BeaconFrame {
            ver_flags,
            cell_id: self.cell_id.0,
            beacon_seq: self.next_beacon_seq,
            epoch: self.active_epoch,
            util_pct: self.util_pct,
            active_cnt: (head_seq & 0xFFFF) as u16,
            cell_state_fp: self.mmr.state_fp ^ self.state_plane.state_fp(),
            mac_trunc: 0xA5A5_5A5A,
            ext_mailbox_bloom: {
                let bm = if self.cfg.enable_sync_circuit {
                    self.mailbox_bloom.0 | self.cell_interest_bloom.0
                } else {
                    self.mailbox_bloom.0
                };
                if bm != 0 {
                    Some(bm)
                } else {
                    None
                }
            },
        };
        let mut bbuf = [0u8; BEACON_EXT_LEN];
        let blen = beacon.encode(&mut bbuf);

        self.send_beacon_frame(now_ms, &bbuf[..blen], bcast_base_seq, out);
    }

    fn on_discovery_beacon_tick(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        if !self.is_infra_role()
            || !self
                .radio
                .discovery_beacon_timer
                .try_fire_or_unarmed(now_ms)
        {
            return;
        }
        let interval_ms =
            crate::discovery::discovery_beacon_interval_ms(self.cfg.beacon_interval_s);
        let next_at = now_ms.saturating_add(interval_ms);
        if (self.cfg.sim.sim_duration_ms == 0 || next_at < self.cfg.sim.sim_duration_ms)
            && self.radio.discovery_beacon_timer.replace_arm(next_at)
        {
            let _ = out.push(NodeOutput::SetTimer {
                at_ms: next_at,
                timer_id: TimerId::DiscoveryBeaconTick,
            });
        }

        // Single-radio EU868 discovery time-sharing on h1.5 (868.1 MHz).
        // SX1302 concentrators already monitor 868.1 MHz simultaneously across their 8-ch bank!
        let disc_phy = self.discovery_phy();
        if self.cfg.region == SimRegime::Eu868 && !self.cfg.is_concentrator {
            let dwell = self.cfg.disc_dwell_ms.clamp(200, 2_000) as u64;
            let until_ms = now_ms.saturating_add(dwell);
            if self.open_rx_listen(
                now_ms,
                self.cfg.discovery_freq_hz,
                disc_phy,
                until_ms,
                true,
                out,
            ) {
                self.radio.discovery_until_ms = Some(until_ms);
                let _ = out.push(NodeOutput::SetTimer {
                    at_ms: until_ms,
                    timer_id: TimerId::EndDiscoveryWindow { until_ms },
                });
            }
        }

        // Only HilltopAnchor emits periodic DiscoveryAdvert; MicroAnchor listens for JoinReq
        if self.cfg.role == NodeRoleKind::HilltopAnchor {
            let bcn_interval_ms = self.cfg.beacon_interval_s.clamp(30, 600) * 1_000;
            let ms_until_bcn = if self.next_beacon_at_ms > now_ms {
                self.next_beacon_at_ms - now_ms
            } else {
                bcn_interval_ms
            };
            let adv = SignedDiscoveryAdvert {
                repeater_id: self.cell_id.0,
                working_freq_hz: self.cfg.working_freq_hz,
                working_phy: phy_to_code(self.cfg.base_phy) as u16,
                tdma_phase_ms: ms_until_bcn.min(u32::MAX as u64) as u32,
                frame_len_ms: bcn_interval_ms.min(u16::MAX as u64) as u16,
                epoch: self.active_epoch,
                pow_bits: required_pow_bits(self.util_pct),
                epoch_challenge: [1, 2, 3],
                cap_bitmap: 0x01,
                ed25519_sig: [0x5A; 64],
            };
            let mut body = [0u8; SIGNED_DISCOVERY_ADVERT_LEN];
            adv.encode(&mut body);
            let hdr = FrameHeader {
                msg_type: MsgType::DiscoveryAdvert as u8,
                proto_ver: 1,
                src_node: self.cfg.node_uid,
                dst_node: u32::MAX,
                epoch: self.active_epoch,
                flags_suite: 0x01,
                scope_id: None,
            };
            let mut frame = [0u8; MAX_INNER_MTU];
            if let Ok(len) = encode_frame(HeaderProfile::Baseline, &hdr, &body, &mut frame) {
                let _ = self.try_transmit_or_queue_ctrl(
                    now_ms,
                    PhyLeaseToken::Discovery,
                    true,
                    false,
                    TxTrafficClass::Discovery,
                    None,
                    &frame[..len],
                    out,
                );
            }
        }
    }
}
