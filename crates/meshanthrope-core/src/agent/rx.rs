use super::*;

/// Authorization from a decoded, addressed cursor request with work to send.
/// See design note 11, Cursor-pull PHY selection.
#[derive(Clone, Copy)]
pub(super) struct PeerTxLease {
    phy: PhyModulation,
    peer: NodeUid,
    until_ms: u64,
}

impl PeerTxLease {
    pub(super) fn is_live(self, now_ms: u64) -> bool {
        now_ms < self.until_ms
    }

    pub(super) fn authorized_phy(
        self,
        peer: Option<NodeUid>,
        now_ms: u64,
    ) -> Option<PhyModulation> {
        (peer == Some(self.peer) && self.is_live(now_ms)).then_some(self.phy)
    }

    pub(super) fn extend_after_chunk(&mut self, completed_at_ms: u64) {
        self.until_ms = self
            .until_ms
            .max(completed_at_ms.saturating_add(lease_window_ms(self.phy)));
    }
}

impl<const W: usize, H: CryptoHash> AnchorBeaconedAgent<W, H> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_radio_rx(
        &mut self,
        now_ms: u64,
        _freq_hz: u32,
        phy: PhyModulation,
        _rssi_dbm: i16,
        snr_db_x4: i16,
        bytes: &[u8],
        out: &mut dyn OutputSink,
    ) {
        if now_ms < self.cfg.join_time_ms {
            return;
        }
        if bytes.is_empty() || bytes.len() > MAX_INNER_MTU {
            return;
        }
        let allow_neg_sync = self.is_infra_role() || self.cfg.role == NodeRoleKind::MobileFerry;
        let rx_toa_ms = phy_toa_ms_ceil(phy, bytes.len()) as u64;
        self.record_airtime_for_util(now_ms, rx_toa_ms);

        // 1. Check for BeaconFrame (16/24/32 B with ver_flags high nibble 0x10)
        if matches!(
            bytes.len(),
            BEACON_MIN_LEN | BEACON_STD_LEN | BEACON_EXT_LEN
        ) && (bytes[0] & 0xF0) == 0x10
        {
            if let Ok(beacon) = BeaconFrame::decode(bytes) {
                self.on_rx_beacon(now_ms, snr_db_x4, &beacon, out);
            }
            return;
        }

        // 2. Decode FrameHeader (21 B Baseline)
        let Ok((hdr, body)) = decode_frame(HeaderProfile::Baseline, bytes) else {
            return;
        };
        if hdr.src_node == self.cfg.node_uid {
            return;
        }

        match MsgType::from_u8(hdr.msg_type) {
            Some(MsgType::DiscoveryAdvert) => {
                self.on_rx_discovery_advert(now_ms, snr_db_x4, &hdr, body, out);
            }
            Some(MsgType::JoinReq) => {
                self.on_rx_join_req(now_ms, snr_db_x4, &hdr, body, out);
            }
            Some(MsgType::JoinAck) => {
                self.on_rx_join_ack(now_ms, snr_db_x4, &hdr, body, out);
            }
            Some(MsgType::SyncCursorReq) => {
                self.on_rx_sync_cursor_req(now_ms, snr_db_x4, &hdr, body, out);
            }
            Some(MsgType::DataBundle) => {
                self.on_rx_data_bundle(now_ms, phy, snr_db_x4, &hdr, body, out);
            }
            Some(MsgType::NegSyncFrame) if allow_neg_sync => {
                self.on_rx_neg_sync(now_ms, snr_db_x4, &hdr, body, out);
            }
            Some(MsgType::DirectP2p) => {
                self.on_rx_direct_p2p(now_ms, snr_db_x4, &hdr, body, out);
            }
            Some(MsgType::AppUplink) => {
                self.on_rx_app_uplink(now_ms, snr_db_x4, &hdr, body, out);
            }
            _ => {}
        }
    }

    fn on_rx_beacon(
        &mut self,
        now_ms: u64,
        snr_db_x4: i16,
        beacon: &BeaconFrame,
        out: &mut dyn OutputSink,
    ) {
        if CellId(beacon.cell_id) == self.cell_id {
            return;
        }
        if beacon.util_pct > self.util_pct && self.forced_util_pct.is_none() {
            self.util_pct = beacon.util_pct.min(100);
        }

        // HilltopAnchor learns hilltop reachability/SNR via SignedDiscoveryAdvert (carries src_node uid)
        if self.cfg.role == NodeRoleKind::HilltopAnchor {
            return;
        }

        let Some(a_idx) = self.upsert_tracked_anchor(beacon.cell_id, 0, false) else {
            return;
        };
        self.tracked_anchors[a_idx].last_snr_db_x4 = SnrQuarterDb(snr_db_x4);
        self.tracked_anchors[a_idx].last_heard_ms = now_ms;
        self.tracked_anchors[a_idx].last_beacon_seq = beacon.beacon_seq;
        self.tracked_anchors[a_idx].last_beacon_at_ms = now_ms;
        let bcn_interval_ms = self.cfg.beacon_interval_s.clamp(30, 600) * 1_000;
        self.tracked_anchors[a_idx].next_beacon_at_ms = now_ms.saturating_add(bcn_interval_ms);
        self.tracked_anchors[a_idx].last_beacon_fp = beacon.cell_state_fp;
        if beacon.active_cnt > 0 {
            let cnt32 = beacon.active_cnt as u32;
            if cnt32 > self.tracked_anchors[a_idx].last_known_head_seq {
                self.tracked_anchors[a_idx].last_known_head_seq = cnt32;
            }
        }

        // MicroAnchor listening to HilltopAnchor beacon
        if self.cfg.role == NodeRoleKind::MicroAnchor {
            let up_ewma = self.tracked_anchors[a_idx].uplink_ewma_permille;
            let score = Self::anchor_score_x4(SnrQuarterDb(snr_db_x4), up_ewma);
            let update_up = match self.micro_upstream_cell_id {
                None => true,
                Some(cur_cid) => {
                    if cur_cid == beacon.cell_id {
                        false
                    } else if let Some(c_idx) = self.find_anchor_idx(CellId(cur_cid)) {
                        let cur_ewma = self.tracked_anchors[c_idx].uplink_ewma_permille;
                        let cur_sc = Self::anchor_score_x4(
                            self.tracked_anchors[c_idx].last_snr_db_x4,
                            cur_ewma,
                        );
                        (cur_ewma < 350 && up_ewma > cur_ewma + 150)
                            || score >= cur_sc + (self.cfg.anchor_hyst_db_x4 as i32)
                    } else {
                        true
                    }
                }
            };
            if update_up {
                self.micro_upstream_cell_id = Some(beacon.cell_id);
                let up_uid = self.tracked_anchors[a_idx].peer_uid;
                self.micro_policy = Some(MicroAnchorProxyPolicy::new_micro_anchor(
                    self.cfg.node_uid,
                    up_uid,
                ));
            }
            if self.micro_upstream_cell_id == Some(beacon.cell_id) {
                let known_seq = self.tracked_anchors[a_idx].leaf_cursor;
                if (beacon.active_cnt as u32) > known_seq {
                    let delay = 3_500 + ((self.cfg.node_idx as u64 * 271) % 6_000);
                    let _ = out.push(NodeOutput::SetTimer {
                        at_ms: now_ms.saturating_add(delay),
                        timer_id: TimerId::MicroAnchorUpstreamSync,
                    });
                } else if beacon.cell_state_fp != 0 {
                    self.ulp_cache.cached_state_fp = beacon.cell_state_fp;
                }
            }
            return;
        }

        // BatteryLeaf / MobileFerry handling HilltopAnchor beacon
        if matches!(
            self.power_state(),
            PowerState::DeepSleep | PowerState::PowerDown
        ) {
            let rec = restore_after_wake(
                &mut self.cold,
                &mut self.warm,
                WakeKind::DeepSleepWake,
                self.rtc_valid,
                now_ms / 1_000,
            );
            self.rendezvous.phase = rec.next_phase;
        }

        // Crystal/temp drift check across sleep interval
        let elapsed_s = (now_ms.saturating_sub(self.last_sync_ms) / 1_000) as u32;
        if self.rendezvous.phase == RendezvousPhase::LocalWorkingSlot
            && elapsed_s > 0
            && self.advance_crystal_drift_ms(now_ms, elapsed_s, out)
        {
            return;
        }

        // ULP beacon fingerprint offload check
        let drift_now = self.rendezvous.drift_accum_ms;
        let guard_now = self.rendezvous.max_guard_ms;
        let ulp_decision = evaluate_ulp_beacon_check(
            &mut self.ulp_cache,
            beacon,
            self.active_epoch,
            Some(self.cfg.node_uid as u64),
            drift_now,
            guard_now,
        );
        if matches!(ulp_decision, UlpWakeDecision::StayInLowPower) {
            self.stats.ulp_silent_skips = self.stats.ulp_silent_skips.saturating_add(1);
            self.last_sync_ms = now_ms;
            self.schedule_next_slotted_beacon_wake(now_ms, out);
            self.maybe_enter_sleep(now_ms, out);
            return;
        }

        self.stats.ulp_main_wakes = self.stats.ulp_main_wakes.saturating_add(1);
        self.last_sync_ms = now_ms;
        self.rtc_valid = true;
        self.disc_attempts = 0;
        self.rendezvous
            .record_beacon_lock(beacon.cell_id, beacon.epoch.max(1));
        self.warm.cached_working_cell = Some(WorkingCellLease {
            cell_id: beacon.cell_id,
            working_freq_hz: self.cfg.working_freq_hz,
            epoch: beacon.epoch.max(1),
            meta: TtlLeaseMeta {
                issued_at_s: now_ms / 1_000,
                ttl_s: MAX_WORKING_CELL_TTL_S,
            },
        });

        // Bidirectional anchor selection
        let up_ewma = self.tracked_anchors[a_idx].uplink_ewma_permille;
        let score = Self::anchor_score_x4(SnrQuarterDb(snr_db_x4), up_ewma);
        let update_anchor = match self.best_anchor_cell_id {
            None => true,
            Some(cur_cid) => {
                if cur_cid == beacon.cell_id {
                    true
                } else if let Some(c_idx) = self.find_anchor_idx(CellId(cur_cid)) {
                    let cur_ewma = self.tracked_anchors[c_idx].uplink_ewma_permille;
                    let cur_sc =
                        Self::anchor_score_x4(self.tracked_anchors[c_idx].last_snr_db_x4, cur_ewma);
                    let cur_cd = self.tracked_anchors[c_idx].alligator_cooldown_until_ms;
                    (cur_cd > now_ms
                        && self.tracked_anchors[a_idx].alligator_cooldown_until_ms <= now_ms)
                        || (cur_ewma < 350 && up_ewma > cur_ewma + 150)
                        || score >= cur_sc + (self.cfg.anchor_hyst_db_x4 as i32)
                } else {
                    true
                }
            }
        };
        if update_anchor {
            self.best_anchor_cell_id = Some(beacon.cell_id);
            self.ulp_cache.cell_id = beacon.cell_id;
        }
        self.schedule_next_slotted_beacon_wake(now_ms, out);
        let has_post_bcast = (beacon.ver_flags & FLAG_BEACON_POST_BCAST) != 0;
        if self.best_anchor_cell_id != Some(beacon.cell_id) {
            if has_post_bcast {
                self.open_rx_listen_kind(
                    now_ms,
                    self.cfg.working_freq_hz,
                    self.cfg.base_phy,
                    now_ms.saturating_add(1_500),
                    RxKind::PostBeaconSnoop,
                    out,
                );
            }
            return;
        }

        let known_seq = self.tracked_anchors[a_idx].leaf_cursor;
        let need_sync = (beacon.active_cnt as u32) > known_seq;

        if need_sync || has_post_bcast {
            if need_sync {
                let target_seq = beacon.active_cnt as u32;
                self.tracked_anchors[a_idx].pending_cursor_target_seq = target_seq;
                self.tracked_anchors[a_idx].sync_retry_count = 0;
            }

            let (snoop_ms, jitter_ms) = if self.cfg.enable_cell_tdma {
                let slot_hash = (self.cfg.node_uid as u64).wrapping_mul(2_654_435_761)
                    ^ (beacon.beacon_seq as u64).wrapping_mul(40_503);
                let slot_idx = slot_hash % 32;
                if has_post_bcast {
                    (2_200u64, 2_200 + slot_idx * 60)
                } else {
                    (1_500u64, 100 + slot_idx * 60)
                }
            } else {
                let excess = snr_db_x4
                    .saturating_sub(demod_snr_x4(self.cfg.base_phy))
                    .clamp(0, 220) as u64;
                let delay = self.cfg.cursor_backoff_base_ms
                    + ((220 - excess) * self.cfg.cursor_backoff_snr_scale_ms) / 4
                    + ((self.cfg.node_idx as u64 * 173 + beacon.beacon_seq as u64 * 43) % 700);
                (1_200u64, delay)
            };

            // Open RxListen window for PostBeaconBroadcast (even in one-way RX-only alligator state!)
            let rx_kind = if has_post_bcast {
                RxKind::PostBeaconSnoop
            } else {
                RxKind::Ordinary
            };
            self.open_rx_listen_kind(
                now_ms,
                self.cfg.working_freq_hz,
                self.cfg.base_phy,
                now_ms.saturating_add(snoop_ms),
                rx_kind,
                out,
            );

            // Only schedule SyncCursorReq if anchor is not in alligator cooldown and cursor lags
            let in_cooldown = self.tracked_anchors[a_idx].alligator_cooldown_until_ms > now_ms;
            if !in_cooldown && need_sync {
                let _ = out.push(NodeOutput::SetTimer {
                    at_ms: now_ms.saturating_add(jitter_ms),
                    timer_id: TimerId::LeafCursorSync {
                        peer_cell: CellId(beacon.cell_id),
                        attempt: 0,
                    },
                });
            }
        }
        if !need_sync && beacon.cell_state_fp != 0 {
            self.ulp_cache.cached_state_fp = beacon.cell_state_fp;
        }
    }

    pub(super) fn schedule_next_slotted_beacon_wake(
        &mut self,
        now_ms: u64,
        out: &mut dyn OutputSink,
    ) {
        if self.is_infra_role() {
            return;
        }
        if self.scheduled_beacon_wake_ms > now_ms {
            return;
        }
        let interval_ms = self.cfg.beacon_interval_s.clamp(30, 600) * 1_000;
        let guard = (self.rendezvous.max_guard_ms as u64).max(40);
        let min_t = now_ms.saturating_add(guard).saturating_add(60);
        let min_gap_ms = (interval_ms / 3).max(16_000);
        let spaced_floor = self.last_bcn_wake_ms.saturating_add(min_gap_ms).max(min_t);

        let mut best_anchor_next: Option<u64> = None;
        let mut earliest_spaced: Option<u64> = None;
        let mut i = 0;
        while i < MAX_TRACKED_ANCHORS {
            let a = &self.tracked_anchors[i];
            if a.occupied && !a.is_micro_anchor && a.next_beacon_at_ms > 0 {
                let raw_t = a.next_beacon_at_ms;
                let t = if raw_t <= min_t {
                    let steps = ((min_t - raw_t) / interval_ms).saturating_add(1);
                    raw_t.saturating_add(steps.saturating_mul(interval_ms))
                } else {
                    raw_t
                };
                if self.best_anchor_cell_id == Some(a.cell_id)
                    && best_anchor_next.is_none_or(|b| t < b)
                {
                    best_anchor_next = Some(t);
                }
                let t_spaced = if t < spaced_floor {
                    let steps = ((spaced_floor - t) / interval_ms).saturating_add(1);
                    t.saturating_add(steps.saturating_mul(interval_ms))
                } else {
                    t
                };
                if earliest_spaced.is_none_or(|e| t_spaced < e) {
                    earliest_spaced = Some(t_spaced);
                }
            }
            i += 1;
        }

        let target_bcn = match (best_anchor_next, earliest_spaced) {
            (Some(b), Some(e)) => b.min(e),
            (Some(b), None) => b,
            (None, Some(e)) => e,
            (None, None) => now_ms.saturating_add(interval_ms),
        };
        let wake_at = target_bcn
            .saturating_sub(guard)
            .saturating_sub(20)
            .max(now_ms.saturating_add(50));
        if self.cfg.sim_duration_ms == 0 || wake_at < self.cfg.sim_duration_ms {
            self.scheduled_beacon_wake_ms = wake_at;
            let _ = out.push(NodeOutput::SetTimer {
                at_ms: wake_at,
                timer_id: TimerId::BeaconTick,
            });
        }
    }

    fn on_rx_discovery_advert(
        &mut self,
        now_ms: u64,
        snr_db_x4: i16,
        hdr: &FrameHeader,
        body: &[u8],
        out: &mut dyn OutputSink,
    ) {
        if self.cfg.role == NodeRoleKind::HilltopAnchor {
            self.record_neighbor(hdr.src_node, true, snr_db_x4, now_ms);
            return;
        }
        let Ok(adv) = SignedDiscoveryAdvert::decode(body) else {
            return;
        };
        let is_ma = (adv.cap_bitmap & 0x02) != 0;
        if self.cfg.role == NodeRoleKind::MicroAnchor && is_ma {
            return; // Never chain MicroAnchor -> MicroAnchor
        }
        let interval_ms = self.cfg.beacon_interval_s.clamp(30, 600) * 1_000;
        let phase_ms = if adv.tdma_phase_ms > 0 && (adv.tdma_phase_ms as u64) <= interval_ms {
            adv.tdma_phase_ms as u64
        } else {
            interval_ms
        };
        if let Some(a_idx) = self.upsert_tracked_anchor(adv.repeater_id, hdr.src_node, is_ma) {
            self.tracked_anchors[a_idx].last_snr_db_x4 = SnrQuarterDb(snr_db_x4);
            self.tracked_anchors[a_idx].last_heard_ms = now_ms;
            if !is_ma {
                self.tracked_anchors[a_idx].next_beacon_at_ms = now_ms.saturating_add(phase_ms);
            }
        }
        if self.is_infra_role() {
            return;
        }
        if !is_ma && self.best_anchor_cell_id.is_none() {
            self.best_anchor_cell_id = Some(adv.repeater_id);
            self.ulp_cache.cell_id = adv.repeater_id;
            self.disc_attempts = 0;
            self.schedule_next_slotted_beacon_wake(now_ms, out);
        }
        if self.rendezvous.phase != RendezvousPhase::LocalWorkingSlot {
            self.last_sync_ms = now_ms;
            self.rtc_valid = true;
            self.disc_attempts = 0;
            self.rendezvous
                .record_beacon_lock(adv.repeater_id, adv.epoch.max(1));
            self.warm.cached_working_cell = Some(WorkingCellLease {
                cell_id: adv.repeater_id,
                working_freq_hz: adv.working_freq_hz,
                epoch: adv.epoch.max(1),
                meta: TtlLeaseMeta {
                    issued_at_s: now_ms / 1_000,
                    ttl_s: MAX_WORKING_CELL_TTL_S,
                },
            });
            if !is_ma {
                self.best_anchor_cell_id.get_or_insert(adv.repeater_id);
                self.ulp_cache.cell_id = adv.repeater_id;
                self.schedule_next_slotted_beacon_wake(now_ms, out);
            } else {
                self.best_micro_cell_id.get_or_insert(adv.repeater_id);
            }
            // Switch RxListen to working channel for initial sync
            let sync_delay = 90 + ((self.cfg.node_idx as u64 * 41) % 300);
            self.open_rx_listen(
                now_ms,
                self.cfg.working_freq_hz,
                self.cfg.base_phy,
                now_ms.saturating_add(sync_delay).saturating_add(1_500),
                false,
                out,
            );
            if let Some(a_idx) = self.find_anchor_idx(CellId(adv.repeater_id)) {
                let seen_head = self.tracked_anchors[a_idx].last_known_head_seq;
                let known = self.tracked_anchors[a_idx].leaf_cursor;
                if seen_head > known {
                    self.tracked_anchors[a_idx].pending_cursor_target_seq = seen_head;
                    let _ = out.push(NodeOutput::SetTimer {
                        at_ms: now_ms.saturating_add(sync_delay),
                        timer_id: TimerId::LeafCursorSync {
                            peer_cell: CellId(adv.repeater_id),
                            attempt: 0,
                        },
                    });
                }
            }
        }
    }

    fn on_rx_join_req(
        &mut self,
        now_ms: u64,
        snr_db_x4: i16,
        hdr: &FrameHeader,
        body: &[u8],
        out: &mut dyn OutputSink,
    ) {
        if !self.is_infra_role() || body.len() < 60 {
            return;
        }
        let target_id = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
        if target_id != 0 && CellId(target_id) != self.cell_id && hdr.dst_node != self.cfg.node_uid
        {
            return;
        }
        let sender_role = body[59];
        // Enforce MicroAnchor never chains with another MicroAnchor!
        if self.cfg.role == NodeRoleKind::MicroAnchor
            && (sender_role == NodeRoleKind::MicroAnchor as u8
                || sender_role == NodeRoleKind::HilltopAnchor as u8)
        {
            return;
        }
        // On US915, MicroAnchor ignores far-away untargeted broadcast JoinReq (1-hop local leaves only)
        if self.cfg.role == NodeRoleKind::MicroAnchor
            && self.cfg.region == SimRegime::Us915
            && target_id == 0
            && snr_db_x4 < demod_snr_x4(self.cfg.base_phy).saturating_add(8)
        {
            return;
        }
        let cap_bitmap = u32::from_le_bytes([body[55], body[56], body[57], body[58]]);
        let _ =
            self.join_admission
                .admit(hdr.src_node, RepTier::PowBacked, now_ms / 1_000, cap_bitmap);
        self.record_neighbor(hdr.src_node, false, snr_db_x4, now_ms);

        // Reply with JoinAck (24 B body -> 45 B frame)
        let interval_ms = self.cfg.beacon_interval_s.clamp(30, 600) * 1_000;
        let ms_until_bcn =
            if self.cfg.role == NodeRoleKind::HilltopAnchor && self.next_beacon_at_ms > now_ms {
                self.next_beacon_at_ms - now_ms
            } else {
                interval_ms
            };
        let mut ack_body = [0u8; 24];
        ack_body[0..4].copy_from_slice(&self.cell_id.0.to_le_bytes());
        ack_body[4..8].copy_from_slice(&self.cfg.working_freq_hz.to_le_bytes());
        ack_body[8..10].copy_from_slice(&(phy_to_code(self.cfg.base_phy) as u16).to_le_bytes());
        ack_body[10..14].copy_from_slice(&(ms_until_bcn.min(u32::MAX as u64) as u32).to_le_bytes());
        ack_body[14..16].copy_from_slice(&self.active_epoch.to_le_bytes());
        ack_body[16..20].copy_from_slice(&MAX_WORKING_CELL_TTL_S.to_le_bytes());
        ack_body[20..24].copy_from_slice(&self.mmr.head_seq.to_le_bytes());

        let flags_suite = if self.cfg.role == NodeRoleKind::MicroAnchor {
            0x01 | FLAG_SYNC_SENDER_MICRO_ANCHOR
        } else {
            0x01
        };
        let ack_hdr = FrameHeader {
            msg_type: MsgType::JoinAck as u8,
            proto_ver: 1,
            src_node: self.cfg.node_uid,
            dst_node: hdr.src_node,
            epoch: self.active_epoch,
            flags_suite,
            scope_id: None,
        };
        let mut frame = [0u8; MAX_INNER_MTU];
        if let Ok(len) = encode_frame(HeaderProfile::Baseline, &ack_hdr, &ack_body, &mut frame) {
            let _ = self.try_transmit_frame(
                now_ms,
                PhyLeaseToken::Discovery,
                true,
                false,
                TxTrafficClass::Discovery,
                Some(hdr.src_node),
                &frame[..len],
                out,
            );
        }
    }

    fn on_rx_join_ack(
        &mut self,
        now_ms: u64,
        snr_db_x4: i16,
        hdr: &FrameHeader,
        body: &[u8],
        out: &mut dyn OutputSink,
    ) {
        if self.is_infra_role() || body.len() < 24 {
            return;
        }
        if hdr.dst_node != self.cfg.node_uid && hdr.dst_node != u32::MAX {
            return;
        }
        let cell_id = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
        let working_freq_hz = u32::from_le_bytes([body[4], body[5], body[6], body[7]]);
        let ms_until_bcn = u32::from_le_bytes([body[10], body[11], body[12], body[13]]) as u64;
        let active_epoch = u16::from_le_bytes([body[14], body[15]]).max(1);
        let head_seq = u32::from_le_bytes([body[20], body[21], body[22], body[23]]);
        let is_ma = (hdr.flags_suite & FLAG_SYNC_SENDER_MICRO_ANCHOR) != 0;

        let Some(a_idx) = self.upsert_tracked_anchor(cell_id, hdr.src_node, is_ma) else {
            return;
        };
        self.tracked_anchors[a_idx].last_snr_db_x4 = SnrQuarterDb(snr_db_x4);
        self.tracked_anchors[a_idx].last_heard_ms = now_ms;
        if head_seq > self.tracked_anchors[a_idx].last_known_head_seq {
            self.tracked_anchors[a_idx].last_known_head_seq = head_seq;
        }
        let bcn_interval_ms = self.cfg.beacon_interval_s.clamp(30, 600) * 1_000;
        if !is_ma {
            let phase_ms = if ms_until_bcn > 0 && ms_until_bcn <= bcn_interval_ms {
                ms_until_bcn
            } else {
                bcn_interval_ms
            };
            self.tracked_anchors[a_idx].next_beacon_at_ms = now_ms.saturating_add(phase_ms);
        }

        self.last_sync_ms = now_ms;
        self.rtc_valid = true;
        self.disc_attempts = 0;
        self.rendezvous.record_beacon_lock(cell_id, active_epoch);
        self.warm.cached_working_cell = Some(WorkingCellLease {
            cell_id,
            working_freq_hz,
            epoch: active_epoch,
            meta: TtlLeaseMeta {
                issued_at_s: now_ms / 1_000,
                ttl_s: MAX_WORKING_CELL_TTL_S,
            },
        });

        if is_ma {
            if self.best_micro_cell_id.is_none() {
                self.best_micro_cell_id = Some(cell_id);
                let grace = if self.best_anchor_cell_id.is_none() {
                    22_000 + ((self.cfg.node_idx as u64 * 173) % 5_000)
                } else {
                    (self.cfg.upstream_sync_interval_s.clamp(5, 60) * 1_000).max(20_000)
                };
                if self.cfg.sim_duration_ms == 0
                    || now_ms.saturating_add(grace) < self.cfg.sim_duration_ms
                {
                    let _ = out.push(NodeOutput::SetTimer {
                        at_ms: now_ms.saturating_add(grace),
                        timer_id: TimerId::MicroAnchorPull {
                            peer_cell: CellId(cell_id),
                            attempt: 0,
                            periodic: true,
                        },
                    });
                }
            }
        } else {
            self.best_anchor_cell_id.get_or_insert(cell_id);
            self.ulp_cache.cell_id = cell_id;
            self.schedule_next_slotted_beacon_wake(now_ms, out);
        }

        let known = self.tracked_anchors[a_idx].leaf_cursor;
        if head_seq > known {
            self.tracked_anchors[a_idx].pending_cursor_target_seq = head_seq;
            self.open_rx_listen(
                now_ms,
                self.cfg.working_freq_hz,
                self.cfg.base_phy,
                now_ms.saturating_add(1_800),
                false,
                out,
            );
            let _ = out.push(NodeOutput::SetTimer {
                at_ms: now_ms.saturating_add(100),
                timer_id: if is_ma {
                    TimerId::MicroAnchorPull {
                        peer_cell: CellId(cell_id),
                        attempt: 0,
                        periodic: false,
                    }
                } else {
                    TimerId::LeafCursorSync {
                        peer_cell: CellId(cell_id),
                        attempt: 0,
                    }
                },
            });
        }
    }

    fn on_rx_sync_cursor_req(
        &mut self,
        now_ms: u64,
        snr_db_x4: i16,
        hdr: &FrameHeader,
        body: &[u8],
        out: &mut dyn OutputSink,
    ) {
        if !self.is_infra_role() {
            return;
        }
        let Ok(req) = SyncCursorReq::decode_body(body) else {
            return;
        };
        if CellId(req.cell_id) != self.cell_id && hdr.dst_node != self.cfg.node_uid {
            return;
        }
        self.record_neighbor(hdr.src_node, false, snr_db_x4, now_ms);

        let is_micro_pull = (hdr.flags_suite & FLAG_SYNC_MICRO_ANCHOR_PULL) != 0;
        let sender_is_ma = (hdr.flags_suite & FLAG_SYNC_SENDER_MICRO_ANCHOR) != 0;
        let requested_phy = code_to_phy(hdr.flags_suite & 0x07, self.cfg.base_phy);

        if self.cfg.role == NodeRoleKind::MicroAnchor {
            let Some(policy) = self.micro_policy.as_ref() else {
                return;
            };
            let sender_role = if sender_is_ma {
                NodeRoleKind::MicroAnchor
            } else {
                NodeRoleKind::BatteryLeaf
            };
            if policy
                .validate_unicast_pull(sender_role, 0, MsgType::SyncCursorReq, false, Some(&req))
                .is_err()
            {
                return;
            }
        }

        // 350 ms coalesced fallback window on HilltopAnchor
        if self.cfg.enable_cell_tdma
            && !is_micro_pull
            && requested_phy == self.cfg.base_phy
            && self.cfg.role == NodeRoleKind::HilltopAnchor
        {
            match &mut self.radio.pending_coalesce {
                None => {
                    self.radio.pending_coalesce = Some((req.last_seq, hdr.src_node));
                    let _ = out.push(NodeOutput::SetTimer {
                        at_ms: now_ms.saturating_add(350),
                        timer_id: TimerId::FlushCoalescedSync,
                    });
                }
                Some((min_seq, _)) => {
                    *min_seq = (*min_seq).min(req.last_seq);
                }
            }
            return;
        }

        let burst_cap = if self.cfg.role == NodeRoleKind::MicroAnchor {
            self.cfg.ma_bundle_burst_cap
        } else {
            self.cfg.bundle_burst_cap
        };
        let head = self.mmr.head_seq;
        if head <= req.last_seq {
            return;
        }
        let phy_token = if requested_phy == self.cfg.base_phy {
            PhyLeaseToken::Base
        } else if hdr.dst_node == self.cfg.node_uid
            && hdr.src_node != 0
            && hdr.src_node != u32::MAX
            && is_micro_pull
        {
            PhyLeaseToken::Peer(PeerTxLease {
                phy: requested_phy,
                peer: NodeUid(hdr.src_node),
                until_ms: now_ms.saturating_add(lease_window_ms(requested_phy)),
            })
        } else {
            self.stats.phy_lease_rejected = self.stats.phy_lease_rejected.saturating_add(1);
            return;
        };
        let _ = self.start_bundle_burst(
            now_ms,
            req.last_seq,
            head,
            burst_cap,
            hdr.src_node,
            phy_token,
            is_micro_pull,
            out,
        );
    }

    fn refresh_rx_lease(&mut self, now_ms: u64, phy: PhyModulation, out: &mut dyn OutputSink) {
        let Some(mut lease) = self.radio.rx_lease() else {
            return;
        };
        lease.until_ms = lease
            .until_ms
            .max(now_ms.saturating_add(lease_window_ms(phy)));
        if self.open_rx_listen(
            now_ms,
            self.cfg.working_freq_hz,
            phy,
            lease.until_ms,
            false,
            out,
        ) {
            self.radio.set_rx_lease(Some(lease));
        }
    }

    fn on_rx_data_bundle(
        &mut self,
        now_ms: u64,
        phy: PhyModulation,
        snr_db_x4: i16,
        hdr: &FrameHeader,
        body: &[u8],
        out: &mut dyn OutputSink,
    ) {
        let always_on = self.is_infra_role();
        let is_hilltop = self.cfg.role == NodeRoleKind::HilltopAnchor;
        let is_micro = self.cfg.role == NodeRoleKind::MicroAnchor;
        let is_leaf = self.cfg.role == NodeRoleKind::BatteryLeaf;
        let track_mmr = always_on || self.cfg.role == NodeRoleKind::MobileFerry;
        let Ok(bh) = DataBundleHeader::decode(body) else {
            return;
        };
        let is_target = hdr.dst_node == self.cfg.node_uid;
        let is_broadcast = hdr.dst_node == u32::MAX;
        let is_inter_anchor = (hdr.flags_suite & FLAG_BUNDLE_INTER_ANCHOR) != 0;
        let is_micro_pull = (hdr.flags_suite & FLAG_BUNDLE_MICRO_ANCHOR_PULL) != 0;
        let is_sparse_fallback = (hdr.flags_suite & FLAG_BUNDLE_SPARSE_FALLBACK) != 0;
        let is_uplink = (hdr.flags_suite & FLAG_BUNDLE_UPLINK) != 0;
        let at_head = (hdr.flags_suite & FLAG_BUNDLE_AT_HEAD) != 0;

        self.record_neighbor(hdr.src_node, false, snr_db_x4, now_ms);

        // If target leaf received DataBundle reply to its SyncCursorReq, reward uplink EWMA
        if (is_target || is_broadcast) && !is_inter_anchor && !is_uplink {
            if let Some(a_idx) = self.upsert_tracked_anchor(bh.cell_id, hdr.src_node, is_micro_pull)
            {
                self.tracked_anchors[a_idx].last_snr_db_x4 = SnrQuarterDb(snr_db_x4);
                self.tracked_anchors[a_idx].last_heard_ms = now_ms;
                if self.tracked_anchors[a_idx]
                    .pending_cursor_tx
                    .take()
                    .is_some()
                {
                    self.tracked_anchors[a_idx].sync_retry_count = 0;
                    self.reward_uplink_ewma(bh.cell_id);
                }
            }
        }

        let leased_response = is_target
            && !is_uplink
            && !is_inter_anchor
            && self.radio.rx_lease().is_some_and(|lease| {
                lease.peer == NodeUid(hdr.src_node) && lease.phy == phy && lease.until_ms > now_ms
            });
        if self.cfg.enable_cell_tdma
            && phy == self.cfg.base_phy
            && !is_inter_anchor
            && !is_uplink
            && is_leaf
            && !at_head
        {
            self.open_rx_listen(
                now_ms,
                self.cfg.working_freq_hz,
                self.cfg.base_phy,
                now_ms.saturating_add(450),
                false,
                out,
            );
        }

        // Single-frame DataBundles (unchunked or total_chunks == 1) bypass reassembler slots
        let single_chunk_raw: Option<(&[u8], u16)> = if (bh.flags & crate::codec::FLAG_CHUNKED) == 0
        {
            Some((&body[crate::codec::DATA_BUNDLE_HDR_LEN..], 0))
        } else {
            let Ok(ch) =
                crate::codec::ChunkHeader::decode(&body[crate::codec::DATA_BUNDLE_HDR_LEN..])
            else {
                return;
            };
            if ch.total_chunks == 0 || ch.chunk_idx >= ch.total_chunks {
                return;
            }
            if ch.total_chunks == 1 {
                Some((
                    &body[crate::codec::DATA_BUNDLE_HDR_LEN + crate::codec::CHUNK_HDR_LEN..],
                    ch.bundle_id,
                ))
            } else {
                None
            }
        };

        let raw: &[u8] = if let Some((direct, _)) = single_chunk_raw {
            direct
        } else {
            // Find or allocate reassembler slot (bounded MAX_ACTIVE_REASSEMBLERS = 4)
            let bundle_id =
                crate::codec::ChunkHeader::decode(&body[crate::codec::DATA_BUNDLE_HDR_LEN..])
                    .map(|c| c.bundle_id)
                    .unwrap_or(0);
            let slot_idx = {
                let mut found = None;
                let mut free = None;
                let mut oldest = 0usize;
                let mut i = 0;
                while i < MAX_ACTIVE_REASSEMBLERS {
                    if self.reassemblers[i].occupied
                        && self.reassemblers[i].bundle_id == bundle_id
                        && self.reassemblers[i].sender_uid == hdr.src_node
                    {
                        found = Some(i);
                        break;
                    }
                    if !self.reassemblers[i].occupied && free.is_none() {
                        free = Some(i);
                    }
                    if self.reassemblers[i].last_used_ms < self.reassemblers[oldest].last_used_ms {
                        oldest = i;
                    }
                    i += 1;
                }
                let idx = found.or(free).unwrap_or(oldest);
                if found.is_none() {
                    self.reassemblers[idx].occupied = true;
                    self.reassemblers[idx].bundle_id = bundle_id;
                    self.reassemblers[idx].sender_uid = hdr.src_node;
                    self.reassemblers[idx].reasm.reset();
                }
                self.reassemblers[idx].last_used_ms = now_ms;
                idx
            };

            match self.reassemblers[slot_idx].reasm.ingest_body(body) {
                Ok(Some(_)) => {}
                Ok(None) => {
                    if leased_response {
                        self.refresh_rx_lease(now_ms, phy, out);
                    }
                    return;
                }
                Err(_) => return,
            }
            self.reassemblers[slot_idx].reasm.reassembled_bytes()
        };

        // Unpack items strictly from wire bytes
        if raw.len() < 7 {
            return;
        }
        let batch_end_seq = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let cnt = u16::from_le_bytes([raw[4], raw[5]]) as usize;
        let pad = raw[6] as usize;
        let stride = 4usize.saturating_add(pad);
        let mut unpacked = [CompactItemMeta::EMPTY; 24];
        let mut unpacked_cnt = 0usize;
        let mut pos = 7usize;
        while unpacked_cnt < cnt && unpacked_cnt < 24 && pos + 4 <= raw.len() {
            let eid = u32::from_le_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]);
            let (origin_uid, ts_delta_ms, pf) = if pad == 8 && pos + 12 <= raw.len() {
                let ts_prio =
                    u32::from_le_bytes([raw[pos + 8], raw[pos + 9], raw[pos + 10], raw[pos + 11]]);
                let (ts, pf) = crate::codec::unpack_ts_prio(ts_prio);
                (
                    u32::from_le_bytes([raw[pos + 4], raw[pos + 5], raw[pos + 6], raw[pos + 7]]),
                    ts,
                    pf,
                )
            } else if pad >= 9 && pos + 13 <= raw.len() {
                (
                    u32::from_le_bytes([raw[pos + 4], raw[pos + 5], raw[pos + 6], raw[pos + 7]]),
                    u32::from_le_bytes([raw[pos + 8], raw[pos + 9], raw[pos + 10], raw[pos + 11]]),
                    raw[pos + 12],
                )
            } else {
                (
                    hdr.src_node,
                    (now_ms as u32).min(MAX_EPOCH_TS_DELTA_MS.saturating_sub(1)),
                    priority_to_u8(Priority::P1Standard),
                )
            };
            unpacked[unpacked_cnt] = CompactItemMeta {
                event_id: eid,
                origin_uid,
                ts_delta_ms,
                priority_flags: pf,
                occupied: true,
            };
            unpacked_cnt += 1;
            pos = pos.saturating_add(stride);
        }

        // Mailbox anti-DoS enforcement on HilltopAnchor for leaf uplinks
        if is_hilltop && is_uplink && unpacked_cnt > 0 {
            let tier = if hdr.src_node == 0xDEAD_BEEF {
                RepTier::Unverified
            } else {
                RepTier::Allowlisted
            };
            let is_p0 = u8_to_priority(unpacked[0].priority_flags) == Priority::P0Sos;
            if !insert_mailbox_generic(
                &mut self.mailbox,
                hdr.src_node,
                hdr.dst_node as u64,
                is_p0,
                tier,
            ) {
                self.stats.spam_rejected = self.stats.spam_rejected.saturating_add(1);
                return;
            }
            if hdr.dst_node != u32::MAX && hdr.dst_node != 0 {
                self.mailbox_bloom.insert(hdr.dst_node as u64);
            }
        }

        // Contiguous batch cursor advancement (never skips an unreceived earlier batch!)
        if batch_end_seq > 0
            && !is_inter_anchor
            && !is_uplink
            && (!is_sparse_fallback || is_target)
            && !is_hilltop
        {
            if let Some(a_idx) = self.upsert_tracked_anchor(bh.cell_id, hdr.src_node, is_micro_pull)
            {
                let mut cur = self.tracked_anchors[a_idx].leaf_cursor;
                if batch_end_seq > cur && bh.base_seq <= batch_end_seq {
                    // Insert (bh.base_seq, batch_end_seq) into bounded pending_batches
                    let mut inserted = false;
                    let mut p = 0;
                    while p < 8 {
                        if self.tracked_anchors[a_idx].pending_batches[p] == (0, 0) {
                            self.tracked_anchors[a_idx].pending_batches[p] =
                                (bh.base_seq, batch_end_seq);
                            inserted = true;
                            break;
                        }
                        p += 1;
                    }
                    if !inserted {
                        // Replace entry with largest b_start so earliest contiguous batch is never evicted
                        let mut max_p = 0usize;
                        let mut q = 1;
                        while q < 8 {
                            if self.tracked_anchors[a_idx].pending_batches[q].0
                                > self.tracked_anchors[a_idx].pending_batches[max_p].0
                            {
                                max_p = q;
                            }
                            q += 1;
                        }
                        if bh.base_seq < self.tracked_anchors[a_idx].pending_batches[max_p].0 {
                            self.tracked_anchors[a_idx].pending_batches[max_p] =
                                (bh.base_seq, batch_end_seq);
                        }
                    }

                    // Advance strictly contiguously (bounded to 8 rounds)
                    let mut round = 0;
                    while round < 8 {
                        let mut best_next: Option<u32> = None;
                        let mut b = 0;
                        while b < 8 {
                            let (b_start, b_end) = self.tracked_anchors[a_idx].pending_batches[b];
                            if b_end > cur && b_start <= cur {
                                best_next = Some(best_next.map_or(b_end, |m| m.max(b_end)));
                            }
                            b += 1;
                        }
                        if let Some(nxt) = best_next {
                            cur = nxt;
                        } else {
                            break;
                        }
                        round += 1;
                    }
                    let mut c = 0;
                    while c < 8 {
                        if self.tracked_anchors[a_idx].pending_batches[c].1 <= cur {
                            self.tracked_anchors[a_idx].pending_batches[c] = (0, 0);
                        }
                        c += 1;
                    }
                    self.tracked_anchors[a_idx].leaf_cursor = cur;
                    if at_head && cur >= batch_end_seq {
                        self.tracked_anchors[a_idx].last_known_head_seq = cur;
                        if self.tracked_anchors[a_idx].last_beacon_fp != 0
                            && (self.best_anchor_cell_id == Some(bh.cell_id)
                                || self.micro_upstream_cell_id == Some(bh.cell_id))
                        {
                            self.ulp_cache.cached_state_fp =
                                self.tracked_anchors[a_idx].last_beacon_fp;
                        }
                        if leased_response
                            && self.radio.ctrl.rx_kind() == Some(RxKind::PostBeaconSnoop)
                        {
                            self.open_rx_listen(
                                now_ms,
                                self.cfg.working_freq_hz,
                                self.cfg.base_phy,
                                self.radio.rx_until_ms(),
                                false,
                                out,
                            );
                        }
                        if is_leaf
                            && is_target
                            && self.radio.ctrl.rx_kind() == Some(RxKind::Ordinary)
                        {
                            self.finish_rx_listen(now_ms, out);
                        }
                    } else if leased_response {
                        self.refresh_rx_lease(now_ms, phy, out);
                    }
                }
            }
        }

        // Deliver items & update local MMR/Negentropy on relays/ferries
        let mut u = 0;
        while u < unpacked_cnt {
            self.emit_app_deliver_once(unpacked[u].event_id, out);
            u += 1;
        }
        let mut last_seq = self.mmr.head_seq;
        if track_mmr {
            let mut m = 0;
            while m < unpacked_cnt {
                let it = unpacked[m];
                let prio = u8_to_priority(it.priority_flags);
                let is_pli = (it.priority_flags & ITEM_FLAG_IS_PLI) != 0;
                last_seq = self.record_item_in_mmr(
                    it.event_id,
                    it.origin_uid,
                    it.ts_delta_ms,
                    prio,
                    is_pli,
                );
                m += 1;
            }
        }

        // Uplink handling on HilltopAnchor / MicroAnchor
        if always_on && is_uplink && unpacked_cnt > 0 {
            if self.cfg.enable_uplink_ack
                && is_target
                && matches!(
                    u8_to_priority(unpacked[0].priority_flags),
                    Priority::P0Sos | Priority::P1Standard
                )
            {
                self.send_link_ack(
                    now_ms,
                    hdr.src_node,
                    unpacked[0].event_id,
                    last_seq,
                    false,
                    out,
                );
            }

            if is_hilltop {
                let min_gap = self
                    .cfg
                    .inter_anchor_sync_interval_s
                    .saturating_mul(1_000)
                    .max(6_000);
                if now_ms.saturating_sub(self.last_inter_anchor_sync_ms) >= min_gap {
                    self.last_inter_anchor_sync_ms = now_ms;
                    let delay = 300 + ((self.cfg.node_idx as u64 * 430) % 2_000);
                    let _ = out.push(NodeOutput::SetTimer {
                        at_ms: now_ms.saturating_add(delay),
                        timer_id: TimerId::InterAnchorSync,
                    });
                }
            } else if is_micro && is_target {
                // MicroAnchor forwards opaque uplink 1-hop to upstream HilltopAnchor (never to another MicroAnchor!)
                let sender_is_anchor = self
                    .find_anchor_idx_by_uid(hdr.src_node)
                    .is_some_and(|idx| self.tracked_anchors[idx].cell_id == bh.cell_id);
                if !sender_is_anchor {
                    if let Some(up_cid) = self.micro_upstream_cell_id {
                        let up_uid = self
                            .find_anchor_idx(CellId(up_cid))
                            .map(|idx| self.tracked_anchors[idx].peer_uid)
                            .unwrap_or(up_cid);
                        let _ = self.start_bundle_burst(
                            now_ms,
                            last_seq.saturating_sub(1),
                            last_seq,
                            1,
                            up_uid,
                            PhyLeaseToken::Base,
                            false,
                            out,
                        );
                    }
                }
            }
        }
    }

    fn on_rx_neg_sync(
        &mut self,
        now_ms: u64,
        snr_db_x4: i16,
        hdr: &FrameHeader,
        body: &[u8],
        out: &mut dyn OutputSink,
    ) {
        if !self.is_infra_role() && self.cfg.role != NodeRoleKind::MobileFerry {
            return;
        }
        if hdr.dst_node != self.cfg.node_uid && hdr.dst_node != u32::MAX {
            return;
        }
        if body.len() < 7 || body[6] != NEGENTROPY_VERSION {
            return;
        }
        let lo_ts = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
        let depth = body[4];
        let neg_body = &body[6..];
        let is_inter_anchor = (hdr.flags_suite & FLAG_NEG_INTER_ANCHOR) != 0;
        let is_ferry = (hdr.flags_suite & FLAG_NEG_FERRY) != 0;

        self.record_neighbor(hdr.src_node, is_inter_anchor, snr_db_x4, now_ms);

        if neg_body.len() >= 9 && neg_body[7] == NegMode::IdList as u8 {
            let mut peer_ids = [[0u8; 16]; 12];
            let Ok((ub_ms, id_cnt)) = decode_neg_mode2(neg_body, &mut peer_ids) else {
                return;
            };
            let sub_hi = (ub_ms as u32).clamp(lo_ts.saturating_add(1), MAX_EPOCH_TS_DELTA_MS);
            let mut missing_from_dst = [[0u8; 16]; 24];
            let mut needed_by_src = [[0u8; 16]; 24];
            let (miss_cnt, need_cnt) = if self.neg.is_empty() {
                (id_cnt.min(missing_from_dst.len()), 0)
            } else {
                self.neg.diff_mode2_ids(
                    lo_ts,
                    sub_hi,
                    &peer_ids[..id_cnt],
                    &mut missing_from_dst,
                    &mut needed_by_src,
                )
            };
            if need_cnt > 0 {
                let mut eids = [0u32; 24];
                let take = need_cnt.min(24);
                let mut i = 0;
                while i < take {
                    eids[i] = u32::from_le_bytes([
                        needed_by_src[i][0],
                        needed_by_src[i][1],
                        needed_by_src[i][2],
                        needed_by_src[i][3],
                    ]);
                    i += 1;
                }
                self.begin_burst(
                    hdr.src_node,
                    PhyLeaseToken::Base,
                    is_inter_anchor,
                    !is_inter_anchor && self.cfg.role == NodeRoleKind::HilltopAnchor,
                    BurstProgress::NegentropyPush {
                        eids,
                        count: take as u8,
                        pos: 0,
                    },
                );
                self.pump_burst_frame(now_ms, out);
            }
            if miss_cnt == 0 && need_cnt == 0 && !self.neg.is_empty() {
                let full_fp = self.neg.fingerprint_range(0, u32::MAX, &self.crypto);
                let mut k = 0;
                while k < MAX_NEIGHBORS {
                    if self.neighbors[k].occupied && self.neighbors[k].uid == hdr.src_node {
                        self.neighbors[k].peer_neg_fp = full_fp;
                        break;
                    }
                    k += 1;
                }
            }
            if miss_cnt > 0 && depth < 2 {
                self.send_neg_sync_frame(
                    now_ms,
                    lo_ts,
                    sub_hi,
                    &[0xFF; 16],
                    depth.saturating_add(1),
                    hdr.src_node,
                    is_inter_anchor,
                    is_ferry,
                    true,
                    out,
                );
            }
        } else {
            let mut ranges = [NegRangeFp::ZERO; 8];
            let Ok((wire_lo_ts, wire_lo_p, r_cnt)) =
                decode_neg_mode1_with_skip(neg_body, &mut ranges)
            else {
                return;
            };
            let mut cur_ts = wire_lo_ts;
            let mut cur_p = wire_lo_p;
            let mut mismatches = [(0u32, 0u32, [0u8; 16]); 8];
            let mut m_cnt = 0usize;
            let mut r = 0;
            let neg_empty = self.neg.is_empty();
            while r < r_cnt {
                let fp = if neg_empty {
                    [0u8; 16]
                } else {
                    self.neg.fingerprint_range_bound(
                        cur_ts,
                        cur_p,
                        ranges[r].upper_ts_delta_ms,
                        ranges[r].id_prefix,
                        &self.crypto,
                    )
                };
                if fp != ranges[r].fingerprint && m_cnt < 8 {
                    let sub_hi = ranges[r].upper_ts_delta_ms.max(cur_ts.saturating_add(1));
                    mismatches[m_cnt] = (cur_ts, sub_hi, ranges[r].fingerprint);
                    m_cnt += 1;
                }
                cur_ts = ranges[r].upper_ts_delta_ms;
                cur_p = ranges[r].id_prefix;
                r += 1;
            }
            if m_cnt > 0 && depth < 3 {
                let mut m = 0;
                while m < m_cnt && m < 2 {
                    self.send_neg_sync_frame(
                        now_ms,
                        mismatches[m].0,
                        mismatches[m].1,
                        &mismatches[m].2,
                        depth.saturating_add(1),
                        hdr.src_node,
                        is_inter_anchor,
                        is_ferry,
                        true,
                        out,
                    );
                    m += 1;
                }
            }
        }
    }

    fn on_rx_direct_p2p(
        &mut self,
        now_ms: u64,
        snr_db_x4: i16,
        hdr: &FrameHeader,
        body: &[u8],
        out: &mut dyn OutputSink,
    ) {
        if body.is_empty() {
            return;
        }
        self.record_neighbor(hdr.src_node, false, snr_db_x4, now_ms);
        match body[0] {
            DIRECT_P2P_SUBTYPE_DATA if body.len() >= crate::codec::DIRECT_P2P_DATA_HDR_LEN => {
                if hdr.dst_node != self.cfg.node_uid && hdr.dst_node != u32::MAX {
                    return;
                }
                let event_id = u32::from_le_bytes([body[1], body[2], body[3], body[4]]);
                self.emit_app_deliver_once(event_id, out);
                self.send_link_ack(now_ms, hdr.src_node, event_id, 0, true, out);
            }
            DIRECT_P2P_SUBTYPE_LINK_ACK if body.len() >= 9 => {
                let is_target = hdr.dst_node == self.cfg.node_uid;
                let event_id = u32::from_le_bytes([body[1], body[2], body[3], body[4]]);
                let head_seq = u32::from_le_bytes([body[5], body[6], body[7], body[8]]);
                if is_target {
                    self.mark_uplink_acked(event_id);
                    if now_ms >= self.radio.rx_until_ms() {
                        self.maybe_enter_sleep(now_ms, out);
                    }
                    if let Some(a_idx) = self.find_anchor_idx_by_uid(hdr.src_node) {
                        let cid = self.tracked_anchors[a_idx].cell_id;
                        self.reward_uplink_ewma(cid);
                        if head_seq > 0 {
                            if head_seq > self.tracked_anchors[a_idx].last_known_head_seq {
                                self.tracked_anchors[a_idx].last_known_head_seq = head_seq;
                            }
                            if head_seq == self.tracked_anchors[a_idx].leaf_cursor.saturating_add(1)
                            {
                                self.tracked_anchors[a_idx].leaf_cursor = head_seq;
                            }
                        }
                    }
                }
                if head_seq > 0 && self.cfg.role == NodeRoleKind::MicroAnchor {
                    if let Some(up_cid) = self.micro_upstream_cell_id {
                        if let Some(a_idx) = self.find_anchor_idx(CellId(up_cid)) {
                            if self.tracked_anchors[a_idx].peer_uid == hdr.src_node
                                || self.tracked_anchors[a_idx].cell_id == hdr.src_node
                            {
                                if head_seq > self.tracked_anchors[a_idx].last_known_head_seq {
                                    self.tracked_anchors[a_idx].last_known_head_seq = head_seq;
                                }
                                let known = self.tracked_anchors[a_idx].leaf_cursor;
                                if head_seq > known
                                    && now_ms.saturating_sub(self.last_ma_sync_sched_ms) >= 3_000
                                {
                                    self.last_ma_sync_sched_ms = now_ms;
                                    let delay = 1_200 + ((self.cfg.node_idx as u64 * 173) % 2_500);
                                    let _ = out.push(NodeOutput::SetTimer {
                                        at_ms: now_ms.saturating_add(delay),
                                        timer_id: TimerId::MicroAnchorUpstreamSync,
                                    });
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn on_rx_app_uplink(
        &mut self,
        now_ms: u64,
        snr_db_x4: i16,
        hdr: &FrameHeader,
        body: &[u8],
        out: &mut dyn OutputSink,
    ) {
        let Ok(up) = crate::codec::AppUplinkHeader::decode(body) else {
            return;
        };
        let always_on = self.is_infra_role();
        let is_hilltop = self.cfg.role == NodeRoleKind::HilltopAnchor;
        let is_micro = self.cfg.role == NodeRoleKind::MicroAnchor;
        let track_mmr = always_on || self.cfg.role == NodeRoleKind::MobileFerry;
        let is_target = hdr.dst_node == self.cfg.node_uid;
        let is_uplink = (hdr.flags_suite & FLAG_BUNDLE_UPLINK) != 0;

        self.record_neighbor(hdr.src_node, false, snr_db_x4, now_ms);

        // Mailbox anti-DoS enforcement on HilltopAnchor for leaf uplinks
        if is_hilltop && is_uplink {
            let tier = if hdr.src_node == 0xDEAD_BEEF {
                RepTier::Unverified
            } else {
                RepTier::Allowlisted
            };
            let is_p0 = u8_to_priority(up.prio_flags) == Priority::P0Sos;
            if !insert_mailbox_generic(
                &mut self.mailbox,
                hdr.src_node,
                hdr.dst_node as u64,
                is_p0,
                tier,
            ) {
                self.stats.spam_rejected = self.stats.spam_rejected.saturating_add(1);
                return;
            }
            if hdr.dst_node != u32::MAX && hdr.dst_node != 0 {
                self.mailbox_bloom.insert(hdr.dst_node as u64);
            }
        }

        self.emit_app_deliver_once(up.event_id, out);

        let mut last_seq = self.mmr.head_seq;
        if track_mmr {
            let prio = u8_to_priority(up.prio_flags);
            let is_pli = (up.prio_flags & ITEM_FLAG_IS_PLI) != 0;
            last_seq =
                self.record_item_in_mmr(up.event_id, hdr.src_node, up.ts_delta_ms, prio, is_pli);
        }

        if always_on && is_uplink {
            if self.cfg.enable_uplink_ack
                && is_target
                && matches!(
                    u8_to_priority(up.prio_flags),
                    Priority::P0Sos | Priority::P1Standard
                )
            {
                self.send_link_ack(now_ms, hdr.src_node, up.event_id, last_seq, false, out);
            }

            if is_hilltop {
                let min_gap = self
                    .cfg
                    .inter_anchor_sync_interval_s
                    .saturating_mul(1_000)
                    .max(6_000);
                if now_ms.saturating_sub(self.last_inter_anchor_sync_ms) >= min_gap {
                    self.last_inter_anchor_sync_ms = now_ms;
                    let delay = 300 + ((self.cfg.node_idx as u64 * 430) % 2_000);
                    let _ = out.push(NodeOutput::SetTimer {
                        at_ms: now_ms.saturating_add(delay),
                        timer_id: TimerId::InterAnchorSync,
                    });
                }
            } else if is_micro && is_target {
                let sender_is_anchor = self
                    .find_anchor_idx_by_uid(hdr.src_node)
                    .is_some_and(|idx| !self.tracked_anchors[idx].is_micro_anchor);
                if !sender_is_anchor {
                    if let Some(up_cid) = self.micro_upstream_cell_id {
                        let up_uid = self
                            .find_anchor_idx(CellId(up_cid))
                            .map(|idx| self.tracked_anchors[idx].peer_uid)
                            .unwrap_or(up_cid);
                        let _ = self.start_bundle_burst(
                            now_ms,
                            last_seq.saturating_sub(1),
                            last_seq,
                            1,
                            up_uid,
                            PhyLeaseToken::Base,
                            false,
                            out,
                        );
                    }
                }
            }
        }
    }
}
