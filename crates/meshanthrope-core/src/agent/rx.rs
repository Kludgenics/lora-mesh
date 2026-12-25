use super::*;

/// Authorization from a decoded, addressed cursor request with work to send.
/// See design note 11, Cursor-pull PHY selection.
#[derive(Clone, Copy)]
pub(super) struct PeerTxLease {
    freq_hz: u32,
    phy: PhyModulation,
    peer: NodeUid,
    until_ms: u64,
}

impl PeerTxLease {
    pub(super) fn freq_hz(self) -> u32 {
        self.freq_hz
    }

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

impl<const W: usize, H: CryptoHash + CryptoVerifier + AeadCipher, const R: usize>
    AnchorBeaconedAgent<W, H, R>
{
    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_radio_rx(
        &mut self,
        now_ms: u64,
        freq_hz: u32,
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

        // 2. Check for ScopedAead wire frames (proto_ver == PROTO_VER_SCOPED_AEAD).
        // Opaque anchors without the scope key fail closed here.
        let (proto_ver, _, _) = crate::codec::unpack_ver_type(bytes[0]);
        let mut decrypted_buf = [0u8; MAX_INNER_MTU];
        let (hdr, body): (FrameHeader, &[u8]) = if proto_ver == PROTO_VER_SCOPED_AEAD {
            let Ok((peek_hdr, _)) = decode_frame(HeaderProfile::ScopedAead, bytes) else {
                return;
            };
            if peek_hdr.src_node == self.cfg.node_uid {
                return;
            }
            let Some(scope_id) = peek_hdr.scope_id else {
                return;
            };
            let Some(key) = self.lookup_scope_key(scope_id) else {
                // Opaque relay or non-member: fail closed without leaking plaintext.
                return;
            };
            let Ok((dec_hdr, wire_nonce, pt_len)) = open_frame_header(
                HeaderProfile::ScopedAead,
                &key,
                bytes,
                &mut decrypted_buf,
                &self.crypto,
            ) else {
                self.stats.spam_rejected = self.stats.spam_rejected.saturating_add(1);
                return;
            };
            if self
                .rx_replay
                .check_and_accept(HeaderProfile::ScopedAead, wire_nonce)
                .is_err()
            {
                self.stats.spam_rejected = self.stats.spam_rejected.saturating_add(1);
                return;
            }
            (dec_hdr, &decrypted_buf[..pt_len])
        } else {
            let Ok((hdr, body)) = decode_frame(HeaderProfile::Baseline, bytes) else {
                return;
            };
            if hdr.src_node == self.cfg.node_uid {
                return;
            }
            (hdr, body)
        };

        match classify_decoded_frame(&hdr, body) {
            WireIntentTag::DiscoveryAdvert => {
                self.on_rx_discovery_advert(now_ms, snr_db_x4, &hdr, body, out);
            }
            WireIntentTag::JoinReq { .. } => {
                self.on_rx_join_req(now_ms, freq_hz, snr_db_x4, &hdr, body, out);
            }
            WireIntentTag::JoinAck { .. } => {
                self.on_rx_join_ack(now_ms, snr_db_x4, &hdr, body, out);
            }
            WireIntentTag::SyncCursorPull { .. } => {
                self.on_rx_sync_cursor_req(now_ms, snr_db_x4, &hdr, body, out);
            }
            WireIntentTag::PostBeaconDelta { .. }
            | WireIntentTag::CoalescedCursorReply { .. }
            | WireIntentTag::MicroAnchorPullReply { .. }
            | WireIntentTag::InterAnchorBundle
            | WireIntentTag::SackCodedRepair => {
                self.on_rx_data_bundle(now_ms, freq_hz, phy, snr_db_x4, &hdr, body, out);
            }
            WireIntentTag::NegentropySync { .. }
            | WireIntentTag::UnfilteredIblt20Sync
            | WireIntentTag::ScopedIblt20Sync
            | WireIntentTag::RatelessIbltSync => {
                if allow_neg_sync {
                    self.on_rx_neg_sync(now_ms, snr_db_x4, &hdr, body, out);
                }
            }
            WireIntentTag::DirectP2pData
            | WireIntentTag::UplinkLinkAck
            | WireIntentTag::BodyReqFrame
            | WireIntentTag::BodyChunkFrame => {
                self.on_rx_direct_p2p(now_ms, snr_db_x4, &hdr, body, out);
            }
            WireIntentTag::LeafAppUplink => {
                self.on_rx_app_uplink(now_ms, freq_hz, phy, snr_db_x4, &hdr, body, out);
            }
            WireIntentTag::Beacon
            | WireIntentTag::EncryptedOpaque { .. }
            | WireIntentTag::Unknown => {}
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
        // and, when `enable_sync_circuit` is enabled, learns neighbor interest blooms from beacons.
        if self.cfg.role == NodeRoleKind::HilltopAnchor {
            if self.cfg.enable_sync_circuit {
                if let Some(bm) = beacon.ext_mailbox_bloom {
                    let mut n = 0;
                    while n < MAX_NEIGHBORS {
                        if self.neighbors[n].occupied && self.neighbors[n].uid == beacon.cell_id {
                            self.peer_interest_blooms[n] = (bm as u32) | ((bm >> 32) as u32);
                            break;
                        }
                        n += 1;
                    }
                }
            }
            return;
        }

        let Some(a_idx) = self.upsert_tracked_anchor(beacon.cell_id, 0, false) else {
            return;
        };
        self.tracked_anchors[a_idx].last_snr_db_x4 = SnrQuarterDb(snr_db_x4);
        self.tracked_anchors[a_idx].last_heard_ms = now_ms;
        self.tracked_anchors[a_idx].last_beacon_seq = beacon.beacon_seq;
        self.tracked_anchors[a_idx].last_beacon_at_ms = now_ms;
        if (beacon.ver_flags & FLAG_BEACON_CONCENTRATOR) != 0 {
            self.tracked_anchors[a_idx].is_concentrator = true;
        }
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
                    if now_ms.saturating_sub(self.last_ma_sync_sched_ms) >= 15_000 {
                        self.last_ma_sync_sched_ms = now_ms;
                        let delay = 3_500 + ((self.cfg.node_idx as u64 * 271) % 6_000);
                        let _ = out.push(NodeOutput::SetTimer {
                            at_ms: now_ms.saturating_add(delay),
                            timer_id: TimerId::MicroAnchorUpstreamSync,
                        });
                    }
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

        // Crystal/temp drift is evaluated once inside `on_beacon_tick` via
        // `evaluate_leaf_beacon_wake`; a physically received HilltopAnchor beacon
        // always proceeds directly to ULP check and `record_beacon_lock`.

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
            self.rendezvous
                .record_beacon_lock(beacon.cell_id, beacon.epoch.max(1));
            self.schedule_next_slotted_beacon_wake(now_ms, out);
            self.maybe_enter_sleep(now_ms, out);
            return;
        }

        self.stats.ulp_main_wakes = self.stats.ulp_main_wakes.saturating_add(1);
        self.last_sync_ms = now_ms;
        self.rtc_valid = true;
        self.leaf_sync.reset_disc_attempts();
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
        let update_anchor = match self.leaf_sync.best_anchor_cell_id() {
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
            if self
                .leaf_sync
                .best_anchor_cell_id()
                .is_some_and(|prev| prev != beacon.cell_id)
            {
                self.stats.anchor_switches = self.stats.anchor_switches.saturating_add(1);
            }
            self.leaf_sync.set_best_anchor(Some(beacon.cell_id));
            self.ulp_cache.cell_id = beacon.cell_id;
        }
        self.schedule_next_slotted_beacon_wake(now_ms, out);
        let has_post_bcast = (beacon.ver_flags & FLAG_BEACON_POST_BCAST) != 0;
        self.tracked_anchors[a_idx].last_beacon_had_post_bcast = has_post_bcast;
        if self.leaf_sync.best_anchor_cell_id() != Some(beacon.cell_id) {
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
                    let bcast_snoop = if self.cfg.region == SimRegime::Eu868 {
                        3_400u64
                    } else {
                        2_200u64
                    };
                    (bcast_snoop, bcast_snoop + slot_idx * 60)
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

    fn select_or_keep_micro_anchor(&mut self, cand_cell_id: u32, now_ms: u64) -> u32 {
        let cur_heard = self
            .leaf_sync
            .best_micro_cell_id()
            .and_then(|cur_cid| self.find_anchor_idx(CellId(cur_cid)))
            .map(|idx| self.tracked_anchors[idx].last_heard_ms);
        self.leaf_sync
            .consider_micro_anchor(cand_cell_id, cur_heard, now_ms)
    }

    fn has_tracked_hilltop_schedule(&self) -> bool {
        let mut i = 0usize;
        while i < MAX_TRACKED_ANCHORS {
            let a = &self.tracked_anchors[i];
            if a.occupied && !a.is_micro_anchor && a.next_beacon_at_ms > 0 {
                return true;
            }
            i += 1;
        }
        false
    }

    pub(super) fn ensure_periodic_micro_anchor_pull(
        &mut self,
        now_ms: u64,
        peer_cell: CellId,
        out: &mut dyn OutputSink,
    ) {
        if self.is_infra_role()
            || self
                .leaf_sync
                .scheduled_micro_pull()
                .is_some_and(|s| s.cell_id == peer_cell.0 && s.at_ms > now_ms)
        {
            return;
        }
        let grace = if self.leaf_sync.best_anchor_cell_id().is_none() {
            22_000 + ((self.cfg.node_idx as u64 * 173) % 5_000)
        } else {
            (self.cfg.upstream_sync_interval_s.clamp(5, 60) * 1_000).max(20_000)
        };
        let at_ms = now_ms.saturating_add(grace);
        if (self.cfg.sim_duration_ms == 0 || at_ms < self.cfg.sim_duration_ms)
            && out.push(NodeOutput::SetTimer {
                at_ms,
                timer_id: TimerId::MicroAnchorPull {
                    peer_cell,
                    attempt: 0,
                    periodic: true,
                },
            })
        {
            let _ = self.leaf_sync.arm_micro_pull(now_ms, peer_cell.0, at_ms);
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
        if self.leaf_sync.is_beacon_wake_armed(now_ms) {
            return;
        }
        let interval_ms = self.cfg.beacon_interval_s.clamp(30, 600) * 1_000;
        let guard = (self.rendezvous.max_guard_ms as u64).clamp(40, MAX_SLOTTED_BEACON_GUARD_MS);
        let min_t = now_ms.saturating_add(guard).saturating_add(60);
        let min_gap_ms = (interval_ms / 3).max(16_000);
        let spaced_floor = self
            .leaf_sync
            .last_bcn_wake_ms()
            .saturating_add(min_gap_ms)
            .max(min_t);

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
                if self.leaf_sync.best_anchor_cell_id() == Some(a.cell_id)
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
        if (self.cfg.sim_duration_ms == 0 || wake_at < self.cfg.sim_duration_ms)
            && self.leaf_sync.arm_beacon_wake(now_ms, wake_at)
        {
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
        match self.lookup_peer_pubkey(hdr.src_node) {
            Some(peer_pk) => {
                if !adv.verify_signature(&peer_pk, &self.crypto) {
                    self.stats.spam_rejected = self.stats.spam_rejected.saturating_add(1);
                    return;
                }
            }
            None if self.require_signed_discovery => {
                self.stats.spam_rejected = self.stats.spam_rejected.saturating_add(1);
                return;
            }
            None => {}
        }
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
        if !is_ma && self.leaf_sync.best_anchor_cell_id().is_none() {
            self.leaf_sync.set_best_anchor(Some(adv.repeater_id));
            self.ulp_cache.cell_id = adv.repeater_id;
            self.leaf_sync.reset_disc_attempts();
            self.schedule_next_slotted_beacon_wake(now_ms, out);
        }
        if self.rendezvous.phase != RendezvousPhase::LocalWorkingSlot {
            self.last_sync_ms = now_ms;
            self.rtc_valid = true;
            self.leaf_sync.reset_disc_attempts();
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
                self.leaf_sync.set_best_anchor_if_none(adv.repeater_id);
                self.ulp_cache.cell_id = adv.repeater_id;
                self.schedule_next_slotted_beacon_wake(now_ms, out);
            } else {
                let mcid = self.select_or_keep_micro_anchor(adv.repeater_id, now_ms);
                self.ensure_periodic_micro_anchor_pull(now_ms, CellId(mcid), out);
                if self.has_tracked_hilltop_schedule() {
                    self.schedule_next_slotted_beacon_wake(now_ms, out);
                }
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
        rx_freq_hz: u32,
        snr_db_x4: i16,
        hdr: &FrameHeader,
        body: &[u8],
        out: &mut dyn OutputSink,
    ) {
        if !self.is_infra_role() {
            return;
        }
        if self.cfg.role == NodeRoleKind::HilltopAnchor && self.cfg.enable_sync_circuit {
            self.cell_interest_bloom.insert(hdr.src_node as u64);
        }
        let Ok((req, sender_role)) = JoinReq::decode_with_role(body) else {
            return;
        };
        let target_id = req.repeater_id;
        if target_id != 0 && CellId(target_id) != self.cell_id && hdr.dst_node != self.cfg.node_uid
        {
            return;
        }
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
        let req_pow_bits = required_pow_bits(self.util_pct);
        if !self.cfg.skip_join_pow && !verify_join_pow(&req, req_pow_bits, &self.crypto) {
            self.stats.spam_rejected = self.stats.spam_rejected.saturating_add(1);
            return;
        }
        let _ = self.join_admission.admit(
            hdr.src_node,
            RepTier::PowBacked,
            now_ms / 1_000,
            req.cap_bitmap,
        );
        self.record_neighbor(hdr.src_node, false, snr_db_x4, now_ms);

        // Reply on the EXACT frequency on which `JoinReq` arrived (`inv_join_freq_symmetry`),
        // staggered by SNR/role on EU868 so stronger HilltopAnchors win and MicroAnchors cancel
        // upon overhearing a HilltopAnchor JoinAck.
        let is_explicit_target = target_id != 0 || hdr.dst_node == self.cfg.node_uid;
        // MicroAnchor yields initial hilltop-only discovery scans (`inv_micro_yields_initial_hilltop_scans`):
        // only answer broadcast JoinReq once the leaf sets `CAP_JOIN_NEEDS_MICRO_ANCHOR`.
        if self.cfg.role == NodeRoleKind::MicroAnchor
            && !is_explicit_target
            && (req.cap_bitmap & crate::discovery::CAP_JOIN_NEEDS_MICRO_ANCHOR) == 0
        {
            return;
        }
        let reply_on_discovery = self.cfg.region == SimRegime::Eu868
            && self.cfg.discovery_freq_hz != self.cfg.working_freq_hz
            && rx_freq_hz == self.cfg.discovery_freq_hz;
        let delay_ms = crate::discovery::plan_join_ack_delay_ms(
            self.cfg.region,
            self.cfg.role,
            snr_db_x4,
            self.cfg.node_idx,
            is_explicit_target,
        );
        if delay_ms == 0 {
            self.emit_join_ack(now_ms, hdr.src_node, reply_on_discovery, out);
        } else {
            let mut slot_idx = None;
            let mut i = 0;
            while i < self.radio.pending_join_acks.len() {
                if let Some(p) = self.radio.pending_join_acks[i] {
                    if p.dst_uid == hdr.src_node {
                        slot_idx = Some(i);
                        break;
                    }
                } else if slot_idx.is_none() {
                    slot_idx = Some(i);
                }
                i += 1;
            }
            let idx = slot_idx.unwrap_or(0);
            self.radio.pending_join_acks[idx] = Some(PendingJoinAck {
                dst_uid: hdr.src_node,
                is_discovery: reply_on_discovery,
            });
            let _ = out.push(NodeOutput::SetTimer {
                at_ms: now_ms.saturating_add(delay_ms),
                timer_id: TimerId::Custom {
                    tag: TIMER_TAG_JOIN_ACK_REPLY,
                    arg: hdr.src_node as u64,
                },
            });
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
        let is_ma = (hdr.flags_suite & FLAG_SYNC_SENDER_MICRO_ANCHOR) != 0;
        if self.is_infra_role() {
            // Overhearing a HilltopAnchor's JoinAck cancels redundant pending JoinAcks
            // for the same leaf (`stepMicroSuppressJoinAck` in `eu868_discovery.qnt`).
            if !is_ma {
                let mut i = 0;
                while i < self.radio.pending_join_acks.len() {
                    if self.radio.pending_join_acks[i].is_some_and(|p| p.dst_uid == hdr.dst_node) {
                        self.radio.pending_join_acks[i] = None;
                    }
                    i += 1;
                }
            }
            return;
        }
        if hdr.dst_node != self.cfg.node_uid && hdr.dst_node != u32::MAX {
            return;
        }
        let Ok((ack, head_seq)) = JoinAck::decode_with_head_seq(body) else {
            return;
        };
        let cell_id = ack.repeater_id;
        let working_freq_hz = ack.working_freq_hz;
        if self.cfg.enable_eu_h17_dual_cell
            && (working_freq_hz == EU868_MA_SPLIT_FREQ_A_HZ
                || working_freq_hz == EU868_MA_SPLIT_FREQ_B_HZ)
        {
            self.cfg.working_freq_hz = working_freq_hz;
        }
        let ms_until_bcn = ack.tdma_phase_ms as u64;
        let active_epoch = ack.active_epoch.max(1);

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
        self.leaf_sync.reset_disc_attempts();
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
            let mcid = self.select_or_keep_micro_anchor(cell_id, now_ms);
            self.ensure_periodic_micro_anchor_pull(now_ms, CellId(mcid), out);
            if self.has_tracked_hilltop_schedule() {
                self.schedule_next_slotted_beacon_wake(now_ms, out);
            }
        } else {
            self.leaf_sync.set_best_anchor_if_none(cell_id);
            self.ulp_cache.cell_id = cell_id;
            self.schedule_next_slotted_beacon_wake(now_ms, out);
        }

        let known = self.tracked_anchors[a_idx].leaf_cursor;
        if head_seq > known && (!is_ma || !self.should_suppress_micro_pull_now(now_ms)) {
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
        if self.cfg.role == NodeRoleKind::HilltopAnchor && self.cfg.enable_sync_circuit {
            self.cell_interest_bloom.insert(hdr.src_node as u64);
        }
        let Ok((req, req_scope_mask, req_sack_bitmap, req_since_ts_ms)) =
            SyncCursorReq::decode_body_full(body)
        else {
            return;
        };
        let eff_last_seq = self
            .mmr
            .resolve_handoff_base_seq(req.last_seq, req_since_ts_ms);
        if CellId(req.cell_id) != self.cell_id && hdr.dst_node != self.cfg.node_uid {
            return;
        }
        self.record_neighbor(hdr.src_node, false, snr_db_x4, now_ms);
        if self.cfg.enable_scoped_sync && !req_scope_mask.is_empty() && !req_scope_mask.is_all() {
            self.cell_scope_mask = self.cell_scope_mask.union(req_scope_mask);
        }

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

        // Coalesced broadcast window on HilltopAnchor (per `coalesce_schedule`) and optional
        // short `MicroAnchor` broadcast coalescing (when `enable_ma_coalesce == true`).
        if self.cfg.enable_cell_tdma
            && requested_phy == self.cfg.base_phy
            && ((self.cfg.role == NodeRoleKind::HilltopAnchor && !is_micro_pull)
                || (self.cfg.role == NodeRoleKind::MicroAnchor && self.cfg.enable_ma_coalesce))
        {
            let was_empty = self.radio.pending_coalesce.is_empty();
            let eff_scope = if self.cfg.enable_scoped_sync {
                req_scope_mask
            } else {
                crate::iblt::ScopeMask64::ALL
            };
            let eff_sack = if self.cfg.enable_sack_rlnc {
                req_sack_bitmap
            } else {
                0
            };
            self.radio.pending_coalesce.record_with_scope_and_sack(
                eff_last_seq,
                eff_scope,
                eff_sack,
            );
            if req_since_ts_ms > 0 && eff_last_seq > 0 {
                self.radio
                    .pending_coalesce
                    .record_handoff_base(eff_last_seq);
            }
            let tuning = self.cfg.sync_schedule_tuning();
            let flush_plan = if self.cfg.role == NodeRoleKind::MicroAnchor {
                plan_micro_anchor_flush(now_ms, was_empty, self.radio.last_ma_reply_ms, tuning)
            } else {
                plan_anchor_flush(
                    self.cfg.coalesce_schedule,
                    now_ms,
                    self.last_beacon_emitted_ms,
                    self.last_beacon_had_post_bcast,
                    self.cfg.region,
                    was_empty,
                    tuning,
                )
            };
            if let AnchorFlushPlan::FlushAt(at_ms) = flush_plan {
                let _ = out.push(NodeOutput::SetTimer {
                    at_ms,
                    timer_id: TimerId::FlushCoalescedSync,
                });
            }
            return;
        }

        let burst_cap = if self.cfg.role == NodeRoleKind::MicroAnchor {
            self.cfg.ma_bundle_burst_cap
        } else {
            self.cfg.bundle_burst_cap
        };
        let head = self.mmr.head_seq;
        if head <= eff_last_seq {
            return;
        }
        let split_ma_ch = self.cfg.enable_eu_ma_split_ch
            && is_micro_pull
            && !sender_is_ma
            && self.cfg.role == NodeRoleKind::MicroAnchor;
        let reply_freq_hz = micro_anchor_reply_freq_hz(
            self.cfg.region,
            self.cfg.working_freq_hz,
            requested_phy,
            self.cfg.node_uid,
            split_ma_ch,
        );
        let phy_token =
            if requested_phy == self.cfg.base_phy && reply_freq_hz == self.cfg.working_freq_hz {
                PhyLeaseToken::Base
            } else if hdr.dst_node == self.cfg.node_uid
                && hdr.src_node != 0
                && hdr.src_node != u32::MAX
                && is_micro_pull
            {
                PhyLeaseToken::Peer(PeerTxLease {
                    freq_hz: reply_freq_hz,
                    phy: requested_phy,
                    peer: NodeUid(hdr.src_node),
                    until_ms: now_ms.saturating_add(lease_window_ms(requested_phy)),
                })
            } else {
                self.stats.phy_lease_rejected = self.stats.phy_lease_rejected.saturating_add(1);
                return;
            };
        if self.has_mid_chunk_burst(now_ms) {
            return;
        }
        if self.cfg.role == NodeRoleKind::MicroAnchor
            && is_ma_reply_in_cooldown(
                now_ms,
                self.radio.last_ma_reply_ms,
                self.cfg.sync_schedule_tuning(),
            )
        {
            return;
        }
        let reply_scope = if self.cfg.enable_scoped_sync {
            req_scope_mask
        } else {
            crate::iblt::ScopeMask64::ALL
        };
        let handoff_safe = req_since_ts_ms > 0 && eff_last_seq > 0;
        if self.start_bundle_burst_with_handoff(
            now_ms,
            eff_last_seq,
            head,
            burst_cap,
            hdr.src_node,
            phy_token,
            is_micro_pull,
            reply_scope,
            handoff_safe,
            out,
        ) && self.cfg.role == NodeRoleKind::MicroAnchor
        {
            self.radio.last_ma_reply_ms = now_ms;
        }
    }

    fn refresh_rx_lease(&mut self, now_ms: u64, phy: PhyModulation, out: &mut dyn OutputSink) {
        let Some(mut lease) = self.radio.rx_lease() else {
            return;
        };
        lease.until_ms = lease
            .until_ms
            .max(now_ms.saturating_add(lease_window_ms(phy)));
        if self.open_rx_listen(now_ms, lease.freq_hz, phy, lease.until_ms, false, out) {
            self.radio.set_rx_lease(Some(lease));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_rx_data_bundle(
        &mut self,
        now_ms: u64,
        freq_hz: u32,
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
        let is_handoff_safe = (hdr.flags_suite & FLAG_BUNDLE_HANDOFF_SAFE) != 0;
        let is_state_sync = (hdr.flags_suite & FLAG_BUNDLE_STATE_SYNC) != 0;
        let is_inter_anchor = (hdr.flags_suite & FLAG_BUNDLE_INTER_ANCHOR) != 0;
        let is_micro_pull = (hdr.flags_suite & FLAG_BUNDLE_MICRO_ANCHOR_PULL) != 0;
        let is_sparse_fallback = (hdr.flags_suite & FLAG_BUNDLE_SPARSE_FALLBACK) != 0;
        let is_uplink = (hdr.flags_suite & FLAG_BUNDLE_UPLINK) != 0;
        let at_head = (hdr.flags_suite & FLAG_BUNDLE_AT_HEAD) != 0;

        self.record_neighbor(hdr.src_node, false, snr_db_x4, now_ms);

        // Track anchor liveness on any non-inter-anchor, non-uplink DataBundle.
        // Only clear `pending_cursor_tx` here when `at_head` (otherwise wait until
        // contiguous cursor advancement below proves we reached `pending_cursor_target_seq`
        // so a dropped chunk 2+ still retries via `CursorSyncTimeout`).
        if (is_target || is_broadcast) && !is_inter_anchor && !is_uplink {
            if let Some(a_idx) = self.upsert_tracked_anchor(bh.cell_id, hdr.src_node, is_micro_pull)
            {
                self.tracked_anchors[a_idx].last_snr_db_x4 = SnrQuarterDb(snr_db_x4);
                self.tracked_anchors[a_idx].last_heard_ms = now_ms;
                if at_head
                    && self.tracked_anchors[a_idx]
                        .pending_cursor_tx
                        .take()
                        .is_some()
                {
                    self.tracked_anchors[a_idx].sync_retry_count = 0;
                    self.reward_uplink_ewma(bh.cell_id);
                }
            }
        }

        let leased_response = (is_target || (is_broadcast && is_micro_pull))
            && !is_uplink
            && !is_inter_anchor
            && self.radio.rx_lease().is_some_and(|lease| {
                lease.peer == NodeUid(hdr.src_node)
                    && lease.phy == phy
                    && lease.freq_hz == freq_hz
                    && lease.until_ms > now_ms
            });
        if self.cfg.enable_cell_tdma
            && phy == self.cfg.base_phy
            && !is_inter_anchor
            && !is_uplink
            && is_leaf
            && !at_head
        {
            let is_multi_chunk = (bh.flags & crate::codec::FLAG_CHUNKED) != 0
                && crate::codec::ChunkHeader::decode(&body[crate::codec::DATA_BUNDLE_HDR_LEN..])
                    .is_ok_and(|ch| ch.total_chunks > 1);
            let ext_ms = compute_continuation_rx_ext_ms(is_multi_chunk, self.cfg.enable_cad_wake);
            self.open_rx_listen(
                now_ms,
                self.cfg.working_freq_hz,
                self.cfg.base_phy,
                now_ms.saturating_add(ext_ms),
                false,
                out,
            );
        }

        // SACK-driven GF(256) IDNC Coded Repair DataBundle (`FLAG_CHUNK_RLNC` with `FLAG_CHUNKED` clear).
        if (bh.flags & crate::codec::FLAG_CHUNKED) == 0
            && (bh.flags & crate::codec::FLAG_CHUNK_RLNC) != 0
        {
            self.on_rx_coded_repair_bundle(
                now_ms,
                hdr,
                &bh,
                &body[crate::codec::DATA_BUNDLE_HDR_LEN..],
                is_micro_pull,
                out,
            );
            return;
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
            let Some(wire_chunk) = ch.classify(bh.flags) else {
                return;
            };
            match wire_chunk {
                crate::codec::WireChunk::Systematic { total: 1, .. } => Some((
                    &body[crate::codec::DATA_BUNDLE_HDR_LEN + crate::codec::CHUNK_HDR_LEN..],
                    ch.bundle_id,
                )),
                crate::codec::WireChunk::Systematic { .. }
                | crate::codec::WireChunk::XorParity { .. }
                | crate::codec::WireChunk::RlncCoded { .. } => None,
            }
        };

        let raw: &[u8] = if let Some((direct, _)) = single_chunk_raw {
            direct
        } else {
            // Find or allocate reassembler slot (bounded MAX_ACTIVE_REASSEMBLERS = 4)
            let Ok(ch) =
                crate::codec::ChunkHeader::decode(&body[crate::codec::DATA_BUNDLE_HDR_LEN..])
            else {
                return;
            };
            let bundle_id = ch.bundle_id;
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
                if found.is_none() && ch.chunk_idx >= ch.total_chunks {
                    if leased_response {
                        self.refresh_rx_lease(now_ms, phy, out);
                    }
                    return;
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
        let mut unpacked = [CompactItemMeta::EMPTY; 24];
        let mut unpacked_records: [Option<(RecordIndex, bool, usize, usize)>; 24] = [None; 24];
        let mut unpacked_cnt = 0usize;
        let mut pos = 7usize;

        if pad == BUNDLE_PAD_RECORD_V1 as usize {
            let mut prev_scope_id: Option<u32> = None;
            let mut prev_ts_delta_ms: Option<u32> = None;
            while unpacked_cnt < cnt && unpacked_cnt < 24 && pos + 5 <= raw.len() {
                let eid = u32::from_le_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]);
                let entry_kind = raw[pos + 4];
                pos += 5;
                match entry_kind {
                    0 => {
                        if pos + 9 > raw.len() {
                            break;
                        }
                        let origin_uid = u32::from_le_bytes([
                            raw[pos],
                            raw[pos + 1],
                            raw[pos + 2],
                            raw[pos + 3],
                        ]);
                        let ts_delta_ms = u32::from_le_bytes([
                            raw[pos + 4],
                            raw[pos + 5],
                            raw[pos + 6],
                            raw[pos + 7],
                        ]);
                        let pf = raw[pos + 8];
                        pos += 9;
                        unpacked[unpacked_cnt] = CompactItemMeta {
                            event_id: eid,
                            origin_uid,
                            ts_delta_ms,
                            priority_flags: pf,
                            occupied: true,
                            record_id: None,
                        };
                        unpacked_cnt += 1;
                    }
                    1..=4 => {
                        let is_compact = entry_kind >= 3;
                        let Ok((idx, used)) = (if is_compact {
                            RecordIndex::decode_compact(
                                &raw[pos..],
                                prev_scope_id,
                                prev_ts_delta_ms,
                                &self.crypto,
                            )
                        } else {
                            RecordIndex::decode(&raw[pos..])
                        }) else {
                            break;
                        };
                        pos += used;
                        prev_scope_id = Some(idx.scope_id);
                        prev_ts_delta_ms = Some(idx.ts_delta_ms);
                        let inline = entry_kind == 1 || entry_kind == 3;
                        let body_start = pos;
                        let body_end = if inline {
                            let blen = idx.body_len as usize;
                            if pos + blen > raw.len() {
                                break;
                            }
                            pos += blen;
                            pos
                        } else {
                            pos
                        };
                        let pf = if (idx.flags & crate::records::RECORD_FLAG_PRIORITY_P0) != 0 {
                            priority_to_u8(Priority::P0Sos)
                        } else {
                            priority_to_u8(Priority::P1Standard)
                        };
                        unpacked[unpacked_cnt] = CompactItemMeta {
                            event_id: eid,
                            origin_uid: idx.origin_uid,
                            ts_delta_ms: idx.ts_delta_ms,
                            priority_flags: pf,
                            occupied: true,
                            record_id: Some(idx.record_id),
                        };
                        unpacked_records[unpacked_cnt] = Some((idx, inline, body_start, body_end));
                        unpacked_cnt += 1;
                    }
                    _ => break,
                }
            }
        } else if pad == BUNDLE_PAD_COMPACT_V1 as usize {
            let mut prev_eid = 0u32;
            let mut prev_ts = 0u32;
            while unpacked_cnt < cnt && unpacked_cnt < 24 && pos < raw.len() {
                let Some((eid_zz, p1)) = sync::decode_varint_u32(raw, pos) else {
                    break;
                };
                let Some((ts_zz, p2)) = sync::decode_varint_u32(raw, p1) else {
                    break;
                };
                if p2 >= raw.len() {
                    break;
                }
                let pf_raw = raw[p2];
                let is_backref = (pf_raw & 0x80) != 0;
                let pf = pf_raw & 0x7F;
                let (origin_uid, next_pos) = if is_backref {
                    if p2 + 1 >= raw.len() {
                        break;
                    }
                    let idx = raw[p2 + 1] as usize;
                    if idx >= unpacked_cnt {
                        break;
                    }
                    (unpacked[idx].origin_uid, p2 + 2)
                } else {
                    if p2 + 5 > raw.len() {
                        break;
                    }
                    let uid =
                        u32::from_le_bytes([raw[p2 + 1], raw[p2 + 2], raw[p2 + 3], raw[p2 + 4]]);
                    (uid, p2 + 5)
                };
                let eid = prev_eid.wrapping_add(sync::zigzag_decode_u32(eid_zz) as u32);
                let ts_delta_ms = prev_ts.wrapping_add(sync::zigzag_decode_u32(ts_zz) as u32);
                unpacked[unpacked_cnt] = CompactItemMeta {
                    event_id: eid,
                    origin_uid,
                    ts_delta_ms,
                    priority_flags: pf,
                    occupied: true,
                    record_id: None,
                };
                prev_eid = eid;
                prev_ts = ts_delta_ms;
                unpacked_cnt += 1;
                pos = next_pos;
            }
        } else {
            let stride = 4usize.saturating_add(pad);
            while unpacked_cnt < cnt && unpacked_cnt < 24 && pos + 4 <= raw.len() {
                let eid = u32::from_le_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]);
                let (origin_uid, ts_delta_ms, pf) = if pad == 8 && pos + 12 <= raw.len() {
                    let ts_prio = u32::from_le_bytes([
                        raw[pos + 8],
                        raw[pos + 9],
                        raw[pos + 10],
                        raw[pos + 11],
                    ]);
                    let (ts, pf) = crate::codec::unpack_ts_prio(ts_prio);
                    (
                        u32::from_le_bytes([
                            raw[pos + 4],
                            raw[pos + 5],
                            raw[pos + 6],
                            raw[pos + 7],
                        ]),
                        ts,
                        pf,
                    )
                } else if pad >= 9 && pos + 13 <= raw.len() {
                    (
                        u32::from_le_bytes([
                            raw[pos + 4],
                            raw[pos + 5],
                            raw[pos + 6],
                            raw[pos + 7],
                        ]),
                        u32::from_le_bytes([
                            raw[pos + 8],
                            raw[pos + 9],
                            raw[pos + 10],
                            raw[pos + 11],
                        ]),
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
                    record_id: None,
                };
                unpacked_cnt += 1;
                pos = pos.saturating_add(stride);
            }
        }

        // Copy any inline record bodies into a single flat 384 B stack arena (smaller than the
        // old 8x48 B array while supporting inline bodies up to INLINE_BODY_MAX_LEN = 160 B!).
        let mut inline_arena = [0u8; 384];
        let mut inline_used = 0usize;
        let mut inline_spans = [(0u16, 0u16); 24];
        let mut ib = 0usize;
        while ib < unpacked_cnt {
            if let Some((_, true, bstart, bend)) = unpacked_records[ib] {
                let blen = bend.saturating_sub(bstart);
                if blen <= INLINE_BODY_MAX_LEN && inline_used + blen <= inline_arena.len() {
                    inline_arena[inline_used..inline_used + blen]
                        .copy_from_slice(&raw[bstart..bend]);
                    inline_spans[ib] = (inline_used as u16, blen as u16);
                    inline_used += blen;
                }
            }
            ib += 1;
        }

        // Mailbox anti-DoS enforcement on HilltopAnchor for leaf uplinks
        if is_hilltop && is_uplink && unpacked_cnt > 0 {
            let tier = self.join_admission.lookup_tier(hdr.src_node);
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

        if pad == BUNDLE_PAD_RECORD_V1 as usize
            && self.cfg.enable_cell_tdma
            && phy == self.cfg.base_phy
            && !is_inter_anchor
            && !is_uplink
            && is_leaf
            && !at_head
            && !self.cfg.enable_cad_wake
        {
            self.open_rx_listen(
                now_ms,
                self.cfg.working_freq_hz,
                self.cfg.base_phy,
                now_ms.saturating_add(1_200),
                false,
                out,
            );
        }

        // Contiguous batch cursor advancement (never skips an unreceived earlier batch!)
        if batch_end_seq > 0 && !is_state_sync && !is_inter_anchor && !is_uplink && !is_hilltop {
            if let Some(a_idx) = self.upsert_tracked_anchor(bh.cell_id, hdr.src_node, is_micro_pull)
            {
                let mut cur = self.tracked_anchors[a_idx].leaf_cursor;
                if cur == 0
                    && self.tracked_anchors[a_idx].handoff_watermark_active
                    && is_handoff_safe
                    && bh.base_seq > 0
                {
                    cur = bh.base_seq;
                    self.tracked_anchors[a_idx].handoff_watermark_active = false;
                } else if is_sparse_fallback && bh.base_seq > cur {
                    let prev_cur = cur;
                    cur = bh.base_seq;
                    let _ = out.push(NodeOutput::HistoryGap {
                        cell_id: bh.cell_id,
                        skipped_from_seq: prev_cur,
                        skipped_to_seq: bh.base_seq,
                    });
                }
                if batch_end_seq > cur && bh.base_seq <= batch_end_seq {
                    // Insert (bh.base_seq, batch_end_seq) into bounded pending_batches
                    let mut inserted = false;
                    let mut p = 0;
                    while p < 4 {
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
                        while q < 4 {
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

                    // Advance strictly contiguously (bounded to 4 rounds)
                    let mut round = 0;
                    while round < 4 {
                        let mut best_next: Option<u32> = None;
                        let mut b = 0;
                        while b < 4 {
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
                    while c < 4 {
                        if self.tracked_anchors[a_idx].pending_batches[c].1 <= cur {
                            self.tracked_anchors[a_idx].pending_batches[c] = (0, 0);
                        }
                        c += 1;
                    }
                    let prev_leaf_cur = self.tracked_anchors[a_idx].leaf_cursor;
                    self.tracked_anchors[a_idx].leaf_cursor = cur;
                    // Keep normalized 64-bit SACK bitmap synchronized with `leaf_cursor` + `pending_batches`.
                    let mut sw = crate::rlnc::SackWindow::new(cur);
                    let mut sb = 0usize;
                    while sb < 4 {
                        let (b_start, b_end) = self.tracked_anchors[a_idx].pending_batches[sb];
                        if b_end > cur && b_start < b_end {
                            sw.record_range(b_start, b_end);
                        }
                        sb += 1;
                    }
                    self.tracked_anchors[a_idx].leaf_cursor = sw.cursor();
                    self.tracked_anchors[a_idx].sack_bits = sw.sack_bits();
                    cur = sw.cursor();
                    let target_seq = self.tracked_anchors[a_idx].pending_cursor_target_seq;
                    if (is_target || is_broadcast)
                        && (at_head || (target_seq > 0 && cur >= target_seq))
                    {
                        if self.tracked_anchors[a_idx]
                            .pending_cursor_tx
                            .take()
                            .is_some()
                        {
                            self.tracked_anchors[a_idx].sync_retry_count = 0;
                            self.reward_uplink_ewma(bh.cell_id);
                        }
                    } else if (is_target || is_broadcast)
                        && cur > prev_leaf_cur
                        && self.tracked_anchors[a_idx].pending_cursor_tx.is_some()
                    {
                        // Partial progress on a multi-bundle burst: anchor is alive,
                        // keep `pending_cursor_tx` armed so dropped tail chunks retry.
                        self.reward_uplink_ewma(bh.cell_id);
                    }
                    if at_head && cur >= batch_end_seq {
                        self.tracked_anchors[a_idx].last_known_head_seq = cur;
                        self.tracked_anchors[a_idx].handoff_watermark_active = false;
                        if !self.is_infra_role() {
                            self.leaf_sync.advance_mesh_sync_watermark(now_ms);
                        }
                        if self.tracked_anchors[a_idx].last_beacon_fp != 0
                            && (self.leaf_sync.best_anchor_cell_id() == Some(bh.cell_id)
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
                        let mut needs_body_fetch = false;
                        let mut nf = 0usize;
                        while nf < unpacked_cnt {
                            if let Some((idx, inline, _, _)) = unpacked_records[nf] {
                                if !inline
                                    && idx.body_len > 0
                                    && !idx.is_tombstone()
                                    && !self.record_store.contains(&idx.record_id)
                                {
                                    needs_body_fetch = true;
                                    break;
                                }
                            }
                            nf += 1;
                        }
                        if is_leaf
                            && is_target
                            && !needs_body_fetch
                            && self.radio.ctrl.rx_kind() == Some(RxKind::Ordinary)
                        {
                            self.finish_rx_listen(now_ms, out);
                        }
                    } else if leased_response && !at_head {
                        self.refresh_rx_lease(now_ms, phy, out);
                    }
                }
            }
        }
        // On final `StateSync` broadcast, update ULP fingerprint cache if MMR cursor is also caught up.
        if is_state_sync && at_head && !is_hilltop {
            if let Some(a_idx) = self.find_anchor_idx(CellId(bh.cell_id)) {
                if self.tracked_anchors[a_idx].leaf_cursor
                    >= self.tracked_anchors[a_idx].last_known_head_seq
                    && self.tracked_anchors[a_idx].last_beacon_fp != 0
                    && (self.leaf_sync.best_anchor_cell_id() == Some(bh.cell_id)
                        || self.micro_upstream_cell_id == Some(bh.cell_id))
                {
                    self.ulp_cache.cached_state_fp = self.tracked_anchors[a_idx].last_beacon_fp;
                }
            }
        }
        // On any final `at_head` frame on a leased alternate PHY (even if `batch_end_seq <= cur`),
        // immediately release the alternate-PHY RX lease so the leaf never lingers on FSK/SF10
        // missing `base_phy` broadcasts.
        if leased_response && at_head {
            self.radio.set_rx_lease(None);
            if self.radio.ctrl.rx_kind() == Some(RxKind::PostBeaconSnoop) {
                self.open_rx_listen(
                    now_ms,
                    self.cfg.working_freq_hz,
                    self.cfg.base_phy,
                    self.radio.rx_until_ms(),
                    false,
                    out,
                );
            } else if self.is_always_on() {
                self.maybe_enter_sleep(now_ms, out);
            } else if is_leaf && self.radio.ctrl.rx_kind() == Some(RxKind::Ordinary) {
                self.finish_rx_listen(now_ms, out);
            }
        }

        // Deliver items & update local MMR/Negentropy on relays/ferries
        let mut u = 0;
        while u < unpacked_cnt {
            self.cache_leaf_item_meta(unpacked[u]);
            if let Some((idx, inline, _, _)) = unpacked_records[u] {
                if inline || idx.body_len == 0 || idx.is_tombstone() {
                    let (off, len) = inline_spans[u];
                    let body_slice: &[u8] = if inline && len > 0 {
                        let s = off as usize;
                        &inline_arena[s..s + (len as usize)]
                    } else {
                        &[]
                    };
                    let policy = if idx.is_latest_wins() {
                        StorePolicy::LatestWins
                    } else {
                        StorePolicy::AppendOnly
                    };
                    let _ = self.record_store.insert(idx, body_slice, policy);
                    self.resync_local_group_phase(idx.scope_id, now_ms);
                    self.emit_record_deliver(unpacked[u].event_id, idx, body_slice, out);
                } else if !self.record_store.contains(&idx.record_id) {
                    // Index-only entry with body > INLINE_BODY_MAX_LEN: queue for stop-and-wait fetch.
                    // BatteryLeaf skips fetching unicast-tagged bodies addressed to other nodes to
                    // prevent broadcast-triggered BODY_REQ storms.
                    if !is_leaf || !idx.has_recipient() || idx.recipient_tag == self.cfg.node_uid {
                        self.enqueue_pending_body_fetch(hdr.src_node, unpacked[u].event_id, idx);
                    }
                } else {
                    self.emit_app_deliver_once(unpacked[u].event_id, out);
                }
            } else {
                self.emit_app_deliver_once(unpacked[u].event_id, out);
            }
            u += 1;
        }
        // Wait until the end of a multi-frame DataBundle burst (`at_head`) before transmitting
        // BODY_REQ so we never collide with the anchor's next DataBundle frame; schedule a 400ms
        // fallback pump in case the final frame of the burst is lost to RF collision.
        if at_head || !is_leaf {
            self.pump_next_body_fetch(now_ms, out);
        } else if self.pending_body_fetches.iter().any(|p| p.occupied) {
            let _ = out.push(NodeOutput::SetTimer {
                at_ms: now_ms.saturating_add(400),
                timer_id: TimerId::Custom {
                    tag: TIMER_TAG_BODY_FETCH_TIMEOUT,
                    arg: MAX_PENDING_BODY_FETCHES as u64,
                },
            });
        }
        let mut last_seq = self.mmr.head_seq;
        if track_mmr {
            let mut m = 0;
            while m < unpacked_cnt {
                let pending_body = match unpacked_records[m] {
                    Some((idx, inline, _, _)) => {
                        !inline
                            && idx.body_len > 0
                            && !idx.is_tombstone()
                            && !self.record_store.contains(&idx.record_id)
                    }
                    None => false,
                };
                if !pending_body {
                    let it = unpacked[m];
                    let prio = u8_to_priority(it.priority_flags);
                    let is_pli = (it.priority_flags & ITEM_FLAG_IS_PLI) != 0;
                    last_seq = self.record_item_in_mmr_with_record(
                        it.event_id,
                        it.origin_uid,
                        it.ts_delta_ms,
                        prio,
                        is_pli,
                        it.record_id,
                    );
                }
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
                    PhyLeaseToken::Base,
                    0,
                    out,
                );
            }

            if is_hilltop && !self.cfg.enable_fast_backbone {
                let min_gap = self
                    .cfg
                    .inter_anchor_sync_interval_s
                    .saturating_mul(1_000)
                    .max(6_000);
                if now_ms.saturating_sub(self.last_inter_anchor_sync_ms) >= min_gap {
                    self.last_inter_anchor_sync_ms = now_ms;
                    let delay = 300 + ((self.cfg.node_idx as u64 * 430) % 2_000);
                    let at_ms = now_ms.saturating_add(delay);
                    if self
                        .radio
                        .inter_anchor_sync_timer
                        .try_arm_earlier(now_ms, at_ms)
                    {
                        let _ = out.push(NodeOutput::SetTimer {
                            at_ms,
                            timer_id: TimerId::InterAnchorSync,
                        });
                    }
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
                        self.send_single_item_bundle_now_or_coalesce(
                            now_ms,
                            last_seq,
                            up_uid,
                            PhyLeaseToken::Base,
                            out,
                        );
                    }
                }
            }
        }
    }

    /// Receive a SACK-driven GF(256) IDNC Coded Repair `DataBundle` (`FLAG_CHUNK_RLNC` with
    /// `FLAG_CHUNKED` clear). If this node already holds `k - 1` of the `k` coded items and is
    /// missing exactly `1`, instantly recovers the missing item via `rlnc_recover_single_missing`,
    /// delivers it, and advances `TrackedAnchor::sack_bits` + `leaf_cursor` contiguously.
    fn on_rx_coded_repair_bundle(
        &mut self,
        now_ms: u64,
        hdr: &FrameHeader,
        bh: &crate::codec::DataBundleHeader,
        repair_body: &[u8],
        is_micro_pull: bool,
        out: &mut dyn OutputSink,
    ) {
        if self.cfg.role == NodeRoleKind::HilltopAnchor {
            return;
        }
        let Some((rhdr, coded_payload)) = crate::rlnc::CodedRepairHeader::decode(repair_body)
        else {
            return;
        };
        if rhdr.k != bh.count {
            return;
        }
        let k = rhdr.k as usize;
        let mut known_bufs =
            [[0u8; crate::rlnc::RLNC_REPAIR_MAX_ITEM_LEN]; crate::rlnc::RLNC_MAX_K];
        let mut known_lens = [0usize; crate::rlnc::RLNC_MAX_K];
        let mut missing_cnt = 0usize;
        let mut missing_idx = 0usize;
        let mut i = 0usize;
        while i < k {
            match self.encode_canonical_repair_item(rhdr.eids[i], &mut known_bufs[i]) {
                Some(len) if len == rhdr.item_lens[i] as usize => {
                    known_lens[i] = len;
                }
                _ => {
                    missing_cnt += 1;
                    missing_idx = i;
                }
            }
            i += 1;
        }
        if missing_cnt > 1 {
            return;
        }
        if missing_cnt == 1 {
            let mut known_slices: [&[u8]; crate::rlnc::RLNC_MAX_K] = [&[]; crate::rlnc::RLNC_MAX_K];
            let mut j = 0usize;
            while j < k {
                if j != missing_idx {
                    known_slices[j] = &known_bufs[j][..known_lens[j]];
                }
                j += 1;
            }
            let mut recovered = [0u8; crate::rlnc::RLNC_REPAIR_MAX_ITEM_LEN];
            let Some(rec_len) = crate::rlnc::rlnc_recover_single_missing(
                &rhdr,
                missing_idx,
                coded_payload,
                &known_slices,
                &mut recovered,
            ) else {
                return;
            };
            let Some(decoded) = Self::decode_canonical_repair_item(&recovered[..rec_len]) else {
                return;
            };
            let meta = decoded.meta;
            let rec_opt = decoded.record;
            if meta.event_id != rhdr.eids[missing_idx] {
                return;
            }
            self.cache_leaf_item_meta(meta);
            if let Some((idx, body_slice)) = rec_opt {
                let policy = if idx.is_latest_wins() {
                    StorePolicy::LatestWins
                } else {
                    StorePolicy::AppendOnly
                };
                let _ = self.record_store.insert(idx, body_slice, policy);
                self.resync_local_group_phase(idx.scope_id, now_ms);
                self.emit_record_deliver(meta.event_id, idx, body_slice, out);
            } else {
                self.emit_app_deliver_once(meta.event_id, out);
            }
            self.stats.sack_repairs_decoded = self.stats.sack_repairs_decoded.saturating_add(1);
        }

        // Advance `TrackedAnchor` SACK window + `leaf_cursor` for all `k` sequences now held.
        if let Some(a_idx) = self.upsert_tracked_anchor(bh.cell_id, hdr.src_node, is_micro_pull) {
            let prev_cur = self.tracked_anchors[a_idx].leaf_cursor;
            let mut sw = crate::rlnc::SackWindow::new(prev_cur);
            // Re-seed existing SACK bits so prior holes remain intact.
            let old_bits = self.tracked_anchors[a_idx].sack_bits;
            let mut bit = 0u32;
            while bit < 64 {
                if (old_bits & (1u64 << bit)) != 0 {
                    sw.record_seq(prev_cur.saturating_add(1).saturating_add(bit));
                }
                bit += 1;
            }
            let mut j = 0usize;
            while j < k {
                let seq = bh
                    .base_seq
                    .saturating_add(1)
                    .saturating_add(rhdr.seq_deltas[j] as u32);
                sw.record_seq(seq);
                j += 1;
            }
            let new_cur = sw.cursor();
            let mut c = 0usize;
            while c < 4 {
                if self.tracked_anchors[a_idx].pending_batches[c].1 <= new_cur {
                    self.tracked_anchors[a_idx].pending_batches[c] = (0, 0);
                }
                c += 1;
            }
            // Re-merge any pending_batches that now touch `new_cur`.
            let mut sb = 0usize;
            while sb < 4 {
                let (b_start, b_end) = self.tracked_anchors[a_idx].pending_batches[sb];
                if b_end > sw.cursor() && b_start < b_end {
                    sw.record_range(b_start, b_end);
                }
                sb += 1;
            }
            let final_cur = sw.cursor();
            self.tracked_anchors[a_idx].leaf_cursor = final_cur;
            self.tracked_anchors[a_idx].sack_bits = sw.sack_bits();
            let target_seq = self.tracked_anchors[a_idx].pending_cursor_target_seq;
            if target_seq > 0
                && final_cur >= target_seq
                && self.tracked_anchors[a_idx]
                    .pending_cursor_tx
                    .take()
                    .is_some()
            {
                self.tracked_anchors[a_idx].sync_retry_count = 0;
                self.reward_uplink_ewma(bh.cell_id);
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
        let is_inter_anchor = (hdr.flags_suite & FLAG_NEG_INTER_ANCHOR) != 0;
        // Phase 0A Arm A: Scope-filtered, watermark-fenced 1-RTT 20-cell IBLT (`0x64`, 197 B body).
        if body.len() == crate::iblt::SCOPED_IBLT_WIRE_LEN
            && body[0] == crate::iblt::NEG_SUBTYPE_SCOPED_IBLT_20
        {
            self.record_neighbor(hdr.src_node, is_inter_anchor, snr_db_x4, now_ms);
            let Some(remote) = crate::iblt::ScopedIblt20Frame::decode(body) else {
                return;
            };
            let local_oldest = self.neg.eviction_watermark_ts_ms();
            if local_oldest > remote.min_ts_ms {
                // Our cache has already evicted older items than remote's watermark: reply with
                // our higher watermark so neither side re-pushes evicted history.
                self.send_scoped_iblt_sync_frame(
                    now_ms,
                    hdr.src_node,
                    remote.scope_mask,
                    local_oldest,
                    out,
                );
                return;
            }
            let local_iblt = self.build_scoped_iblt20(remote.scope_mask, remote.min_ts_ms);
            let diff = local_iblt.subtract(&remote.sketch);
            let peeled = diff.peel();
            if peeled.complete {
                if peeled.only_a_len > 0 {
                    if !self.has_mid_chunk_burst(now_ms) {
                        let mut eids = [0u32; 24];
                        let take = peeled.only_a_len.min(24);
                        let mut i = 0;
                        while i < take {
                            eids[i] = peeled.only_a[i];
                            i += 1;
                        }
                        let push_tok = if is_inter_anchor {
                            self.active_inter_anchor_phy_token(now_ms)
                        } else {
                            PhyLeaseToken::Base
                        };
                        self.begin_burst(
                            hdr.src_node,
                            push_tok,
                            is_inter_anchor,
                            false,
                            BurstProgress::NegentropyPush {
                                eids,
                                count: take as u8,
                                pos: 0,
                            },
                        );
                        let _ = self.pump_burst_frame(now_ms, out);
                    }
                } else if peeled.only_b_len > 0 {
                    self.send_scoped_iblt_sync_frame(
                        now_ms,
                        hdr.src_node,
                        remote.scope_mask,
                        remote.min_ts_ms,
                        out,
                    );
                } else {
                    let full_fp = self.neg.fingerprint_range(0, u32::MAX, &self.crypto);
                    let mut i = 0;
                    while i < MAX_NEIGHBORS {
                        if self.neighbors[i].occupied && self.neighbors[i].uid == hdr.src_node {
                            self.neighbors[i].peer_neg_fp = full_fp;
                            break;
                        }
                        i += 1;
                    }
                }
            } else {
                let lo_ts = self.neg.oldest_ts_delta_ms();
                let hi_ts = ((now_ms as u32).saturating_add(10))
                    .max(lo_ts.saturating_add(1))
                    .min(MAX_EPOCH_TS_DELTA_MS);
                let zero_fp = [0u8; 16];
                self.send_neg_sync_frame(
                    now_ms,
                    lo_ts,
                    hi_ts,
                    &zero_fp,
                    0,
                    hdr.src_node,
                    is_inter_anchor,
                    false,
                    false,
                    out,
                );
            }
            return;
        }
        // Phase 0A Arm B: Scope-filtered, view_seq-fenced Rateless IBLT (`0x65`).
        if body.len() >= crate::rateless_iblt::RATELESS_HDR_LEN
            && body[0] == crate::rateless_iblt::NEG_SUBTYPE_RATELESS_IBLT
        {
            self.record_neighbor(hdr.src_node, is_inter_anchor, snr_db_x4, now_ms);
            let mut dec_syms = [crate::rateless_iblt::RatelessSymbol::ZERO;
                crate::rateless_iblt::RATELESS_MAX_PER_FRAME];
            let Some(rhdr) =
                crate::rateless_iblt::RatelessIbltHeader::decode_frame(body, &mut dec_syms)
            else {
                return;
            };
            if rhdr.is_more_req() {
                if rhdr.view_seq == self.mmr.head_seq
                    && rhdr.min_ts_ms >= self.neg.eviction_watermark_ts_ms()
                    && (rhdr.start_sym as usize) < crate::rateless_iblt::RATELESS_MAX_SYMS
                {
                    self.send_rateless_iblt_batch(
                        now_ms,
                        hdr.src_node,
                        rhdr.scope_mask,
                        rhdr.min_ts_ms,
                        rhdr.start_sym,
                        crate::rateless_iblt::RATELESS_STEP_SYMS,
                        out,
                    );
                } else {
                    // Snapshot or eviction watermark moved: restart cleanly from symbol 0.
                    let cur_min_ts = self.neg.eviction_watermark_ts_ms().max(rhdr.min_ts_ms);
                    self.send_rateless_iblt_batch(
                        now_ms,
                        hdr.src_node,
                        rhdr.scope_mask,
                        cur_min_ts,
                        0,
                        crate::rateless_iblt::RATELESS_INIT_SYMS,
                        out,
                    );
                }
                return;
            }
            let local_oldest = self.neg.eviction_watermark_ts_ms();
            if local_oldest > rhdr.min_ts_ms {
                self.scratch.rateless_mut().reset();
                self.send_rateless_iblt_batch(
                    now_ms,
                    hdr.src_node,
                    rhdr.scope_mask,
                    local_oldest,
                    0,
                    crate::rateless_iblt::RATELESS_INIT_SYMS,
                    out,
                );
                return;
            }
            let Ok(total_syms) =
                self.scratch
                    .rateless_mut()
                    .ingest_batch(hdr.src_node, &rhdr, &dec_syms)
            else {
                return;
            };
            let n = total_syms as usize;
            let mut local_syms = [crate::rateless_iblt::RatelessSymbol::ZERO;
                crate::rateless_iblt::RATELESS_MAX_SYMS];
            self.fill_scoped_rateless_symbols(
                rhdr.scope_mask,
                rhdr.min_ts_ms,
                0,
                &mut local_syms[..n],
            );
            let mut diff = [crate::rateless_iblt::RatelessSymbol::ZERO;
                crate::rateless_iblt::RATELESS_MAX_SYMS];
            {
                let rx_sess = self.scratch.rateless_mut();
                let mut si = 0;
                while si < n {
                    diff[si] = local_syms[si].sub(rx_sess.remote_symbol(si));
                    si += 1;
                }
            }
            let peeled = crate::rateless_iblt::peel_rateless_diff(&diff[..n]);
            if peeled.complete {
                self.scratch.rateless_mut().reset();
                if peeled.only_a_len > 0 {
                    if !self.has_mid_chunk_burst(now_ms) {
                        let mut eids = [0u32; 24];
                        let take = peeled.only_a_len.min(24);
                        let mut i = 0;
                        while i < take {
                            eids[i] = peeled.only_a[i];
                            i += 1;
                        }
                        let push_tok = if is_inter_anchor {
                            self.active_inter_anchor_phy_token(now_ms)
                        } else {
                            PhyLeaseToken::Base
                        };
                        self.begin_burst(
                            hdr.src_node,
                            push_tok,
                            is_inter_anchor,
                            false,
                            BurstProgress::NegentropyPush {
                                eids,
                                count: take as u8,
                                pos: 0,
                            },
                        );
                        let _ = self.pump_burst_frame(now_ms, out);
                    }
                } else if peeled.only_b_len > 0 {
                    self.send_rateless_iblt_batch(
                        now_ms,
                        hdr.src_node,
                        rhdr.scope_mask,
                        rhdr.min_ts_ms,
                        0,
                        crate::rateless_iblt::RATELESS_INIT_SYMS,
                        out,
                    );
                } else {
                    let full_fp = self.neg.fingerprint_range(0, u32::MAX, &self.crypto);
                    let mut i = 0;
                    while i < MAX_NEIGHBORS {
                        if self.neighbors[i].occupied && self.neighbors[i].uid == hdr.src_node {
                            self.neighbors[i].peer_neg_fp = full_fp;
                            break;
                        }
                        i += 1;
                    }
                }
            } else if n < crate::rateless_iblt::RATELESS_MAX_SYMS {
                self.send_rateless_more_req(
                    now_ms,
                    hdr.src_node,
                    rhdr.scope_mask,
                    rhdr.view_seq,
                    rhdr.min_ts_ms,
                    total_syms,
                    out,
                );
            } else {
                // Saturated all symbols: reset session and fall back cleanly to Negentropy Mode 1.
                self.scratch.rateless_mut().reset();
                let lo_ts = self.neg.oldest_ts_delta_ms();
                let hi_ts = ((now_ms as u32).saturating_add(10))
                    .max(lo_ts.saturating_add(1))
                    .min(MAX_EPOCH_TS_DELTA_MS);
                let zero_fp = [0u8; 16];
                self.send_neg_sync_frame(
                    now_ms,
                    lo_ts,
                    hi_ts,
                    &zero_fp,
                    0,
                    hdr.src_node,
                    is_inter_anchor,
                    false,
                    false,
                    out,
                );
            }
            return;
        }
        // 1-RTT 20-cell IBLT set reconciliation (`NEG_SUBTYPE_IBLT_20 = 0x63`, 185 B body).
        if body.len() >= 5 + crate::iblt::IBLT_WIRE_LEN && body[0] == NEG_SUBTYPE_IBLT_20 {
            self.record_neighbor(hdr.src_node, is_inter_anchor, snr_db_x4, now_ms);
            let Some(remote_iblt) = crate::iblt::Iblt20::decode(&body[5..]) else {
                return;
            };
            let local_iblt = self.build_local_iblt20();
            let diff = local_iblt.subtract(&remote_iblt);
            let peeled = diff.peel();
            if peeled.complete {
                if peeled.only_a_len > 0 {
                    if !self.has_mid_chunk_burst(now_ms) {
                        let mut eids = [0u32; 24];
                        let take = peeled.only_a_len.min(24);
                        let mut i = 0;
                        while i < take {
                            eids[i] = peeled.only_a[i];
                            i += 1;
                        }
                        let push_tok = if is_inter_anchor {
                            self.active_inter_anchor_phy_token(now_ms)
                        } else {
                            PhyLeaseToken::Base
                        };
                        self.begin_burst(
                            hdr.src_node,
                            push_tok,
                            is_inter_anchor,
                            false,
                            BurstProgress::NegentropyPush {
                                eids,
                                count: take as u8,
                                pos: 0,
                            },
                        );
                        let _ = self.pump_burst_frame(now_ms, out);
                    }
                } else if peeled.only_b_len > 0 {
                    // Remote has items we are missing: reply with our IBLT sketch so remote pushes in 1 RTT.
                    self.send_iblt_sync_frame(now_ms, hdr.src_node, out);
                } else {
                    // Exact match: mark neighbor converged.
                    let full_fp = self.neg.fingerprint_range(0, u32::MAX, &self.crypto);
                    let mut i = 0;
                    while i < MAX_NEIGHBORS {
                        if self.neighbors[i].occupied && self.neighbors[i].uid == hdr.src_node {
                            self.neighbors[i].peer_neg_fp = full_fp;
                            break;
                        }
                        i += 1;
                    }
                }
            } else {
                // Symmetric diff exceeded 20-cell IBLT capacity: fall back cleanly to Negentropy Mode 1.
                let lo_ts = self.neg.oldest_ts_delta_ms();
                let hi_ts = ((now_ms as u32).saturating_add(10))
                    .max(lo_ts.saturating_add(1))
                    .min(MAX_EPOCH_TS_DELTA_MS);
                let zero_fp = [0u8; 16];
                self.send_neg_sync_frame(
                    now_ms,
                    lo_ts,
                    hi_ts,
                    &zero_fp,
                    0,
                    hdr.src_node,
                    is_inter_anchor,
                    false,
                    false,
                    out,
                );
            }
            return;
        }
        if body.len() < 7 || body[6] != NEGENTROPY_VERSION {
            return;
        }
        let lo_ts = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
        let depth = body[4];
        let neg_body = &body[6..];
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
                let push_phy_token = if is_inter_anchor {
                    self.active_inter_anchor_phy_token(now_ms)
                } else {
                    PhyLeaseToken::Base
                };
                // Feature C: when sync circuit is enabled under load, partition `eids[..take]`
                // so on-circuit ("I care about this") & P0 items are pushed before off-circuit items.
                if self.cfg.enable_sync_circuit
                    && is_inter_anchor
                    && self.util_pct >= self.cfg.circuit_p2_suppress_util_pct
                {
                    let mut peer_bloom: u32 = 0;
                    let mut ni = 0;
                    while ni < MAX_NEIGHBORS {
                        if self.neighbors[ni].occupied && self.neighbors[ni].uid == hdr.src_node {
                            peer_bloom = self.peer_interest_blooms[ni];
                            break;
                        }
                        ni += 1;
                    }
                    if peer_bloom != 0 {
                        let mut ordered = [0u32; 24];
                        let mut out_idx = 0usize;
                        let mut k = 0;
                        while k < take {
                            let meta = self.lookup_item_meta(eids[k]);
                            let is_p0 = u8_to_priority(meta.priority_flags) == Priority::P0Sos;
                            let mut probe = RecipientBloom64::new();
                            probe.insert(meta.origin_uid as u64);
                            let fold = (probe.0 as u32) | ((probe.0 >> 32) as u32);
                            if is_p0 || (peer_bloom & fold) == fold {
                                ordered[out_idx] = eids[k];
                                out_idx += 1;
                            }
                            k += 1;
                        }
                        let mut k2 = 0;
                        while k2 < take && out_idx < take {
                            let meta = self.lookup_item_meta(eids[k2]);
                            let is_p0 = u8_to_priority(meta.priority_flags) == Priority::P0Sos;
                            let mut probe = RecipientBloom64::new();
                            probe.insert(meta.origin_uid as u64);
                            let fold = (probe.0 as u32) | ((probe.0 >> 32) as u32);
                            if !is_p0 && (peer_bloom & fold) != fold {
                                ordered[out_idx] = eids[k2];
                                out_idx += 1;
                            }
                            k2 += 1;
                        }
                        eids = ordered;
                    }
                }
                let push_dst = if matches!(push_phy_token, PhyLeaseToken::ScheduledBackbone { .. })
                {
                    // Broadcast inside synchronized fast backbone window so ALL clear anchors
                    // (and high-SNR snoopable nodes) ingest the bulk dump in 1 TX!
                    u32::MAX
                } else {
                    hdr.src_node
                };
                if !self.has_mid_chunk_burst(now_ms) {
                    self.begin_burst(
                        push_dst,
                        push_phy_token,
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
            }
            if crate::reconcile::should_mark_neg_peer_converged(
                miss_cnt.saturating_add(need_cnt),
                depth,
                lo_ts,
                self.neg.oldest_ts_delta_ms(),
                self.neg.is_empty(),
            ) {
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
            if miss_cnt > 0 && depth < NEG_MODE2_MAX_DEPTH {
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
            if crate::reconcile::should_mark_neg_peer_converged(
                m_cnt,
                depth,
                wire_lo_ts,
                self.neg.oldest_ts_delta_ms(),
                neg_empty,
            ) {
                // Full live-window Mode 1 matched: mark neighbor converged so on_inter_anchor_sync
                // stops polling already-in-sync hilltops until local state changes.
                let full_fp = self.neg.fingerprint_range(0, u32::MAX, &self.crypto);
                let mut k = 0;
                while k < MAX_NEIGHBORS {
                    if self.neighbors[k].occupied && self.neighbors[k].uid == hdr.src_node {
                        self.neighbors[k].peer_neg_fp = full_fp;
                        break;
                    }
                    k += 1;
                }
            } else if m_cnt > 0 && depth < NEG_MODE1_MAX_DEPTH {
                // Reconcile newest mismatched ranges first so oldest-window eviction drift
                // past `W` items never starves live recent traffic.
                let (selected, take) =
                    crate::reconcile::select_newest_neg_mismatches::<2>(&mismatches, m_cnt);
                let mut m = 0;
                while m < take {
                    self.send_neg_sync_frame(
                        now_ms,
                        selected[m].0,
                        selected[m].1,
                        &selected[m].2,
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
                let tail = &body[crate::codec::DIRECT_P2P_DATA_HDR_LEN..];
                if tail.first().copied() == Some(SUBTYPE_RECORD_INLINE) {
                    if let Ok((idx, rec_body)) = decode_inline_record(tail) {
                        let policy = if idx.is_latest_wins() {
                            StorePolicy::LatestWins
                        } else {
                            StorePolicy::AppendOnly
                        };
                        let _ = self.record_store.insert(idx, rec_body, policy);
                        self.emit_record_deliver(event_id, idx, rec_body, out);
                    } else {
                        self.emit_app_deliver_once(event_id, out);
                    }
                } else {
                    self.emit_app_deliver_once(event_id, out);
                }
                self.send_link_ack(
                    now_ms,
                    hdr.src_node,
                    event_id,
                    0,
                    true,
                    PhyLeaseToken::Base,
                    0,
                    out,
                );
            }
            SUBTYPE_BODY_REQ => {
                if hdr.dst_node != self.cfg.node_uid && hdr.dst_node != u32::MAX {
                    return;
                }
                let Ok(req) = BodyReq::decode(body) else {
                    return;
                };
                // Serve from local LRU cache (bumps recency so hot records stay pinned).
                if let Some((_idx, stored_body)) = self.record_store.get_lru(&req.record_id) {
                    let max_chunk = (req.max_chunk_bytes as usize).clamp(32, 192);
                    let Ok(total_chunks) =
                        BodyChunk::total_chunks_for(stored_body.len(), max_chunk)
                    else {
                        return;
                    };
                    let Some(chunk_data) =
                        BodyChunk::chunk_slice(stored_body, req.start_chunk, max_chunk)
                    else {
                        return;
                    };
                    let chunk_hdr = BodyChunk {
                        record_id: req.record_id,
                        chunk_idx: req.start_chunk,
                        total_chunks,
                        total_body_len: stored_body.len() as u16,
                    };
                    let mut p2p_body = [0u8; MAX_INNER_MTU];
                    let Ok(blen) = chunk_hdr.encode_with_data(chunk_data, &mut p2p_body) else {
                        return;
                    };
                    let resp_hdr = FrameHeader {
                        msg_type: MsgType::DirectP2p as u8,
                        proto_ver: PROTO_VER_BASELINE,
                        src_node: self.cfg.node_uid,
                        dst_node: hdr.src_node,
                        epoch: self.active_epoch,
                        flags_suite: 0x01,
                        scope_id: None,
                    };
                    let mut frame = [0u8; MAX_INNER_MTU];
                    if let Ok(flen) = encode_frame(
                        HeaderProfile::Baseline,
                        &resp_hdr,
                        &p2p_body[..blen],
                        &mut frame,
                    ) {
                        if !self.is_always_on() && req.start_chunk.saturating_add(1) < total_chunks
                        {
                            self.open_rx_listen(
                                now_ms,
                                self.cfg.working_freq_hz,
                                self.cfg.base_phy,
                                now_ms.saturating_add(2_000),
                                false,
                                out,
                            );
                        }
                        let _ = self.try_transmit_or_queue_ctrl(
                            now_ms,
                            PhyLeaseToken::Base,
                            false,
                            false,
                            TxTrafficClass::ControlSync,
                            Some(hdr.src_node),
                            &frame[..flen],
                            out,
                        );
                    }
                }
            }
            SUBTYPE_BODY_CHUNK => {
                if hdr.dst_node != self.cfg.node_uid && hdr.dst_node != u32::MAX {
                    return;
                }
                let Ok((chunk_hdr, chunk_data)) = BodyChunk::decode_with_data(body) else {
                    return;
                };
                self.on_rx_body_chunk(now_ms, hdr.src_node, chunk_hdr, chunk_data, out);
            }
            DIRECT_P2P_SUBTYPE_LINK_ACK if body.len() >= 9 => {
                let is_target = hdr.dst_node == self.cfg.node_uid;
                let event_id = u32::from_le_bytes([body[1], body[2], body[3], body[4]]);
                let head_seq = u32::from_le_bytes([body[5], body[6], body[7], body[8]]);
                if is_target {
                    if self.mark_uplink_acked(event_id) {
                        let _ = out.push(NodeOutput::UplinkStatus {
                            event_id,
                            status: UplinkDeliveryStatus::Acked,
                        });
                    }
                    if now_ms >= self.radio.rx_until_ms() {
                        self.maybe_enter_sleep(now_ms, out);
                    }
                    if let Some(a_idx) = self.find_anchor_idx_by_uid(hdr.src_node) {
                        let cid = self.tracked_anchors[a_idx].cell_id;
                        self.reward_uplink_ewma(cid);
                        if self.tracked_anchors[a_idx].is_concentrator
                            && body.len() >= 10
                            && body[9] != 0
                        {
                            let (tier, backoff_cb) = decode_concentrator_adr_tpc(body[9]);
                            self.concentrator_adr_tier = tier;
                            self.concentrator_adr_backoff_2db = (backoff_cb / 200) as u8;
                        }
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

    #[allow(clippy::too_many_arguments)]
    fn on_rx_app_uplink(
        &mut self,
        now_ms: u64,
        rx_freq_hz: u32,
        rx_phy: PhyModulation,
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
            let tier = self.join_admission.lookup_tier(hdr.src_node);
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

        let tail = &body[crate::codec::APP_UPLINK_HDR_LEN..];
        let mut stored_record_id: Option<[u8; 16]> = None;
        let mut needs_body_fetch = false;
        if tail.first().copied() == Some(SUBTYPE_RECORD_INLINE) {
            if let Ok((idx, rec_body)) = decode_inline_record(tail) {
                if !idx.is_tombstone() && rec_body.len() < idx.body_len as usize {
                    // Index-only uplink for a multi-chunk record (> single AppUplink):
                    // fetch full body via BODY_REQ/BODY_CHUNK before advertising in MMR or delivering!
                    needs_body_fetch = true;
                    if !self.record_store.contains(&idx.record_id) {
                        self.enqueue_pending_body_fetch(hdr.src_node, up.event_id, idx);
                        self.pump_next_body_fetch(now_ms, out);
                    }
                } else {
                    let policy = if idx.is_latest_wins() {
                        StorePolicy::LatestWins
                    } else {
                        StorePolicy::AppendOnly
                    };
                    let _ = self.record_store.insert(idx, rec_body, policy);
                    stored_record_id = Some(idx.record_id);
                    if idx.has_recipient() && idx.recipient_tag != 0 {
                        self.mailbox_bloom.insert(idx.recipient_tag as u64);
                    }
                    self.emit_record_deliver(up.event_id, idx, rec_body, out);
                }
            } else {
                self.emit_app_deliver_once(up.event_id, out);
            }
        } else {
            self.emit_app_deliver_once(up.event_id, out);
        }

        if is_hilltop && self.cfg.enable_sync_circuit {
            self.cell_interest_bloom.insert(hdr.src_node as u64);
            if hdr.dst_node != u32::MAX && hdr.dst_node != 0 {
                self.cell_interest_bloom.insert(hdr.dst_node as u64);
            }
        }
        let mut last_seq = self.mmr.head_seq;
        if track_mmr && !needs_body_fetch {
            let prio = u8_to_priority(up.prio_flags);
            let is_pli = (up.prio_flags & ITEM_FLAG_IS_PLI) != 0;
            last_seq = self.record_item_in_mmr_with_record(
                up.event_id,
                hdr.src_node,
                up.ts_delta_ms,
                prio,
                is_pli,
                stored_record_id,
            );
        }

        if always_on && is_uplink {
            if !needs_body_fetch
                && self.cfg.enable_uplink_ack
                && is_target
                && matches!(
                    u8_to_priority(up.prio_flags),
                    Priority::P0Sos | Priority::P1Standard
                )
            {
                let (rx1_token, adr_tpc) = if self.cfg.is_concentrator
                    && (rx_freq_hz != self.cfg.working_freq_hz || rx_phy != self.cfg.base_phy)
                {
                    (
                        PhyLeaseToken::ConcentratorRx1 {
                            phy: rx_phy,
                            freq_hz: rx_freq_hz,
                        },
                        encode_concentrator_adr_tpc(self.cfg.region, snr_db_x4),
                    )
                } else {
                    (PhyLeaseToken::Base, 0)
                };
                self.send_link_ack(
                    now_ms,
                    hdr.src_node,
                    up.event_id,
                    last_seq,
                    false,
                    rx1_token,
                    adr_tpc,
                    out,
                );
                // Piggyback a 1-frame compact delta bundle right behind the RX1 LinkAck ONLY
                // during quiet inter-beacon idle periods and on fast PHYs (ToA <= 400 ms) so
                // the concentrator's half-duplex TX chain never deafens its 8 RX channels during
                // a post-beacon TDMA rush or for slow SF8/SF9 uplinks.
                let beacon_interval_ms = self.cfg.beacon_interval_s.saturating_mul(1_000);
                let last_bcn_ms = self.next_beacon_at_ms.saturating_sub(beacon_interval_ms);
                let in_post_beacon_rush =
                    now_ms >= last_bcn_ms && now_ms < last_bcn_ms.saturating_add(3_000);
                let near_next_beacon =
                    self.next_beacon_at_ms > now_ms && self.next_beacon_at_ms - now_ms < 1_000;
                let rx1_bundle_toa_ms = phy_toa_ms_ceil(rx_phy, MAX_INNER_MTU);
                if self.cfg.is_concentrator
                    && matches!(rx1_token, PhyLeaseToken::ConcentratorRx1 { .. })
                    && last_seq > 1
                    && !in_post_beacon_rush
                    && !near_next_beacon
                    && rx1_bundle_toa_ms <= 400
                    && self.radio.post_beacon.is_none()
                    && self.radio.pending_burst.is_none()
                    && self.radio.pending_coalesce.is_empty()
                {
                    let end_seq = last_seq.saturating_sub(1);
                    let base_seq = end_seq.saturating_sub(8);
                    let _ = self.start_bundle_burst(
                        now_ms,
                        base_seq,
                        end_seq,
                        1,
                        hdr.src_node,
                        rx1_token,
                        false,
                        crate::iblt::ScopeMask64::ALL,
                        out,
                    );
                }
            }

            if is_hilltop && !self.cfg.enable_fast_backbone {
                let min_gap = self
                    .cfg
                    .inter_anchor_sync_interval_s
                    .saturating_mul(1_000)
                    .max(6_000);
                if now_ms.saturating_sub(self.last_inter_anchor_sync_ms) >= min_gap {
                    self.last_inter_anchor_sync_ms = now_ms;
                    let delay = 300 + ((self.cfg.node_idx as u64 * 430) % 2_000);
                    let at_ms = now_ms.saturating_add(delay);
                    if self
                        .radio
                        .inter_anchor_sync_timer
                        .try_arm_earlier(now_ms, at_ms)
                    {
                        let _ = out.push(NodeOutput::SetTimer {
                            at_ms,
                            timer_id: TimerId::InterAnchorSync,
                        });
                    }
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
                        self.send_single_item_bundle_now_or_coalesce(
                            now_ms,
                            last_seq,
                            up_uid,
                            PhyLeaseToken::Base,
                            out,
                        );
                    }
                }
            }
        }
    }

    fn enqueue_pending_body_fetch(&mut self, peer_uid: u32, event_id: u32, index: RecordIndex) {
        let mut i = 0;
        while i < MAX_PENDING_BODY_FETCHES {
            if self.pending_body_fetches[i].occupied
                && self.pending_body_fetches[i].index.record_id == index.record_id
            {
                return;
            }
            i += 1;
        }
        let mut j = 0;
        while j < MAX_PENDING_BODY_FETCHES {
            if !self.pending_body_fetches[j].occupied {
                self.pending_body_fetches[j] = PendingBodyFetch {
                    occupied: true,
                    in_flight: false,
                    retries: 0,
                    peer_uid,
                    event_id,
                    index,
                    received_mask: 0,
                    total_chunks: 0,
                    total_len: index.body_len,
                    requested_at_ms: 0,
                };
                return;
            }
            j += 1;
        }
    }

    pub(super) fn pump_next_body_fetch(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        // Expire any stalled in-flight fetch; if a healthy one is still in flight, wait for its chunk
        // so we never collide our next BODY_REQ with the anchor's half-duplex BODY_CHUNK reply!
        let mut i = 0;
        while i < MAX_PENDING_BODY_FETCHES {
            if self.pending_body_fetches[i].occupied && self.pending_body_fetches[i].in_flight {
                if now_ms.saturating_sub(self.pending_body_fetches[i].requested_at_ms)
                    < BODY_FETCH_TIMEOUT_MS
                {
                    return;
                }
                if self.pending_body_fetches[i].retries < BODY_FETCH_MAX_RETRIES {
                    self.pending_body_fetches[i].retries += 1;
                    self.pending_body_fetches[i].in_flight = false;
                    self.pending_body_fetches[i].received_mask = 0;
                } else {
                    let missing_idx = self.pending_body_fetches[i].index;
                    self.pending_body_fetches[i] = PendingBodyFetch::EMPTY;
                    let _ = out.push(NodeOutput::RecordBodyMissing { index: missing_idx });
                }
            }
            i += 1;
        }

        let mut j = 0;
        while j < MAX_PENDING_BODY_FETCHES {
            if self.pending_body_fetches[j].occupied && !self.pending_body_fetches[j].in_flight {
                // Skip if we already received the body via another path.
                if self
                    .record_store
                    .contains(&self.pending_body_fetches[j].index.record_id)
                {
                    self.pending_body_fetches[j] = PendingBodyFetch::EMPTY;
                    j += 1;
                    continue;
                }
                let peer_uid = self.pending_body_fetches[j].peer_uid;
                let record_id = self.pending_body_fetches[j].index.record_id;
                if self.request_record_body(now_ms, peer_uid, record_id, 0, out) {
                    self.pending_body_fetches[j].in_flight = true;
                    self.pending_body_fetches[j].requested_at_ms = now_ms;
                    self.scratch.clear_body();
                    let _ = out.push(NodeOutput::SetTimer {
                        at_ms: now_ms.saturating_add(BODY_FETCH_TIMEOUT_MS),
                        timer_id: TimerId::Custom {
                            tag: TIMER_TAG_BODY_FETCH_TIMEOUT,
                            arg: j as u64,
                        },
                    });
                } else {
                    // Radio busy / output rejected: do not burn a retry slot; retry shortly.
                    let _ = out.push(NodeOutput::SetTimer {
                        at_ms: now_ms.saturating_add(250),
                        timer_id: TimerId::Custom {
                            tag: TIMER_TAG_BODY_FETCH_TIMEOUT,
                            arg: MAX_PENDING_BODY_FETCHES as u64,
                        },
                    });
                }
                return;
            }
            j += 1;
        }
    }

    pub(super) fn on_body_fetch_timeout(
        &mut self,
        now_ms: u64,
        slot_idx: usize,
        out: &mut dyn OutputSink,
    ) {
        if slot_idx < MAX_PENDING_BODY_FETCHES
            && self.pending_body_fetches[slot_idx].occupied
            && self.pending_body_fetches[slot_idx].in_flight
            && now_ms.saturating_sub(self.pending_body_fetches[slot_idx].requested_at_ms)
                >= BODY_FETCH_TIMEOUT_MS
        {
            if self.pending_body_fetches[slot_idx].retries < BODY_FETCH_MAX_RETRIES {
                // Retry up to twice on half-duplex burst / RF collision before reporting missing.
                self.pending_body_fetches[slot_idx].retries += 1;
                self.pending_body_fetches[slot_idx].in_flight = false;
                self.pending_body_fetches[slot_idx].received_mask = 0;
            } else {
                let missing_idx = self.pending_body_fetches[slot_idx].index;
                self.pending_body_fetches[slot_idx] = PendingBodyFetch::EMPTY;
                let _ = out.push(NodeOutput::RecordBodyMissing { index: missing_idx });
            }
        }
        self.pump_next_body_fetch(now_ms, out);
        let any_pending = self.pending_body_fetches.iter().any(|p| p.occupied);
        if !self.is_always_on()
            && !any_pending
            && self.radio.ctrl.rx_kind() == Some(RxKind::Ordinary)
        {
            self.finish_rx_listen(now_ms, out);
        }
    }

    fn on_rx_body_chunk(
        &mut self,
        now_ms: u64,
        sender_uid: u32,
        chunk: BodyChunk,
        chunk_data: &[u8],
        out: &mut dyn OutputSink,
    ) {
        if chunk.chunk_idx >= 8 || chunk.total_chunks == 0 || chunk.total_chunks > 8 {
            return;
        }
        let mut found: Option<usize> = None;
        let mut i = 0;
        while i < MAX_PENDING_BODY_FETCHES {
            if self.pending_body_fetches[i].occupied
                && self.pending_body_fetches[i].in_flight
                && self.pending_body_fetches[i].index.record_id == chunk.record_id
            {
                found = Some(i);
                break;
            }
            i += 1;
        }
        let Some(slot_idx) = found else {
            return;
        };

        let offset = (chunk.chunk_idx as usize).saturating_mul(192);
        let copy_len = chunk_data.len().min(MAX_INNER_MTU.saturating_sub(offset));
        if copy_len > 0 && offset + copy_len <= MAX_INNER_MTU {
            self.scratch.body_mut()[offset..offset + copy_len]
                .copy_from_slice(&chunk_data[..copy_len]);
        }
        self.pending_body_fetches[slot_idx].received_mask |= 1u8 << chunk.chunk_idx;
        self.pending_body_fetches[slot_idx].total_chunks = chunk.total_chunks;
        self.pending_body_fetches[slot_idx].total_len =
            (chunk.total_body_len as usize).min(MAX_INNER_MTU) as u16;

        let full_mask: u8 = if chunk.total_chunks == 8 {
            u8::MAX
        } else {
            (1u8 << chunk.total_chunks) - 1
        };
        if (self.pending_body_fetches[slot_idx].received_mask & full_mask) == full_mask {
            let done = self.pending_body_fetches[slot_idx];
            self.pending_body_fetches[slot_idx] = PendingBodyFetch::EMPTY;
            let total_len = (done.total_len as usize).min(MAX_INNER_MTU);
            let body_copy = *self.scratch.body_mut();
            let policy = if done.index.is_latest_wins() {
                StorePolicy::LatestWins
            } else {
                StorePolicy::AppendOnly
            };
            let _ = self
                .record_store
                .insert(done.index, &body_copy[..total_len], policy);
            if self.is_infra_role() || self.cfg.role == NodeRoleKind::MobileFerry {
                let prio = if (done.index.flags & crate::records::RECORD_FLAG_PRIORITY_P0) != 0 {
                    Priority::P0Sos
                } else {
                    Priority::P1Standard
                };
                let last_seq = self.record_item_in_mmr_with_record(
                    done.event_id,
                    done.index.origin_uid,
                    done.index.ts_delta_ms,
                    prio,
                    false,
                    Some(done.index.record_id),
                );
                if self.is_infra_role() && self.cfg.enable_uplink_ack {
                    self.send_link_ack(
                        now_ms,
                        sender_uid,
                        done.event_id,
                        last_seq,
                        false,
                        PhyLeaseToken::Base,
                        0,
                        out,
                    );
                }
            }
            self.emit_record_deliver(done.event_id, done.index, &body_copy[..total_len], out);
            // Advance stop-and-wait pipeline to the next queued body fetch (if any).
            self.pump_next_body_fetch(now_ms, out);
            let any_pending = self.pending_body_fetches.iter().any(|p| p.occupied);
            if !self.is_always_on()
                && !any_pending
                && self.radio.ctrl.rx_kind() == Some(RxKind::Ordinary)
            {
                self.finish_rx_listen(now_ms, out);
            }
        } else if chunk.chunk_idx + 1 < chunk.total_chunks {
            self.pending_body_fetches[slot_idx].requested_at_ms = now_ms;
            let _ = self.request_record_body(
                now_ms,
                sender_uid,
                chunk.record_id,
                chunk.chunk_idx + 1,
                out,
            );
            let _ = out.push(NodeOutput::SetTimer {
                at_ms: now_ms.saturating_add(BODY_FETCH_TIMEOUT_MS),
                timer_id: TimerId::Custom {
                    tag: TIMER_TAG_BODY_FETCH_TIMEOUT,
                    arg: slot_idx as u64,
                },
            });
        }
    }
}
