use super::*;

/// Authoritative fail-closed sub-band / FHSS channel resolver for `transmit_mtu_frame`.
///
/// Never silently defaults `None` to `0`: any out-of-band or off-grid frequency returns `None`
/// so `transmit_mtu_frame` blocks the transmission before reaching the radio driver.
#[inline]
pub(crate) fn resolve_tx_subband_or_ch(
    region: SimRegime,
    bw_khz: u32,
    num_fhss: u8,
    freq_hz: u32,
) -> Option<usize> {
    subband_or_ch_for_freq(region, bw_khz, num_fhss, freq_hz)
}

impl<const W: usize, H: CryptoHash + CryptoVerifier + AeadCipher, const R: usize>
    AnchorBeaconedAgent<W, H, R>
{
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
    ) -> Result<TxReceipt, TxError> {
        debug_assert!(!self.radio.tx_active());
        self.try_transmit_frame(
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

    #[allow(clippy::too_many_arguments)]
    pub(super) fn try_transmit_frame(
        &mut self,
        now_ms: u64,
        phy_token: PhyLeaseToken,
        is_discovery: bool,
        is_p2_traffic: bool,
        class: TxTrafficClass,
        dst_uid: Option<u32>,
        frame_bytes: &[u8],
        out: &mut dyn OutputSink,
    ) -> Result<TxReceipt, TxError> {
        let frame = MtuFrame::new(frame_bytes).map_err(|()| TxError::Blocked)?;
        self.transmit_mtu_frame(
            now_ms,
            phy_token,
            is_discovery,
            is_p2_traffic,
            TxPurpose::Traffic(class),
            dst_uid.map(NodeUid),
            frame,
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
        out: &mut dyn OutputSink,
    ) -> Result<TxReceipt, TxError> {
        let phy = match (phy_token, is_discovery) {
            (PhyLeaseToken::Base, false) => Some(self.cfg.base_phy),
            (PhyLeaseToken::Pull { peer, .. }, false) if dst_uid == Some(peer) => {
                Some(self.cfg.base_phy)
            }
            (PhyLeaseToken::Discovery, true) => Some(self.discovery_phy()),
            (PhyLeaseToken::Peer(lease), false) => lease.authorized_phy(dst_uid, now_ms),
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
            return Err(TxError::Blocked);
        };
        let frame_bytes = frame.0;
        let len = frame_bytes.len();
        if self.radio.tx_active() {
            self.enqueue_ctrl_tx(
                frame,
                phy_token,
                is_discovery,
                is_p2_traffic,
                purpose,
                dst_uid,
            );
            return Err(TxError::Blocked);
        }

        let bw_khz = phy.bw_khz();
        let num_fhss = legal_fhss_channels_for_phy(self.cfg.region, phy);
        let concentrator_freq = match phy_token {
            PhyLeaseToken::ConcentratorUplink { freq_hz, .. }
            | PhyLeaseToken::ConcentratorRx1 { freq_hz, .. } => Some(freq_hz),
            _ => None,
        };
        let nominal_freq = if let Some(cf) = concentrator_freq {
            cf
        } else if is_discovery {
            self.cfg.discovery_freq_hz
        } else {
            self.cfg.working_freq_hz
        };

        let hop_cursor_before_tx = self.fhss_hop_cursor;
        let (subband_or_ch, phys_freq_hz) = if self.cfg.region == SimRegime::Unknown
            || !is_freq_in_regional_band(self.cfg.region, bw_khz as u32, nominal_freq)
        {
            self.stats.legal_tx_blocked = self.stats.legal_tx_blocked.saturating_add(1);
            if self.cfg.is_spammer {
                self.stats.spam_rejected = self.stats.spam_rejected.saturating_add(1);
            }
            return Err(TxError::Blocked);
        } else if let Some(cf) = concentrator_freq {
            let Some(idx) = resolve_tx_subband_or_ch(
                self.cfg.region,
                bw_khz as u32,
                if self.cfg.region == SimRegime::Eu868 {
                    1
                } else {
                    num_fhss
                },
                cf,
            ) else {
                self.stats.legal_tx_blocked = self.stats.legal_tx_blocked.saturating_add(1);
                if self.cfg.is_spammer {
                    self.stats.spam_rejected = self.stats.spam_rejected.saturating_add(1);
                }
                return Err(TxError::Blocked);
            };
            (idx, cf)
        } else {
            match self.cfg.region {
                SimRegime::Eu868 => {
                    let Some(sb) =
                        resolve_tx_subband_or_ch(SimRegime::Eu868, bw_khz as u32, 1, nominal_freq)
                    else {
                        self.stats.legal_tx_blocked = self.stats.legal_tx_blocked.saturating_add(1);
                        if self.cfg.is_spammer {
                            self.stats.spam_rejected = self.stats.spam_rejected.saturating_add(1);
                        }
                        return Err(TxError::Blocked);
                    };
                    (sb, nominal_freq)
                }
                SimRegime::Us915 => {
                    let (ch, hop_freq) = select_tx_channel(
                        SimRegime::Us915,
                        is_discovery,
                        bw_khz as u32,
                        num_fhss,
                        self.fhss_hop_cursor,
                    );
                    if num_fhss > 1 && bw_khz < 500 {
                        self.fhss_hop_cursor = self.fhss_hop_cursor.wrapping_add(1);
                    }
                    (ch, hop_freq)
                }
                SimRegime::Unknown => {
                    self.stats.legal_tx_blocked = self.stats.legal_tx_blocked.saturating_add(1);
                    return Err(TxError::Blocked);
                }
            }
        };

        let toa_us = phy_toa_us(phy, len);
        let toa_ms = toa_us.div_ceil(1_000).max(1);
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

        // Lazy O(1) per-channel bucket decay before check_tx_legal
        match self.cfg.region {
            SimRegime::Eu868 if subband_or_ch < 8 => {
                let prev = self.eu_last_update_ms[subband_or_ch];
                if now_ms > prev {
                    self.eu_buckets[subband_or_ch].advance_time_ms(now_ms - prev);
                    self.eu_last_update_ms[subband_or_ch] = now_ms;
                }
            }
            SimRegime::Us915 if subband_or_ch < 50 => {
                let prev = self.us_dwell_last_update_ms[subband_or_ch];
                if now_ms > prev {
                    self.us_dwell_buckets[subband_or_ch].advance_time_ms(now_ms - prev);
                    self.us_dwell_last_update_ms[subband_or_ch] = now_ms;
                }
            }
            _ => {}
        }

        if check_tx_legal(
            self.cfg.region,
            phys_freq_hz,
            subband_or_ch,
            num_fhss as u16,
            bw_khz,
            toa_us,
            eff_power.0,
            antenna_gain.0,
            self.util_pct,
            is_p2_traffic,
            &mut self.eu_buckets,
            &mut self.us_dwell_buckets,
        )
        .is_err()
        {
            self.stats.legal_tx_blocked = self.stats.legal_tx_blocked.saturating_add(1);
            if self.cfg.is_spammer {
                self.stats.spam_rejected = self.stats.spam_rejected.saturating_add(1);
            }
            return Err(TxError::Blocked);
        }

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
            // The successful legal gate charged exactly one bucket for EU868 or FHSS.
            let charged_bucket = match self.cfg.region {
                SimRegime::Eu868 => self.eu_buckets.get_mut(subband_or_ch),
                SimRegime::Us915 if bw_khz < 500 => self.us_dwell_buckets.get_mut(subband_or_ch),
                _ => None,
            };
            if let Some(bucket) = charged_bucket {
                bucket.used_airtime_us -= toa_us;
            }
            self.fhss_hop_cursor = hop_cursor_before_tx;
            self.stats.radio_output_rejected = self.stats.radio_output_rejected.saturating_add(1);
            return Err(TxError::OutputRejected);
        }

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
        };
        let then_listen = match phy_token {
            PhyLeaseToken::Pull { peer, reply_phy } => Some(RxPhyLease {
                peer,
                phy: reply_phy,
                until_ms: now_ms
                    .saturating_add(toa_ms)
                    .saturating_add(lease_window_ms(reply_phy)),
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

        Ok(TxReceipt { tx_id, toa_ms })
    }

    fn enqueue_ctrl_tx(
        &mut self,
        frame: MtuFrame<'_>,
        phy_token: PhyLeaseToken,
        is_discovery: bool,
        is_p2: bool,
        purpose: TxPurpose,
        dst_uid: Option<NodeUid>,
    ) {
        let frame_bytes = frame.0;
        let mut i = 0;
        while i < self.radio.ctrl_queue.len() {
            if !self.radio.ctrl_queue[i].occupied {
                let mut bytes = [0u8; MAX_INNER_MTU];
                bytes[..frame_bytes.len()].copy_from_slice(frame_bytes);
                self.radio.ctrl_queue[i] = QueuedCtrlTx {
                    occupied: true,
                    len: frame_bytes.len() as u8,
                    phy_token,
                    is_discovery,
                    is_p2,
                    purpose,
                    dst_uid,
                    bytes,
                };
                return;
            }
            i += 1;
        }
        self.stats.ctrl_queue_full_drops = self.stats.ctrl_queue_full_drops.saturating_add(1);
    }

    pub(super) fn pump_queues(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        if self.radio.tx_active() {
            return;
        }
        // 1. Control queue first
        let mut i = 0;
        while i < self.radio.ctrl_queue.len() {
            if self.radio.ctrl_queue[i].occupied {
                let item = self.radio.ctrl_queue[i];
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
                    out,
                );
                if !matches!(result, Err(TxError::OutputRejected)) {
                    self.radio.ctrl_queue[i].occupied = false;
                }
                return;
            }
            i += 1;
        }
        // 2. Active DataBundle burst
        if self.radio.pending_burst.is_some() {
            self.pump_burst_frame(now_ms, out);
        }
    }

    pub(super) fn send_join_req(&mut self, now_ms: u64, target_uid: u32, out: &mut dyn OutputSink) {
        let mut req = JoinReq {
            repeater_id: target_uid,
            src_pubkey: self.cold.device_id.0,
            cert_digest: self.cold.device_cert.serial_hash,
            epoch_challenge: [1, 2, 3],
            pow_nonce: 0,
            cap_bitmap: 0x0F,
        };
        let pow_bits = required_pow_bits(self.util_pct);
        #[cfg(kani)]
        const POW_SOLVE_MAX_ITERS: u32 = 4;
        #[cfg(not(kani))]
        const POW_SOLVE_MAX_ITERS: u32 = 4_096;
        let _ = solve_join_pow(&mut req, pow_bits, POW_SOLVE_MAX_ITERS, &self.crypto);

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
            let _ = self.try_transmit_frame(
                now_ms,
                PhyLeaseToken::Discovery,
                true,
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

        let tx_phy = self.cfg.base_phy;
        let approx_len = (body.len() + index.wire_len() + 36).min(MAX_INNER_MTU);
        let toa_ms = phy_toa_ms_ceil(tx_phy, approx_len);
        let effective_util =
            if self.util_pct >= self.cfg.p2_suppress_util_pct.min(P2_UTIL_SUPPRESS_PCT) {
                P2_UTIL_SUPPRESS_PCT
            } else {
                self.util_pct
            };
        let dtn_before_tx = self.dtn_bucket;
        if !self.dtn_bucket.admit(priority, toa_ms, effective_util) {
            if self.cfg.is_spammer {
                self.stats.spam_rejected = self.stats.spam_rejected.saturating_add(1);
            }
            return;
        }

        let is_direct_p2p = dst.is_some_and(|dst_uid| {
            self.lookup_neighbor_snr_x4(dst_uid, now_ms)
                .is_some_and(|snr| {
                    snr >= demod_snr_x4(self.cfg.base_phy)
                        .saturating_add(self.cfg.direct_p2p_snr_margin_db_x4.max(24))
                })
        });

        let mut frame = [0u8; MAX_INNER_MTU];
        let (tx_len, dst_uid_wire) = if is_direct_p2p {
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
            // Never silently truncate body: if it exceeds one frame, send index-only (&[]) so the
            // receiver fetches the full body via BODY_REQ / BODY_CHUNK!
            let inline_slice: &[u8] = if body.len() <= max_inline_slice {
                body
            } else {
                &[]
            };
            let Ok(rec_len) = encode_inline_record(
                &index,
                inline_slice,
                &mut p2p_body[hdr_off..max_body_payload],
            ) else {
                self.dtn_bucket = dtn_before_tx;
                return;
            };
            let total_body = hdr_off + rec_len;
            if use_scoped_aead {
                let Some(key) = self.lookup_scope_key(index.scope_id) else {
                    self.dtn_bucket = dtn_before_tx;
                    return;
                };
                let Ok(nonce) = self.nonce_guard.next_wire_nonce() else {
                    self.dtn_bucket = dtn_before_tx;
                    return;
                };
                let hdr = FrameHeader {
                    msg_type: MsgType::DirectP2p as u8,
                    proto_ver: PROTO_VER_SCOPED_AEAD,
                    src_node: self.cfg.node_uid,
                    dst_node: d_uid,
                    epoch: self.active_epoch,
                    flags_suite: CipherSuite::X25519ChaCha20Poly1305 as u8,
                    scope_id: Some(index.scope_id),
                };
                let Ok(flen) = seal_frame_header(
                    HeaderProfile::ScopedAead,
                    &hdr,
                    nonce,
                    &key,
                    &p2p_body[..total_body],
                    &mut frame,
                    &self.crypto,
                ) else {
                    self.dtn_bucket = dtn_before_tx;
                    return;
                };
                (flen, d_uid)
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
                let Ok(flen) = encode_frame(
                    HeaderProfile::Baseline,
                    &hdr,
                    &p2p_body[..total_body],
                    &mut frame,
                ) else {
                    self.dtn_bucket = dtn_before_tx;
                    return;
                };
                (flen, d_uid)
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
            // Never silently truncate body: send index-only (&[]) when body exceeds one AppUplink
            // so the anchor fetches all chunks via BODY_REQ / BODY_CHUNK without corruption.
            let inline_slice: &[u8] = if body.len() <= max_inline_slice {
                body
            } else {
                &[]
            };
            let Ok(rec_len) = encode_inline_record(&index, inline_slice, &mut up_body[hdr_off..])
            else {
                self.dtn_bucket = dtn_before_tx;
                return;
            };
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
            let Ok(flen) = encode_frame(
                HeaderProfile::Baseline,
                &hdr,
                &up_body[..hdr_off + rec_len],
                &mut frame,
            ) else {
                self.dtn_bucket = dtn_before_tx;
                return;
            };
            (flen, target_uid)
        };

        let class = match priority {
            Priority::P0Sos => TxTrafficClass::P0,
            Priority::P1Standard => TxTrafficClass::P1,
            Priority::P2Backfill => TxTrafficClass::P2,
        };
        let dst_opt = if dst_uid_wire == u32::MAX {
            None
        } else {
            Some(dst_uid_wire)
        };

        let needs_body_serve_rx = !self.is_always_on() && body.len() > 160;
        let wants_uplink_ack = !self.is_always_on()
            && self.cfg.enable_uplink_ack
            && matches!(priority, Priority::P0Sos | Priority::P1Standard);
        let uplink_tok = if !self.is_infra_role() && !is_direct_p2p {
            self.negotiated_concentrator_uplink_token(event_id.wrapping_add(attempt as u32))
        } else {
            PhyLeaseToken::Base
        };
        let (rx1_freq, rx1_phy) = match uplink_tok {
            PhyLeaseToken::ConcentratorUplink { phy, freq_hz } => (freq_hz, phy),
            _ => (self.cfg.working_freq_hz, self.cfg.base_phy),
        };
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
            let rx1_bundle_toa = phy_toa_ms_ceil(rx1_phy, MAX_INNER_MTU);
            let ack_wait_ms = if matches!(uplink_tok, PhyLeaseToken::ConcentratorUplink { .. }) {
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
            };
            self.open_rx_listen(
                now_ms,
                rx1_freq,
                rx1_phy,
                now_ms.saturating_add(ack_wait_ms),
                false,
                out,
            );
        }
        let tx_result = self.try_transmit_frame(
            now_ms,
            uplink_tok,
            false,
            priority == Priority::P2Backfill,
            class,
            dst_opt,
            &frame[..tx_len],
            out,
        );
        if matches!(tx_result, Err(TxError::OutputRejected)) {
            self.dtn_bucket = dtn_before_tx;
            return;
        }
        if matches!(tx_result, Err(TxError::Blocked)) {
            self.dtn_bucket = dtn_before_tx;
            if attempt < self.cfg.uplink_retry_limit {
                let next_attempt = attempt.saturating_add(1);
                let backoff =
                    350 + ((self.cfg.node_idx as u64 * 131 + attempt as u64 * 257) % 1_100);
                self.store_pending_record_uplink(
                    event_id,
                    priority,
                    dst,
                    next_attempt,
                    index.record_id,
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
            if is_direct_p2p {
                self.store_pending_record_uplink(event_id, priority, dst, attempt, index.record_id);
                self.open_rx_listen(
                    now_ms,
                    self.cfg.working_freq_hz,
                    self.cfg.base_phy,
                    now_ms.saturating_add(actual_toa).saturating_add(450),
                    false,
                    out,
                );
                let _ = out.push(NodeOutput::SetTimer {
                    at_ms: now_ms.saturating_add(actual_toa.saturating_add(450)),
                    timer_id: TimerId::P2pFallbackCheck { event_id },
                });
            } else if wants_uplink_ack {
                self.store_pending_record_uplink(event_id, priority, dst, attempt, index.record_id);
                let ack_check_delay = if needs_body_serve_rx { 2_600 } else { 450 };
                let _ = out.push(NodeOutput::SetTimer {
                    at_ms: now_ms.saturating_add(actual_toa.saturating_add(ack_check_delay)),
                    timer_id: TimerId::UplinkAckCheck { event_id, attempt },
                });
            }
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

        // TDMA snoop deferral for leaves listening to PostBeaconBroadcast
        if self.cfg.enable_cell_tdma
            && self.cfg.role == NodeRoleKind::BatteryLeaf
            && !self.cfg.is_spammer
            && self.radio.ctrl.rx_kind() == Some(RxKind::PostBeaconSnoop)
            && now_ms < self.radio.rx_until_ms()
        {
            self.store_pending_uplink(event_id, priority, dst, false, attempt, is_pli, payload);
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
        let tx_phy = self.cfg.base_phy;
        let approx_len = (payload.len() + 42).min(MAX_INNER_MTU);
        let toa_ms = phy_toa_ms_ceil(tx_phy, approx_len);
        let effective_util =
            if self.util_pct >= self.cfg.p2_suppress_util_pct.min(P2_UTIL_SUPPRESS_PCT) {
                P2_UTIL_SUPPRESS_PCT
            } else {
                self.util_pct
            };
        let dtn_before_tx = self.dtn_bucket;
        if !self.dtn_bucket.admit(priority, toa_ms, effective_util) {
            if self.cfg.is_spammer {
                self.stats.spam_rejected = self.stats.spam_rejected.saturating_add(1);
            } else if priority == Priority::P2Backfill
                && self
                    .dtn_queue
                    .enqueue(priority, toa_ms as u16, event_id, now_ms)
            {
                self.store_deferred_item(event_id, priority, dst, is_pli, payload);
                let _ = out.push(NodeOutput::SetTimer {
                    at_ms: now_ms.saturating_add(self.cfg.p2_defer_backoff_ms),
                    timer_id: TimerId::DtnDrain,
                });
            }
            return;
        }

        // DirectP2p eligibility check
        let is_direct_p2p = dst.is_some_and(|dst_uid| {
            self.lookup_neighbor_snr_x4(dst_uid, now_ms)
                .is_some_and(|snr| {
                    snr >= demod_snr_x4(self.cfg.base_phy)
                        .saturating_add(self.cfg.direct_p2p_snr_margin_db_x4.max(24))
                })
        });

        let mut frame = [0u8; MAX_INNER_MTU];
        let (tx_len, dst_uid_wire) = if is_direct_p2p {
            let d_uid = dst.unwrap_or(u32::MAX);
            let mut body = [0u8; 216];
            body[0] = DIRECT_P2P_SUBTYPE_DATA;
            body[1..5].copy_from_slice(&event_id.to_le_bytes());
            let ts_d = (now_ms as u32).min(MAX_EPOCH_TS_DELTA_MS.saturating_sub(1));
            let mut pf = priority_to_u8(priority);
            if is_pli {
                pf |= ITEM_FLAG_IS_PLI;
            }
            body[5..9].copy_from_slice(&crate::codec::pack_ts_prio(ts_d, pf).to_le_bytes());
            let app_copy = payload
                .len()
                .min(216 - crate::codec::DIRECT_P2P_DATA_HDR_LEN);
            body[crate::codec::DIRECT_P2P_DATA_HDR_LEN
                ..crate::codec::DIRECT_P2P_DATA_HDR_LEN + app_copy]
                .copy_from_slice(&payload[..app_copy]);
            let hdr = FrameHeader {
                msg_type: MsgType::DirectP2p as u8,
                proto_ver: 1,
                src_node: self.cfg.node_uid,
                dst_node: d_uid,
                epoch: self.active_epoch,
                flags_suite: 0x01,
                scope_id: None,
            };
            let Ok(flen) = encode_frame(
                HeaderProfile::Baseline,
                &hdr,
                &body[..crate::codec::DIRECT_P2P_DATA_HDR_LEN + app_copy],
                &mut frame,
            ) else {
                return;
            };
            (flen, d_uid)
        } else {
            let target_uid = if self.is_infra_role() {
                dst.unwrap_or(u32::MAX)
            } else {
                self.best_healthy_anchor_uid(now_ms)
            };
            let ts_d = (now_ms as u32).min(MAX_EPOCH_TS_DELTA_MS.saturating_sub(1));
            let mut pf = priority_to_u8(priority);
            if is_pli {
                pf |= ITEM_FLAG_IS_PLI;
            }
            let mut body = [0u8; 216];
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
                proto_ver: 1,
                src_node: self.cfg.node_uid,
                dst_node: target_uid,
                epoch: self.active_epoch,
                flags_suite,
                scope_id: None,
            };
            let Ok(flen) = encode_frame(
                HeaderProfile::Baseline,
                &hdr,
                &body[..crate::codec::APP_UPLINK_HDR_LEN + app_copy],
                &mut frame,
            ) else {
                return;
            };
            (flen, target_uid)
        };

        let class = match priority {
            Priority::P0Sos => TxTrafficClass::P0,
            Priority::P1Standard => TxTrafficClass::P1,
            Priority::P2Backfill => TxTrafficClass::P2,
        };
        let dst_opt = if dst_uid_wire == u32::MAX {
            None
        } else {
            Some(dst_uid_wire)
        };

        let uplink_tok = if !self.is_infra_role() && !is_direct_p2p {
            self.negotiated_concentrator_uplink_token(event_id.wrapping_add(attempt as u32))
        } else {
            PhyLeaseToken::Base
        };
        let tx_result = self.try_transmit_frame(
            now_ms,
            uplink_tok,
            false,
            priority == Priority::P2Backfill,
            class,
            dst_opt,
            &frame[..tx_len],
            out,
        );
        if matches!(tx_result, Err(TxError::OutputRejected)) {
            self.dtn_bucket = dtn_before_tx;
        }
        if let Ok(TxReceipt {
            toa_ms: actual_toa, ..
        }) = tx_result
        {
            self.emit_app_deliver_once(event_id, out);
            if self.is_infra_role() || self.cfg.role == NodeRoleKind::MobileFerry {
                let ts_d = (now_ms as u32).min(MAX_EPOCH_TS_DELTA_MS.saturating_sub(1));
                self.record_item_in_mmr(event_id, self.cfg.node_uid, ts_d, priority, is_pli);
            }
            if is_direct_p2p {
                self.store_pending_uplink(event_id, priority, dst, true, attempt, is_pli, payload);
                self.open_rx_listen(
                    now_ms,
                    self.cfg.working_freq_hz,
                    self.cfg.base_phy,
                    now_ms.saturating_add(actual_toa).saturating_add(450),
                    false,
                    out,
                );
                let _ = out.push(NodeOutput::SetTimer {
                    at_ms: now_ms.saturating_add(actual_toa).saturating_add(450),
                    timer_id: TimerId::P2pFallbackCheck { event_id },
                });
            } else if !self.is_infra_role()
                && !self.cfg.is_spammer
                && self.cfg.enable_uplink_ack
                && matches!(priority, Priority::P0Sos | Priority::P1Standard)
            {
                self.store_pending_uplink(event_id, priority, dst, false, attempt, is_pli, payload);
                let (rx1_freq, rx1_phy, rx1_wait_ms) = match uplink_tok {
                    PhyLeaseToken::ConcentratorUplink { phy, freq_hz } => {
                        let bundle_toa = phy_toa_ms_ceil(phy, MAX_INNER_MTU);
                        let extra_bundle = if bundle_toa <= 400 {
                            u64::from(bundle_toa)
                        } else {
                            0
                        };
                        let win = actual_toa
                            .saturating_add(u64::from(phy_toa_ms_ceil(phy, 32)))
                            .saturating_add(extra_bundle)
                            .saturating_add(180)
                            .max(350);
                        (freq_hz, phy, win)
                    }
                    _ => (
                        self.cfg.working_freq_hz,
                        self.cfg.base_phy,
                        actual_toa.saturating_add(250),
                    ),
                };
                self.open_rx_listen(
                    now_ms,
                    rx1_freq,
                    rx1_phy,
                    now_ms.saturating_add(rx1_wait_ms),
                    false,
                    out,
                );
                let _ = out.push(NodeOutput::SetTimer {
                    at_ms: now_ms.saturating_add(rx1_wait_ms),
                    timer_id: TimerId::UplinkAckCheck { event_id, attempt },
                });
            }
        } else if !self.is_infra_role()
            && !self.cfg.is_spammer
            && self.cfg.enable_uplink_ack
            && !is_direct_p2p
            && matches!(priority, Priority::P0Sos | Priority::P1Standard)
            && attempt < self.cfg.uplink_retry_limit
        {
            // Only retry if blocked by transient busy radio (not illegal region/power config)
            if self.stats.legal_tx_blocked == 0 || self.radio.tx_active() {
                self.store_pending_uplink(
                    event_id,
                    priority,
                    dst,
                    false,
                    attempt + 1,
                    is_pli,
                    payload,
                );
                let jitter = ((self.cfg.node_idx as u64).wrapping_mul(97)) % 900;
                let _ = out.push(NodeOutput::SetTimer {
                    at_ms: now_ms.saturating_add(450).saturating_add(jitter),
                    timer_id: TimerId::AppOriginRetry {
                        event_id,
                        attempt: attempt + 1,
                    },
                });
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn store_pending_uplink(
        &mut self,
        event_id: u32,
        priority: Priority,
        dst: Option<u32>,
        is_direct_p2p: bool,
        attempt: u8,
        is_pli: bool,
        payload: &[u8],
    ) {
        let len = payload.len().min(64);
        let mut buf = [0u8; 64];
        buf[..len].copy_from_slice(&payload[..len]);
        let mut i = 0;
        while i < self.pending_uplinks.len() {
            if self.pending_uplinks[i].occupied && self.pending_uplinks[i].event_id == event_id {
                self.pending_uplinks[i].attempt = attempt;
                self.pending_uplinks[i].is_direct_p2p = is_direct_p2p;
                return;
            }
            i += 1;
        }
        let mut j = 0;
        while j < self.pending_uplinks.len() {
            if !self.pending_uplinks[j].occupied {
                self.pending_uplinks[j] = PendingUplink {
                    occupied: true,
                    event_id,
                    priority,
                    dst_uid: dst,
                    is_direct_p2p,
                    acked: false,
                    attempt,
                    is_pli,
                    payload_len: len as u8,
                    payload: buf,
                    record_id: None,
                };
                return;
            }
            j += 1;
        }
        self.pending_uplinks[0] = PendingUplink {
            occupied: true,
            event_id,
            priority,
            dst_uid: dst,
            is_direct_p2p,
            acked: false,
            attempt,
            is_pli,
            payload_len: len as u8,
            payload: buf,
            record_id: None,
        };
    }

    pub(super) fn store_pending_record_uplink(
        &mut self,
        event_id: u32,
        priority: Priority,
        dst: Option<u32>,
        attempt: u8,
        record_id: [u8; 16],
    ) {
        let mut i = 0;
        while i < self.pending_uplinks.len() {
            if self.pending_uplinks[i].occupied && self.pending_uplinks[i].event_id == event_id {
                self.pending_uplinks[i].attempt = attempt;
                self.pending_uplinks[i].record_id = Some(record_id);
                return;
            }
            i += 1;
        }
        let mut j = 0;
        while j < self.pending_uplinks.len() {
            if !self.pending_uplinks[j].occupied {
                self.pending_uplinks[j] = PendingUplink {
                    occupied: true,
                    event_id,
                    priority,
                    dst_uid: dst,
                    is_direct_p2p: false,
                    acked: false,
                    attempt,
                    is_pli: false,
                    payload_len: 0,
                    payload: [0u8; 64],
                    record_id: Some(record_id),
                };
                return;
            }
            j += 1;
        }
        self.pending_uplinks[0] = PendingUplink {
            occupied: true,
            event_id,
            priority,
            dst_uid: dst,
            is_direct_p2p: false,
            acked: false,
            attempt,
            is_pli: false,
            payload_len: 0,
            payload: [0u8; 64],
            record_id: Some(record_id),
        };
    }

    fn store_deferred_item(
        &mut self,
        event_id: u32,
        priority: Priority,
        dst: Option<u32>,
        is_pli: bool,
        payload: &[u8],
    ) {
        let len = payload.len().min(64);
        let mut buf = [0u8; 64];
        buf[..len].copy_from_slice(&payload[..len]);
        let mut j = 0;
        while j < self.deferred_items.len() {
            if !self.deferred_items[j].occupied {
                self.deferred_items[j] = PendingUplink {
                    occupied: true,
                    event_id,
                    priority,
                    dst_uid: dst,
                    is_direct_p2p: false,
                    acked: false,
                    attempt: 0,
                    is_pli,
                    payload_len: len as u8,
                    payload: buf,
                    record_id: None,
                };
                return;
            }
            j += 1;
        }
    }

    pub(super) fn take_pending_uplink(&self, event_id: u32) -> Option<PendingUplink> {
        let mut i = 0;
        while i < self.pending_uplinks.len() {
            if self.pending_uplinks[i].occupied && self.pending_uplinks[i].event_id == event_id {
                return Some(self.pending_uplinks[i]);
            }
            i += 1;
        }
        None
    }

    pub(super) fn mark_uplink_acked(&mut self, event_id: u32) -> bool {
        let mut newly_acked = false;
        let mut i = 0;
        while i < self.pending_uplinks.len() {
            if self.pending_uplinks[i].occupied && self.pending_uplinks[i].event_id == event_id {
                if !self.pending_uplinks[i].acked {
                    newly_acked = true;
                }
                self.pending_uplinks[i].acked = true;
            }
            i += 1;
        }
        newly_acked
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
            let _ = self.try_transmit_frame(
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
