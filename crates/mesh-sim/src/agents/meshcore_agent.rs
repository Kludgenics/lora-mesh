//! Clean byte-only MeshCore Repeater Source-Routing + Room Server Poll `NodeAgent`.
//!
//! - Always opens `RadioMode::RxListen` on `(working_freq_hz, base_phy)`.
//! - Only `RepeaterHilltop` nodes flood-relay (up to 2 hops) and maintain a Room Server store.
//! - Non-repeater leaves cache the highest-SNR / most-recent repeater UID from wire headers.
//! - `MobileVehicle` and `NewClient` periodically transmit a `<= 237 B` `RoomPollReq`
//!   carrying a compact seen-event bitmap so repeaters respond with `RoomPollResp`
//!   (up to 12 unseen event IDs) strictly over pure RF wire bytes.

use crate::agents::SimProtocolAgent;
use crate::protocols::SimConfig;
use crate::radio::RegionConfig;
use crate::workload::{NodeRole, SimNode};
use meshanthrope_core::agent::{
    NodeAgent, NodeInput, NodeOutput, OutputSink, RadioMode, TimerId, TxId, TxTelemetry,
    TxTrafficClass,
};
use meshanthrope_core::codec::{
    decode_frame, encode_frame, FrameHeader, HeaderProfile, MsgType, MAX_INNER_MTU,
};
use meshanthrope_core::dtn::Priority;
use meshanthrope_core::records::{RecordEnvelope, RecordIndex};
use meshanthrope_core::regulatory::{legal_fhss_channels_for_phy, select_tx_channel, SimRegime};
use meshanthrope_core::toa::PhyModulation;
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet, VecDeque};

const FLAG_MC_SENDER_REPEATER: u8 = 0x20;
const FLAG_MC_RECORD: u8 = 0x40;
const MC_SUBTYPE_DATA: u8 = 0x01;
const MC_SUBTYPE_ROOM_POLL_REQ: u8 = 0x02;
const MC_SUBTYPE_ROOM_POLL_RESP: u8 = 0x03;

const TAG_MC_RELAY: u16 = 0x4301;
const TAG_MC_ROOM_POLL: u16 = 0x4302;
const TAG_MC_ROOM_RESP: u16 = 0x4303;

const POLL_BITMAP_BYTES: usize = 32; // 256-bit sliding window
const MC_DATA_HDR_LEN: usize = 7;
const MAX_MC_DATA_PAYLOAD: usize = 216 - MC_DATA_HDR_LEN;

struct QueuedMcTx {
    bytes: [u8; MAX_INNER_MTU],
    len: usize,
    telemetry: TxTelemetry,
}

struct PendingMcRelay {
    event_id: u32,
    hops_left: u8,
    prio_u8: u8,
    is_record: bool,
    payload: Vec<u8>,
}

struct PendingPollResp {
    leaf_uid: u32,
    items: Vec<(u32, Vec<u8>)>,
}

pub struct MeshCoreAgent {
    node_idx: usize,
    node_uid: u32,
    is_repeater: bool,
    is_room_poller: bool,
    join_time_ms: u64,
    region: RegionConfig,
    sim_regime: SimRegime,
    base_phy: PhyModulation,
    working_freq_hz: u32,
    sim_duration_ms: u64,
    fhss_hop_cursor: usize,
    active_tx: Option<TxId>,
    next_tx_id: TxId,
    seen_events: HashSet<u32>,
    contiguous_watermark: u32,
    relayed_events: HashSet<u32>,
    room_store: Vec<u32>,
    room_payloads: HashMap<u32, Vec<u8>>,
    received_payloads: HashMap<u32, Vec<u8>>,
    repeater_snrs: HashMap<u32, (i16, u64)>,
    cached_repeater_uid: Option<u32>,
    pending_relays: HashMap<u32, PendingMcRelay>,
    pending_poll_resps: VecDeque<PendingPollResp>,
    tx_queue: VecDeque<QueuedMcTx>,
    last_telemetry: Option<TxTelemetry>,
}

impl MeshCoreAgent {
    pub fn for_node(nd: &SimNode, duration_ms: u64, cfg: &SimConfig) -> Self {
        let is_repeater = nd.role == NodeRole::RepeaterHilltop;
        let is_room_poller = matches!(nd.role, NodeRole::MobileVehicle | NodeRole::NewClient);
        Self {
            node_idx: nd.id,
            node_uid: nd.node_uid,
            is_repeater,
            is_room_poller,
            join_time_ms: nd.join_time_ms,
            region: cfg.region,
            sim_regime: cfg.region.to_sim_regime(),
            base_phy: cfg.phy.to_modulation(),
            working_freq_hz: cfg.region.default_freq_hz(),
            sim_duration_ms: duration_ms,
            fhss_hop_cursor: 0,
            active_tx: None,
            next_tx_id: TxId::from_sequence(1),
            seen_events: HashSet::new(),
            contiguous_watermark: 1,
            relayed_events: HashSet::new(),
            room_store: Vec::new(),
            room_payloads: HashMap::new(),
            received_payloads: HashMap::new(),
            repeater_snrs: HashMap::new(),
            cached_repeater_uid: None,
            pending_relays: HashMap::new(),
            pending_poll_resps: VecDeque::new(),
            tx_queue: VecDeque::new(),
            last_telemetry: None,
        }
    }

    /// Inspect the real payload bytes delivered to this agent for `event_id`.
    pub fn received_payload(&self, event_id: u32) -> Option<&[u8]> {
        self.received_payloads.get(&event_id).map(Vec::as_slice)
    }

    fn next_tx_freq(&mut self) -> u32 {
        let bw_khz = self.base_phy.bw_khz() as u32;
        let num_fhss = legal_fhss_channels_for_phy(self.sim_regime, self.base_phy);
        let (_, freq) = select_tx_channel(
            self.sim_regime,
            false,
            bw_khz,
            num_fhss,
            self.fhss_hop_cursor,
        );
        if matches!(self.region, RegionConfig::Us915) && num_fhss > 1 && bw_khz < 500 {
            self.fhss_hop_cursor = self.fhss_hop_cursor.wrapping_add(1);
        }
        freq
    }

    fn mark_seen(&mut self, event_id: u32, payload: &[u8]) -> bool {
        let newly = self.seen_events.insert(event_id);
        if newly {
            let clamped = payload[..payload.len().min(MAX_MC_DATA_PAYLOAD)].to_vec();
            self.received_payloads.insert(event_id, clamped.clone());
            while self.seen_events.contains(&self.contiguous_watermark) {
                self.contiguous_watermark = self.contiguous_watermark.saturating_add(1);
            }
            if self.is_repeater && !self.room_store.contains(&event_id) {
                self.room_store.push(event_id);
                self.room_payloads.insert(event_id, clamped);
            }
        }
        newly
    }

    fn emit_or_queue_tx(
        &mut self,
        frame: [u8; MAX_INNER_MTU],
        len: usize,
        telemetry: TxTelemetry,
        out: &mut dyn OutputSink,
    ) {
        if self.active_tx.is_some() {
            if self.tx_queue.len() < 32 {
                self.tx_queue.push_back(QueuedMcTx {
                    bytes: frame,
                    len,
                    telemetry,
                });
            }
            return;
        }
        let freq_hz = self.next_tx_freq();
        let tx_id = self.next_tx_id;
        if out.push(NodeOutput::RadioTx {
            tx_id,
            freq_hz,
            phy: self.base_phy,
            bytes: frame,
            len,
        }) {
            self.active_tx = Some(tx_id);
            self.next_tx_id = tx_id.next();
            self.last_telemetry = Some(telemetry);
        }
    }

    fn flags_suite(&self) -> u8 {
        if self.is_repeater {
            0x01 | FLAG_MC_SENDER_REPEATER
        } else {
            0x01
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn encode_data_frame(
        &self,
        src_uid: u32,
        dst_uid: u32,
        event_id: u32,
        hops_left: u8,
        prio_u8: u8,
        is_record: bool,
        payload: &[u8],
    ) -> Option<([u8; MAX_INNER_MTU], usize)> {
        let plen = payload.len().min(MAX_MC_DATA_PAYLOAD);
        let body_len = MC_DATA_HDR_LEN + plen;
        let mut body = [0u8; 216];
        body[0] = MC_SUBTYPE_DATA;
        body[1..5].copy_from_slice(&event_id.to_le_bytes());
        body[5] = hops_left;
        body[6] = prio_u8;
        body[MC_DATA_HDR_LEN..body_len].copy_from_slice(&payload[..plen]);
        let hdr = FrameHeader {
            msg_type: MsgType::DataBundle as u8,
            proto_ver: 1,
            src_node: src_uid,
            dst_node: dst_uid,
            epoch: 1,
            flags_suite: if is_record {
                self.flags_suite() | FLAG_MC_RECORD
            } else {
                self.flags_suite()
            },
            scope_id: None,
        };
        let mut frame = [0u8; MAX_INNER_MTU];
        let len =
            encode_frame(HeaderProfile::Baseline, &hdr, &body[..body_len], &mut frame).ok()?;
        Some((frame, len))
    }

    fn best_repeater_uid(&self, now_ms: u64) -> Option<u32> {
        let demod_x4 = match self.base_phy {
            PhyModulation::Lora { sf, .. } => (sf.demod_snr_tenths_db() * 4) / 10,
            PhyModulation::Fsk { .. } => 32,
        };
        self.repeater_snrs
            .iter()
            .filter(|(_, &(snr, ts))| now_ms.saturating_sub(ts) <= 180_000 && snr >= demod_x4)
            .max_by_key(|(&uid, &(snr, _))| (snr, Reverse(uid)))
            .map(|(&uid, _)| uid)
            .or(self.cached_repeater_uid)
    }

    fn priority_to_u8(p: Priority) -> u8 {
        match p {
            Priority::P0Sos => 0,
            Priority::P1Standard => 1,
            Priority::P2Backfill => 2,
        }
    }
}

impl NodeAgent for MeshCoreAgent {
    fn step(&mut self, input: NodeInput<'_>, out: &mut dyn OutputSink) {
        match input {
            NodeInput::AppTx {
                now_ms,
                event_id,
                priority,
                dst,
                payload,
            } => {
                if now_ms < self.join_time_ms {
                    return;
                }
                self.mark_seen(event_id, payload);
                self.relayed_events.insert(event_id);
                let _ = out.push(NodeOutput::AppDeliver { event_id });

                let prio_u8 = Self::priority_to_u8(priority);
                let dst_hint = self.cached_repeater_uid.or(dst);
                let dst_uid = dst_hint.unwrap_or(u32::MAX);
                if let Some((frame, len)) = self.encode_data_frame(
                    self.node_uid,
                    dst_uid,
                    event_id,
                    3,
                    prio_u8,
                    false,
                    payload,
                ) {
                    let class = match priority {
                        Priority::P0Sos => TxTrafficClass::P0,
                        Priority::P1Standard => TxTrafficClass::P1,
                        Priority::P2Backfill => TxTrafficClass::P2,
                    };
                    self.emit_or_queue_tx(
                        frame,
                        len,
                        TxTelemetry {
                            class,
                            dst_uid: dst_hint,
                            is_discovery: false,
                        },
                        out,
                    );
                }
            }
            NodeInput::RecordTx {
                now_ms,
                event_id,
                priority,
                dst,
                index,
                body,
            } => {
                if now_ms < self.join_time_ms {
                    return;
                }
                let mut wire_buf = [0u8; MAX_MC_DATA_PAYLOAD];
                if let Ok(idx_len) = index.encode(&mut wire_buf) {
                    let body_copy = body.len().min(MAX_MC_DATA_PAYLOAD.saturating_sub(idx_len));
                    wire_buf[idx_len..idx_len + body_copy].copy_from_slice(&body[..body_copy]);
                    self.mark_seen(event_id, &wire_buf[..idx_len + body_copy]);
                    self.relayed_events.insert(event_id);
                    if let Ok(envelope) = RecordEnvelope::new(index, body) {
                        let _ = out.push(NodeOutput::RecordDeliver { event_id, envelope });
                    } else {
                        let _ = out.push(NodeOutput::AppDeliver { event_id });
                    }

                    let prio_u8 = Self::priority_to_u8(priority);
                    let dst_hint = self.cached_repeater_uid.or(dst);
                    let dst_uid = dst_hint.unwrap_or(u32::MAX);
                    if let Some((frame, len)) = self.encode_data_frame(
                        self.node_uid,
                        dst_uid,
                        event_id,
                        3,
                        prio_u8,
                        true,
                        &wire_buf[..idx_len + body_copy],
                    ) {
                        let class = match priority {
                            Priority::P0Sos => TxTrafficClass::P0,
                            Priority::P1Standard => TxTrafficClass::P1,
                            Priority::P2Backfill => TxTrafficClass::P2,
                        };
                        self.emit_or_queue_tx(
                            frame,
                            len,
                            TxTelemetry {
                                class,
                                dst_uid: dst_hint,
                                is_discovery: false,
                            },
                            out,
                        );
                    }
                }
            }
            NodeInput::RadioRx {
                now_ms,
                snr_db_x4,
                bytes,
                ..
            } => {
                if now_ms < self.join_time_ms {
                    return;
                }
                let Ok((hdr, body)) = decode_frame(HeaderProfile::Baseline, bytes) else {
                    return;
                };
                if hdr.src_node == self.node_uid || body.is_empty() {
                    return;
                }

                let sender_is_rep = (hdr.flags_suite & FLAG_MC_SENDER_REPEATER) != 0;
                if sender_is_rep && !self.is_repeater {
                    self.repeater_snrs.insert(hdr.src_node, (snr_db_x4, now_ms));
                    self.cached_repeater_uid = Some(hdr.src_node);
                }

                match body[0] {
                    MC_SUBTYPE_DATA if body.len() >= MC_DATA_HDR_LEN => {
                        let event_id = u32::from_le_bytes([body[1], body[2], body[3], body[4]]);
                        let hops_left = body[5];
                        let prio_u8 = body[6];
                        let rx_payload = &body[MC_DATA_HDR_LEN..];
                        let is_record = (hdr.flags_suite & FLAG_MC_RECORD) != 0;
                        let newly = self.mark_seen(event_id, rx_payload);
                        if newly {
                            if is_record {
                                if let Ok((index, idx_len)) = RecordIndex::decode(rx_payload) {
                                    if let Ok(envelope) =
                                        RecordEnvelope::new(index, &rx_payload[idx_len..])
                                    {
                                        let _ = out
                                            .push(NodeOutput::RecordDeliver { event_id, envelope });
                                    } else {
                                        let _ = out.push(NodeOutput::AppDeliver { event_id });
                                    }
                                } else {
                                    let _ = out.push(NodeOutput::AppDeliver { event_id });
                                }
                            } else {
                                let _ = out.push(NodeOutput::AppDeliver { event_id });
                            }
                            if self.is_repeater
                                && hops_left > 1
                                && self.relayed_events.insert(event_id)
                            {
                                let delay_ms = if hops_left >= 3 {
                                    60 + ((self.node_idx as u64 * 37) % 180)
                                } else {
                                    let snr_db = (snr_db_x4 as f32) / 4.0;
                                    let snr_norm = ((20.0 - snr_db.clamp(-20.0, 20.0)) / 40.0)
                                        .clamp(0.05, 1.0);
                                    (90.0 + snr_norm * 400.0) as u64
                                };
                                self.pending_relays.insert(
                                    event_id,
                                    PendingMcRelay {
                                        event_id,
                                        hops_left: hops_left - 1,
                                        prio_u8,
                                        is_record,
                                        payload: rx_payload.to_vec(),
                                    },
                                );
                                let _ = out.push(NodeOutput::SetTimer {
                                    at_ms: now_ms.saturating_add(delay_ms),
                                    timer_id: TimerId::Custom {
                                        tag: TAG_MC_RELAY,
                                        arg: event_id as u64,
                                    },
                                });
                            }
                        }
                    }
                    MC_SUBTYPE_ROOM_POLL_REQ
                        if self.is_repeater
                            && hdr.dst_node == self.node_uid
                            && body.len() >= 5 + POLL_BITMAP_BYTES =>
                    {
                        let base_eid = u32::from_le_bytes([body[1], body[2], body[3], body[4]]);
                        let bitmap = &body[5..5 + POLL_BITMAP_BYTES];
                        let mut missing = Vec::new();
                        let mut packed_bytes = 2usize;
                        for &eid in self.room_store.iter().rev() {
                            if eid < base_eid {
                                continue;
                            }
                            let off = (eid - base_eid) as usize;
                            let already_seen = if off < POLL_BITMAP_BYTES * 8 {
                                (bitmap[off >> 3] & (1u8 << (off & 7))) != 0
                            } else {
                                false
                            };
                            if !already_seen {
                                let payload =
                                    self.room_payloads.get(&eid).cloned().unwrap_or_default();
                                let entry_len = 5 + payload.len().min(MAX_MC_DATA_PAYLOAD);
                                if packed_bytes + entry_len > 216 && !missing.is_empty() {
                                    break;
                                }
                                packed_bytes += entry_len;
                                missing.push((eid, payload));
                                if missing.len() >= 12 {
                                    break;
                                }
                            }
                        }
                        if !missing.is_empty() {
                            self.pending_poll_resps.push_back(PendingPollResp {
                                leaf_uid: hdr.src_node,
                                items: missing,
                            });
                            let _ = out.push(NodeOutput::SetTimer {
                                at_ms: now_ms.saturating_add(15),
                                timer_id: TimerId::Custom {
                                    tag: TAG_MC_ROOM_RESP,
                                    arg: 0,
                                },
                            });
                        }
                    }
                    MC_SUBTYPE_ROOM_POLL_RESP
                        if !self.is_repeater
                            && hdr.dst_node == self.node_uid
                            && body.len() >= 2 =>
                    {
                        let cnt = (body[1] as usize).min(12);
                        let mut pos = 2usize;
                        for _ in 0..cnt {
                            if pos + 5 > body.len() {
                                break;
                            }
                            let eid = u32::from_le_bytes([
                                body[pos],
                                body[pos + 1],
                                body[pos + 2],
                                body[pos + 3],
                            ]);
                            let plen = body[pos + 4] as usize;
                            pos += 5;
                            if pos + plen > body.len() {
                                break;
                            }
                            let rx_payload = &body[pos..pos + plen];
                            pos += plen;
                            if self.mark_seen(eid, rx_payload) {
                                let _ = out.push(NodeOutput::AppDeliver { event_id: eid });
                            }
                        }
                    }
                    _ => {}
                }
            }
            NodeInput::Timer {
                now_ms,
                timer_id: TimerId::Custom { tag, arg },
            } => match tag {
                TAG_MC_RELAY => {
                    let eid = arg as u32;
                    if let Some(relay) = self.pending_relays.remove(&eid) {
                        if let Some((frame, len)) = self.encode_data_frame(
                            self.node_uid,
                            u32::MAX,
                            relay.event_id,
                            relay.hops_left,
                            relay.prio_u8,
                            relay.is_record,
                            &relay.payload,
                        ) {
                            self.emit_or_queue_tx(
                                frame,
                                len,
                                TxTelemetry {
                                    class: TxTrafficClass::Flood,
                                    dst_uid: None,
                                    is_discovery: false,
                                },
                                out,
                            );
                        }
                    }
                }
                TAG_MC_ROOM_POLL => {
                    if let Some(rep_uid) = self.best_repeater_uid(now_ms) {
                        let base_eid = self.contiguous_watermark;
                        let mut body = [0u8; 5 + POLL_BITMAP_BYTES];
                        body[0] = MC_SUBTYPE_ROOM_POLL_REQ;
                        body[1..5].copy_from_slice(&base_eid.to_le_bytes());
                        for &eid in &self.seen_events {
                            if eid >= base_eid {
                                let off = (eid - base_eid) as usize;
                                if off < POLL_BITMAP_BYTES * 8 {
                                    body[5 + (off >> 3)] |= 1u8 << (off & 7);
                                }
                            }
                        }
                        let hdr = FrameHeader {
                            msg_type: MsgType::SyncCursorReq as u8,
                            proto_ver: 1,
                            src_node: self.node_uid,
                            dst_node: rep_uid,
                            epoch: 1,
                            flags_suite: self.flags_suite(),
                            scope_id: None,
                        };
                        let mut frame = [0u8; MAX_INNER_MTU];
                        if let Ok(len) =
                            encode_frame(HeaderProfile::Baseline, &hdr, &body, &mut frame)
                        {
                            self.emit_or_queue_tx(
                                frame,
                                len,
                                TxTelemetry {
                                    class: TxTrafficClass::ControlSync,
                                    dst_uid: Some(rep_uid),
                                    is_discovery: false,
                                },
                                out,
                            );
                        }
                    }
                    let next_poll = now_ms.saturating_add(45_000);
                    if next_poll < self.sim_duration_ms {
                        let _ = out.push(NodeOutput::SetTimer {
                            at_ms: next_poll,
                            timer_id: TimerId::Custom {
                                tag: TAG_MC_ROOM_POLL,
                                arg: 0,
                            },
                        });
                    }
                }
                TAG_MC_ROOM_RESP => {
                    if let Some(resp) = self.pending_poll_resps.pop_front() {
                        let mut body = [0u8; 216];
                        body[0] = MC_SUBTYPE_ROOM_POLL_RESP;
                        let mut pos = 2usize;
                        let mut cnt = 0u8;
                        for (eid, payload) in resp.items.iter().take(12) {
                            let plen = payload.len().min(MAX_MC_DATA_PAYLOAD);
                            if pos + 5 + plen > body.len() {
                                break;
                            }
                            body[pos..pos + 4].copy_from_slice(&eid.to_le_bytes());
                            body[pos + 4] = plen as u8;
                            body[pos + 5..pos + 5 + plen].copy_from_slice(&payload[..plen]);
                            pos += 5 + plen;
                            cnt += 1;
                        }
                        body[1] = cnt;
                        let hdr = FrameHeader {
                            msg_type: MsgType::DataBundle as u8,
                            proto_ver: 1,
                            src_node: self.node_uid,
                            dst_node: resp.leaf_uid,
                            epoch: 1,
                            flags_suite: self.flags_suite(),
                            scope_id: None,
                        };
                        let mut frame = [0u8; MAX_INNER_MTU];
                        if let Ok(len) =
                            encode_frame(HeaderProfile::Baseline, &hdr, &body[..pos], &mut frame)
                        {
                            self.emit_or_queue_tx(
                                frame,
                                len,
                                TxTelemetry {
                                    class: TxTrafficClass::ControlSync,
                                    dst_uid: Some(resp.leaf_uid),
                                    is_discovery: false,
                                },
                                out,
                            );
                        }
                    }
                }
                _ => {}
            },
            NodeInput::Timer { .. }
            | NodeInput::CadActivity { .. }
            | NodeInput::ClockSourceUpdated { .. } => {}
            NodeInput::TxDone { tx_id, .. } => {
                if self.active_tx != Some(tx_id) {
                    return;
                }
                self.active_tx = None;
                if let Some(q) = self.tx_queue.pop_front() {
                    self.emit_or_queue_tx(q.bytes, q.len, q.telemetry, out);
                }
            }
        }
    }

    fn last_tx_telemetry(&self) -> Option<TxTelemetry> {
        self.last_telemetry
    }
}

impl SimProtocolAgent for MeshCoreAgent {
    fn bootstrap(&mut self, _now_ms: u64, out: &mut dyn OutputSink) {
        let until_ms = self.sim_duration_ms.max(60_000);
        let _ = out.push(NodeOutput::SetRadioMode(RadioMode::RxListen {
            freq_hz: self.working_freq_hz,
            phy: self.base_phy,
            until_ms,
        }));
        if self.is_room_poller {
            let first_poll = self.join_time_ms.saturating_add(30_000);
            if first_poll < self.sim_duration_ms {
                let _ = out.push(NodeOutput::SetTimer {
                    at_ms: first_poll,
                    timer_id: TimerId::Custom {
                        tag: TAG_MC_ROOM_POLL,
                        arg: 0,
                    },
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshanthrope_core::agent::AgentOutputBuf;

    #[test]
    fn room_poll_uses_highest_snr_then_lowest_uid() {
        let cfg = SimConfig::default();
        let node = SimNode {
            id: 0,
            node_uid: 100,
            label: String::new(),
            role: NodeRole::NewClient,
            is_micro_anchor: false,
            board: Default::default(),
            x_m: 0.0,
            y_m: 0.0,
            elev_m: 0.0,
            mast_m: 0.0,
            tx_power_dbm: 14,
            antenna_gain_dbi: 0.0,
            noise_floor_offset_db: 0.0,
            join_time_ms: 0,
            waypoints: Vec::new(),
            subscribed_scopes: Vec::new(),
        };

        for (repeaters, expected_uid) in [
            ([(10, 32), (20, 32)], 10),
            ([(20, 32), (10, 32)], 10),
            ([(20, 36), (10, 32)], 20),
        ] {
            let mut agent = MeshCoreAgent::for_node(&node, 60_000, &cfg);
            let mut out = AgentOutputBuf::<4>::new();

            for (uid, snr_db_x4) in repeaters {
                let hdr = FrameHeader {
                    msg_type: MsgType::SyncCursorReq as u8,
                    proto_ver: 1,
                    src_node: uid,
                    dst_node: node.node_uid,
                    epoch: 1,
                    flags_suite: FLAG_MC_SENDER_REPEATER,
                    scope_id: None,
                };
                let mut frame = [0u8; MAX_INNER_MTU];
                let len = encode_frame(
                    HeaderProfile::Baseline,
                    &hdr,
                    &[MC_SUBTYPE_ROOM_POLL_RESP, 0],
                    &mut frame,
                )
                .unwrap();
                agent.step(
                    NodeInput::RadioRx {
                        now_ms: 1_000,
                        freq_hz: agent.working_freq_hz,
                        phy: agent.base_phy,
                        rssi_dbm: -80,
                        snr_db_x4,
                        bytes: &frame[..len],
                    },
                    &mut out,
                );
            }

            out.clear();
            agent.step(
                NodeInput::Timer {
                    now_ms: 30_000,
                    timer_id: TimerId::Custom {
                        tag: TAG_MC_ROOM_POLL,
                        arg: 0,
                    },
                },
                &mut out,
            );

            let poll = out.iter().find_map(|output| match output {
                NodeOutput::RadioTx { bytes, len, .. } => {
                    Some(decode_frame(HeaderProfile::Baseline, &bytes[..*len]).unwrap())
                }
                _ => None,
            });
            let (header, body) = poll.expect("room poll transmitted");
            assert_eq!(body[0], MC_SUBTYPE_ROOM_POLL_REQ);
            assert_eq!(header.dst_node, expected_uid);
        }
    }

    #[test]
    fn meshcore_preserves_real_payload_bytes_across_relay_and_room_poll() {
        let cfg = SimConfig::default();
        let rep_node = SimNode {
            id: 0,
            node_uid: 0xA0,
            label: "R0".to_string(),
            role: NodeRole::RepeaterHilltop,
            is_micro_anchor: false,
            board: Default::default(),
            x_m: 0.0,
            y_m: 0.0,
            elev_m: 0.0,
            mast_m: 20.0,
            tx_power_dbm: 22,
            antenna_gain_dbi: 5.0,
            noise_floor_offset_db: 0.0,
            join_time_ms: 0,
            waypoints: Vec::new(),
            subscribed_scopes: Vec::new(),
        };
        let leaf_node = SimNode {
            id: 1,
            node_uid: 0xB1,
            label: "Leaf".to_string(),
            role: NodeRole::NewClient,
            is_micro_anchor: false,
            board: Default::default(),
            x_m: 100.0,
            y_m: 0.0,
            elev_m: 0.0,
            mast_m: 1.5,
            tx_power_dbm: 20,
            antenna_gain_dbi: 0.0,
            noise_floor_offset_db: 0.0,
            join_time_ms: 0,
            waypoints: Vec::new(),
            subscribed_scopes: Vec::new(),
        };
        let mut rep = MeshCoreAgent::for_node(&rep_node, 60_000, &cfg);
        let mut leaf = MeshCoreAgent::for_node(&leaf_node, 60_000, &cfg);
        let payload = b"RoomServer real payload 2026";

        // Repeater originates event 1
        let mut out_rep = AgentOutputBuf::<8>::new();
        rep.step(
            NodeInput::AppTx {
                now_ms: 1_000,
                event_id: 1,
                priority: Priority::P1Standard,
                dst: None,
                payload,
            },
            &mut out_rep,
        );
        // Leaf learns repeater UID from a heard frame, then polls
        let hdr = FrameHeader {
            msg_type: MsgType::SyncCursorReq as u8,
            proto_ver: 1,
            src_node: rep_node.node_uid,
            dst_node: leaf_node.node_uid,
            epoch: 1,
            flags_suite: FLAG_MC_SENDER_REPEATER,
            scope_id: None,
        };
        let mut dummy = [0u8; MAX_INNER_MTU];
        let dlen = encode_frame(
            HeaderProfile::Baseline,
            &hdr,
            &[MC_SUBTYPE_ROOM_POLL_RESP, 0],
            &mut dummy,
        )
        .unwrap();
        let mut out_leaf = AgentOutputBuf::<8>::new();
        leaf.step(
            NodeInput::RadioRx {
                now_ms: 2_000,
                freq_hz: cfg.region.default_freq_hz(),
                phy: cfg.phy.to_modulation(),
                rssi_dbm: -75,
                snr_db_x4: 32,
                bytes: &dummy[..dlen],
            },
            &mut out_leaf,
        );
        out_leaf.clear();
        leaf.step(
            NodeInput::Timer {
                now_ms: 30_000,
                timer_id: TimerId::Custom {
                    tag: TAG_MC_ROOM_POLL,
                    arg: 0,
                },
            },
            &mut out_leaf,
        );
        let (poll_req, req_len) = out_leaf
            .iter()
            .find_map(|o| match o {
                NodeOutput::RadioTx { bytes, len, .. } => Some((*bytes, *len)),
                _ => None,
            })
            .expect("leaf sends poll req");

        out_rep.clear();
        // Complete repeater's initial TX first so it can transmit poll response
        rep.step(
            NodeInput::TxDone {
                now_ms: 1_500,
                tx_id: TxId::from_sequence(1),
            },
            &mut out_rep,
        );
        out_rep.clear();
        rep.step(
            NodeInput::RadioRx {
                now_ms: 30_100,
                freq_hz: cfg.region.default_freq_hz(),
                phy: cfg.phy.to_modulation(),
                rssi_dbm: -75,
                snr_db_x4: 32,
                bytes: &poll_req[..req_len],
            },
            &mut out_rep,
        );
        let resp_timer = out_rep
            .iter()
            .find_map(|o| match o {
                NodeOutput::SetTimer { timer_id, .. } => Some(*timer_id),
                _ => None,
            })
            .expect("rep schedules poll resp");
        out_rep.clear();
        rep.step(
            NodeInput::Timer {
                now_ms: 30_120,
                timer_id: resp_timer,
            },
            &mut out_rep,
        );
        let (poll_resp, resp_len) = out_rep
            .iter()
            .find_map(|o| match o {
                NodeOutput::RadioTx { bytes, len, .. } => Some((*bytes, *len)),
                _ => None,
            })
            .expect("rep sends poll resp");

        out_leaf.clear();
        leaf.step(
            NodeInput::RadioRx {
                now_ms: 30_200,
                freq_hz: cfg.region.default_freq_hz(),
                phy: cfg.phy.to_modulation(),
                rssi_dbm: -75,
                snr_db_x4: 32,
                bytes: &poll_resp[..resp_len],
            },
            &mut out_leaf,
        );
        assert_eq!(leaf.received_payload(1), Some(payload.as_slice()));
    }
}
