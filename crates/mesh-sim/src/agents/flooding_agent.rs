//! Clean byte-only Meshtastic Managed Flooding `NodeAgent`.
//!
//! - Always opens `RadioMode::RxListen` on `(working_freq_hz, base_phy)`.
//! - `AppTx` encodes a `<= 237 B` frame (`21 B` `FrameHeader` + body) with `hops_left = 3`
//!   and emits `AppDeliver { event_id }`.
//! - `RadioRx` decodes the frame, deduplicates by `event_id`, emits `AppDeliver { event_id }`,
//!   and schedules an SNR-weighted `TimerId::Custom` rebroadcast while `hops_left > 1`.

use crate::agents::SimProtocolAgent;
use crate::protocols::SimConfig;
use crate::radio::RegionConfig;
use crate::workload::SimNode;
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
use std::collections::{HashMap, HashSet, VecDeque};

const TAG_FLOOD_RELAY: u16 = 0x4D01;
const FLOOD_BODY_HDR_LEN: usize = 6;
const MAX_FLOOD_PAYLOAD: usize = 216 - FLOOD_BODY_HDR_LEN;
const FLAG_FLOOD_RECORD: u8 = 0x40;

struct QueuedFloodTx {
    bytes: [u8; MAX_INNER_MTU],
    len: usize,
    telemetry: TxTelemetry,
}

struct PendingRelay {
    event_id: u32,
    hops_left: u8,
    src_uid: u32,
    dst_uid: u32,
    prio_u8: u8,
    is_record: bool,
    payload: Vec<u8>,
}

pub struct ManagedFloodingAgent {
    node_uid: u32,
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
    relayed_events: HashSet<u32>,
    received_payloads: HashMap<u32, Vec<u8>>,
    pending_relays: HashMap<u32, PendingRelay>,
    tx_queue: VecDeque<QueuedFloodTx>,
    last_telemetry: Option<TxTelemetry>,
}

impl ManagedFloodingAgent {
    pub fn for_node(nd: &SimNode, duration_ms: u64, cfg: &SimConfig) -> Self {
        Self {
            node_uid: nd.node_uid,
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
            relayed_events: HashSet::new(),
            received_payloads: HashMap::new(),
            pending_relays: HashMap::new(),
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

    fn emit_or_queue_tx(
        &mut self,
        frame: [u8; MAX_INNER_MTU],
        len: usize,
        telemetry: TxTelemetry,
        out: &mut dyn OutputSink,
    ) {
        if self.active_tx.is_some() {
            if self.tx_queue.len() < 32 {
                self.tx_queue.push_back(QueuedFloodTx {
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

    fn encode_flood_frame(
        src_uid: u32,
        dst_uid: u32,
        event_id: u32,
        hops_left: u8,
        prio_u8: u8,
        is_record: bool,
        payload: &[u8],
    ) -> Option<([u8; MAX_INNER_MTU], usize)> {
        let plen = payload.len().min(MAX_FLOOD_PAYLOAD);
        let body_len = FLOOD_BODY_HDR_LEN + plen;
        let mut body = [0u8; 216];
        body[0..4].copy_from_slice(&event_id.to_le_bytes());
        body[4] = hops_left;
        body[5] = prio_u8;
        body[FLOOD_BODY_HDR_LEN..body_len].copy_from_slice(&payload[..plen]);
        let hdr = FrameHeader {
            msg_type: MsgType::DataBundle as u8,
            proto_ver: 1,
            src_node: src_uid,
            dst_node: dst_uid,
            epoch: 1,
            flags_suite: if is_record {
                0x01 | FLAG_FLOOD_RECORD
            } else {
                0x01
            },
            scope_id: None,
        };
        let mut frame = [0u8; MAX_INNER_MTU];
        let len =
            encode_frame(HeaderProfile::Baseline, &hdr, &body[..body_len], &mut frame).ok()?;
        Some((frame, len))
    }

    fn priority_to_u8(p: Priority) -> u8 {
        match p {
            Priority::P0Sos => 0,
            Priority::P1Standard => 1,
            Priority::P2Backfill => 2,
        }
    }
}

impl NodeAgent for ManagedFloodingAgent {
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
                self.seen_events.insert(event_id);
                self.relayed_events.insert(event_id);
                self.received_payloads.insert(
                    event_id,
                    payload[..payload.len().min(MAX_FLOOD_PAYLOAD)].to_vec(),
                );
                let _ = out.push(NodeOutput::AppDeliver { event_id });

                let prio_u8 = Self::priority_to_u8(priority);
                let dst_uid = dst.unwrap_or(u32::MAX);
                if let Some((frame, len)) = Self::encode_flood_frame(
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
                            dst_uid: dst,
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
                self.seen_events.insert(event_id);
                self.relayed_events.insert(event_id);
                self.received_payloads
                    .insert(event_id, body[..body.len().min(MAX_FLOOD_PAYLOAD)].to_vec());
                if let Ok(envelope) = RecordEnvelope::new(index, body) {
                    let _ = out.push(NodeOutput::RecordDeliver { event_id, envelope });
                } else {
                    let _ = out.push(NodeOutput::AppDeliver { event_id });
                }

                let mut wire_buf = [0u8; MAX_FLOOD_PAYLOAD];
                if let Ok(idx_len) = index.encode(&mut wire_buf) {
                    let body_copy = body.len().min(MAX_FLOOD_PAYLOAD.saturating_sub(idx_len));
                    wire_buf[idx_len..idx_len + body_copy].copy_from_slice(&body[..body_copy]);
                    let prio_u8 = Self::priority_to_u8(priority);
                    let dst_uid = dst.unwrap_or(u32::MAX);
                    if let Some((frame, len)) = Self::encode_flood_frame(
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
                                dst_uid: dst,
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
                if hdr.src_node == self.node_uid || body.len() < FLOOD_BODY_HDR_LEN {
                    return;
                }
                let event_id = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
                let hops_left = body[4];
                let prio_u8 = body[5];
                let rx_payload = &body[FLOOD_BODY_HDR_LEN..];
                let is_record = (hdr.flags_suite & FLAG_FLOOD_RECORD) != 0;

                if self.seen_events.insert(event_id) {
                    if is_record {
                        if let Ok((index, idx_len)) = RecordIndex::decode(rx_payload) {
                            let rec_body = &rx_payload[idx_len..];
                            self.received_payloads.insert(event_id, rec_body.to_vec());
                            if let Ok(envelope) = RecordEnvelope::new(index, rec_body) {
                                let _ = out.push(NodeOutput::RecordDeliver { event_id, envelope });
                            } else {
                                let _ = out.push(NodeOutput::AppDeliver { event_id });
                            }
                        } else {
                            self.received_payloads.insert(event_id, rx_payload.to_vec());
                            let _ = out.push(NodeOutput::AppDeliver { event_id });
                        }
                    } else {
                        self.received_payloads.insert(event_id, rx_payload.to_vec());
                        let _ = out.push(NodeOutput::AppDeliver { event_id });
                    }
                    if hops_left > 1 && self.relayed_events.insert(event_id) {
                        let snr_db = (snr_db_x4 as f32) / 4.0;
                        let snr_norm = ((20.0 - snr_db.clamp(-20.0, 20.0)) / 40.0).clamp(0.05, 1.0);
                        let delay_ms = if hops_left >= 3 {
                            (80.0 + snr_norm * 450.0) as u64
                        } else {
                            (90.0 + snr_norm * 400.0) as u64
                        };
                        self.pending_relays.insert(
                            event_id,
                            PendingRelay {
                                event_id,
                                hops_left: hops_left - 1,
                                src_uid: hdr.src_node,
                                dst_uid: hdr.dst_node,
                                prio_u8,
                                is_record,
                                payload: rx_payload.to_vec(),
                            },
                        );
                        let _ = out.push(NodeOutput::SetTimer {
                            at_ms: now_ms.saturating_add(delay_ms),
                            timer_id: TimerId::Custom {
                                tag: TAG_FLOOD_RELAY,
                                arg: event_id as u64,
                            },
                        });
                    }
                }
            }
            NodeInput::Timer {
                timer_id:
                    TimerId::Custom {
                        tag: TAG_FLOOD_RELAY,
                        arg,
                    },
                ..
            } => {
                let eid = arg as u32;
                if let Some(relay) = self.pending_relays.remove(&eid) {
                    if let Some((frame, len)) = Self::encode_flood_frame(
                        relay.src_uid,
                        relay.dst_uid,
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

impl SimProtocolAgent for ManagedFloodingAgent {
    fn bootstrap(&mut self, _now_ms: u64, out: &mut dyn OutputSink) {
        let until_ms = self.sim_duration_ms.max(60_000);
        let _ = out.push(NodeOutput::SetRadioMode(RadioMode::RxListen {
            freq_hz: self.working_freq_hz,
            phy: self.base_phy,
            until_ms,
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workload::NodeRole;
    use meshanthrope_core::agent::AgentOutputBuf;

    fn test_node(id: usize, uid: u32) -> SimNode {
        SimNode {
            id,
            node_uid: uid,
            label: format!("N{id}"),
            role: NodeRole::HandheldOutdoor,
            is_micro_anchor: false,
            board: Default::default(),
            x_m: 0.0,
            y_m: 0.0,
            elev_m: 0.0,
            mast_m: 1.5,
            tx_power_dbm: 20,
            antenna_gain_dbi: 0.0,
            noise_floor_offset_db: 0.0,
            join_time_ms: 0,
            waypoints: Vec::new(),
            subscribed_scopes: Vec::new(),
        }
    }

    #[test]
    fn managed_flooding_preserves_real_payload_bytes_across_hops() {
        let cfg = SimConfig::default();
        let mut a = ManagedFloodingAgent::for_node(&test_node(0, 0x10), 60_000, &cfg);
        let mut b = ManagedFloodingAgent::for_node(&test_node(1, 0x20), 60_000, &cfg);
        let mut c = ManagedFloodingAgent::for_node(&test_node(2, 0x30), 60_000, &cfg);
        let payload = b"Austin board: Pennybacker traffic clear";

        let mut out_a = AgentOutputBuf::<8>::new();
        a.step(
            NodeInput::AppTx {
                now_ms: 1_000,
                event_id: 77,
                priority: Priority::P1Standard,
                dst: None,
                payload,
            },
            &mut out_a,
        );
        let (frame1, len1) = out_a
            .iter()
            .find_map(|o| match o {
                NodeOutput::RadioTx { bytes, len, .. } => Some((*bytes, *len)),
                _ => None,
            })
            .expect("node A transmits");

        let mut out_b = AgentOutputBuf::<8>::new();
        b.step(
            NodeInput::RadioRx {
                now_ms: 1_100,
                freq_hz: cfg.region.default_freq_hz(),
                phy: cfg.phy.to_modulation(),
                rssi_dbm: -80,
                snr_db_x4: 24,
                bytes: &frame1[..len1],
            },
            &mut out_b,
        );
        assert_eq!(b.received_payload(77), Some(payload.as_slice()));

        let relay_timer = out_b
            .iter()
            .find_map(|o| match o {
                NodeOutput::SetTimer { timer_id, .. } => Some(*timer_id),
                _ => None,
            })
            .expect("node B schedules relay");
        out_b.clear();
        b.step(
            NodeInput::Timer {
                now_ms: 1_600,
                timer_id: relay_timer,
            },
            &mut out_b,
        );
        let (frame2, len2) = out_b
            .iter()
            .find_map(|o| match o {
                NodeOutput::RadioTx { bytes, len, .. } => Some((*bytes, *len)),
                _ => None,
            })
            .expect("node B relays");

        let mut out_c = AgentOutputBuf::<8>::new();
        c.step(
            NodeInput::RadioRx {
                now_ms: 1_700,
                freq_hz: cfg.region.default_freq_hz(),
                phy: cfg.phy.to_modulation(),
                rssi_dbm: -82,
                snr_db_x4: 20,
                bytes: &frame2[..len2],
            },
            &mut out_c,
        );
        assert_eq!(c.received_payload(77), Some(payload.as_slice()));
    }
}
