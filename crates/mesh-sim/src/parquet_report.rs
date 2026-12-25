//! Post-hoc Apache Parquet report writer for `SimEther` simulations.
//!
//! Captures 7 normalized, DuckDB/Polars-ready tables with zero protocol interference
//! (strictly read-only observation; zero overhead when disabled):
//! - `nodes.parquet`: per-node RF, power, `AgentStats`, LRU `ScopedRecordStore` snapshot, cohort, RX attempts, 5-bucket RX attribution, and forwarding utility
//! - `events.parquet`: per-event delivery ratio, TTC50/TTC95, `RecordIndex` metadata (preserving `record_scope_id`), and scoped eligibility counts
//! - `tx_frames.parquet`: every `RadioTx` attempt (admitted or denied), decoded `MsgType`, and RX tally
//! - `rx_outcomes.parquet`: frame-ID deduplicated `(tx_seq, rx_idx)` physical outcome separated from per-frame 5-bucket byte attribution
//! - `deliveries.parquet`: every `(node_idx, event_id)` delivered with latency & record metadata
//! - `missing_state.parquet`: every eligible `(node_idx, event_id)` NOT delivered by end-of-sim
//! - `memberships.parquet`: per-`(node_idx, scope_id)` cohort & scope membership rows (`MA-43`)

use std::collections::HashMap;
use std::fs::{self, File};
use std::path::Path;
use std::sync::Arc;

use arrow_array::{
    ArrayRef, BooleanArray, Float32Array, Float64Array, Int8Array, RecordBatch, StringArray,
    UInt16Array, UInt32Array, UInt64Array, UInt8Array,
};
use arrow_schema::{DataType, Field, Schema};
use mesh_sim_scoring::{
    attribute_chunk_byte_window, attribute_frame_bytes, ChunkItemDisposition, ChunkItemSpan,
    RecipientDisposition, RxByteAttribution,
};
use meshanthrope_core::codec::{
    decode_frame, decode_varint_u32, ChunkHeader, DataBundleHeader, HeaderProfile, MsgType,
    APP_UPLINK_HDR_LEN, BEACON_EXT_LEN, BEACON_MIN_LEN, BEACON_STD_LEN, CHUNK_HDR_LEN,
    DATA_BUNDLE_HDR_LEN, DIRECT_P2P_DATA_HDR_LEN, FLAG_CHUNKED,
};
use meshanthrope_core::records::{BodyChunk, RecordIndex, SUBTYPE_BODY_CHUNK, SUBTYPE_BODY_REQ};
use meshanthrope_crypto::RustCryptoProvider;
use parquet::arrow::ArrowWriter;
use parquet::basic::Compression;
use parquet::file::properties::WriterProperties;

use crate::protocols::ProtocolKind;
use crate::scoped_scoring::ScopedAudienceIndex;
use crate::workload::Scenario;

const BUNDLE_PAD_RECORD_V1: u8 = 0xFE;
const BUNDLE_PAD_COMPACT_V1: u8 = 0xFD;
const FLOOD_BODY_HDR_LEN: usize = 6;
const MC_SUBTYPE_DATA: u8 = 0x01;
const MC_SUBTYPE_ROOM_POLL_REQ: u8 = 0x02;
const MC_SUBTYPE_ROOM_POLL_RESP: u8 = 0x03;
const MC_DATA_HDR_LEN: usize = 7;
use meshanthrope_core::wire_intent::{DIRECT_P2P_SUBTYPE_DATA, DIRECT_P2P_SUBTYPE_LINK_ACK};

/// Outcome of attributing a single received wire frame (`tx_seq`, `rx_idx`) across
/// the 5 conserved RX byte buckets, plus bundle item count and relay flag.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DecodedFrameAttribution {
    pub attribution: RxByteAttribution,
    pub bundle_item_count: u16,
    pub carries_relayed_item: bool,
}

/// One row in `nodes.parquet` — final per-node RF, power, and internal agent state.
#[derive(Clone, Debug)]
pub struct NodeReportRow {
    pub protocol: String,
    pub node_idx: u32,
    pub node_uid: u32,
    pub label: String,
    pub role: String,
    pub board: String,
    pub is_micro_anchor: bool,
    pub x_m: f32,
    pub y_m: f32,
    pub elev_m: f32,
    pub join_time_ms: u64,
    pub tx_power_dbm: i8,
    pub antenna_gain_dbi: f32,
    pub reconstructed_pct: u8,
    pub tx_count: u32,
    pub tx_denied_count: u32,
    pub tx_ms: u64,
    pub rx_ms: u64,
    pub cad_wakes: u64,
    pub energy_mah: f64,
    pub battery_mah_per_day: f64,
    pub phy_mismatch_drops: u32,
    pub collisions_experienced: u32,
    pub asleep_misses: u32,
    pub half_duplex_misses: u32,
    pub ulp_silent_skips: u64,
    pub ulp_main_wakes: u64,
    pub drift_sync_losses: u64,
    pub spam_rejected: u64,
    pub legal_tx_blocked: u64,
    pub ctrl_queue_full_drops: u64,
    pub phy_lease_rejected: u64,
    pub radio_output_rejected: u64,
    pub anchor_switches: u64,
    pub cursor_timeouts: u64,
    pub record_store_live: u32,
    pub record_store_arena_used: u32,
    pub record_store_inserts: u32,
    pub record_store_supersedes: u32,
    pub record_store_tombstones: u32,
    pub record_store_stale_rejects: u32,
    pub record_store_evictions_cap: u32,
    pub record_store_evictions_arena: u32,
    pub cohort: Option<String>,
    pub rx_attempt_ms: u64,
    pub failed_rx_attempt_ms: u64,
    pub relevant_rx_bytes: u64,
    pub irrelevant_rx_bytes: u64,
    pub mixed_overhead_rx_bytes: u64,
    pub control_rx_bytes: u64,
    pub unknown_rx_bytes: u64,
    pub forwarding_relays: u64,
    pub uses_ext_xtal32k: bool,
    pub packed_wake_jobs: u32,
    pub standalone_wakes: u32,
    pub rc_cal_runs: u32,
    pub wake_hook_active_us: u64,
    pub mcu_high_mhz_us: u64,
}

/// One row in `events.parquet` — per-application-event outcome summary.
#[derive(Clone, Debug)]
pub struct EventReportRow {
    pub protocol: String,
    pub event_id: u32,
    pub tx_time_ms: u64,
    pub origin_idx: u32,
    pub origin_uid: u32,
    pub origin_label: String,
    pub origin_role: String,
    pub dest_idx: Option<u32>,
    pub priority: String,
    pub portnum: String,
    pub payload_bytes: u32,
    pub is_pli: bool,
    pub record_kind: Option<u8>,
    pub record_scope_id: Option<u32>,
    pub record_key: Option<u32>,
    pub record_version: Option<u16>,
    pub record_is_encrypted: bool,
    pub record_is_tombstone: bool,
    pub delivered_nodes: u32,
    pub eligible_nodes: u32,
    pub delivery_ratio_pct: f64,
    pub ttc50_ms: Option<u64>,
    pub ttc95_ms: Option<u64>,
    pub eligible_scoped_nodes: Option<u32>,
    pub delivered_scoped_nodes: Option<u32>,
    pub pre_join_eligible_nodes: Option<u32>,
    pub pre_join_delivered_nodes: Option<u32>,
    pub event_scope_id_resolved: Option<u32>,
    pub is_chat_deadline_eligible: Option<bool>,
}

/// One row in `tx_frames.parquet` — every `NodeOutput::RadioTx` attempt (admitted or denied).
#[derive(Clone, Debug)]
pub struct TxFrameRow {
    pub protocol: String,
    pub tx_seq: u64,
    pub agent_tx_id: u64,
    pub src_idx: u32,
    pub src_uid: u32,
    pub src_label: String,
    pub src_role: String,
    pub dst_idx: Option<u32>,
    pub start_ms: u64,
    pub end_ms: u64,
    pub toa_ms: u64,
    pub freq_hz: u32,
    pub phy: String,
    pub frame_bytes: u16,
    pub tx_power_dbm: i8,
    pub admitted: bool,
    pub denial_reason: Option<String>,
    pub msg_type: String,
    pub wire_intent: String,
    pub proto_ver: Option<u8>,
    pub is_beacon: bool,
    pub cursor_base_seq: Option<u32>,
    pub cursor_end_seq: Option<u32>,
    pub bundle_flags: Option<u8>,
    pub audible_neighbors: u32,
    pub rx_delivered_count: u32,
    pub rx_collision_count: u32,
    pub rx_per_loss_count: u32,
    pub rx_phy_mismatch_count: u32,
    pub rx_half_duplex_count: u32,
    pub rx_asleep_count: u32,
}

/// One row in `rx_outcomes.parquet` — per audible `(tx_seq, rx_idx)` physical reception outcome.
#[derive(Clone, Debug)]
pub struct RxOutcomeRow {
    pub protocol: String,
    pub tx_seq: u64,
    pub tx_start_ms: u64,
    pub src_idx: u32,
    pub rx_idx: u32,
    pub rx_role: String,
    pub freq_hz: u32,
    pub phy: String,
    pub rssi_dbm: f32,
    pub snr_db: f32,
    pub outcome: String,
    pub rx_mode: String,
    pub tx_end_ms: u64,
    pub frame_bytes: u16,
    pub attribution_kind: String,
    pub relevant_bytes: u64,
    pub irrelevant_bytes: u64,
    pub mixed_overhead_bytes: u64,
    pub control_bytes: u64,
    pub unknown_bytes: u64,
    pub bundle_item_count: u16,
    pub rx_wire_intent: Option<String>,
    pub rx_decode_outcome: String,
}

/// One row in `memberships.parquet` — per-`(node_idx, scope_id)` membership & cohort audit row.
#[derive(Clone, Debug)]
pub struct MembershipRow {
    pub protocol: String,
    pub node_idx: u32,
    pub cohort: String,
    pub scope_id: u32,
    pub join_time_ms: u64,
    pub active_leaf: bool,
}

/// One row in `deliveries.parquet` — every `(node_idx, event_id)` delivered.
#[derive(Clone, Debug)]
pub struct DeliveryRow {
    pub protocol: String,
    pub node_idx: u32,
    pub node_role: String,
    pub event_id: u32,
    pub delivered_ms: u64,
    pub latency_ms: u64,
    pub via_record_deliver: bool,
    pub record_kind: Option<u8>,
    pub record_scope_id: Option<u32>,
    pub record_body_len: Option<u16>,
}

/// One row in `missing_state.parquet` — every eligible `(node_idx, event_id)` missed by end-of-sim.
#[derive(Clone, Debug)]
pub struct MissingStateRow {
    pub protocol: String,
    pub node_idx: u32,
    pub node_label: String,
    pub node_role: String,
    pub node_join_time_ms: u64,
    pub event_id: u32,
    pub origin_idx: u32,
    pub origin_role: String,
    pub portnum: String,
    pub priority: String,
    pub tx_time_ms: u64,
    pub node_reconstructed_pct: u8,
    pub node_phy_mismatch_drops: u32,
    pub node_collisions_experienced: u32,
}

/// Summary of files and row counts written by [`SimTraceCollector::write_parquet_dir`].
#[derive(Clone, Debug, Default)]
pub struct ParquetReportSummary {
    pub nodes_rows: usize,
    pub events_rows: usize,
    pub tx_frames_rows: usize,
    pub rx_outcomes_rows: usize,
    pub deliveries_rows: usize,
    pub missing_state_rows: usize,
    pub memberships_rows: usize,
}

/// Parse item byte spans `(item_start, item_end, ev_idx_opt)` inside a complete `DataBundle`
/// `raw` payload (`[batch_end_seq(4), cnt(2), pad(1), items...]`).
///
/// Returns `Some(Vec::new())` when `cnt == 0` (control/empty bundle), `Some(spans)` iff
/// all `cnt` items decode completely within `raw`, or `None` on truncation / malformed wire bytes.
pub(crate) fn parse_databundle_raw_spans(
    raw: &[u8],
    ev_id_to_idx: &HashMap<u32, usize>,
) -> Option<Vec<(u16, u16, Option<usize>)>> {
    if raw.len() < 7 {
        return None;
    }
    let cnt = u16::from_le_bytes([raw[4], raw[5]]) as usize;
    let pad = raw[6] as usize;
    if cnt == 0 {
        return Some(Vec::new());
    }
    let mut spans = Vec::with_capacity(cnt.min(24));
    let mut pos = 7usize;
    let mut parsed = 0usize;
    if pad == BUNDLE_PAD_RECORD_V1 as usize {
        let mut prev_scope_id: Option<u32> = None;
        let mut prev_ts_delta_ms: Option<u32> = None;
        while parsed < cnt && parsed < 24 && pos + 5 <= raw.len() {
            let item_start = pos;
            let eid = u32::from_le_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]);
            let entry_kind = raw[pos + 4];
            pos += 5;
            match entry_kind {
                0 => {
                    if pos + 9 > raw.len() {
                        break;
                    }
                    pos += 9;
                }
                1..=4 => {
                    let is_compact = entry_kind >= 3;
                    let Ok((idx, used)) = (if is_compact {
                        RecordIndex::decode_compact(
                            &raw[pos..],
                            prev_scope_id,
                            prev_ts_delta_ms,
                            &RustCryptoProvider,
                        )
                    } else {
                        RecordIndex::decode(&raw[pos..])
                    }) else {
                        break;
                    };
                    pos += used;
                    prev_scope_id = Some(idx.scope_id);
                    prev_ts_delta_ms = Some(idx.ts_delta_ms);
                    if entry_kind == 1 || entry_kind == 3 {
                        let blen = idx.body_len as usize;
                        if pos + blen > raw.len() {
                            break;
                        }
                        pos += blen;
                    }
                }
                _ => break,
            }
            spans.push((
                u16::try_from(item_start).ok()?,
                u16::try_from(pos).ok()?,
                ev_id_to_idx.get(&eid).copied(),
            ));
            parsed += 1;
        }
    } else if pad == BUNDLE_PAD_COMPACT_V1 as usize {
        let mut prev_eid = 0u32;
        while parsed < cnt && parsed < 24 && pos < raw.len() {
            let item_start = pos;
            let Ok((eid_zz, u1)) = decode_varint_u32(&raw[pos..]) else {
                break;
            };
            let p1 = pos + u1;
            let Ok((_ts_zz, u2)) = decode_varint_u32(&raw[p1..]) else {
                break;
            };
            let p2 = p1 + u2;
            if p2 >= raw.len() {
                break;
            }
            let is_backref = (raw[p2] & 0x80) != 0;
            let next_pos = if is_backref { p2 + 2 } else { p2 + 5 };
            if next_pos > raw.len() {
                break;
            }
            let delta = ((eid_zz >> 1) as i32) ^ -((eid_zz & 1) as i32);
            let eid = prev_eid.wrapping_add(delta as u32);
            prev_eid = eid;
            pos = next_pos;
            spans.push((
                u16::try_from(item_start).ok()?,
                u16::try_from(pos).ok()?,
                ev_id_to_idx.get(&eid).copied(),
            ));
            parsed += 1;
        }
    } else {
        let stride = 4usize.saturating_add(pad);
        while parsed < cnt && parsed < 24 && pos + stride <= raw.len() {
            let item_start = pos;
            let eid = u32::from_le_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]);
            pos += stride;
            spans.push((
                u16::try_from(item_start).ok()?,
                u16::try_from(pos).ok()?,
                ev_id_to_idx.get(&eid).copied(),
            ));
            parsed += 1;
        }
    }
    if parsed != cnt {
        return None;
    }
    Some(spans)
}

#[derive(Clone, Debug)]
struct TxBundleRecord {
    total_chunks: u8,
    chunks: [Option<Vec<u8>>; 4],
}

#[derive(Clone, Copy, Debug)]
struct PendingChunkTx {
    bundle_rec_id: usize,
    src_idx: usize,
    chunk_idx: u8,
}

#[derive(Clone, Copy, Debug)]
struct PendingChunkRx {
    bundle_rec_id: usize,
    rx_idx: usize,
    chunk_idx: u8,
    frame_bytes: u64,
    rx_outcome_row_idx: Option<usize>,
}

/// Post-hoc tracker correlating multi-chunk `AnchorBeaconed` `DataBundle` TX frames
/// (`total_chunks in 2..=4`) so every received chunk's physical byte slice is attributed
/// across its exact item overlaps at `SimEther::build_result()` (zero protocol feedback).
#[derive(Clone, Debug, Default)]
pub(crate) struct TxMultiChunkTracker {
    bundles: Vec<TxBundleRecord>,
    active: HashMap<(usize, u16), usize>,
    air_tx_map: HashMap<u64, (usize, u8)>,
    pending_tx: Vec<PendingChunkTx>,
    pending_rx: Vec<PendingChunkRx>,
}

impl TxMultiChunkTracker {
    pub(crate) fn record_tx(&mut self, air_tx_id: u64, src_idx: usize, bytes: &[u8]) -> bool {
        if bytes.is_empty()
            || (matches!(
                bytes.len(),
                BEACON_MIN_LEN | BEACON_STD_LEN | BEACON_EXT_LEN
            ) && (bytes[0] & 0xF0) == 0x10)
        {
            return false;
        }
        let Ok((hdr, body)) = decode_frame(HeaderProfile::Baseline, bytes) else {
            return false;
        };
        if MsgType::from_u8(hdr.msg_type) != Some(MsgType::DataBundle) {
            return false;
        }
        let Ok(bh) = DataBundleHeader::decode(body) else {
            return false;
        };
        if (bh.flags & FLAG_CHUNKED) == 0 {
            return false;
        }
        let Ok(ch) = ChunkHeader::decode(&body[DATA_BUNDLE_HDR_LEN..]) else {
            return false;
        };
        if !(2..=4).contains(&ch.total_chunks) || ch.chunk_idx >= ch.total_chunks {
            return false;
        }
        let chunk_payload = &body[DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN..];
        let cidx = ch.chunk_idx as usize;
        let key = (src_idx, ch.bundle_id);
        let reuse_id = if ch.chunk_idx == 0 {
            None
        } else {
            self.active.get(&key).copied().filter(|&bid| {
                let rec = &self.bundles[bid];
                rec.total_chunks == ch.total_chunks && rec.chunks[cidx].is_none()
            })
        };
        let bundle_rec_id = match reuse_id {
            Some(bid) => bid,
            None => {
                let bid = self.bundles.len();
                self.bundles.push(TxBundleRecord {
                    total_chunks: ch.total_chunks,
                    chunks: [None, None, None, None],
                });
                self.active.insert(key, bid);
                bid
            }
        };
        self.bundles[bundle_rec_id].chunks[cidx] = Some(chunk_payload.to_vec());
        self.air_tx_map
            .insert(air_tx_id, (bundle_rec_id, ch.chunk_idx));
        self.pending_tx.push(PendingChunkTx {
            bundle_rec_id,
            src_idx,
            chunk_idx: ch.chunk_idx,
        });
        true
    }

    pub(crate) fn lookup_air_tx(&self, air_tx_id: u64) -> Option<(usize, u8)> {
        self.air_tx_map.get(&air_tx_id).copied()
    }

    pub(crate) fn record_rx(
        &mut self,
        bundle_rec_id: usize,
        chunk_idx: u8,
        rx_idx: usize,
        frame_bytes: u64,
        rx_outcome_row_idx: Option<usize>,
    ) {
        self.pending_rx.push(PendingChunkRx {
            bundle_rec_id,
            rx_idx,
            chunk_idx,
            frame_bytes,
            rx_outcome_row_idx,
        });
    }

    pub(crate) fn resolve_all(
        &mut self,
        scenario: &Scenario,
        ev_id_to_idx: &HashMap<u32, usize>,
        audience: Option<&ScopedAudienceIndex>,
        per_node_rx_attr: &mut [RxByteAttribution],
        mut trace: Option<&mut SimTraceCollector>,
    ) {
        if self.pending_tx.is_empty() && self.pending_rx.is_empty() {
            return;
        }
        type ResolvedBundle = (Vec<u16>, Vec<(u16, u16, Option<usize>)>, u16);
        let mut resolved: Vec<Option<ResolvedBundle>> = Vec::with_capacity(self.bundles.len());
        for rec in &self.bundles {
            let total = rec.total_chunks as usize;
            let mut complete = true;
            let mut raw = Vec::new();
            let mut offsets = Vec::with_capacity(total + 1);
            offsets.push(0u16);
            for slot in rec.chunks.iter().take(total) {
                let Some(part) = slot.as_ref() else {
                    complete = false;
                    break;
                };
                raw.extend_from_slice(part);
                let Ok(off) = u16::try_from(raw.len()) else {
                    complete = false;
                    break;
                };
                offsets.push(off);
            }
            if !complete {
                resolved.push(None);
                continue;
            }
            let raw_len = raw.len();
            let Some(raw_len_u16) = u16::try_from(raw_len).ok() else {
                resolved.push(None);
                continue;
            };
            let Some(spans) = parse_databundle_raw_spans(&raw, ev_id_to_idx) else {
                resolved.push(None);
                continue;
            };
            resolved.push(Some((offsets, spans, raw_len_u16)));
        }

        for ptx in self.pending_tx.drain(..) {
            let Some(Some((offsets, spans, _))) = resolved.get(ptx.bundle_rec_id) else {
                continue;
            };
            let ci = ptx.chunk_idx as usize;
            let (c_start, c_end) = (offsets[ci], offsets[ci + 1]);
            let carries_relayed = spans.iter().any(|&(s, e, ev_opt)| {
                c_end.min(e) > c_start.max(s)
                    && ev_opt
                        .is_some_and(|ev_idx| scenario.events[ev_idx].origin_idx != ptx.src_idx)
            });
            if carries_relayed && ptx.src_idx < per_node_rx_attr.len() {
                per_node_rx_attr[ptx.src_idx].forwarding_relays = per_node_rx_attr[ptx.src_idx]
                    .forwarding_relays
                    .saturating_add(1);
            }
        }

        let mut mapped_spans: Vec<ChunkItemSpan> = Vec::with_capacity(24);
        for prx in self.pending_rx.drain(..) {
            let (attr, item_cnt) = match (resolved.get(prx.bundle_rec_id), audience) {
                (Some(Some((offsets, spans, raw_len_u16))), Some(aud)) => {
                    let ci = prx.chunk_idx as usize;
                    let (c_start, c_end) = (offsets[ci], offsets[ci + 1]);
                    if spans.is_empty() {
                        (attribute_frame_bytes(prx.frame_bytes, 0, 0, 0, true), 0u16)
                    } else {
                        mapped_spans.clear();
                        let mut overlap_cnt = 0u16;
                        for &(s, e, ev_opt) in spans {
                            if c_end.min(e) > c_start.max(s) {
                                overlap_cnt = overlap_cnt.saturating_add(1);
                            }
                            let disp = match ev_opt {
                                None => ChunkItemDisposition::Unknown,
                                Some(ev_idx) => {
                                    match aud.events()[ev_idx].recipients().get(prx.rx_idx).copied()
                                    {
                                        Some(
                                            RecipientDisposition::Eligible
                                            | RecipientDisposition::PreJoinBacklog,
                                        ) => ChunkItemDisposition::Relevant,
                                        _ => ChunkItemDisposition::Irrelevant,
                                    }
                                }
                            };
                            mapped_spans.push(ChunkItemSpan {
                                start: s,
                                end: e,
                                disposition: disp,
                            });
                        }
                        let a = attribute_chunk_byte_window(
                            prx.frame_bytes,
                            c_start,
                            c_end,
                            *raw_len_u16,
                            &mapped_spans,
                        );
                        (a, overlap_cnt)
                    }
                }
                _ => (attribute_frame_bytes(prx.frame_bytes, 0, 0, 0, false), 0u16),
            };
            if prx.rx_idx < per_node_rx_attr.len() {
                per_node_rx_attr[prx.rx_idx] = per_node_rx_attr[prx.rx_idx].merge(attr);
            }
            if let (Some(row_idx), Some(t)) = (prx.rx_outcome_row_idx, trace.as_deref_mut()) {
                if let Some(row) = t.rx_outcomes.get_mut(row_idx) {
                    row.attribution_kind = attr.category_label().to_string();
                    row.relevant_bytes = attr.relevant_app_bytes;
                    row.irrelevant_bytes = attr.irrelevant_app_bytes;
                    row.mixed_overhead_bytes = attr.mixed_frame_overhead_bytes;
                    row.control_bytes = attr.control_bytes;
                    row.unknown_bytes = attr.unknown_bytes;
                    row.bundle_item_count = item_cnt;
                }
            }
        }
        self.air_tx_map.clear();
        self.active.clear();
        self.bundles.clear();
    }
}

/// Collects full post-hoc simulation trace tables for Parquet export.
#[derive(Clone, Debug, Default)]
pub struct SimTraceCollector {
    pub nodes: Vec<NodeReportRow>,
    pub events: Vec<EventReportRow>,
    pub tx_frames: Vec<TxFrameRow>,
    pub rx_outcomes: Vec<RxOutcomeRow>,
    pub deliveries: Vec<DeliveryRow>,
    pub missing_state: Vec<MissingStateRow>,
    pub memberships: Vec<MembershipRow>,
    pub(crate) next_tx_seq: u64,
    pub(crate) per_node_tx_count: Vec<u32>,
    pub(crate) per_node_tx_denied: Vec<u32>,
    pub(crate) per_node_phy_mismatch: Vec<u32>,
    pub(crate) per_node_collisions: Vec<u32>,
    pub(crate) per_node_asleep_misses: Vec<u32>,
    pub(crate) per_node_half_duplex_misses: Vec<u32>,
}

impl SimTraceCollector {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn init_nodes(&mut self, n: usize) {
        self.per_node_tx_count = vec![0; n];
        self.per_node_tx_denied = vec![0; n];
        self.per_node_phy_mismatch = vec![0; n];
        self.per_node_collisions = vec![0; n];
        self.per_node_asleep_misses = vec![0; n];
        self.per_node_half_duplex_misses = vec![0; n];
    }

    /// Attribute a single physical wire frame (`bytes`) for receiver `rx_idx` sent by `src_idx`.
    ///
    /// Guarantees strict 5-bucket conservation via [`mesh_sim_scoring::attribute_frame_bytes`]
    /// and counts each frame once (regardless of how many records a bundle carries).
    /// Note: `AnchorBeaconed` frames currently decode using `HeaderProfile::Baseline` only;
    /// `FullAead` / `ScopedAead` frames fail closed into `unknown_bytes`.
    #[allow(clippy::too_many_arguments)]
    pub fn attribute_received_frame(
        src_protocol: ProtocolKind,
        src_idx: usize,
        rx_idx: usize,
        bytes: &[u8],
        scenario: &Scenario,
        ev_id_to_idx: &HashMap<u32, usize>,
        record_id_to_ev_idx: &HashMap<[u8; 16], usize>,
        audience: Option<&ScopedAudienceIndex>,
    ) -> DecodedFrameAttribution {
        let frame_len = bytes.len() as u64;
        if bytes.is_empty() {
            return DecodedFrameAttribution {
                attribution: attribute_frame_bytes(0, 0, 0, 0, false),
                bundle_item_count: 0,
                carries_relayed_item: false,
            };
        }

        let mut rel = 0u64;
        let mut irrel = 0u64;
        let mut unk = 0u64;
        let mut items = 0u16;
        let mut relayed = false;

        let mut add_ev = |ev_opt: Option<usize>, item_bytes: u64| {
            items = items.saturating_add(1);
            let Some(ev_idx) = ev_opt else {
                unk = unk.saturating_add(item_bytes);
                return;
            };
            if scenario.events[ev_idx].origin_idx != src_idx {
                relayed = true;
            }
            let Some(aud) = audience else {
                unk = unk.saturating_add(item_bytes);
                return;
            };
            match aud.events()[ev_idx].recipients().get(rx_idx).copied() {
                Some(RecipientDisposition::Eligible | RecipientDisposition::PreJoinBacklog) => {
                    rel = rel.saturating_add(item_bytes);
                }
                _ => {
                    irrel = irrel.saturating_add(item_bytes);
                }
            }
        };

        let is_control_out = |carries_relayed_item: bool| DecodedFrameAttribution {
            attribution: attribute_frame_bytes(frame_len, 0, 0, 0, true),
            bundle_item_count: 0,
            carries_relayed_item,
        };
        let is_unknown_out = |carries_relayed_item: bool| DecodedFrameAttribution {
            attribution: attribute_frame_bytes(frame_len, 0, 0, 0, false),
            bundle_item_count: 0,
            carries_relayed_item,
        };

        match src_protocol {
            ProtocolKind::ManagedFlooding => {
                let Ok((_hdr, body)) = decode_frame(HeaderProfile::Baseline, bytes) else {
                    return is_unknown_out(false);
                };
                if body.len() < FLOOD_BODY_HDR_LEN {
                    return is_unknown_out(false);
                }
                let eid = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
                let plen = (body.len() - FLOOD_BODY_HDR_LEN) as u64;
                add_ev(ev_id_to_idx.get(&eid).copied(), plen);
            }
            ProtocolKind::MeshCore => {
                let Ok((hdr, body)) = decode_frame(HeaderProfile::Baseline, bytes) else {
                    return is_unknown_out(false);
                };
                match MsgType::from_u8(hdr.msg_type) {
                    Some(MsgType::SyncCursorReq | MsgType::Beacon) => {
                        return is_control_out(false);
                    }
                    Some(MsgType::DataBundle) if !body.is_empty() => match body[0] {
                        MC_SUBTYPE_DATA if body.len() >= MC_DATA_HDR_LEN => {
                            let eid = u32::from_le_bytes([body[1], body[2], body[3], body[4]]);
                            let plen = (body.len() - MC_DATA_HDR_LEN) as u64;
                            add_ev(ev_id_to_idx.get(&eid).copied(), plen);
                        }
                        MC_SUBTYPE_ROOM_POLL_REQ => return is_control_out(false),
                        MC_SUBTYPE_ROOM_POLL_RESP if body.len() >= 2 => {
                            let cnt = body[1] as usize;
                            if cnt == 0 {
                                return is_control_out(false);
                            }
                            let mut pos = 2usize;
                            let mut parsed = 0usize;
                            while parsed < cnt && pos + 5 <= body.len() {
                                let item_start = pos;
                                let eid = u32::from_le_bytes([
                                    body[pos],
                                    body[pos + 1],
                                    body[pos + 2],
                                    body[pos + 3],
                                ]);
                                let plen = body[pos + 4] as usize;
                                if pos + 5 + plen > body.len() {
                                    return is_unknown_out(relayed);
                                }
                                pos += 5 + plen;
                                add_ev(ev_id_to_idx.get(&eid).copied(), (pos - item_start) as u64);
                                parsed += 1;
                            }
                            if parsed != cnt {
                                return is_unknown_out(relayed);
                            }
                        }
                        _ => return is_unknown_out(false),
                    },
                    _ => return is_unknown_out(false),
                }
            }
            ProtocolKind::AnchorBeaconed => {
                if matches!(
                    bytes.len(),
                    BEACON_MIN_LEN | BEACON_STD_LEN | BEACON_EXT_LEN
                ) && (bytes[0] & 0xF0) == 0x10
                {
                    return is_control_out(false);
                }
                let Ok((hdr, body)) = decode_frame(HeaderProfile::Baseline, bytes) else {
                    return is_unknown_out(false);
                };
                match MsgType::from_u8(hdr.msg_type) {
                    Some(
                        MsgType::Beacon
                        | MsgType::SyncCursorReq
                        | MsgType::NegSyncFrame
                        | MsgType::DiscoveryAdvert
                        | MsgType::MailboxIndex
                        | MsgType::JoinReq
                        | MsgType::JoinAck
                        | MsgType::ConfigEpoch
                        | MsgType::PhyLease
                        | MsgType::OwnerControl
                        | MsgType::KemHandshake,
                    ) => return is_control_out(false),
                    Some(MsgType::AppUplink) if body.len() >= APP_UPLINK_HDR_LEN => {
                        let eid = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
                        let plen = (body.len() - APP_UPLINK_HDR_LEN) as u64;
                        add_ev(ev_id_to_idx.get(&eid).copied(), plen);
                    }
                    Some(MsgType::DirectP2p) if !body.is_empty() => match body[0] {
                        DIRECT_P2P_SUBTYPE_LINK_ACK | SUBTYPE_BODY_REQ => {
                            return is_control_out(false);
                        }
                        DIRECT_P2P_SUBTYPE_DATA if body.len() >= DIRECT_P2P_DATA_HDR_LEN => {
                            let eid = u32::from_le_bytes([body[1], body[2], body[3], body[4]]);
                            let plen = (body.len() - DIRECT_P2P_DATA_HDR_LEN) as u64;
                            add_ev(ev_id_to_idx.get(&eid).copied(), plen);
                        }
                        SUBTYPE_BODY_CHUNK => {
                            let Ok((chunk, data)) = BodyChunk::decode_with_data(body) else {
                                return is_unknown_out(false);
                            };
                            add_ev(
                                record_id_to_ev_idx.get(&chunk.record_id).copied(),
                                data.len() as u64,
                            );
                        }
                        _ => return is_unknown_out(false),
                    },
                    Some(MsgType::DataBundle) => {
                        let Ok(bh) = DataBundleHeader::decode(body) else {
                            return is_unknown_out(false);
                        };
                        let raw: &[u8] = if (bh.flags & FLAG_CHUNKED) == 0 {
                            &body[DATA_BUNDLE_HDR_LEN..]
                        } else {
                            let Ok(ch) = ChunkHeader::decode(&body[DATA_BUNDLE_HDR_LEN..]) else {
                                return is_unknown_out(false);
                            };
                            if ch.total_chunks != 1 {
                                // Multi-chunk bundles split item boundaries across frames; fail closed to unknown.
                                return is_unknown_out(false);
                            }
                            &body[DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN..]
                        };
                        let Some(spans) = parse_databundle_raw_spans(raw, ev_id_to_idx) else {
                            return is_unknown_out(relayed);
                        };
                        if spans.is_empty() {
                            return is_control_out(false);
                        }
                        for (item_start, item_end, ev_opt) in spans {
                            add_ev(ev_opt, u64::from(item_end - item_start));
                        }
                    }
                    _ => return is_unknown_out(false),
                }
            }
            ProtocolKind::ExperimentalMeshtastic => return is_unknown_out(false),
        }

        DecodedFrameAttribution {
            attribution: if audience.is_none() {
                attribute_frame_bytes(frame_len, 0, 0, 0, false)
            } else {
                attribute_frame_bytes(frame_len, rel, irrel, unk, false)
            },
            bundle_item_count: if audience.is_none() { 0 } else { items },
            carries_relayed_item: relayed,
        }
    }

    /// Decode the receiver-side semantic intent and decode outcome for `rx_outcomes.parquet`.
    /// A receiver that failed physical RF reception (`!delivered`) MUST NEVER appear to have
    /// decoded a semantic intent (`(None, "unavailable")`).
    pub fn decode_rx_wire_semantics(
        delivered: bool,
        is_anchor_protocol: bool,
        bytes: &[u8],
    ) -> (Option<&'static str>, &'static str) {
        if !delivered {
            return (None, "unavailable");
        }
        if !is_anchor_protocol {
            return (None, "opaque");
        }
        let outcome = meshanthrope_core::wire_intent::decode_raw_wire_frame(bytes);
        let outcome_str = outcome.outcome_str();
        let intent = match outcome {
            meshanthrope_core::wire_intent::WireDecodeOutcome::Decoded(f) => {
                Some(f.intent_tag().as_static_str())
            }
            meshanthrope_core::wire_intent::WireDecodeOutcome::EncryptedOpaque { .. }
            | meshanthrope_core::wire_intent::WireDecodeOutcome::Unsupported { .. }
            | meshanthrope_core::wire_intent::WireDecodeOutcome::Malformed => None,
        };
        (intent, outcome_str)
    }

    /// Decode the semantic [`meshanthrope_core::wire_intent::WireIntentTag`] label
    /// from raw wire bytes (post-hoc only, SSOT shared with `meshanthrope-core`).
    pub fn decode_wire_intent(is_anchor_protocol: bool, bytes: &[u8]) -> &'static str {
        if !is_anchor_protocol {
            return "Opaque";
        }
        meshanthrope_core::wire_intent::classify_raw_wire_frame(bytes).as_static_str()
    }

    /// Decode `msg_type`, `proto_ver`, and optional cursor/bundle forensic metadata from raw
    /// `AnchorBeaconed` wire bytes (post-hoc only, using SSOT `meshanthrope_core::codec`).
    pub fn decode_wire_frame_meta(
        is_anchor_protocol: bool,
        bytes: &[u8],
    ) -> (
        &'static str,
        Option<u8>,
        Option<u32>,
        Option<u32>,
        Option<u8>,
    ) {
        let (msg, proto_ver) = Self::decode_wire_msg_type(is_anchor_protocol, bytes);
        if !is_anchor_protocol || msg == "Beacon" || msg == "Opaque" || msg == "Unknown" {
            return (msg, proto_ver, None, None, None);
        }
        let Ok((hdr, body)) = meshanthrope_core::codec::decode_frame(
            meshanthrope_core::codec::HeaderProfile::Baseline,
            bytes,
        ) else {
            return (msg, proto_ver, None, None, None);
        };
        match msg {
            "SyncCursorReq" => {
                let base = meshanthrope_core::codec::SyncCursorReq::decode_body(body)
                    .ok()
                    .map(|r| r.last_seq);
                (msg, proto_ver, base, None, Some(hdr.flags_suite))
            }
            "DataBundle" => {
                if let Ok(bh) = meshanthrope_core::codec::DataBundleHeader::decode(body) {
                    let payload_off = if (bh.flags & meshanthrope_core::codec::FLAG_CHUNKED) != 0 {
                        meshanthrope_core::codec::DATA_BUNDLE_HDR_LEN
                            + meshanthrope_core::codec::CHUNK_HDR_LEN
                    } else {
                        meshanthrope_core::codec::DATA_BUNDLE_HDR_LEN
                    };
                    let is_first_chunk = (bh.flags & meshanthrope_core::codec::FLAG_CHUNKED) == 0
                        || meshanthrope_core::codec::ChunkHeader::decode(
                            &body[meshanthrope_core::codec::DATA_BUNDLE_HDR_LEN..],
                        )
                        .is_ok_and(|ch| ch.chunk_idx == 0);
                    let end_seq = if is_first_chunk && body.len() >= payload_off + 4 {
                        Some(u32::from_le_bytes([
                            body[payload_off],
                            body[payload_off + 1],
                            body[payload_off + 2],
                            body[payload_off + 3],
                        ]))
                    } else {
                        None
                    };
                    (
                        msg,
                        proto_ver,
                        Some(bh.base_seq),
                        end_seq,
                        Some(hdr.flags_suite),
                    )
                } else {
                    (msg, proto_ver, None, None, Some(hdr.flags_suite))
                }
            }
            "NegSyncFrame" => (msg, proto_ver, None, None, Some(hdr.flags_suite)),
            _ => (msg, proto_ver, None, None, Some(hdr.flags_suite)),
        }
    }

    /// Decode a human-readable `MsgType` label from raw `AnchorBeaconed` wire bytes (post-hoc only).
    /// Matches `meshanthrope_core::agent::rx` dispatch: raw `BeaconFrame` (`16/24/32 B`, high nibble `0x10`)
    /// first, then `meshanthrope_core::codec::unpack_ver_type` on byte 0.
    pub fn decode_wire_msg_type(
        is_anchor_protocol: bool,
        bytes: &[u8],
    ) -> (&'static str, Option<u8>) {
        if !is_anchor_protocol || bytes.is_empty() {
            return ("Opaque", None);
        }
        if matches!(
            bytes.len(),
            meshanthrope_core::codec::BEACON_MIN_LEN
                | meshanthrope_core::codec::BEACON_STD_LEN
                | meshanthrope_core::codec::BEACON_EXT_LEN
        ) && (bytes[0] & 0xF0) == 0x10
        {
            return ("Beacon", Some((bytes[0] >> 4) & 0x0F));
        }
        let (proto_ver, _is_bcast, raw_msg_type) =
            meshanthrope_core::codec::unpack_ver_type(bytes[0]);
        let msg = match MsgType::from_u8(raw_msg_type) {
            Some(MsgType::Beacon) => "Beacon",
            Some(MsgType::SyncCursorReq) => "SyncCursorReq",
            Some(MsgType::DataBundle) => "DataBundle",
            Some(MsgType::NegSyncFrame) => "NegSyncFrame",
            Some(MsgType::DiscoveryAdvert) => "DiscoveryAdvert",
            Some(MsgType::MailboxIndex) => "MailboxIndex",
            Some(MsgType::DirectP2p) => "DirectP2p",
            Some(MsgType::JoinReq) => "JoinReq",
            Some(MsgType::JoinAck) => "JoinAck",
            Some(MsgType::ConfigEpoch) => "ConfigEpoch",
            Some(MsgType::PhyLease) => "PhyLease",
            Some(MsgType::OwnerControl) => "OwnerControl",
            Some(MsgType::KemHandshake) => "KemHandshake",
            Some(MsgType::AppUplink) => "AppUplink",
            None => "Unknown",
        };
        (msg, Some(proto_ver))
    }

    /// Write all 7 Parquet tables into `dir` (created if absent) using Snappy compression.
    pub fn write_parquet_dir(
        &self,
        dir: &Path,
    ) -> Result<ParquetReportSummary, Box<dyn std::error::Error>> {
        fs::create_dir_all(dir)?;
        write_nodes_parquet(&dir.join("nodes.parquet"), &self.nodes)?;
        write_events_parquet(&dir.join("events.parquet"), &self.events)?;
        write_tx_frames_parquet(&dir.join("tx_frames.parquet"), &self.tx_frames)?;
        write_rx_outcomes_parquet(&dir.join("rx_outcomes.parquet"), &self.rx_outcomes)?;
        write_deliveries_parquet(&dir.join("deliveries.parquet"), &self.deliveries)?;
        write_missing_state_parquet(&dir.join("missing_state.parquet"), &self.missing_state)?;
        write_memberships_parquet(&dir.join("memberships.parquet"), &self.memberships)?;

        Ok(ParquetReportSummary {
            nodes_rows: self.nodes.len(),
            events_rows: self.events.len(),
            tx_frames_rows: self.tx_frames.len(),
            rx_outcomes_rows: self.rx_outcomes.len(),
            deliveries_rows: self.deliveries.len(),
            missing_state_rows: self.missing_state.len(),
            memberships_rows: self.memberships.len(),
        })
    }
}

fn write_batch(
    path: &Path,
    schema: Arc<Schema>,
    columns: Vec<ArrayRef>,
) -> Result<(), Box<dyn std::error::Error>> {
    let batch = RecordBatch::try_new(Arc::clone(&schema), columns)?;
    let props = WriterProperties::builder()
        .set_compression(Compression::SNAPPY)
        .build();
    let file = File::create(path)?;
    let mut writer = ArrowWriter::try_new(file, schema, Some(props))?;
    writer.write(&batch)?;
    writer.close()?;
    Ok(())
}

fn write_nodes_parquet(
    path: &Path,
    rows: &[NodeReportRow],
) -> Result<(), Box<dyn std::error::Error>> {
    let schema = Arc::new(Schema::new(vec![
        Field::new("protocol", DataType::Utf8, false),
        Field::new("node_idx", DataType::UInt32, false),
        Field::new("node_uid", DataType::UInt32, false),
        Field::new("label", DataType::Utf8, false),
        Field::new("role", DataType::Utf8, false),
        Field::new("board", DataType::Utf8, false),
        Field::new("is_micro_anchor", DataType::Boolean, false),
        Field::new("x_m", DataType::Float32, false),
        Field::new("y_m", DataType::Float32, false),
        Field::new("elev_m", DataType::Float32, false),
        Field::new("join_time_ms", DataType::UInt64, false),
        Field::new("tx_power_dbm", DataType::Int8, false),
        Field::new("antenna_gain_dbi", DataType::Float32, false),
        Field::new("reconstructed_pct", DataType::UInt8, false),
        Field::new("tx_count", DataType::UInt32, false),
        Field::new("tx_denied_count", DataType::UInt32, false),
        Field::new("tx_ms", DataType::UInt64, false),
        Field::new("rx_ms", DataType::UInt64, false),
        Field::new("cad_wakes", DataType::UInt64, false),
        Field::new("energy_mah", DataType::Float64, false),
        Field::new("battery_mah_per_day", DataType::Float64, false),
        Field::new("phy_mismatch_drops", DataType::UInt32, false),
        Field::new("collisions_experienced", DataType::UInt32, false),
        Field::new("asleep_misses", DataType::UInt32, false),
        Field::new("half_duplex_misses", DataType::UInt32, false),
        Field::new("ulp_silent_skips", DataType::UInt64, false),
        Field::new("ulp_main_wakes", DataType::UInt64, false),
        Field::new("drift_sync_losses", DataType::UInt64, false),
        Field::new("spam_rejected", DataType::UInt64, false),
        Field::new("legal_tx_blocked", DataType::UInt64, false),
        Field::new("ctrl_queue_full_drops", DataType::UInt64, false),
        Field::new("phy_lease_rejected", DataType::UInt64, false),
        Field::new("radio_output_rejected", DataType::UInt64, false),
        Field::new("anchor_switches", DataType::UInt64, false),
        Field::new("cursor_timeouts", DataType::UInt64, false),
        Field::new("record_store_live", DataType::UInt32, false),
        Field::new("record_store_arena_used", DataType::UInt32, false),
        Field::new("record_store_inserts", DataType::UInt32, false),
        Field::new("record_store_supersedes", DataType::UInt32, false),
        Field::new("record_store_tombstones", DataType::UInt32, false),
        Field::new("record_store_stale_rejects", DataType::UInt32, false),
        Field::new("record_store_evictions_cap", DataType::UInt32, false),
        Field::new("record_store_evictions_arena", DataType::UInt32, false),
        Field::new("cohort", DataType::Utf8, true),
        Field::new("rx_attempt_ms", DataType::UInt64, false),
        Field::new("failed_rx_attempt_ms", DataType::UInt64, false),
        Field::new("relevant_rx_bytes", DataType::UInt64, false),
        Field::new("irrelevant_rx_bytes", DataType::UInt64, false),
        Field::new("mixed_overhead_rx_bytes", DataType::UInt64, false),
        Field::new("control_rx_bytes", DataType::UInt64, false),
        Field::new("unknown_rx_bytes", DataType::UInt64, false),
        Field::new("forwarding_relays", DataType::UInt64, false),
        Field::new("uses_ext_xtal32k", DataType::Boolean, false),
        Field::new("packed_wake_jobs", DataType::UInt32, false),
        Field::new("standalone_wakes", DataType::UInt32, false),
        Field::new("rc_cal_runs", DataType::UInt32, false),
        Field::new("wake_hook_active_us", DataType::UInt64, false),
        Field::new("mcu_high_mhz_us", DataType::UInt64, false),
    ]));
    let cols: Vec<ArrayRef> = vec![
        Arc::new(StringArray::from_iter_values(
            rows.iter().map(|r| r.protocol.as_str()),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.node_idx),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.node_uid),
        )),
        Arc::new(StringArray::from_iter_values(
            rows.iter().map(|r| r.label.as_str()),
        )),
        Arc::new(StringArray::from_iter_values(
            rows.iter().map(|r| r.role.as_str()),
        )),
        Arc::new(StringArray::from_iter_values(
            rows.iter().map(|r| r.board.as_str()),
        )),
        Arc::new(BooleanArray::from_iter(
            rows.iter().map(|r| Some(r.is_micro_anchor)),
        )),
        Arc::new(Float32Array::from_iter_values(rows.iter().map(|r| r.x_m))),
        Arc::new(Float32Array::from_iter_values(rows.iter().map(|r| r.y_m))),
        Arc::new(Float32Array::from_iter_values(
            rows.iter().map(|r| r.elev_m),
        )),
        Arc::new(UInt64Array::from_iter_values(
            rows.iter().map(|r| r.join_time_ms),
        )),
        Arc::new(Int8Array::from_iter_values(
            rows.iter().map(|r| r.tx_power_dbm),
        )),
        Arc::new(Float32Array::from_iter_values(
            rows.iter().map(|r| r.antenna_gain_dbi),
        )),
        Arc::new(UInt8Array::from_iter_values(
            rows.iter().map(|r| r.reconstructed_pct),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.tx_count),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.tx_denied_count),
        )),
        Arc::new(UInt64Array::from_iter_values(rows.iter().map(|r| r.tx_ms))),
        Arc::new(UInt64Array::from_iter_values(rows.iter().map(|r| r.rx_ms))),
        Arc::new(UInt64Array::from_iter_values(
            rows.iter().map(|r| r.cad_wakes),
        )),
        Arc::new(Float64Array::from_iter_values(
            rows.iter().map(|r| r.energy_mah),
        )),
        Arc::new(Float64Array::from_iter_values(
            rows.iter().map(|r| r.battery_mah_per_day),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.phy_mismatch_drops),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.collisions_experienced),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.asleep_misses),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.half_duplex_misses),
        )),
        Arc::new(UInt64Array::from_iter_values(
            rows.iter().map(|r| r.ulp_silent_skips),
        )),
        Arc::new(UInt64Array::from_iter_values(
            rows.iter().map(|r| r.ulp_main_wakes),
        )),
        Arc::new(UInt64Array::from_iter_values(
            rows.iter().map(|r| r.drift_sync_losses),
        )),
        Arc::new(UInt64Array::from_iter_values(
            rows.iter().map(|r| r.spam_rejected),
        )),
        Arc::new(UInt64Array::from_iter_values(
            rows.iter().map(|r| r.legal_tx_blocked),
        )),
        Arc::new(UInt64Array::from_iter_values(
            rows.iter().map(|r| r.ctrl_queue_full_drops),
        )),
        Arc::new(UInt64Array::from_iter_values(
            rows.iter().map(|r| r.phy_lease_rejected),
        )),
        Arc::new(UInt64Array::from_iter_values(
            rows.iter().map(|r| r.radio_output_rejected),
        )),
        Arc::new(UInt64Array::from_iter_values(
            rows.iter().map(|r| r.anchor_switches),
        )),
        Arc::new(UInt64Array::from_iter_values(
            rows.iter().map(|r| r.cursor_timeouts),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.record_store_live),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.record_store_arena_used),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.record_store_inserts),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.record_store_supersedes),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.record_store_tombstones),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.record_store_stale_rejects),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.record_store_evictions_cap),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.record_store_evictions_arena),
        )),
        Arc::new(StringArray::from_iter(
            rows.iter().map(|r| r.cohort.as_deref()),
        )),
        Arc::new(UInt64Array::from_iter_values(
            rows.iter().map(|r| r.rx_attempt_ms),
        )),
        Arc::new(UInt64Array::from_iter_values(
            rows.iter().map(|r| r.failed_rx_attempt_ms),
        )),
        Arc::new(UInt64Array::from_iter_values(
            rows.iter().map(|r| r.relevant_rx_bytes),
        )),
        Arc::new(UInt64Array::from_iter_values(
            rows.iter().map(|r| r.irrelevant_rx_bytes),
        )),
        Arc::new(UInt64Array::from_iter_values(
            rows.iter().map(|r| r.mixed_overhead_rx_bytes),
        )),
        Arc::new(UInt64Array::from_iter_values(
            rows.iter().map(|r| r.control_rx_bytes),
        )),
        Arc::new(UInt64Array::from_iter_values(
            rows.iter().map(|r| r.unknown_rx_bytes),
        )),
        Arc::new(UInt64Array::from_iter_values(
            rows.iter().map(|r| r.forwarding_relays),
        )),
        Arc::new(BooleanArray::from_iter(
            rows.iter().map(|r| Some(r.uses_ext_xtal32k)),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.packed_wake_jobs),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.standalone_wakes),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.rc_cal_runs),
        )),
        Arc::new(UInt64Array::from_iter_values(
            rows.iter().map(|r| r.wake_hook_active_us),
        )),
        Arc::new(UInt64Array::from_iter_values(
            rows.iter().map(|r| r.mcu_high_mhz_us),
        )),
    ];
    write_batch(path, schema, cols)
}

fn write_events_parquet(
    path: &Path,
    rows: &[EventReportRow],
) -> Result<(), Box<dyn std::error::Error>> {
    let schema = Arc::new(Schema::new(vec![
        Field::new("protocol", DataType::Utf8, false),
        Field::new("event_id", DataType::UInt32, false),
        Field::new("tx_time_ms", DataType::UInt64, false),
        Field::new("origin_idx", DataType::UInt32, false),
        Field::new("origin_uid", DataType::UInt32, false),
        Field::new("origin_label", DataType::Utf8, false),
        Field::new("origin_role", DataType::Utf8, false),
        Field::new("dest_idx", DataType::UInt32, true),
        Field::new("priority", DataType::Utf8, false),
        Field::new("portnum", DataType::Utf8, false),
        Field::new("payload_bytes", DataType::UInt32, false),
        Field::new("is_pli", DataType::Boolean, false),
        Field::new("record_kind", DataType::UInt8, true),
        Field::new("record_scope_id", DataType::UInt32, true),
        Field::new("record_key", DataType::UInt32, true),
        Field::new("record_version", DataType::UInt16, true),
        Field::new("record_is_encrypted", DataType::Boolean, false),
        Field::new("record_is_tombstone", DataType::Boolean, false),
        Field::new("delivered_nodes", DataType::UInt32, false),
        Field::new("eligible_nodes", DataType::UInt32, false),
        Field::new("delivery_ratio_pct", DataType::Float64, false),
        Field::new("ttc50_ms", DataType::UInt64, true),
        Field::new("ttc95_ms", DataType::UInt64, true),
        Field::new("eligible_scoped_nodes", DataType::UInt32, true),
        Field::new("delivered_scoped_nodes", DataType::UInt32, true),
        Field::new("pre_join_eligible_nodes", DataType::UInt32, true),
        Field::new("pre_join_delivered_nodes", DataType::UInt32, true),
        Field::new("event_scope_id_resolved", DataType::UInt32, true),
        Field::new("is_chat_deadline_eligible", DataType::Boolean, true),
    ]));
    let cols: Vec<ArrayRef> = vec![
        Arc::new(StringArray::from_iter_values(
            rows.iter().map(|r| r.protocol.as_str()),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.event_id),
        )),
        Arc::new(UInt64Array::from_iter_values(
            rows.iter().map(|r| r.tx_time_ms),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.origin_idx),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.origin_uid),
        )),
        Arc::new(StringArray::from_iter_values(
            rows.iter().map(|r| r.origin_label.as_str()),
        )),
        Arc::new(StringArray::from_iter_values(
            rows.iter().map(|r| r.origin_role.as_str()),
        )),
        Arc::new(UInt32Array::from_iter(rows.iter().map(|r| r.dest_idx))),
        Arc::new(StringArray::from_iter_values(
            rows.iter().map(|r| r.priority.as_str()),
        )),
        Arc::new(StringArray::from_iter_values(
            rows.iter().map(|r| r.portnum.as_str()),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.payload_bytes),
        )),
        Arc::new(BooleanArray::from_iter(rows.iter().map(|r| Some(r.is_pli)))),
        Arc::new(UInt8Array::from_iter(rows.iter().map(|r| r.record_kind))),
        Arc::new(UInt32Array::from_iter(
            rows.iter().map(|r| r.record_scope_id),
        )),
        Arc::new(UInt32Array::from_iter(rows.iter().map(|r| r.record_key))),
        Arc::new(UInt16Array::from_iter(
            rows.iter().map(|r| r.record_version),
        )),
        Arc::new(BooleanArray::from_iter(
            rows.iter().map(|r| Some(r.record_is_encrypted)),
        )),
        Arc::new(BooleanArray::from_iter(
            rows.iter().map(|r| Some(r.record_is_tombstone)),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.delivered_nodes),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.eligible_nodes),
        )),
        Arc::new(Float64Array::from_iter_values(
            rows.iter().map(|r| r.delivery_ratio_pct),
        )),
        Arc::new(UInt64Array::from_iter(rows.iter().map(|r| r.ttc50_ms))),
        Arc::new(UInt64Array::from_iter(rows.iter().map(|r| r.ttc95_ms))),
        Arc::new(UInt32Array::from_iter(
            rows.iter().map(|r| r.eligible_scoped_nodes),
        )),
        Arc::new(UInt32Array::from_iter(
            rows.iter().map(|r| r.delivered_scoped_nodes),
        )),
        Arc::new(UInt32Array::from_iter(
            rows.iter().map(|r| r.pre_join_eligible_nodes),
        )),
        Arc::new(UInt32Array::from_iter(
            rows.iter().map(|r| r.pre_join_delivered_nodes),
        )),
        Arc::new(UInt32Array::from_iter(
            rows.iter().map(|r| r.event_scope_id_resolved),
        )),
        Arc::new(BooleanArray::from_iter(
            rows.iter().map(|r| r.is_chat_deadline_eligible),
        )),
    ];
    write_batch(path, schema, cols)
}

fn write_tx_frames_parquet(
    path: &Path,
    rows: &[TxFrameRow],
) -> Result<(), Box<dyn std::error::Error>> {
    let schema = Arc::new(Schema::new(vec![
        Field::new("protocol", DataType::Utf8, false),
        Field::new("tx_seq", DataType::UInt64, false),
        Field::new("agent_tx_id", DataType::UInt64, false),
        Field::new("src_idx", DataType::UInt32, false),
        Field::new("src_uid", DataType::UInt32, false),
        Field::new("src_label", DataType::Utf8, false),
        Field::new("src_role", DataType::Utf8, false),
        Field::new("dst_idx", DataType::UInt32, true),
        Field::new("start_ms", DataType::UInt64, false),
        Field::new("end_ms", DataType::UInt64, false),
        Field::new("toa_ms", DataType::UInt64, false),
        Field::new("freq_hz", DataType::UInt32, false),
        Field::new("phy", DataType::Utf8, false),
        Field::new("frame_bytes", DataType::UInt16, false),
        Field::new("tx_power_dbm", DataType::Int8, false),
        Field::new("admitted", DataType::Boolean, false),
        Field::new("denial_reason", DataType::Utf8, true),
        Field::new("msg_type", DataType::Utf8, false),
        Field::new("wire_intent", DataType::Utf8, false),
        Field::new("proto_ver", DataType::UInt8, true),
        Field::new("is_beacon", DataType::Boolean, false),
        Field::new("cursor_base_seq", DataType::UInt32, true),
        Field::new("cursor_end_seq", DataType::UInt32, true),
        Field::new("bundle_flags", DataType::UInt8, true),
        Field::new("audible_neighbors", DataType::UInt32, false),
        Field::new("rx_delivered_count", DataType::UInt32, false),
        Field::new("rx_collision_count", DataType::UInt32, false),
        Field::new("rx_per_loss_count", DataType::UInt32, false),
        Field::new("rx_phy_mismatch_count", DataType::UInt32, false),
        Field::new("rx_half_duplex_count", DataType::UInt32, false),
        Field::new("rx_asleep_count", DataType::UInt32, false),
    ]));
    let cols: Vec<ArrayRef> = vec![
        Arc::new(StringArray::from_iter_values(
            rows.iter().map(|r| r.protocol.as_str()),
        )),
        Arc::new(UInt64Array::from_iter_values(rows.iter().map(|r| r.tx_seq))),
        Arc::new(UInt64Array::from_iter_values(
            rows.iter().map(|r| r.agent_tx_id),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.src_idx),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.src_uid),
        )),
        Arc::new(StringArray::from_iter_values(
            rows.iter().map(|r| r.src_label.as_str()),
        )),
        Arc::new(StringArray::from_iter_values(
            rows.iter().map(|r| r.src_role.as_str()),
        )),
        Arc::new(UInt32Array::from_iter(rows.iter().map(|r| r.dst_idx))),
        Arc::new(UInt64Array::from_iter_values(
            rows.iter().map(|r| r.start_ms),
        )),
        Arc::new(UInt64Array::from_iter_values(rows.iter().map(|r| r.end_ms))),
        Arc::new(UInt64Array::from_iter_values(rows.iter().map(|r| r.toa_ms))),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.freq_hz),
        )),
        Arc::new(StringArray::from_iter_values(
            rows.iter().map(|r| r.phy.as_str()),
        )),
        Arc::new(UInt16Array::from_iter_values(
            rows.iter().map(|r| r.frame_bytes),
        )),
        Arc::new(Int8Array::from_iter_values(
            rows.iter().map(|r| r.tx_power_dbm),
        )),
        Arc::new(BooleanArray::from_iter(
            rows.iter().map(|r| Some(r.admitted)),
        )),
        Arc::new(StringArray::from_iter(
            rows.iter().map(|r| r.denial_reason.as_deref()),
        )),
        Arc::new(StringArray::from_iter_values(
            rows.iter().map(|r| r.msg_type.as_str()),
        )),
        Arc::new(StringArray::from_iter_values(
            rows.iter().map(|r| r.wire_intent.as_str()),
        )),
        Arc::new(UInt8Array::from_iter(rows.iter().map(|r| r.proto_ver))),
        Arc::new(BooleanArray::from_iter(
            rows.iter().map(|r| Some(r.is_beacon)),
        )),
        Arc::new(UInt32Array::from_iter(
            rows.iter().map(|r| r.cursor_base_seq),
        )),
        Arc::new(UInt32Array::from_iter(
            rows.iter().map(|r| r.cursor_end_seq),
        )),
        Arc::new(UInt8Array::from_iter(rows.iter().map(|r| r.bundle_flags))),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.audible_neighbors),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.rx_delivered_count),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.rx_collision_count),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.rx_per_loss_count),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.rx_phy_mismatch_count),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.rx_half_duplex_count),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.rx_asleep_count),
        )),
    ];
    write_batch(path, schema, cols)
}

fn write_rx_outcomes_parquet(
    path: &Path,
    rows: &[RxOutcomeRow],
) -> Result<(), Box<dyn std::error::Error>> {
    let schema = Arc::new(Schema::new(vec![
        Field::new("protocol", DataType::Utf8, false),
        Field::new("tx_seq", DataType::UInt64, false),
        Field::new("tx_start_ms", DataType::UInt64, false),
        Field::new("src_idx", DataType::UInt32, false),
        Field::new("rx_idx", DataType::UInt32, false),
        Field::new("rx_role", DataType::Utf8, false),
        Field::new("freq_hz", DataType::UInt32, false),
        Field::new("phy", DataType::Utf8, false),
        Field::new("rssi_dbm", DataType::Float32, false),
        Field::new("snr_db", DataType::Float32, false),
        Field::new("outcome", DataType::Utf8, false),
        Field::new("rx_mode", DataType::Utf8, false),
        Field::new("tx_end_ms", DataType::UInt64, false),
        Field::new("frame_bytes", DataType::UInt16, false),
        Field::new("attribution_kind", DataType::Utf8, false),
        Field::new("relevant_bytes", DataType::UInt64, false),
        Field::new("irrelevant_bytes", DataType::UInt64, false),
        Field::new("mixed_overhead_bytes", DataType::UInt64, false),
        Field::new("control_bytes", DataType::UInt64, false),
        Field::new("unknown_bytes", DataType::UInt64, false),
        Field::new("bundle_item_count", DataType::UInt16, false),
        Field::new("rx_wire_intent", DataType::Utf8, true),
        Field::new("rx_decode_outcome", DataType::Utf8, false),
    ]));
    let cols: Vec<ArrayRef> = vec![
        Arc::new(StringArray::from_iter_values(
            rows.iter().map(|r| r.protocol.as_str()),
        )),
        Arc::new(UInt64Array::from_iter_values(rows.iter().map(|r| r.tx_seq))),
        Arc::new(UInt64Array::from_iter_values(
            rows.iter().map(|r| r.tx_start_ms),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.src_idx),
        )),
        Arc::new(UInt32Array::from_iter_values(rows.iter().map(|r| r.rx_idx))),
        Arc::new(StringArray::from_iter_values(
            rows.iter().map(|r| r.rx_role.as_str()),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.freq_hz),
        )),
        Arc::new(StringArray::from_iter_values(
            rows.iter().map(|r| r.phy.as_str()),
        )),
        Arc::new(Float32Array::from_iter_values(
            rows.iter().map(|r| r.rssi_dbm),
        )),
        Arc::new(Float32Array::from_iter_values(
            rows.iter().map(|r| r.snr_db),
        )),
        Arc::new(StringArray::from_iter_values(
            rows.iter().map(|r| r.outcome.as_str()),
        )),
        Arc::new(StringArray::from_iter_values(
            rows.iter().map(|r| r.rx_mode.as_str()),
        )),
        Arc::new(UInt64Array::from_iter_values(
            rows.iter().map(|r| r.tx_end_ms),
        )),
        Arc::new(UInt16Array::from_iter_values(
            rows.iter().map(|r| r.frame_bytes),
        )),
        Arc::new(StringArray::from_iter_values(
            rows.iter().map(|r| r.attribution_kind.as_str()),
        )),
        Arc::new(UInt64Array::from_iter_values(
            rows.iter().map(|r| r.relevant_bytes),
        )),
        Arc::new(UInt64Array::from_iter_values(
            rows.iter().map(|r| r.irrelevant_bytes),
        )),
        Arc::new(UInt64Array::from_iter_values(
            rows.iter().map(|r| r.mixed_overhead_bytes),
        )),
        Arc::new(UInt64Array::from_iter_values(
            rows.iter().map(|r| r.control_bytes),
        )),
        Arc::new(UInt64Array::from_iter_values(
            rows.iter().map(|r| r.unknown_bytes),
        )),
        Arc::new(UInt16Array::from_iter_values(
            rows.iter().map(|r| r.bundle_item_count),
        )),
        Arc::new(StringArray::from_iter(
            rows.iter().map(|r| r.rx_wire_intent.as_deref()),
        )),
        Arc::new(StringArray::from_iter_values(
            rows.iter().map(|r| r.rx_decode_outcome.as_str()),
        )),
    ];
    write_batch(path, schema, cols)
}

fn write_deliveries_parquet(
    path: &Path,
    rows: &[DeliveryRow],
) -> Result<(), Box<dyn std::error::Error>> {
    let schema = Arc::new(Schema::new(vec![
        Field::new("protocol", DataType::Utf8, false),
        Field::new("node_idx", DataType::UInt32, false),
        Field::new("node_role", DataType::Utf8, false),
        Field::new("event_id", DataType::UInt32, false),
        Field::new("delivered_ms", DataType::UInt64, false),
        Field::new("latency_ms", DataType::UInt64, false),
        Field::new("via_record_deliver", DataType::Boolean, false),
        Field::new("record_kind", DataType::UInt8, true),
        Field::new("record_scope_id", DataType::UInt32, true),
        Field::new("record_body_len", DataType::UInt16, true),
    ]));
    let cols: Vec<ArrayRef> = vec![
        Arc::new(StringArray::from_iter_values(
            rows.iter().map(|r| r.protocol.as_str()),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.node_idx),
        )),
        Arc::new(StringArray::from_iter_values(
            rows.iter().map(|r| r.node_role.as_str()),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.event_id),
        )),
        Arc::new(UInt64Array::from_iter_values(
            rows.iter().map(|r| r.delivered_ms),
        )),
        Arc::new(UInt64Array::from_iter_values(
            rows.iter().map(|r| r.latency_ms),
        )),
        Arc::new(BooleanArray::from_iter(
            rows.iter().map(|r| Some(r.via_record_deliver)),
        )),
        Arc::new(UInt8Array::from_iter(rows.iter().map(|r| r.record_kind))),
        Arc::new(UInt32Array::from_iter(
            rows.iter().map(|r| r.record_scope_id),
        )),
        Arc::new(UInt16Array::from_iter(
            rows.iter().map(|r| r.record_body_len),
        )),
    ];
    write_batch(path, schema, cols)
}

fn write_missing_state_parquet(
    path: &Path,
    rows: &[MissingStateRow],
) -> Result<(), Box<dyn std::error::Error>> {
    let schema = Arc::new(Schema::new(vec![
        Field::new("protocol", DataType::Utf8, false),
        Field::new("node_idx", DataType::UInt32, false),
        Field::new("node_label", DataType::Utf8, false),
        Field::new("node_role", DataType::Utf8, false),
        Field::new("node_join_time_ms", DataType::UInt64, false),
        Field::new("event_id", DataType::UInt32, false),
        Field::new("origin_idx", DataType::UInt32, false),
        Field::new("origin_role", DataType::Utf8, false),
        Field::new("portnum", DataType::Utf8, false),
        Field::new("priority", DataType::Utf8, false),
        Field::new("tx_time_ms", DataType::UInt64, false),
        Field::new("node_reconstructed_pct", DataType::UInt8, false),
        Field::new("node_phy_mismatch_drops", DataType::UInt32, false),
        Field::new("node_collisions_experienced", DataType::UInt32, false),
    ]));
    let cols: Vec<ArrayRef> = vec![
        Arc::new(StringArray::from_iter_values(
            rows.iter().map(|r| r.protocol.as_str()),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.node_idx),
        )),
        Arc::new(StringArray::from_iter_values(
            rows.iter().map(|r| r.node_label.as_str()),
        )),
        Arc::new(StringArray::from_iter_values(
            rows.iter().map(|r| r.node_role.as_str()),
        )),
        Arc::new(UInt64Array::from_iter_values(
            rows.iter().map(|r| r.node_join_time_ms),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.event_id),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.origin_idx),
        )),
        Arc::new(StringArray::from_iter_values(
            rows.iter().map(|r| r.origin_role.as_str()),
        )),
        Arc::new(StringArray::from_iter_values(
            rows.iter().map(|r| r.portnum.as_str()),
        )),
        Arc::new(StringArray::from_iter_values(
            rows.iter().map(|r| r.priority.as_str()),
        )),
        Arc::new(UInt64Array::from_iter_values(
            rows.iter().map(|r| r.tx_time_ms),
        )),
        Arc::new(UInt8Array::from_iter_values(
            rows.iter().map(|r| r.node_reconstructed_pct),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.node_phy_mismatch_drops),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.node_collisions_experienced),
        )),
    ];
    write_batch(path, schema, cols)
}

fn write_memberships_parquet(
    path: &Path,
    rows: &[MembershipRow],
) -> Result<(), Box<dyn std::error::Error>> {
    let schema = Arc::new(Schema::new(vec![
        Field::new("protocol", DataType::Utf8, false),
        Field::new("node_idx", DataType::UInt32, false),
        Field::new("cohort", DataType::Utf8, false),
        Field::new("scope_id", DataType::UInt32, false),
        Field::new("join_time_ms", DataType::UInt64, false),
        Field::new("active_leaf", DataType::Boolean, false),
    ]));
    let cols: Vec<ArrayRef> = vec![
        Arc::new(StringArray::from_iter_values(
            rows.iter().map(|r| r.protocol.as_str()),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.node_idx),
        )),
        Arc::new(StringArray::from_iter_values(
            rows.iter().map(|r| r.cohort.as_str()),
        )),
        Arc::new(UInt32Array::from_iter_values(
            rows.iter().map(|r| r.scope_id),
        )),
        Arc::new(UInt64Array::from_iter_values(
            rows.iter().map(|r| r.join_time_ms),
        )),
        Arc::new(BooleanArray::from_iter(
            rows.iter().map(|r| Some(r.active_leaf)),
        )),
    ];
    write_batch(path, schema, cols)
}
