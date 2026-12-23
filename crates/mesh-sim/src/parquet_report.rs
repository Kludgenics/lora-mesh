//! Post-hoc Apache Parquet report writer for `SimEther` simulations.
//!
//! Captures 6 normalized, DuckDB/Polars-ready tables with zero protocol interference
//! (strictly read-only observation; zero overhead when disabled):
//! - `nodes.parquet`: per-node RF, power, `AgentStats`, and LRU `ScopedRecordStore` snapshot
//! - `events.parquet`: per-event delivery ratio, TTC50/TTC95, and `RecordIndex` metadata
//! - `tx_frames.parquet`: every `RadioTx` attempt (admitted or denied), decoded `MsgType`, and RX tally
//! - `rx_outcomes.parquet`: every audible `(tx_seq, rx_idx)` physical outcome (`Received`, `Collision`, `PerLoss`, `PhyMismatch`, `HalfDuplexTx`, `Asleep`, `NotJoined`)
//! - `deliveries.parquet`: every `(node_idx, event_id)` delivered with latency & record metadata
//! - `missing_state.parquet`: every eligible `(node_idx, event_id)` NOT delivered by end-of-sim

use std::fs::{self, File};
use std::path::Path;
use std::sync::Arc;

use arrow_array::{
    ArrayRef, BooleanArray, Float32Array, Float64Array, Int8Array, RecordBatch, StringArray,
    UInt16Array, UInt32Array, UInt64Array, UInt8Array,
};
use arrow_schema::{DataType, Field, Schema};
use meshanthrope_core::codec::MsgType;
use parquet::arrow::ArrowWriter;
use parquet::basic::Compression;
use parquet::file::properties::WriterProperties;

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

    /// Decode `msg_type`, `proto_ver`, and optional cursor/bundle forensic metadata from raw
    /// `AnchorBeaconed` wire bytes (post-hoc only, using SSOT `meshanthrope_core::codec`).
    pub fn decode_wire_frame_meta(
        is_anchor_protocol: bool,
        bytes: &[u8],
    ) -> (&'static str, Option<u8>, Option<u32>, Option<u32>, Option<u8>) {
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

    /// Write all 6 Parquet tables into `dir` (created if absent) using Snappy compression.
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

        Ok(ParquetReportSummary {
            nodes_rows: self.nodes.len(),
            events_rows: self.events.len(),
            tx_frames_rows: self.tx_frames.len(),
            rx_outcomes_rows: self.rx_outcomes.len(),
            deliveries_rows: self.deliveries.len(),
            missing_state_rows: self.missing_state.len(),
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
        Arc::new(UInt8Array::from_iter(
            rows.iter().map(|r| r.bundle_flags),
        )),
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
