//! Scoped anonymized trace replay loader for canonical JSONL and Snappy Parquet (`MA-47`).
//!
//! Reads canonical `schema_ver = 1 | 2` replay traces (produced by
//! `tools/mqtt-capture/calibrate_traces.py`), rejects malformed structures, missing
//! required columns/fields, and unsupported Parquet compression codecs (such as ZSTD)
//! with typed [`ReplayError`] values, maps raw node IDs injectively via
//! [`mesh_sim_scoring::replay::InjectiveNodeMap`] (never modulo!), preserves time deltas
//! and real payload lengths without silent clamping, and records explicit audience
//! attribution and source-vs-replay histograms.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::sync::Arc;

use arrow_array::{Array, BooleanArray, Int64Array, RecordBatch, StringArray, UInt64Array};
use arrow_schema::DataType;
use mesh_sim_scoring::replay::{
    is_control_plane_portnum, validate_replay_payload_len, DestinationMapOutcome, InjectiveNodeMap,
    PayloadLenBucket, ReplayAudienceAttribution, ReplayExclusionCounts, ReplayExclusionReason,
    ReplayMapError, BROADCAST_NODE_ID, DEFAULT_REPLAY_MAX_PAYLOAD_BYTES,
};
use meshanthrope_core::codec::MAX_LORA_PAYLOAD_BYTES;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use parquet::basic::Compression;
use parquet::file::reader::{FileReader, SerializedFileReader};
use serde_json::Value;

use crate::scoped_scoring::{AudienceMetadata, UserCohort};
use crate::terrain::TerrainGrid;
use crate::workload::{
    build_scenario, AppEvent, AppPriority, NodeRole, Scenario, ScenarioOptions, SimBoardTarget,
    SimNode,
};

/// Base synthetic `scope_id` assigned to `InferredChannelLabel` trace channels so they
/// never collide with synthetic cohort scopes (`1`, `101..=104`, `200`).
pub const REPLAY_CHANNEL_SCOPE_BASE: u32 = 10_000;

/// Strictest immediate wire-frame payload cap accepted simultaneously across all simulator
/// adapters: `AnchorBeaconedAgent` non-record `AppUplink` (`216 - APP_UPLINK_HDR_LEN = 208 B`,
/// `meshanthrope-core::agent::tx:962`, `codec.rs:26`), tighter than `MeshCoreAgent` (`209 B`)
/// and `ManagedFloodingAgent` (`210 B`).
///
/// NOTE: `AnchorBeaconedAgent`'s non-record `AppTx` (`record_index: None`) retry buffers
/// (`store_pending_uplink` / `store_deferred_item`, `tx.rs:1124,1231`) further truncate to
/// `64 B` on retry until callers emit `NodeInput::RecordTx`.
pub const ALL_SIM_ADAPTERS_MAX_PAYLOAD_BYTES: usize = 208;

/// Supported canonical replay input formats.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplayFormat {
    Jsonl,
    Parquet,
}

/// Configuration for [`load_scoped_replay_scenario`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayConfig {
    /// Strict maximum accepted payload length in bytes (`1..=237`). Longer records are
    /// excluded and counted in `exclusions.oversized` rather than clamped.
    pub max_payload_bytes: usize,
    /// Optional simulation duration override in seconds. When `None`, uses
    /// `span_ms + 30_000` rounded up to whole seconds so every mapped event precedes horizon.
    pub duration_s: Option<u64>,
}

impl Default for ReplayConfig {
    fn default() -> Self {
        Self {
            max_payload_bytes: DEFAULT_REPLAY_MAX_PAYLOAD_BYTES,
            duration_s: None,
        }
    }
}

impl ReplayConfig {
    /// Return a replay config enforcing the strictest current immediate-frame adapter limit
    /// (`208 B`, `AnchorBeaconedAgent` non-record `AppUplink`). Note that non-record `AppTx`
    /// (`record_index: None`) retry buffers in `AnchorBeaconedAgent` truncate at `64 B`.
    pub fn for_all_sim_adapters() -> Self {
        Self {
            max_payload_bytes: ALL_SIM_ADAPTERS_MAX_PAYLOAD_BYTES,
            duration_s: None,
        }
    }
}

/// Typed errors returned when a requested replay file or configuration fails closed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplayError {
    Io {
        path: String,
        message: String,
    },
    UnsupportedFormat {
        path: String,
    },
    UnsupportedParquetCompression {
        path: String,
        codec: String,
    },
    MissingRequiredColumn {
        column: String,
    },
    InvalidColumnType {
        column: String,
        expected: String,
        actual: String,
    },
    MalformedRecord {
        record_index: usize,
        reason: String,
    },
    InvalidConfig {
        reason: String,
    },
    NoReplayableEvents {
        exclusions: ReplayExclusionCounts,
    },
}

impl fmt::Display for ReplayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, message } => write!(f, "replay I/O error reading {path}: {message}"),
            Self::UnsupportedFormat { path } => {
                write!(f, "unsupported replay file format: {path}")
            }
            Self::UnsupportedParquetCompression { path, codec } => write!(
                f,
                "unsupported Parquet compression {codec} in {path}; convert raw ZSTD captures via tools/mqtt-capture/calibrate_traces.py to Snappy Parquet or JSONL"
            ),
            Self::MissingRequiredColumn { column } => {
                write!(f, "missing required replay field/column: {column}")
            }
            Self::InvalidColumnType {
                column,
                expected,
                actual,
            } => write!(
                f,
                "invalid replay column type for {column}: expected {expected}, got {actual}"
            ),
            Self::MalformedRecord {
                record_index,
                reason,
            } => write!(f, "malformed replay record #{record_index}: {reason}"),
            Self::InvalidConfig { reason } => write!(f, "invalid replay config: {reason}"),
            Self::NoReplayableEvents { exclusions } => {
                write!(f, "no replayable events remained (exclusions: {exclusions:?})")
            }
        }
    }
}

impl std::error::Error for ReplayError {}

/// Parsed canonical replay record prior to admission filtering and injective node mapping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalReplayRecord {
    pub tx_time_ms: u64,
    pub origin_node: u32,
    pub dest_node: u32,
    pub priority: AppPriority,
    pub portnum: String,
    pub app_payload_bytes: usize,
    pub channel_id: Option<String>,
    pub scope_id: Option<u32>,
    pub audience_attribution: Option<ReplayAudienceAttribution>,
    pub is_opaque: bool,
    pub wire_envelope_bytes: Option<usize>,
}

/// Distribution summary comparing source vs. replayed trace characteristics.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReplayHistogram {
    pub total_records: u64,
    pub portnums: BTreeMap<String, u64>,
    pub payload_len_buckets: BTreeMap<PayloadLenBucket, u64>,
    pub directed_count: u64,
    pub broadcast_count: u64,
    pub opaque_count: u64,
    pub decoded_count: u64,
    pub attribution_counts: BTreeMap<ReplayAudienceAttribution, u64>,
}

impl ReplayHistogram {
    fn record_entry(
        &mut self,
        portnum: &str,
        payload_bytes: usize,
        is_directed: bool,
        is_opaque: bool,
        attribution: ReplayAudienceAttribution,
    ) {
        self.total_records = self.total_records.saturating_add(1);
        *self.portnums.entry(portnum.to_string()).or_insert(0) += 1;
        *self
            .payload_len_buckets
            .entry(PayloadLenBucket::of(payload_bytes))
            .or_insert(0) += 1;
        if is_directed {
            self.directed_count = self.directed_count.saturating_add(1);
        } else {
            self.broadcast_count = self.broadcast_count.saturating_add(1);
        }
        if is_opaque {
            self.opaque_count = self.opaque_count.saturating_add(1);
        } else {
            self.decoded_count = self.decoded_count.saturating_add(1);
        }
        *self.attribution_counts.entry(attribution).or_insert(0) += 1;
    }
}

/// Metadata describing a single scope emitted into `AudienceMetadata`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayScopeInfo {
    pub scope_id: u32,
    pub label: String,
    pub attribution: ReplayAudienceAttribution,
    pub event_count: u64,
}

/// Diagnostic report comparing source input against the admitted scoped replay scenario.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayReport {
    pub format: ReplayFormat,
    pub source_histogram: ReplayHistogram,
    pub replay_histogram: ReplayHistogram,
    pub exclusions: ReplayExclusionCounts,
    pub mapped_events: u64,
    pub mapped_leaves: usize,
    pub available_leaves: usize,
    pub time_base_ms: u64,
    pub span_ms: u64,
    pub max_payload_bytes: usize,
    pub event_attributions: Vec<ReplayAudienceAttribution>,
    pub scopes: Vec<ReplayScopeInfo>,
    pub raw_to_leaf: BTreeMap<u32, u16>,
    pub membership_note: String,
}

fn detect_format(path: &Path) -> Result<ReplayFormat, ReplayError> {
    match path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("jsonl" | "ndjson") => Ok(ReplayFormat::Jsonl),
        Some("parquet") => Ok(ReplayFormat::Parquet),
        _ => Err(ReplayError::UnsupportedFormat {
            path: path.display().to_string(),
        }),
    }
}

fn parse_priority(raw: &str, record_index: usize) -> Result<AppPriority, ReplayError> {
    match raw {
        "P0" | "p0" => Ok(AppPriority::P0),
        "P1" | "p1" => Ok(AppPriority::P1),
        "P2" | "p2" => Ok(AppPriority::P2),
        other => Err(ReplayError::MalformedRecord {
            record_index,
            reason: format!("invalid priority '{other}'"),
        }),
    }
}

fn parse_attribution(
    raw: &str,
    record_index: usize,
) -> Result<ReplayAudienceAttribution, ReplayError> {
    match raw.to_ascii_lowercase().as_str() {
        "explicit_scope" => Ok(ReplayAudienceAttribution::ExplicitScope),
        "inferred_channel_label" => Ok(ReplayAudienceAttribution::InferredChannelLabel),
        "unknown" => Ok(ReplayAudienceAttribution::Unknown),
        other => Err(ReplayError::MalformedRecord {
            record_index,
            reason: format!("invalid audience_attribution '{other}'"),
        }),
    }
}

fn effective_source_attribution(rec: &CanonicalReplayRecord) -> ReplayAudienceAttribution {
    if let Some(attr) = rec.audience_attribution {
        attr
    } else if rec.scope_id.is_some() {
        ReplayAudienceAttribution::ExplicitScope
    } else if rec.channel_id.as_deref().is_some_and(|c| !c.is_empty()) {
        ReplayAudienceAttribution::InferredChannelLabel
    } else {
        ReplayAudienceAttribution::Unknown
    }
}

fn parse_json_u64(
    obj: &serde_json::Map<String, Value>,
    key: &str,
    record_index: usize,
) -> Result<u64, ReplayError> {
    let val = obj
        .get(key)
        .ok_or_else(|| ReplayError::MissingRequiredColumn {
            column: key.to_string(),
        })?;
    val.as_u64().ok_or_else(|| ReplayError::MalformedRecord {
        record_index,
        reason: format!("field '{key}' must be a non-negative integer"),
    })
}

fn parse_json_u32(
    obj: &serde_json::Map<String, Value>,
    key: &str,
    record_index: usize,
) -> Result<u32, ReplayError> {
    let n = parse_json_u64(obj, key, record_index)?;
    u32::try_from(n).map_err(|_| ReplayError::MalformedRecord {
        record_index,
        reason: format!("field '{key}' exceeds u32::MAX: {n}"),
    })
}

fn parse_json_opt_u64(
    obj: &serde_json::Map<String, Value>,
    key: &str,
    record_index: usize,
) -> Result<Option<u64>, ReplayError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| ReplayError::MalformedRecord {
                record_index,
                reason: format!("optional field '{key}' must be a non-negative integer or null"),
            }),
    }
}

fn parse_json_string(
    obj: &serde_json::Map<String, Value>,
    key: &str,
    record_index: usize,
) -> Result<String, ReplayError> {
    let val = obj
        .get(key)
        .ok_or_else(|| ReplayError::MissingRequiredColumn {
            column: key.to_string(),
        })?;
    let s = val.as_str().ok_or_else(|| ReplayError::MalformedRecord {
        record_index,
        reason: format!("field '{key}' must be a string"),
    })?;
    Ok(s.to_string())
}

fn parse_json_opt_string(
    obj: &serde_json::Map<String, Value>,
    key: &str,
    record_index: usize,
) -> Result<Option<String>, ReplayError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            v.as_str()
                .map(|s| Some(s.to_string()))
                .ok_or_else(|| ReplayError::MalformedRecord {
                    record_index,
                    reason: format!("optional field '{key}' must be a string or null"),
                })
        }
    }
}

fn read_jsonl_records(path: &Path) -> Result<Vec<CanonicalReplayRecord>, ReplayError> {
    let file = File::open(path).map_err(|e| ReplayError::Io {
        path: path.display().to_string(),
        message: e.to_string(),
    })?;
    let reader = BufReader::new(file);
    let mut records = Vec::new();
    for (line_idx, line_res) in reader.lines().enumerate() {
        let line = line_res.map_err(|e| ReplayError::Io {
            path: path.display().to_string(),
            message: e.to_string(),
        })?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: Value =
            serde_json::from_str(trimmed).map_err(|e| ReplayError::MalformedRecord {
                record_index: line_idx,
                reason: format!("invalid JSON: {e}"),
            })?;
        let obj = val
            .as_object()
            .ok_or_else(|| ReplayError::MalformedRecord {
                record_index: line_idx,
                reason: "JSONL line must be a JSON object".to_string(),
            })?;
        let tx_time_ms = parse_json_u64(obj, "tx_time_ms", line_idx)?;
        let origin_node = parse_json_u32(obj, "origin_node", line_idx)?;
        let dest_node = parse_json_u32(obj, "dest_node", line_idx)?;
        let prio_s = parse_json_string(obj, "priority", line_idx)?;
        let priority = parse_priority(&prio_s, line_idx)?;
        let portnum = parse_json_string(obj, "portnum", line_idx)?;
        if portnum.is_empty() {
            return Err(ReplayError::MalformedRecord {
                record_index: line_idx,
                reason: "field 'portnum' must not be empty".to_string(),
            });
        }
        let app_payload_bytes =
            usize::try_from(parse_json_u64(obj, "app_payload_bytes", line_idx)?).map_err(|_| {
                ReplayError::MalformedRecord {
                    record_index: line_idx,
                    reason: "field 'app_payload_bytes' exceeds usize::MAX".to_string(),
                }
            })?;
        let channel_id =
            parse_json_opt_string(obj, "channel_id", line_idx)?.filter(|s| !s.is_empty());
        let scope_id = match parse_json_opt_u64(obj, "scope_id", line_idx)? {
            None => None,
            Some(n) => Some(u32::try_from(n).map_err(|_| ReplayError::MalformedRecord {
                record_index: line_idx,
                reason: format!("field 'scope_id' exceeds u32::MAX: {n}"),
            })?),
        };
        let audience_attribution =
            match parse_json_opt_string(obj, "audience_attribution", line_idx)? {
                None => None,
                Some(s) => Some(parse_attribution(&s, line_idx)?),
            };
        let is_opaque = match obj.get("is_opaque") {
            None | Some(Value::Null) => portnum == "ENCRYPTED_OPAQUE",
            Some(v) => v.as_bool().ok_or_else(|| ReplayError::MalformedRecord {
                record_index: line_idx,
                reason: "optional field 'is_opaque' must be a boolean or null".to_string(),
            })?,
        };
        let wire_envelope_bytes = parse_json_opt_u64(obj, "wire_envelope_bytes", line_idx)?
            .map(|n| {
                usize::try_from(n).map_err(|_| ReplayError::MalformedRecord {
                    record_index: line_idx,
                    reason: "field 'wire_envelope_bytes' exceeds usize::MAX".to_string(),
                })
            })
            .transpose()?;

        records.push(CanonicalReplayRecord {
            tx_time_ms,
            origin_node,
            dest_node,
            priority,
            portnum,
            app_payload_bytes,
            channel_id,
            scope_id,
            audience_attribution,
            is_opaque,
            wire_envelope_bytes,
        });
    }
    Ok(records)
}

#[derive(Clone, Copy)]
enum IntColumn<'a> {
    I64(&'a Int64Array),
    U64(&'a UInt64Array),
}

impl<'a> IntColumn<'a> {
    fn from_batch(
        batch: &'a RecordBatch,
        name: &str,
        required: bool,
    ) -> Result<Option<Self>, ReplayError> {
        let Some((idx, _)) = batch.schema().column_with_name(name) else {
            return if required {
                Err(ReplayError::MissingRequiredColumn {
                    column: name.to_string(),
                })
            } else {
                Ok(None)
            };
        };
        let col = batch.column(idx);
        match col.data_type() {
            DataType::Int64 => Ok(Some(Self::I64(
                col.as_any()
                    .downcast_ref::<Int64Array>()
                    .expect("Int64Array downcast"),
            ))),
            DataType::UInt64 => Ok(Some(Self::U64(
                col.as_any()
                    .downcast_ref::<UInt64Array>()
                    .expect("UInt64Array downcast"),
            ))),
            DataType::Null if !required => Ok(None),
            other => Err(ReplayError::InvalidColumnType {
                column: name.to_string(),
                expected: "Int64 or UInt64".to_string(),
                actual: format!("{other:?}"),
            }),
        }
    }

    fn get_opt(
        &self,
        row: usize,
        column: &str,
        record_index: usize,
    ) -> Result<Option<u64>, ReplayError> {
        match self {
            Self::I64(arr) => {
                if arr.is_null(row) {
                    return Ok(None);
                }
                let v = arr.value(row);
                if v < 0 {
                    return Err(ReplayError::MalformedRecord {
                        record_index,
                        reason: format!("column '{column}' contains negative value {v}"),
                    });
                }
                Ok(Some(v as u64))
            }
            Self::U64(arr) => {
                if arr.is_null(row) {
                    return Ok(None);
                }
                Ok(Some(arr.value(row)))
            }
        }
    }

    fn get_req(&self, row: usize, column: &str, record_index: usize) -> Result<u64, ReplayError> {
        self.get_opt(row, column, record_index)?
            .ok_or_else(|| ReplayError::MalformedRecord {
                record_index,
                reason: format!("required column '{column}' is null"),
            })
    }
}

fn string_col<'a>(
    batch: &'a RecordBatch,
    name: &str,
    required: bool,
) -> Result<Option<&'a StringArray>, ReplayError> {
    let Some((idx, _)) = batch.schema().column_with_name(name) else {
        return if required {
            Err(ReplayError::MissingRequiredColumn {
                column: name.to_string(),
            })
        } else {
            Ok(None)
        };
    };
    let col = batch.column(idx);
    match col.data_type() {
        DataType::Utf8 => Ok(Some(
            col.as_any()
                .downcast_ref::<StringArray>()
                .expect("StringArray downcast"),
        )),
        DataType::Null if !required => Ok(None),
        other => Err(ReplayError::InvalidColumnType {
            column: name.to_string(),
            expected: "Utf8".to_string(),
            actual: format!("{other:?}"),
        }),
    }
}

fn bool_col<'a>(
    batch: &'a RecordBatch,
    name: &str,
) -> Result<Option<&'a BooleanArray>, ReplayError> {
    let Some((idx, _)) = batch.schema().column_with_name(name) else {
        return Ok(None);
    };
    let col = batch.column(idx);
    match col.data_type() {
        DataType::Boolean => Ok(Some(
            col.as_any()
                .downcast_ref::<BooleanArray>()
                .expect("BooleanArray downcast"),
        )),
        DataType::Null => Ok(None),
        other => Err(ReplayError::InvalidColumnType {
            column: name.to_string(),
            expected: "Boolean".to_string(),
            actual: format!("{other:?}"),
        }),
    }
}

fn validate_parquet_compression(path: &Path) -> Result<(), ReplayError> {
    let file = File::open(path).map_err(|e| ReplayError::Io {
        path: path.display().to_string(),
        message: e.to_string(),
    })?;
    let reader = SerializedFileReader::new(file).map_err(|e| ReplayError::MalformedRecord {
        record_index: 0,
        reason: format!("invalid Parquet metadata: {e}"),
    })?;
    for rg in reader.metadata().row_groups() {
        for col in rg.columns() {
            let codec = col.compression();
            if !matches!(codec, Compression::UNCOMPRESSED | Compression::SNAPPY) {
                return Err(ReplayError::UnsupportedParquetCompression {
                    path: path.display().to_string(),
                    codec: format!("{codec:?}"),
                });
            }
        }
    }
    Ok(())
}

fn validate_parquet_schema(schema: &Arc<arrow_schema::Schema>) -> Result<(), ReplayError> {
    for req in [
        "tx_time_ms",
        "origin_node",
        "dest_node",
        "priority",
        "portnum",
        "app_payload_bytes",
    ] {
        if schema.column_with_name(req).is_none() {
            return Err(ReplayError::MissingRequiredColumn {
                column: req.to_string(),
            });
        }
    }
    Ok(())
}

fn read_parquet_records(path: &Path) -> Result<Vec<CanonicalReplayRecord>, ReplayError> {
    validate_parquet_compression(path)?;
    let file = File::open(path).map_err(|e| ReplayError::Io {
        path: path.display().to_string(),
        message: e.to_string(),
    })?;
    let builder = ParquetRecordBatchReaderBuilder::try_new(file).map_err(|e| {
        ReplayError::MalformedRecord {
            record_index: 0,
            reason: format!("failed to open Parquet reader: {e}"),
        }
    })?;
    validate_parquet_schema(builder.schema())?;
    let reader = builder.build().map_err(|e| ReplayError::MalformedRecord {
        record_index: 0,
        reason: format!("failed to build Parquet batch reader: {e}"),
    })?;

    let mut records = Vec::new();
    let mut row_offset = 0usize;
    for batch_res in reader {
        let batch = batch_res.map_err(|e| ReplayError::MalformedRecord {
            record_index: row_offset,
            reason: format!("failed reading Parquet batch: {e}"),
        })?;
        let tx_col = IntColumn::from_batch(&batch, "tx_time_ms", true)?.unwrap();
        let origin_col = IntColumn::from_batch(&batch, "origin_node", true)?.unwrap();
        let dest_col = IntColumn::from_batch(&batch, "dest_node", true)?.unwrap();
        let prio_col = string_col(&batch, "priority", true)?.unwrap();
        let port_col = string_col(&batch, "portnum", true)?.unwrap();
        let len_col = IntColumn::from_batch(&batch, "app_payload_bytes", true)?.unwrap();

        let ch_col = string_col(&batch, "channel_id", false)?;
        let scope_id_col = IntColumn::from_batch(&batch, "scope_id", false)?;
        let attr_col = string_col(&batch, "audience_attribution", false)?;
        let opaque_col = bool_col(&batch, "is_opaque")?;
        let wire_col = IntColumn::from_batch(&batch, "wire_envelope_bytes", false)?;

        for r in 0..batch.num_rows() {
            let rec_idx = row_offset + r;
            let tx_time_ms = tx_col.get_req(r, "tx_time_ms", rec_idx)?;
            let origin_u64 = origin_col.get_req(r, "origin_node", rec_idx)?;
            let origin_node =
                u32::try_from(origin_u64).map_err(|_| ReplayError::MalformedRecord {
                    record_index: rec_idx,
                    reason: format!("column 'origin_node' exceeds u32::MAX: {origin_u64}"),
                })?;
            let dest_u64 = dest_col.get_req(r, "dest_node", rec_idx)?;
            let dest_node = u32::try_from(dest_u64).map_err(|_| ReplayError::MalformedRecord {
                record_index: rec_idx,
                reason: format!("column 'dest_node' exceeds u32::MAX: {dest_u64}"),
            })?;
            if prio_col.is_null(r) {
                return Err(ReplayError::MalformedRecord {
                    record_index: rec_idx,
                    reason: "required column 'priority' is null".to_string(),
                });
            }
            let priority = parse_priority(prio_col.value(r), rec_idx)?;
            if port_col.is_null(r) || port_col.value(r).is_empty() {
                return Err(ReplayError::MalformedRecord {
                    record_index: rec_idx,
                    reason: "required column 'portnum' is null or empty".to_string(),
                });
            }
            let portnum = port_col.value(r).to_string();
            let app_payload_bytes =
                usize::try_from(len_col.get_req(r, "app_payload_bytes", rec_idx)?).map_err(
                    |_| ReplayError::MalformedRecord {
                        record_index: rec_idx,
                        reason: "column 'app_payload_bytes' exceeds usize::MAX".to_string(),
                    },
                )?;

            let channel_id = ch_col
                .and_then(|c| (!c.is_null(r)).then(|| c.value(r).to_string()))
                .filter(|s| !s.is_empty());
            let scope_id = match scope_id_col {
                None => None,
                Some(c) => match c.get_opt(r, "scope_id", rec_idx)? {
                    None => None,
                    Some(n) => {
                        Some(u32::try_from(n).map_err(|_| ReplayError::MalformedRecord {
                            record_index: rec_idx,
                            reason: format!("column 'scope_id' exceeds u32::MAX: {n}"),
                        })?)
                    }
                },
            };
            let audience_attribution = match attr_col {
                None => None,
                Some(c) if c.is_null(r) => None,
                Some(c) => Some(parse_attribution(c.value(r), rec_idx)?),
            };
            let is_opaque = match opaque_col {
                Some(c) if !c.is_null(r) => c.value(r),
                _ => portnum == "ENCRYPTED_OPAQUE",
            };
            let wire_envelope_bytes = match wire_col {
                None => None,
                Some(c) => c
                    .get_opt(r, "wire_envelope_bytes", rec_idx)?
                    .map(|n| {
                        usize::try_from(n).map_err(|_| ReplayError::MalformedRecord {
                            record_index: rec_idx,
                            reason: "column 'wire_envelope_bytes' exceeds usize::MAX".to_string(),
                        })
                    })
                    .transpose()?,
            };

            records.push(CanonicalReplayRecord {
                tx_time_ms,
                origin_node,
                dest_node,
                priority,
                portnum,
                app_payload_bytes,
                channel_id,
                scope_id,
                audience_attribution,
                is_opaque,
                wire_envelope_bytes,
            });
        }
        row_offset += batch.num_rows();
    }
    Ok(records)
}

/// Read raw canonical replay records from JSONL or Snappy/uncompressed Parquet.
pub fn read_canonical_replay_records(
    path: &Path,
) -> Result<(Vec<CanonicalReplayRecord>, ReplayFormat), ReplayError> {
    let format = detect_format(path)?;
    let records = match format {
        ReplayFormat::Jsonl => read_jsonl_records(path)?,
        ReplayFormat::Parquet => read_parquet_records(path)?,
    };
    Ok((records, format))
}

fn build_replay_base_scenario(terrain: &TerrainGrid, opts: &ScenarioOptions) -> Scenario {
    if opts.num_nodes >= 20 {
        let mut sc = build_scenario(terrain, opts, None);
        sc.events.clear();
        return sc;
    }

    let rep_count = opts.num_repeaters.min(opts.num_nodes.saturating_sub(1));
    let mut nodes = Vec::with_capacity(opts.num_nodes);
    let rep_sites = terrain.find_hilltops(rep_count.max(1), terrain.width_m * 0.24);
    for i in 0..rep_count {
        let (x, y, elev) = rep_sites.get(i).copied().unwrap_or((
            terrain.width_m * 0.5,
            terrain.height_m * 0.5,
            200.0,
        ));
        nodes.push(SimNode {
            id: i,
            node_uid: 0xA000_0000 + i as u32,
            label: format!("R{i} Hilltop"),
            role: NodeRole::RepeaterHilltop,
            is_micro_anchor: false,
            board: SimBoardTarget::Rak4631WisBlock,
            x_m: x,
            y_m: y,
            elev_m: elev,
            mast_m: 25.0,
            tx_power_dbm: 22,
            antenna_gain_dbi: 5.0,
            noise_floor_offset_db: 0.5,
            join_time_ms: 0,
            waypoints: Vec::new(),
            subscribed_scopes: Vec::new(),
        });
    }
    for i in rep_count..opts.num_nodes {
        let frac = ((i - rep_count + 1) as f64) / ((opts.num_nodes - rep_count + 1) as f64);
        let x = terrain.width_m * (0.15 + 0.70 * frac);
        let y = terrain.height_m * (0.20 + 0.60 * ((i % 3) as f64 / 2.0));
        nodes.push(SimNode {
            id: i,
            node_uid: 0x1000_0000 + i as u32,
            label: format!("ReplayLeaf-{i}"),
            role: NodeRole::HandheldOutdoor,
            is_micro_anchor: false,
            board: SimBoardTarget::XiaoNrf52840Sx1262,
            x_m: x,
            y_m: y,
            elev_m: terrain.elevation_at(x, y),
            mast_m: 1.5,
            tx_power_dbm: 20,
            antenna_gain_dbi: -1.5,
            noise_floor_offset_db: 2.0,
            join_time_ms: 0,
            waypoints: Vec::new(),
            subscribed_scopes: Vec::new(),
        });
    }

    Scenario {
        duration_ms: opts.duration_s * 1000,
        nodes,
        events: Vec::new(),
        roadways: Vec::new(),
    }
}

fn deterministic_replay_payload(
    event_id: u32,
    origin_idx: usize,
    portnum: &str,
    len: usize,
) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut state: u32 = event_id
        .wrapping_mul(0x9E37_79B9)
        .wrapping_add((origin_idx as u32).wrapping_mul(0x85EB_CA6B))
        ^ 0xA5A5_5A5A;
    for b in portnum.bytes() {
        state = state.rotate_left(5) ^ u32::from(b);
    }
    for slot in &mut out {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        let byte = (state & 0xFF) as u8;
        *slot = if byte == 0 { 0xA5 } else { byte };
    }
    if len >= 4 {
        out[..4].copy_from_slice(&event_id.to_le_bytes());
    }
    out
}

/// Load a canonical anonymized trace (JSONL or Snappy Parquet) into an immutable
/// `Scenario`, explicit companion `AudienceMetadata`, and audit `ReplayReport`.
pub fn load_scoped_replay_scenario(
    path: &Path,
    terrain: &TerrainGrid,
    opts: &ScenarioOptions,
    cfg: &ReplayConfig,
) -> Result<(Scenario, AudienceMetadata, ReplayReport), ReplayError> {
    if cfg.max_payload_bytes == 0 || cfg.max_payload_bytes > MAX_LORA_PAYLOAD_BYTES {
        return Err(ReplayError::InvalidConfig {
            reason: format!(
                "max_payload_bytes {} must be within 1..={MAX_LORA_PAYLOAD_BYTES}",
                cfg.max_payload_bytes
            ),
        });
    }

    let (mut records, format) = read_canonical_replay_records(path)?;
    records.sort_by(|a, b| {
        (
            a.tx_time_ms,
            a.origin_node,
            a.dest_node,
            &a.portnum,
            a.app_payload_bytes,
            &a.channel_id,
            a.scope_id,
        )
            .cmp(&(
                b.tx_time_ms,
                b.origin_node,
                b.dest_node,
                &b.portnum,
                b.app_payload_bytes,
                &b.channel_id,
                b.scope_id,
            ))
    });

    let mut source_histogram = ReplayHistogram::default();
    for rec in &records {
        source_histogram.record_entry(
            &rec.portnum,
            rec.app_payload_bytes,
            rec.dest_node != BROADCAST_NODE_ID,
            rec.is_opaque,
            effective_source_attribution(rec),
        );
    }

    let mut scenario = build_replay_base_scenario(terrain, opts);
    let leaf_node_indices: Vec<usize> = scenario
        .nodes
        .iter()
        .filter(|n| !matches!(n.role, NodeRole::RepeaterHilltop | NodeRole::Spammer))
        .map(|n| n.id)
        .collect();
    let available_leaves = leaf_node_indices.len();
    let mut node_map =
        InjectiveNodeMap::new(available_leaves).map_err(|_| ReplayError::InvalidConfig {
            reason: format!(
                "replay requires 1..={} available application leaves (got {available_leaves})",
                u16::MAX
            ),
        })?;

    struct AdmittedRecord {
        rec: CanonicalReplayRecord,
        origin_slot: u16,
        attribution: ReplayAudienceAttribution,
        scope_label: String,
    }

    let mut exclusions = ReplayExclusionCounts::default();
    let mut admitted_pass1 = Vec::with_capacity(records.len());
    let mut explicit_scope_ids = BTreeSet::new();
    let mut channel_labels = BTreeSet::new();

    for rec in records {
        if is_control_plane_portnum(&rec.portnum) {
            exclusions.record(ReplayExclusionReason::ControlPlane);
            continue;
        }
        let (attribution, scope_label) = match (rec.scope_id, rec.channel_id.as_deref()) {
            (Some(sid), ch_opt) => {
                explicit_scope_ids.insert(sid);
                let attr = rec
                    .audience_attribution
                    .unwrap_or(ReplayAudienceAttribution::ExplicitScope);
                let label = ch_opt
                    .filter(|c| !c.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("scope:{sid}"));
                (attr, label)
            }
            (None, Some(ch)) if !ch.is_empty() => {
                channel_labels.insert(ch.to_string());
                let attr = rec
                    .audience_attribution
                    .unwrap_or(ReplayAudienceAttribution::InferredChannelLabel);
                (attr, ch.to_string())
            }
            _ => {
                exclusions.record(ReplayExclusionReason::MissingChannel);
                continue;
            }
        };

        if let Err(reason) =
            validate_replay_payload_len(rec.app_payload_bytes, cfg.max_payload_bytes)
        {
            exclusions.record(reason);
            continue;
        }

        let origin_slot = match node_map.map_origin(rec.origin_node) {
            Ok(slot) => slot,
            Err(ReplayMapError::CapacityOverflow) => {
                exclusions.record(ReplayExclusionReason::CapacityOverflow);
                continue;
            }
            Err(ReplayMapError::ReservedBroadcastId | ReplayMapError::InvalidLeafCapacity) => {
                exclusions.record(ReplayExclusionReason::UnmappedOrigin);
                continue;
            }
        };

        admitted_pass1.push(AdmittedRecord {
            rec,
            origin_slot,
            attribution,
            scope_label,
        });
    }

    // Assign deterministic non-colliding scope IDs to channel-label-only records.
    let mut next_scope_id = REPLAY_CHANNEL_SCOPE_BASE;
    let mut channel_to_scope = BTreeMap::new();
    for ch in channel_labels {
        while explicit_scope_ids.contains(&next_scope_id) {
            next_scope_id = next_scope_id.saturating_add(1);
        }
        channel_to_scope.insert(ch, next_scope_id);
        next_scope_id = next_scope_id.saturating_add(1);
    }

    struct ResolvedRecord {
        rec: CanonicalReplayRecord,
        origin_slot: u16,
        origin_idx: usize,
        dest_idx: Option<usize>,
        scope_id: u32,
        scope_label: String,
        attribution: ReplayAudienceAttribution,
    }

    let mut resolved = Vec::with_capacity(admitted_pass1.len());
    for item in admitted_pass1 {
        let dest_idx = match node_map.lookup_destination(item.rec.dest_node) {
            DestinationMapOutcome::Broadcast => None,
            DestinationMapOutcome::Directed(dst_slot) => Some(leaf_node_indices[dst_slot as usize]),
            DestinationMapOutcome::UnknownRecipient => {
                exclusions.record(ReplayExclusionReason::UnknownRecipient);
                continue;
            }
        };
        let scope_id = item
            .rec
            .scope_id
            .unwrap_or_else(|| channel_to_scope[&item.scope_label]);
        let origin_idx = leaf_node_indices[item.origin_slot as usize];
        resolved.push(ResolvedRecord {
            rec: item.rec,
            origin_slot: item.origin_slot,
            origin_idx,
            dest_idx,
            scope_id,
            scope_label: item.scope_label,
            attribution: item.attribution,
        });
    }

    if resolved.is_empty() {
        return Err(ReplayError::NoReplayableEvents { exclusions });
    }

    let time_base_ms = resolved[0].rec.tx_time_ms;
    let last_tx_ms = resolved
        .iter()
        .map(|r| r.rec.tx_time_ms)
        .max()
        .unwrap_or(time_base_ms);
    let span_ms = last_tx_ms.saturating_sub(time_base_ms);
    scenario.duration_ms = match cfg.duration_s {
        Some(secs) => secs.saturating_mul(1000),
        None => span_ms.saturating_add(30_000),
    };

    let mut node_cohorts: Vec<UserCohort> = scenario
        .nodes
        .iter()
        .map(|n| match n.role {
            NodeRole::RepeaterHilltop => UserCohort::Anchor,
            NodeRole::Spammer => UserCohort::Spammer,
            NodeRole::NewClient => UserCohort::NewClient,
            _ => UserCohort::CivicPublic,
        })
        .collect();
    let mut node_scopes: Vec<Vec<u32>> = vec![Vec::new(); scenario.nodes.len()];
    let mut event_scopes = Vec::with_capacity(resolved.len());
    let mut event_attributions = Vec::with_capacity(resolved.len());
    let mut scope_info_map: BTreeMap<u32, ReplayScopeInfo> = BTreeMap::new();
    let mut replay_histogram = ReplayHistogram::default();
    let mut raw_to_leaf = BTreeMap::new();

    for (slot, maybe_raw) in node_map.bound_slots().iter().enumerate() {
        if let Some(raw_id) = maybe_raw {
            raw_to_leaf.insert(*raw_id, slot as u16);
            let node_idx = leaf_node_indices[slot];
            scenario.nodes[node_idx].node_uid = *raw_id;
            scenario.nodes[node_idx].join_time_ms = 0;
            if scenario.nodes[node_idx].role == NodeRole::NewClient {
                scenario.nodes[node_idx].role = NodeRole::HandheldOutdoor;
            }
            node_cohorts[node_idx] = UserCohort::CivicPublic;
        }
    }

    scenario.events.reserve_exact(resolved.len());
    for (i, item) in resolved.into_iter().enumerate() {
        let event_id = (i as u32).saturating_add(1);
        let rel_ms = item.rec.tx_time_ms.saturating_sub(time_base_ms);
        let is_pli = matches!(item.rec.portnum.as_str(), "POSITION_APP" | "NODEINFO_APP");
        let payload = deterministic_replay_payload(
            event_id,
            item.origin_idx,
            &item.rec.portnum,
            item.rec.app_payload_bytes,
        );
        scenario.events.push(AppEvent {
            event_id,
            tx_time_ms: rel_ms,
            origin_idx: item.origin_idx,
            dest_idx: item.dest_idx,
            priority: item.rec.priority,
            portnum: item.rec.portnum.clone(),
            payload_bytes: item.rec.app_payload_bytes,
            is_pli,
            payload,
            record_index: None,
        });

        event_scopes.push(Some(item.scope_id));
        event_attributions.push(item.attribution);
        if item.attribution != ReplayAudienceAttribution::Unknown {
            node_scopes[item.origin_idx].push(item.scope_id);
        }
        scope_info_map
            .entry(item.scope_id)
            .and_modify(|info| {
                info.event_count = info.event_count.saturating_add(1);
                // Conservative join: ExplicitScope < InferredChannelLabel < Unknown.
                if item.attribution > info.attribution {
                    info.attribution = item.attribution;
                }
            })
            .or_insert_with(|| ReplayScopeInfo {
                scope_id: item.scope_id,
                label: item.scope_label,
                attribution: item.attribution,
                event_count: 1,
            });
        replay_histogram.record_entry(
            &item.rec.portnum,
            item.rec.app_payload_bytes,
            item.dest_idx.is_some(),
            item.rec.is_opaque,
            item.attribution,
        );
        let _ = item.origin_slot;
    }

    let mapped_events = scenario.events.len() as u64;
    if !exclusions.is_conserved(source_histogram.total_records, mapped_events) {
        return Err(ReplayError::MalformedRecord {
            record_index: 0,
            reason: format!(
                "internal conservation violation: mapped={mapped_events} excluded={} source={}",
                exclusions.total(),
                source_histogram.total_records
            ),
        });
    }

    for (nd, scopes) in scenario.nodes.iter_mut().zip(node_scopes.iter()) {
        nd.subscribed_scopes = scopes.clone();
    }
    let audience = AudienceMetadata::new(&scenario, node_cohorts, node_scopes, event_scopes);
    let report = ReplayReport {
        format,
        source_histogram,
        replay_histogram,
        exclusions,
        mapped_events,
        mapped_leaves: node_map.bound_len(),
        available_leaves,
        time_base_ms,
        span_ms,
        max_payload_bytes: cfg.max_payload_bytes,
        event_attributions,
        scopes: scope_info_map.into_values().collect(),
        raw_to_leaf,
        membership_note: "Channel labels (InferredChannelLabel) never establish private squad membership; AudienceMetadata subscribes only observed origins for ExplicitScope/InferredChannelLabel, and Unknown attribution grants zero inferred subscriptions. Non-record AppTx (record_index: None) payloads > 64 B may truncate in AnchorBeaconedAgent retry buffers (tx.rs:1124,1231) until RecordTx is used.".to_string(),
    };

    Ok((scenario, audience, report))
}
