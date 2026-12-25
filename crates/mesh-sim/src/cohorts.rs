//! Deterministic multi-cohort workload generator with decoupled 4-dimension personas,
//! domain-separated RNG streams, SHA-256 exogenous/workload digests, real codec bodies,
//! and cross-adapter single-frame wire-fit preflight (`MA-42`).
//!
//! Spec: `docs/16-ui-displays-and-pluggable-codec-vm.md`, `docs/19-layered-protocol-composition.md`,
//!       `docs/22-mesh-data-records-and-stores.md`, Obsidian `Realistic User & Cohort Simulation Plan`

use std::collections::{BTreeMap, HashMap};
use std::fmt;

use mesh_sim_scoring::{
    allocate_cohort_counts, check_burst_quiet_gap_ms, schedule_burst_turn_ms,
    validate_encoded_record_fit, CohortAllocationError, CohortAllocationInput, CohortCounts,
    RecordWireFitInput, WireFitError, BURST_PARTICIPANTS_MAX, BURST_PARTICIPANTS_MIN,
    BURST_QUIET_GAP_MAX_MS, BURST_QUIET_GAP_MIN_MS, BURST_TURNS_MAX, BURST_TURNS_MIN,
    BURST_TURN_GAP_MAX_MS, BURST_TURN_GAP_MIN_MS, COHORT_TACTICAL_SQUADS,
};
use meshanthrope_apps::board::{
    seal_board_record, BoardRecord, ChatMessage, BOARD_ENCRYPTED_OUTER_LEN, BOARD_INNER_HEADER_LEN,
    BOARD_PUBLIC_OUTER_LEN,
};
use meshanthrope_apps::location::{
    PositionFix, POSITION_FIX_WIRE_LEN, POS_FLAG_3D_FIX, POS_FLAG_HEADING_VALID, POS_FLAG_MOBILE,
    POS_FLAG_SPEED_VALID,
};
use meshanthrope_apps::roster::{RosterStub, NODE_INFO_MAX_WIRE_LEN, NODE_INFO_MIN_WIRE_LEN};
use meshanthrope_apps::telemetry::{TelemetryRequest, TELEMETRY_REQ_PUBLIC_LEN};
use meshanthrope_apps::{
    build_record_index, node_info_record_index, position_record_index, RecordIndexSpec,
    KIND_CHAT_MSG, KIND_TELEMETRY_REQ,
};
use meshanthrope_core::codec::HeaderProfile;
use meshanthrope_core::identity::CryptoHash;
use meshanthrope_core::reconcile::NodeRoleKind;
use meshanthrope_core::records::RECORD_FLAG_PRIORITY_P0;
use meshanthrope_crypto::RustCryptoProvider;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use serde::{Deserialize, Serialize};

pub use crate::scoped_scoring::SCOPE_SQUAD_BASE;
use crate::scoped_scoring::{AudienceMetadata, UserCohort, SCOPE_PUBLIC};
use crate::terrain::TerrainGrid;
use crate::workload::{
    austin_roadways, austin_xy_to_latlon, AppEvent, AppPriority, NodeRole, Roadway, Scenario,
    SimBoardTarget, SimNode, Waypoint,
};

/// Quiet battery-saver sensor broadcast scope.
pub const SCOPE_SENSOR: u32 = 200;

/// Exact encoded body length of a compact contact card (`10 B RosterStub` + `16 B` callsign/team/UID trailer).
pub const CONTACT_CARD_WIRE_LEN: usize = 26;
/// Synthetic P2 map-slice record kind (outside `meshanthrope-apps` 1..=8 registry).
pub const KIND_MAP_SLICE_SYNTH: u8 = 0x10;
/// Magic prefix for synthetic P2 map-slice bodies (`16..=120 B`).
pub const MAP_SLICE_MAGIC: &[u8; 4] = b"MAP1";

pub const GEOCHAT_MIN_WIRE_LEN: usize = 60;
pub const GEOCHAT_MAX_WIRE_LEN: usize = 150;
pub const MAP_SLICE_MIN_WIRE_LEN: usize = 16;
pub const MAP_SLICE_MAX_WIRE_LEN: usize = 120;

const BOARD_PUBLIC_OVERHEAD: usize = BOARD_PUBLIC_OUTER_LEN + BOARD_INNER_HEADER_LEN; // 34 B
const BOARD_ENCRYPTED_OVERHEAD: usize = BOARD_ENCRYPTED_OUTER_LEN + BOARD_INNER_HEADER_LEN; // 62 B
const GEOCHAT_MIN_TEXT_LEN: usize = GEOCHAT_MIN_WIRE_LEN - BOARD_PUBLIC_OVERHEAD; // 26 B
const GEOCHAT_MAX_TEXT_LEN: usize = GEOCHAT_MAX_WIRE_LEN - BOARD_PUBLIC_OVERHEAD; // 116 B
const SPAM_PAYLOAD_LEN: usize = 180;

const DOMAIN_PLACEMENT: &[u8] = b"MSH-COHORT-PLACEMENT-V1";
const DOMAIN_MOBILITY: &[u8] = b"MSH-COHORT-MOBILITY-V1";
const DOMAIN_TRAFFIC: &[u8] = b"MSH-COHORT-TRAFFIC-V1";
const DOMAIN_ACTIVITY: &[u8] = b"MSH-COHORT-ACTIVITY-V1";
const DOMAIN_RF_VAR: &[u8] = b"MSH-COHORT-RF-VAR-V1";
const DOMAIN_BURST: &[u8] = b"MSH-COHORT-BURST-V1";
const DOMAIN_EXOGENOUS_DIGEST: &[u8] = b"MSH-COHORT-EXO-V1";
const DOMAIN_INVENTORY_DIGEST: &[u8] = b"MSH-COHORT-INVENTORY-V1";
const DOMAIN_WORKLOAD_DIGEST: &[u8] = b"MSH-COHORT-WORKLOAD-V1";

/// Spatial clustering & terrain-exposure preset for tactical squads (`MA-44`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SpatialPreset {
    #[default]
    Default,
    Clustered,
    CommonObstruction,
    DifferingExposure,
}

impl SpatialPreset {
    pub fn parse(s: &str) -> Result<Self, &'static str> {
        match s.to_ascii_lowercase().as_str() {
            "default" => Ok(Self::Default),
            "clustered" => Ok(Self::Clustered),
            "common-obstruction" | "common_obstruction" => Ok(Self::CommonObstruction),
            "differing-exposure" | "differing_exposure" => Ok(Self::DifferingExposure),
            _ => Err(
                "unknown --spatial-preset; expected default|clustered|common-obstruction|differing-exposure",
            ),
        }
    }
}

/// Feasible terrain cluster center & exposure summary for one tactical squad.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterCenterMeta {
    pub squad_id: u8,
    pub preset: SpatialPreset,
    pub x_m: u32,
    pub y_m: u32,
    pub elev_dm: i32,
    pub radius_m: u32,
    pub local_relief_dm: u32,
}

/// Per-event scheduling metadata (associates bursty chat events with their `thread_id`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventScheduleEntry {
    pub event_id: u32,
    pub tx_time_ms: u64,
    pub scope_id: Option<u32>,
    pub thread_id: Option<u32>,
    pub turn_index: Option<u8>,
    pub origin_idx: usize,
}

/// Per-thread summary for bursty multi-turn conversations (`MA-44`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadSummaryMeta {
    pub thread_id: u32,
    pub scope_id: u32,
    pub is_tactical: bool,
    pub participant_indices: Vec<usize>,
    pub planned_turns: u8,
    pub emitted_turns: u8,
    pub truncated_turns: u8,
    pub start_ms: Option<u64>,
    pub end_ms: Option<u64>,
    pub quiet_gap_from_prev_ms: Option<u64>,
}

/// Typed user-activity dimension (decoupled from radio role, memberships, and mobility).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityProfile {
    InfrastructureBeacon,
    CivicCasual,
    TacticalActive,
    QuietSensor,
    AdversarialSpammer,
}

/// Typed mobility dimension (decoupled from radio role, memberships, and activity).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MobilityProfile {
    StaticMast,
    StaticIndoor,
    StaticOutdoor,
    PedestrianCluster { cluster_idx: u8, radius_m: u32 },
    VehicleRoadway { roadway_idx: u8, speed_dm_s: u16 },
}

/// Four-dimension node persona recorded for reporting and acceptance verification.
///
/// Radio role controls forwarding; `memberships` defines intended evaluation audiences;
/// `activity` governs user-action profiles; `mobility` supplies movement paths.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodePersona {
    pub node_idx: usize,
    pub node_uid: u32,
    pub cohort: UserCohort,
    pub radio_role: NodeRole,
    pub is_micro_anchor: bool,
    pub memberships: Vec<u32>,
    pub activity: ActivityProfile,
    pub mobility: MobilityProfile,
}

/// Derived domain-separated RNG seeds (one independent stream per exogenous/traffic domain).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CohortStreamSeeds {
    pub placement: u64,
    pub mobility: u64,
    pub traffic: u64,
    pub activity: u64,
    pub rf_variation: u64,
    pub burst: u64,
}

/// Configuration for [`build_cohort_scenario`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CohortScenarioOptions {
    pub num_nodes: usize,
    pub num_anchors: usize,
    pub duration_s: u64,
    pub seed: u64,
    pub inject_new_client: bool,
    pub inject_spammer: bool,
    /// Opt-in number of tactical leaves subscribed to two adjacent squads simultaneously.
    pub overlapping_squad_count: usize,
    /// When `true`, emit the uniform public broadcast control sharing the exact same
    /// population, placements, mobility, memberships, and baseline event inventory.
    pub uniform_control: bool,
    /// Linear traffic-intensity multiplier (`100` = default baseline, `0` = zero user traffic).
    pub traffic_intensity_pct: u16,
    /// Include optional `16..=120 B` P2 synthetic map-slice records on squad scopes.
    pub include_p2_map_slices: bool,
    /// When `true`, reschedule the exact same thread-structured chat inventory into bursty
    /// multi-turn threads (`4–12 s` inter-turn gaps, `45–120 s` inter-thread quiet intervals)
    /// with clean truncation at `duration_s` (`MA-44`).
    pub burst_threads: bool,
    /// Spatial clustering & terrain-exposure preset (`MA-44`).
    pub spatial_preset: SpatialPreset,
}

impl Default for CohortScenarioOptions {
    fn default() -> Self {
        Self {
            num_nodes: mesh_sim_scoring::COHORT_PRESET_TOTAL as usize,
            num_anchors: mesh_sim_scoring::COHORT_PRESET_ANCHORS as usize,
            duration_s: 300,
            seed: 42,
            inject_new_client: true,
            inject_spammer: false,
            overlapping_squad_count: 0,
            uniform_control: false,
            traffic_intensity_pct: 100,
            include_p2_map_slices: true,
            burst_threads: false,
            spatial_preset: SpatialPreset::Default,
        }
    }
}

impl CohortScenarioOptions {
    /// Convenience preset enabling overlapping two-squad memberships on `overlap_count` tactical leaves.
    pub fn with_overlapping_squads(seed: u64, duration_s: u64, overlap_count: usize) -> Self {
        Self {
            seed,
            duration_s,
            overlapping_squad_count: overlap_count,
            ..Self::default()
        }
    }
}

/// Serializable summary of the allocated cohort counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CohortCountsSummary {
    pub anchors: u16,
    pub civic_ordinary: u16,
    pub civic_new_client: u16,
    pub spammer: u16,
    pub tactical_squads: [u16; COHORT_TACTICAL_SQUADS],
    pub quiet_sensors: u16,
    pub total: u32,
}

impl From<CohortCounts> for CohortCountsSummary {
    fn from(c: CohortCounts) -> Self {
        Self {
            anchors: c.anchors,
            civic_ordinary: c.civic_ordinary,
            civic_new_client: c.civic_new_client,
            spammer: c.spammer,
            tactical_squads: c.tactical_squads,
            quiet_sensors: c.quiet_sensors,
            total: c.total(),
        }
    }
}

/// One row of the codec/wire-size verification audit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodecSizeAuditEntry {
    pub label: String,
    pub encoded_body_len: usize,
    pub index_wire_len: usize,
    pub outer_header_len: usize,
    pub total_frame_len: Option<u16>,
    pub supported_single_frame: bool,
    pub unsupported_reason: Option<String>,
    pub note: String,
}

/// Explicit audit of supported codec wire sizes and unsupported boundary probes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodecSizeAudit {
    pub entries: Vec<CodecSizeAuditEntry>,
    pub unsupported_probes: Vec<CodecSizeAuditEntry>,
}

/// Read-only metadata companion emitted alongside `(Scenario, AudienceMetadata)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CohortScenarioMeta {
    pub counts: CohortCountsSummary,
    pub uniform_control: bool,
    pub burst_threads: bool,
    pub spatial_preset: SpatialPreset,
    pub traffic_intensity_pct: u16,
    pub overlapping_squad_count: usize,
    pub include_p2_map_slices: bool,
    pub exogenous_digest: String,
    pub inventory_digest: String,
    pub workload_digest: String,
    pub stream_seeds: CohortStreamSeeds,
    pub spatial_centers: Vec<ClusterCenterMeta>,
    pub event_schedule: Vec<EventScheduleEntry>,
    pub threads: Vec<ThreadSummaryMeta>,
    pub truncated_event_count: usize,
    pub personas: Vec<NodePersona>,
    pub codec_audit: CodecSizeAudit,
}

/// Immutable cohort scenario bundle shared verbatim across all three protocols.
#[derive(Clone, Debug)]
pub struct CohortScenarioBundle {
    pub scenario: Scenario,
    pub audience: AudienceMetadata,
    pub meta: CohortScenarioMeta,
}

/// Fail-closed construction error for [`build_cohort_scenario`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CohortBuildError {
    TooManyNodes(usize),
    TooManyAnchors(usize),
    Allocation(CohortAllocationError),
    InvalidOverlapCount {
        requested: usize,
        available: usize,
    },
    WireFit {
        label: &'static str,
        error: WireFitError,
    },
    Codec {
        label: &'static str,
        reason: &'static str,
    },
}

impl fmt::Display for CohortBuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyNodes(n) => write!(f, "node count {n} exceeds u16::MAX - 1"),
            Self::TooManyAnchors(n) => write!(f, "anchor count {n} exceeds u16::MAX"),
            Self::Allocation(err) => write!(f, "cohort allocation failed: {err:?}"),
            Self::InvalidOverlapCount {
                requested,
                available,
            } => write!(
                f,
                "overlapping_squad_count ({requested}) exceeds available tactical leaves ({available})"
            ),
            Self::WireFit { label, error } => {
                write!(f, "wire-fit preflight failed for {label}: {error:?}")
            }
            Self::Codec { label, reason } => write!(f, "codec error for {label}: {reason}"),
        }
    }
}

impl std::error::Error for CohortBuildError {}

/// Derive a deterministic 64-bit RNG stream seed via SHA-256 domain separation.
pub fn derive_stream_seed(base_seed: u64, domain_tag: &[u8]) -> u64 {
    let mut pre = Vec::with_capacity(domain_tag.len() + 8);
    pre.extend_from_slice(domain_tag);
    pre.extend_from_slice(&base_seed.to_le_bytes());
    let digest = RustCryptoProvider.sha256(&pre);
    u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ])
}

/// Derive all five independent cohort generator stream seeds from `base_seed`.
pub fn derive_stream_seeds(base_seed: u64) -> CohortStreamSeeds {
    CohortStreamSeeds {
        placement: derive_stream_seed(base_seed, DOMAIN_PLACEMENT),
        mobility: derive_stream_seed(base_seed, DOMAIN_MOBILITY),
        traffic: derive_stream_seed(base_seed, DOMAIN_TRAFFIC),
        activity: derive_stream_seed(base_seed, DOMAIN_ACTIVITY),
        rf_variation: derive_stream_seed(base_seed, DOMAIN_RF_VAR),
        burst: derive_stream_seed(base_seed, DOMAIN_BURST),
    }
}

fn hex_encode_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Encode a `20 B` `PositionFix` through `meshanthrope_apps::location`.
pub fn encode_position_fix_body(
    lat_deg: f64,
    lon_deg: f64,
    alt_m: f64,
    speed_cm_s: u16,
    heading_deg_x100: u16,
    fix_ts_s: u32,
    is_mobile: bool,
) -> Result<[u8; POSITION_FIX_WIRE_LEN], CohortBuildError> {
    let mut flags = POS_FLAG_3D_FIX;
    if is_mobile {
        flags |= POS_FLAG_MOBILE | POS_FLAG_HEADING_VALID | POS_FLAG_SPEED_VALID;
    }
    let fix = PositionFix {
        lat_1e7: (lat_deg * 1e7).round().clamp(-900_000_000.0, 900_000_000.0) as i32,
        lon_1e7: (lon_deg * 1e7)
            .round()
            .clamp(-1_800_000_000.0, 1_800_000_000.0) as i32,
        alt_m: alt_m.round().clamp(i16::MIN as f64, i16::MAX as f64) as i16,
        speed_cm_s,
        heading_deg_x100: heading_deg_x100.min(35_999),
        fix_ts_s,
        flags,
    };
    fix.encode_array().map_err(|_| CohortBuildError::Codec {
        label: "PositionFix",
        reason: "PositionFix::encode_array failed",
    })
}

/// Encode a `26 B` compact contact card wrapping `meshanthrope_apps::roster::RosterStub`
/// (`10 B`) with a `16 B` callsign / team / ATAK UID-hash trailer.
pub fn encode_contact_card_body(
    version: u16,
    short_name: [u8; 4],
    board: SimBoardTarget,
    role: NodeRoleKind,
    node_uid: u32,
    team_id: u8,
    callsign: &str,
) -> Result<[u8; CONTACT_CARD_WIRE_LEN], CohortBuildError> {
    let stub = RosterStub {
        version: version.max(1),
        short_name,
        board: board.to_core(),
        role,
        flags: 0,
        key_fp: ((node_uid >> 24) ^ node_uid) as u8 | 1,
    };
    let mut out = [0u8; CONTACT_CARD_WIRE_LEN];
    let used = stub.encode(&mut out).map_err(|_| CohortBuildError::Codec {
        label: "ContactCard",
        reason: "RosterStub::encode failed",
    })?;
    debug_assert_eq!(used, 10);
    let uid_hash = RustCryptoProvider.sha256(&node_uid.to_le_bytes());
    out[10..14].copy_from_slice(&uid_hash[..4]);
    out[14] = team_id;
    out[15] = role as u8;
    let cs_bytes = callsign.as_bytes();
    let copy_len = cs_bytes.len().min(10);
    out[16..16 + copy_len].copy_from_slice(&cs_bytes[..copy_len]);
    Ok(out)
}

/// Encode an unencrypted `KIND_CHAT_MSG` GeoChat / SOS / DM / alert record through
/// `meshanthrope_apps::board::seal_board_record`, targeting an exact wire body length in
/// `GEOCHAT_MIN_WIRE_LEN..=GEOCHAT_MAX_WIRE_LEN` (`60..=150 B`).
pub fn encode_geochat_body(
    scope_id: u32,
    origin_uid: u32,
    msg_seq: u32,
    ts_ms: u64,
    text_len: usize,
    tag_prefix: &str,
) -> Result<Vec<u8>, CohortBuildError> {
    let mut text = vec![b'.'; text_len];
    let prefix = tag_prefix.as_bytes();
    let copy_len = prefix.len().min(text_len);
    text[..copy_len].copy_from_slice(&prefix[..copy_len]);
    let msg = ChatMessage::new(scope_id, origin_uid, msg_seq, ts_ms, &text).map_err(|_| {
        CohortBuildError::Codec {
            label: "GeoChat",
            reason: "ChatMessage::new rejected text length",
        }
    })?;
    let mut scratch = vec![0u8; BOARD_PUBLIC_OVERHEAD + text_len];
    let len = seal_board_record(
        &BoardRecord::Chat(msg),
        None,
        &RustCryptoProvider,
        &mut scratch,
    )
    .map_err(|_| CohortBuildError::Codec {
        label: "GeoChat",
        reason: "seal_board_record failed",
    })?;
    scratch.truncate(len);
    Ok(scratch)
}

/// Encode a synthetic nonzero `16..=120 B` P2 map slice (`MAP1 || scope_id || tile_seq || payload`).
pub fn encode_map_slice_body(
    scope_id: u32,
    tile_seq: u32,
    target_wire_len: usize,
) -> Result<Vec<u8>, CohortBuildError> {
    if !(MAP_SLICE_MIN_WIRE_LEN..=MAP_SLICE_MAX_WIRE_LEN).contains(&target_wire_len) {
        return Err(CohortBuildError::Codec {
            label: "MapSlice",
            reason: "target_wire_len outside 16..=120 B",
        });
    }
    let mut body = vec![0u8; target_wire_len];
    body[0..4].copy_from_slice(MAP_SLICE_MAGIC);
    body[4..8].copy_from_slice(&scope_id.to_le_bytes());
    body[8..12].copy_from_slice(&tile_seq.to_le_bytes());
    let mut state = tile_seq.wrapping_mul(0x9E37_79B9) ^ scope_id ^ 0x5A3C_96E1;
    for slot in &mut body[12..] {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        let b = (state & 0xFF) as u8;
        *slot = if b == 0 { 0x3C } else { b };
    }
    Ok(body)
}

/// Encode a `14 B` on-demand public `TelemetryRequest` through `meshanthrope_apps::telemetry`.
pub fn encode_telemetry_req_body(
    request_nonce: u32,
    requester_uid: u32,
    target_uid: u32,
) -> Result<[u8; TELEMETRY_REQ_PUBLIC_LEN], CohortBuildError> {
    let req = TelemetryRequest::public(request_nonce, requester_uid, target_uid);
    let mut out = [0u8; TELEMETRY_REQ_PUBLIC_LEN];
    let used = req.encode(&mut out).map_err(|_| CohortBuildError::Codec {
        label: "TelemetryRequest",
        reason: "TelemetryRequest::encode failed",
    })?;
    debug_assert_eq!(used, TELEMETRY_REQ_PUBLIC_LEN);
    Ok(out)
}

fn preflight_event_all_adapters(
    ev: &AppEvent,
    label: &'static str,
) -> Result<u16, CohortBuildError> {
    if ev.payload.is_empty() || !ev.payload.iter().any(|&b| b != 0) {
        return Err(CohortBuildError::Codec {
            label,
            reason: "payload must be non-empty and contain non-zero bytes",
        });
    }
    let (is_record, index_wire_len) = match ev.record_index {
        Some(idx) => {
            let mut idx_buf = [0u8; 48];
            let encoded_idx_len =
                idx.encode(&mut idx_buf)
                    .map_err(|_| CohortBuildError::Codec {
                        label,
                        reason: "RecordIndex::encode failed",
                    })?;
            debug_assert_eq!(encoded_idx_len, idx.wire_len());
            (true, encoded_idx_len as u16)
        }
        None => (false, 0),
    };
    let outer_header_len = HeaderProfile::Baseline.header_len() as u16;
    validate_encoded_record_fit(RecordWireFitInput {
        outer_header_len,
        index_wire_len,
        body_len: ev.payload.len() as u16,
        is_record,
        require_inline_single_frame: is_record,
    })
    .map_err(|error| CohortBuildError::WireFit { label, error })
}

/// Produce a verified audit of all emitted codec wire sizes plus explicit unsupported probes.
pub fn build_codec_size_audit() -> Result<CodecSizeAudit, CohortBuildError> {
    let outer_hdr = HeaderProfile::Baseline.header_len();
    let idx_key = 38usize;
    let idx_key_rcpt = 42usize;

    let pos = encode_position_fix_body(30.33, -97.76, 200.0, 0, 0, 10, false)?;
    let contact = encode_contact_card_body(
        1,
        *b"CIV1",
        SimBoardTarget::XiaoNrf52840Sx1262,
        NodeRoleKind::BatteryLeaf,
        0x1000_0001,
        1,
        "CIVIC-01",
    )?;
    let chat_min = encode_geochat_body(
        SCOPE_PUBLIC,
        0x1000_0001,
        1,
        5_000,
        GEOCHAT_MIN_TEXT_LEN,
        "CHAT:",
    )?;
    let chat_max = encode_geochat_body(
        SCOPE_PUBLIC,
        0x1000_0001,
        2,
        5_000,
        GEOCHAT_MAX_TEXT_LEN,
        "CHAT:",
    )?;
    let map_min = encode_map_slice_body(SCOPE_SQUAD_BASE, 1, MAP_SLICE_MIN_WIRE_LEN)?;
    let map_max = encode_map_slice_body(SCOPE_SQUAD_BASE, 2, MAP_SLICE_MAX_WIRE_LEN)?;
    let treq = encode_telemetry_req_body(1, 0x1000_0001, 0x2000_0001)?;

    let check = |label: &str,
                 body_len: usize,
                 index_wire_len: usize,
                 is_record: bool,
                 require_inline: bool,
                 note: &str|
     -> CodecSizeAuditEntry {
        match validate_encoded_record_fit(RecordWireFitInput {
            outer_header_len: outer_hdr as u16,
            index_wire_len: index_wire_len as u16,
            body_len: body_len as u16,
            is_record,
            require_inline_single_frame: require_inline,
        }) {
            Ok(total) => CodecSizeAuditEntry {
                label: label.to_string(),
                encoded_body_len: body_len,
                index_wire_len,
                outer_header_len: outer_hdr,
                total_frame_len: Some(total),
                supported_single_frame: true,
                unsupported_reason: None,
                note: note.to_string(),
            },
            Err(err) => CodecSizeAuditEntry {
                label: label.to_string(),
                encoded_body_len: body_len,
                index_wire_len,
                outer_header_len: outer_hdr,
                total_frame_len: None,
                supported_single_frame: false,
                unsupported_reason: Some(format!("{err:?}")),
                note: note.to_string(),
            },
        }
    };

    let entries = vec![
        check(
            "PositionFix (KIND_POSITION=4)",
            pos.len(),
            idx_key,
            true,
            true,
            "Native meshanthrope_apps::location::PositionFix::encode_array (20 B)",
        ),
        check(
            "ContactCard (KIND_NODE_INFO=1)",
            contact.len(),
            idx_key,
            true,
            true,
            "10 B RosterStub + 16 B callsign/team/UID trailer; full NodeInfoCard is 75..=115 B",
        ),
        check(
            "NodeInfoCard full min/max reference",
            NODE_INFO_MAX_WIRE_LEN,
            idx_key,
            true,
            true,
            &format!(
                "Reference only: NodeInfoCard spans {NODE_INFO_MIN_WIRE_LEN}..={NODE_INFO_MAX_WIRE_LEN} B"
            ),
        ),
        check(
            "GeoChat min (KIND_CHAT_MSG=2)",
            chat_min.len(),
            idx_key,
            true,
            true,
            "Unencrypted seal_board_record with 26 B text (34 B header + 26 B = 60 B)",
        ),
        check(
            "GeoChat max (KIND_CHAT_MSG=2)",
            chat_max.len(),
            idx_key,
            true,
            true,
            "Unencrypted seal_board_record with 116 B text (34 B header + 116 B = 150 B)",
        ),
        check(
            "DM GeoChat max (KIND_CHAT_MSG=2 + recipient_tag)",
            chat_max.len(),
            idx_key_rcpt,
            true,
            true,
            "Unencrypted seal_board_record (150 B) with 42 B keyed+recipient RecordIndex",
        ),
        check(
            "MapSlice P2 min (KIND_MAP_SLICE_SYNTH=0x10)",
            map_min.len(),
            idx_key,
            true,
            true,
            "Synthetic 16 B MAP1 payload (no native map-slice codec in meshanthrope-apps)",
        ),
        check(
            "MapSlice P2 max (KIND_MAP_SLICE_SYNTH=0x10)",
            map_max.len(),
            idx_key,
            true,
            true,
            "Synthetic 120 B MAP1 payload (no native map-slice codec in meshanthrope-apps)",
        ),
        check(
            "TelemetryRequest::PublicVitals (KIND_TELEMETRY_REQ=7)",
            treq.len(),
            idx_key,
            true,
            true,
            "Native on-demand TelemetryRequest::encode (14 B); zero unsolicited TELEMETRY_APP",
        ),
    ];

    let raw_150_unenc = BOARD_PUBLIC_OVERHEAD + 150; // 184 B
    let raw_150_enc = BOARD_ENCRYPTED_OVERHEAD + 150; // 212 B
    let unsupported_probes = vec![
        check(
            "GeoChat 150 B raw text (unencrypted seal_board_record)",
            raw_150_unenc,
            idx_key,
            true,
            true,
            "184 B exceeds INLINE_BODY_MAX_LEN (160 B) and 38+184=222 B exceeds Flooding (210) / MeshCore (209) / Anchor (207)",
        ),
        check(
            "GeoChat 150 B raw text (encrypted seal_board_record)",
            raw_150_enc,
            idx_key,
            true,
            true,
            "212 B exceeds INLINE_BODY_MAX_LEN (160 B) and 19+38+212=269 B exceeds 237 B LoRa MTU",
        ),
        CodecSizeAuditEntry {
            label: "MapSlice 16 B target via BoardRecord::Bulletin".to_string(),
            encoded_body_len: 16,
            index_wire_len: idx_key,
            outer_header_len: outer_hdr,
            total_frame_len: None,
            supported_single_frame: false,
            unsupported_reason: Some(format!(
                "Below BoardRecord minimum header overhead ({BOARD_PUBLIC_OVERHEAD} B)"
            )),
            note: "Use synthetic MAP1 payload (KIND_MAP_SLICE_SYNTH=0x10) for 16..=33 B P2 map slices".to_string(),
        },
    ];

    Ok(CodecSizeAudit {
        entries,
        unsupported_probes,
    })
}

fn build_pedestrian_waypoints(
    center_x: f64,
    center_y: f64,
    radius_m: f64,
    speed_mps: f64,
    phase_rad: f64,
    terrain: &TerrainGrid,
) -> Vec<Waypoint> {
    const STEPS: usize = 8;
    let mut wps = Vec::with_capacity(STEPS + 1);
    let mut t_ms = 0u64;
    let mut prev = (0.0f64, 0.0f64);
    for i in 0..=STEPS {
        let angle = phase_rad + ((i % STEPS) as f64) * (std::f64::consts::TAU / STEPS as f64);
        let x = (center_x + radius_m * angle.cos())
            .clamp(terrain.width_m * 0.04, terrain.width_m * 0.96);
        let y = (center_y + radius_m * angle.sin())
            .clamp(terrain.height_m * 0.04, terrain.height_m * 0.96);
        if i > 0 {
            let dist = ((x - prev.0).powi(2) + (y - prev.1).powi(2)).sqrt();
            t_ms += ((dist / speed_mps.max(0.5)) * 1000.0).round() as u64;
        }
        prev = (x, y);
        wps.push(Waypoint {
            time_ms: t_ms,
            x_m: x,
            y_m: y,
        });
    }
    wps
}

fn build_vehicle_waypoints(road: &[(f64, f64)], speed_mps: f64, reverse: bool) -> Vec<Waypoint> {
    let mut pts: Vec<(f64, f64)> = road.to_vec();
    if reverse {
        pts.reverse();
    }
    let mut loop_pts = pts.clone();
    for p in pts.iter().rev().skip(1) {
        loop_pts.push(*p);
    }
    let mut wps = Vec::with_capacity(loop_pts.len());
    let mut t_ms = 0u64;
    for (i, &(x, y)) in loop_pts.iter().enumerate() {
        if i > 0 {
            let (px, py) = loop_pts[i - 1];
            let dist = ((x - px).powi(2) + (y - py).powi(2)).sqrt();
            t_ms += ((dist / speed_mps.max(1.0)) * 1000.0).round() as u64;
        }
        wps.push(Waypoint {
            time_ms: t_ms,
            x_m: x,
            y_m: y,
        });
    }
    wps
}

fn scale_count(base: usize, pct: u16) -> usize {
    if pct == 0 {
        return 0;
    }
    (((base as u64) * (pct as u64)) / 100).max(1) as usize
}

fn compute_exogenous_digest(
    terrain: &TerrainGrid,
    opts: &CohortScenarioOptions,
    nodes: &[SimNode],
    personas: &[NodePersona],
) -> String {
    let mut buf = Vec::with_capacity(16_384);
    buf.extend_from_slice(DOMAIN_EXOGENOUS_DIGEST);
    buf.extend_from_slice(&opts.seed.to_le_bytes());
    buf.extend_from_slice(&(opts.num_nodes as u64).to_le_bytes());
    buf.extend_from_slice(&(opts.num_anchors as u64).to_le_bytes());
    buf.extend_from_slice(&opts.duration_s.to_le_bytes());
    buf.push(u8::from(opts.inject_new_client));
    buf.push(u8::from(opts.inject_spammer));
    buf.push(opts.spatial_preset as u8);
    buf.extend_from_slice(&(opts.overlapping_squad_count as u64).to_le_bytes());

    buf.extend_from_slice(&terrain.width_m.to_bits().to_le_bytes());
    buf.extend_from_slice(&terrain.height_m.to_bits().to_le_bytes());
    buf.extend_from_slice(&(terrain.cols as u64).to_le_bytes());
    buf.extend_from_slice(&(terrain.rows as u64).to_le_bytes());
    for &e in &terrain.elevations_m {
        buf.extend_from_slice(&e.to_bits().to_le_bytes());
    }

    buf.extend_from_slice(&(nodes.len() as u64).to_le_bytes());
    for (nd, persona) in nodes.iter().zip(personas.iter()) {
        buf.extend_from_slice(&(nd.id as u64).to_le_bytes());
        buf.extend_from_slice(&nd.node_uid.to_le_bytes());
        let lbl = nd.label.as_bytes();
        buf.extend_from_slice(&(lbl.len() as u64).to_le_bytes());
        buf.extend_from_slice(lbl);
        buf.push(nd.role as u8);
        buf.push(u8::from(nd.is_micro_anchor));
        buf.push(nd.board as u8);
        buf.extend_from_slice(&nd.x_m.to_bits().to_le_bytes());
        buf.extend_from_slice(&nd.y_m.to_bits().to_le_bytes());
        buf.extend_from_slice(&nd.elev_m.to_bits().to_le_bytes());
        buf.extend_from_slice(&nd.mast_m.to_bits().to_le_bytes());
        buf.extend_from_slice(&nd.tx_power_dbm.to_le_bytes());
        buf.extend_from_slice(&nd.antenna_gain_dbi.to_bits().to_le_bytes());
        buf.extend_from_slice(&nd.noise_floor_offset_db.to_bits().to_le_bytes());
        buf.extend_from_slice(&nd.join_time_ms.to_le_bytes());
        buf.extend_from_slice(&(nd.waypoints.len() as u64).to_le_bytes());
        for wp in &nd.waypoints {
            buf.extend_from_slice(&wp.time_ms.to_le_bytes());
            buf.extend_from_slice(&wp.x_m.to_bits().to_le_bytes());
            buf.extend_from_slice(&wp.y_m.to_bits().to_le_bytes());
        }
        match persona.cohort {
            UserCohort::Anchor => buf.extend_from_slice(&[0, 0]),
            UserCohort::CivicPublic => buf.extend_from_slice(&[1, 0]),
            UserCohort::TacticalSquad(sq) => buf.extend_from_slice(&[2, sq]),
            UserCohort::QuietSensor => buf.extend_from_slice(&[3, 0]),
            UserCohort::NewClient => buf.extend_from_slice(&[4, 0]),
            UserCohort::Spammer => buf.extend_from_slice(&[5, 0]),
        }
        buf.extend_from_slice(&(persona.memberships.len() as u64).to_le_bytes());
        for &sid in &persona.memberships {
            buf.extend_from_slice(&sid.to_le_bytes());
        }
        buf.push(persona.activity as u8);
        match persona.mobility {
            MobilityProfile::StaticMast => buf.push(0),
            MobilityProfile::StaticIndoor => buf.push(1),
            MobilityProfile::StaticOutdoor => buf.push(2),
            MobilityProfile::PedestrianCluster {
                cluster_idx,
                radius_m,
            } => {
                buf.push(3);
                buf.push(cluster_idx);
                buf.extend_from_slice(&radius_m.to_le_bytes());
            }
            MobilityProfile::VehicleRoadway {
                roadway_idx,
                speed_dm_s,
            } => {
                buf.push(4);
                buf.push(roadway_idx);
                buf.extend_from_slice(&speed_dm_s.to_le_bytes());
            }
        }
    }

    hex_encode_32(&RustCryptoProvider.sha256(&buf))
}

fn compute_inventory_digest(
    exogenous_digest: &str,
    opts: &CohortScenarioOptions,
    events: &[AppEvent],
    event_scopes: &[Option<u32>],
) -> String {
    let mut order: Vec<usize> = (0..events.len()).collect();
    order.sort_by_key(|&i| events[i].event_id);

    let mut buf = Vec::with_capacity(events.len() * 88 + 128);
    buf.extend_from_slice(DOMAIN_INVENTORY_DIGEST);
    buf.extend_from_slice(exogenous_digest.as_bytes());
    buf.push(u8::from(opts.uniform_control));
    buf.extend_from_slice(&opts.traffic_intensity_pct.to_le_bytes());
    buf.push(u8::from(opts.include_p2_map_slices));
    buf.extend_from_slice(&(order.len() as u64).to_le_bytes());

    for i in order {
        let ev = &events[i];
        let sc_opt = event_scopes[i];
        buf.extend_from_slice(&ev.event_id.to_le_bytes());
        buf.extend_from_slice(&(ev.origin_idx as u64).to_le_bytes());
        match ev.dest_idx {
            Some(d) => {
                buf.push(1);
                buf.extend_from_slice(&(d as u64).to_le_bytes());
            }
            None => buf.push(0),
        }
        match sc_opt {
            Some(s) => {
                buf.push(1);
                buf.extend_from_slice(&s.to_le_bytes());
            }
            None => buf.push(0),
        }
        buf.push(ev.priority as u8);
        let pn = ev.portnum.as_bytes();
        buf.extend_from_slice(&(pn.len() as u64).to_le_bytes());
        buf.extend_from_slice(pn);
        buf.push(u8::from(ev.is_pli));
        match ev.record_index {
            Some(r) => {
                buf.push(1);
                buf.extend_from_slice(&r.record_id);
                buf.extend_from_slice(&r.origin_uid.to_le_bytes());
                buf.extend_from_slice(&r.ts_delta_ms.to_le_bytes());
                buf.push(r.kind);
                buf.extend_from_slice(&r.scope_id.to_le_bytes());
                buf.extend_from_slice(&r.key.to_le_bytes());
                buf.extend_from_slice(&r.version.to_le_bytes());
                buf.extend_from_slice(&r.recipient_tag.to_le_bytes());
                buf.push(r.flags);
                buf.extend_from_slice(&r.body_len.to_le_bytes());
            }
            None => buf.push(0),
        }
        buf.extend_from_slice(&(ev.payload.len() as u64).to_le_bytes());
        buf.extend_from_slice(&ev.payload);
    }

    hex_encode_32(&RustCryptoProvider.sha256(&buf))
}

fn compute_workload_digest(
    exogenous_digest: &str,
    inventory_digest: &str,
    opts: &CohortScenarioOptions,
    events: &[AppEvent],
    event_scopes: &[Option<u32>],
    event_schedule: &[EventScheduleEntry],
) -> String {
    let mut buf = Vec::with_capacity(events.len() * 112 + 192);
    buf.extend_from_slice(DOMAIN_WORKLOAD_DIGEST);
    buf.extend_from_slice(exogenous_digest.as_bytes());
    buf.extend_from_slice(inventory_digest.as_bytes());
    buf.push(u8::from(opts.uniform_control));
    buf.push(u8::from(opts.burst_threads));
    buf.extend_from_slice(&opts.traffic_intensity_pct.to_le_bytes());
    buf.push(u8::from(opts.include_p2_map_slices));
    buf.extend_from_slice(&(events.len() as u64).to_le_bytes());

    for ((ev, &sc_opt), sched) in events
        .iter()
        .zip(event_scopes.iter())
        .zip(event_schedule.iter())
    {
        buf.extend_from_slice(&ev.event_id.to_le_bytes());
        buf.extend_from_slice(&ev.tx_time_ms.to_le_bytes());
        match sched.thread_id {
            Some(tid) => {
                buf.push(1);
                buf.extend_from_slice(&tid.to_le_bytes());
                buf.push(sched.turn_index.unwrap_or(0));
            }
            None => buf.push(0),
        }
        buf.extend_from_slice(&(ev.origin_idx as u64).to_le_bytes());
        match ev.dest_idx {
            Some(d) => {
                buf.push(1);
                buf.extend_from_slice(&(d as u64).to_le_bytes());
            }
            None => buf.push(0),
        }
        match sc_opt {
            Some(s) => {
                buf.push(1);
                buf.extend_from_slice(&s.to_le_bytes());
            }
            None => buf.push(0),
        }
        buf.push(ev.priority as u8);
        let pn = ev.portnum.as_bytes();
        buf.extend_from_slice(&(pn.len() as u64).to_le_bytes());
        buf.extend_from_slice(pn);
        buf.push(u8::from(ev.is_pli));
        match ev.record_index {
            Some(r) => {
                buf.push(1);
                buf.extend_from_slice(&r.record_id);
                buf.extend_from_slice(&r.origin_uid.to_le_bytes());
                buf.extend_from_slice(&r.ts_delta_ms.to_le_bytes());
                buf.push(r.kind);
                buf.extend_from_slice(&r.scope_id.to_le_bytes());
                buf.extend_from_slice(&r.key.to_le_bytes());
                buf.extend_from_slice(&r.version.to_le_bytes());
                buf.extend_from_slice(&r.recipient_tag.to_le_bytes());
                buf.push(r.flags);
                buf.extend_from_slice(&r.body_len.to_le_bytes());
            }
            None => buf.push(0),
        }
        buf.extend_from_slice(&(ev.payload.len() as u64).to_le_bytes());
        buf.extend_from_slice(&ev.payload);
    }

    hex_encode_32(&RustCryptoProvider.sha256(&buf))
}

struct PendingEvent {
    ev: AppEvent,
    scope_override: Option<u32>,
    thread_id: Option<u32>,
    turn_index: Option<u8>,
}

fn push_checked_event(
    events: &mut Vec<PendingEvent>,
    ev: AppEvent,
    scope_override: Option<u32>,
    label: &'static str,
) -> Result<(), CohortBuildError> {
    push_checked_thread_event(events, ev, scope_override, None, None, label)
}

fn push_checked_thread_event(
    events: &mut Vec<PendingEvent>,
    ev: AppEvent,
    scope_override: Option<u32>,
    thread_id: Option<u32>,
    turn_index: Option<u8>,
    label: &'static str,
) -> Result<(), CohortBuildError> {
    preflight_event_all_adapters(&ev, label)?;
    events.push(PendingEvent {
        ev,
        scope_override,
        thread_id,
        turn_index,
    });
    Ok(())
}

fn local_relief_and_uphill(
    terrain: &TerrainGrid,
    x_m: f64,
    y_m: f64,
    sample_r_m: f64,
) -> (f64, f64) {
    let e0 = terrain.elevation_at(x_m, y_m);
    let mut min_e = e0;
    let mut max_e = e0;
    let mut uphill_angle = 0.0f64;
    let mut uphill_e = f64::NEG_INFINITY;
    for k in 0..8usize {
        let ang = (k as f64) * (std::f64::consts::TAU / 8.0);
        let sx = (x_m + sample_r_m * ang.cos()).clamp(0.0, terrain.width_m);
        let sy = (y_m + sample_r_m * ang.sin()).clamp(0.0, terrain.height_m);
        let e = terrain.elevation_at(sx, sy);
        min_e = min_e.min(e);
        max_e = max_e.max(e);
        if e > uphill_e {
            uphill_e = e;
            uphill_angle = ang;
        }
    }
    (max_e - min_e, uphill_angle)
}

fn pick_separated_centers(
    candidates: &[(f64, f64, f64, f64, f64)],
    k: usize,
    seps: &[f64],
) -> Vec<(f64, f64, f64, f64, f64)> {
    let mut chosen = Vec::with_capacity(k);
    for &min_sep in seps {
        for &cand in candidates {
            if chosen.len() >= k {
                return chosen;
            }
            let far = chosen.iter().all(|&(cx, cy, _, _, _)| {
                ((cand.0 - cx).powi(2) + (cand.1 - cy).powi(2)).sqrt() >= min_sep
            });
            let dup = chosen
                .iter()
                .any(|&(cx, cy, _, _, _)| (cand.0 - cx).abs() < 1.0 && (cand.1 - cy).abs() < 1.0);
            if far && !dup {
                chosen.push(cand);
            }
        }
    }
    chosen
}

fn select_spatial_centers(
    terrain: &TerrainGrid,
    preset: SpatialPreset,
    rng_place: &mut StdRng,
) -> [(f64, f64, f64, f64, f64); COHORT_TACTICAL_SQUADS] {
    if preset == SpatialPreset::Default {
        let mut out = [(0.0, 0.0, 0.0, 0.0, 0.0); COHORT_TACTICAL_SQUADS];
        for slot in &mut out {
            let x = rng_place.random_range(terrain.width_m * 0.18..terrain.width_m * 0.82);
            let y = rng_place.random_range(terrain.height_m * 0.18..terrain.height_m * 0.82);
            let elev = terrain.elevation_at(x, y);
            let (relief, uphill) = local_relief_and_uphill(terrain, x, y, 600.0);
            *slot = (x, y, elev, relief, uphill);
        }
        return out;
    }

    let mut grid = Vec::with_capacity(21 * 21);
    for ry in 0..21usize {
        let fy = 0.18 + (ry as f64 / 20.0) * 0.64;
        let y = fy * terrain.height_m;
        for rx in 0..21usize {
            let fx = 0.18 + (rx as f64 / 20.0) * 0.64;
            let x = fx * terrain.width_m;
            let elev = terrain.elevation_at(x, y);
            let (relief, uphill) = local_relief_and_uphill(terrain, x, y, 600.0);
            grid.push((x, y, elev, relief, uphill));
        }
    }
    let min_dim = terrain.width_m.min(terrain.height_m);
    let picked = match preset {
        SpatialPreset::Clustered => {
            for i in (1..grid.len()).rev() {
                let j = rng_place.random_range(0..=i);
                grid.swap(i, j);
            }
            pick_separated_centers(
                &grid,
                COHORT_TACTICAL_SQUADS,
                &[min_dim * 0.26, min_dim * 0.15, 0.0],
            )
        }
        SpatialPreset::CommonObstruction => {
            grid.sort_by(|a, b| a.2.total_cmp(&b.2));
            pick_separated_centers(
                &grid,
                COHORT_TACTICAL_SQUADS,
                &[min_dim * 0.16, min_dim * 0.08, 0.0],
            )
        }
        SpatialPreset::DifferingExposure => {
            grid.sort_by(|a, b| b.3.total_cmp(&a.3));
            pick_separated_centers(
                &grid,
                COHORT_TACTICAL_SQUADS,
                &[min_dim * 0.22, min_dim * 0.12, 0.0],
            )
        }
        SpatialPreset::Default => unreachable!(),
    };

    let mut out = [(0.0, 0.0, 0.0, 0.0, 0.0); COHORT_TACTICAL_SQUADS];
    for i in 0..COHORT_TACTICAL_SQUADS {
        out[i] = picked[i.min(picked.len() - 1)];
    }
    out
}

/// Build a paired `(uniform, burst)` cohort scenario pair sharing the exact same exogenous
/// world and thread-structured chat inventory (differing strictly in burst scheduling timing,
/// subject only to horizon truncation when `duration_s` is shorter than the quiet intervals).
pub fn build_paired_uniform_and_burst(
    terrain: &TerrainGrid,
    opts: &CohortScenarioOptions,
) -> Result<(CohortScenarioBundle, CohortScenarioBundle), CohortBuildError> {
    let mut u_opts = opts.clone();
    u_opts.burst_threads = false;
    let mut b_opts = opts.clone();
    b_opts.burst_threads = true;
    let uniform = build_cohort_scenario(terrain, &u_opts)?;
    let burst = build_cohort_scenario(terrain, &b_opts)?;
    debug_assert_eq!(uniform.meta.exogenous_digest, burst.meta.exogenous_digest);
    Ok((uniform, burst))
}

/// Build one immutable `(Scenario, AudienceMetadata, CohortScenarioMeta)` bundle shared
/// verbatim across `ManagedFlooding`, `MeshCore`, and `AnchorBeaconed`.
pub fn build_cohort_scenario(
    terrain: &TerrainGrid,
    opts: &CohortScenarioOptions,
) -> Result<CohortScenarioBundle, CohortBuildError> {
    if opts.num_nodes >= u16::MAX as usize {
        return Err(CohortBuildError::TooManyNodes(opts.num_nodes));
    }
    if opts.num_anchors > u16::MAX as usize {
        return Err(CohortBuildError::TooManyAnchors(opts.num_anchors));
    }

    let counts = allocate_cohort_counts(CohortAllocationInput {
        total_nodes: opts.num_nodes as u16,
        requested_anchors: opts.num_anchors as u16,
        inject_new_client: opts.inject_new_client,
        inject_spammer: opts.inject_spammer,
    })
    .map_err(CohortBuildError::Allocation)?;

    let tactical_total = counts.tactical_total() as usize;
    if opts.overlapping_squad_count > tactical_total {
        return Err(CohortBuildError::InvalidOverlapCount {
            requested: opts.overlapping_squad_count,
            available: tactical_total,
        });
    }

    let stream_seeds = derive_stream_seeds(opts.seed);
    let mut rng_place = StdRng::seed_from_u64(stream_seeds.placement);
    let mut rng_mob = StdRng::seed_from_u64(stream_seeds.mobility);
    let mut rng_traffic = StdRng::seed_from_u64(stream_seeds.traffic);
    let mut rng_act = StdRng::seed_from_u64(stream_seeds.activity);
    let mut rng_rf = StdRng::seed_from_u64(stream_seeds.rf_variation);

    let duration_ms = opts.duration_s.saturating_mul(1_000);
    let roadways: Vec<Roadway> = austin_roadways(terrain);
    let mut nodes: Vec<SimNode> = Vec::with_capacity(opts.num_nodes);
    let mut personas: Vec<NodePersona> = Vec::with_capacity(opts.num_nodes);
    let mut node_cohorts: Vec<UserCohort> = Vec::with_capacity(opts.num_nodes);
    let mut node_scopes: Vec<Vec<u32>> = Vec::with_capacity(opts.num_nodes);

    // 1. Hilltop anchors (no application audience).
    let mut rep_sites = terrain.find_hilltops(counts.anchors as usize, terrain.width_m * 0.24);
    if rep_sites.len() < counts.anchors as usize {
        let extra = terrain.find_hilltops(counts.anchors as usize, terrain.width_m * 0.10);
        for site in extra {
            if rep_sites.len() >= counts.anchors as usize {
                break;
            }
            if !rep_sites
                .iter()
                .any(|&(cx, cy, _)| (cx - site.0).abs() < 1.0 && (cy - site.1).abs() < 1.0)
            {
                rep_sites.push(site);
            }
        }
    }
    while rep_sites.len() < counts.anchors as usize {
        let x = rng_place.random_range(terrain.width_m * 0.08..terrain.width_m * 0.92);
        let y = rng_place.random_range(terrain.height_m * 0.08..terrain.height_m * 0.92);
        rep_sites.push((x, y, terrain.elevation_at(x, y)));
    }
    let rep_names = [
        "R0 Mt Bonnell",
        "R1 Cat Mtn",
        "R2 Westlake Ridge",
        "R3 Arboretum Twr",
        "R4 Bull Creek",
        "R5 Northland Bldg",
        "R6 Shoal Creek",
        "R7 Great Hills",
    ];
    for (i, &(x, y, elev)) in rep_sites.iter().take(counts.anchors as usize).enumerate() {
        let id = nodes.len();
        let node_uid = 0xA000_0000 + i as u32;
        let label = rep_names
            .get(i)
            .map(|s| (*s).to_string())
            .unwrap_or_else(|| format!("R{i} Hilltop"));
        let nf_off = rng_rf.random_range(0.2..0.8);
        nodes.push(SimNode {
            id,
            node_uid,
            label,
            role: NodeRole::RepeaterHilltop,
            is_micro_anchor: false,
            board: if i % 2 == 0 {
                SimBoardTarget::XiaoEsp32S3WioSx1262
            } else {
                SimBoardTarget::Rak4631WisBlock
            },
            x_m: x,
            y_m: y,
            elev_m: elev,
            mast_m: if i % 2 == 0 { 22.0 } else { 32.0 },
            tx_power_dbm: 22,
            antenna_gain_dbi: 5.0,
            noise_floor_offset_db: nf_off,
            join_time_ms: 0,
            waypoints: Vec::new(),
            subscribed_scopes: Vec::new(),
        });
        personas.push(NodePersona {
            node_idx: id,
            node_uid,
            cohort: UserCohort::Anchor,
            radio_role: NodeRole::RepeaterHilltop,
            is_micro_anchor: false,
            memberships: Vec::new(),
            activity: ActivityProfile::InfrastructureBeacon,
            mobility: MobilityProfile::StaticMast,
        });
        node_cohorts.push(UserCohort::Anchor);
        node_scopes.push(Vec::new());
    }

    // 2. Ordinary civic leaves (public scope 1, city & roadway mix, incl. a few mobile vehicles).
    let civic_mobile_count = if counts.civic_ordinary >= 16 {
        4
    } else if counts.civic_ordinary >= 6 {
        1
    } else {
        0
    };
    for c_i in 0..(counts.civic_ordinary as usize) {
        let id = nodes.len();
        let node_uid = 0x1000_0000 + id as u32;
        let is_vehicle = c_i < civic_mobile_count;
        let (role, is_ma, board, x, y, mast_m, tx_pwr, gain_dbi, nf_off, wps, mobility, label) =
            if is_vehicle {
                let road_idx = c_i % roadways.len();
                let reverse = rng_mob.random_bool(0.5);
                let speed_mps = rng_mob.random_range(16.0..26.0);
                let wps = build_vehicle_waypoints(&roadways[road_idx].points_m, speed_mps, reverse);
                let (x0, y0) = (wps[0].x_m, wps[0].y_m);
                let gain = 1.5 + rng_rf.random_range(-0.5..0.5);
                let nf = rng_rf.random_range(2.0..3.5);
                (
                    NodeRole::MobileVehicle,
                    false,
                    SimBoardTarget::LilyGoTBeam,
                    x0,
                    y0,
                    1.8,
                    20,
                    gain,
                    nf,
                    wps,
                    MobilityProfile::VehicleRoadway {
                        roadway_idx: road_idx as u8,
                        speed_dm_s: (speed_mps * 10.0).round() as u16,
                    },
                    format!("CivicCar-{c_i}"),
                )
            } else {
                let x = rng_place.random_range(terrain.width_m * 0.05..terrain.width_m * 0.95);
                let y = rng_place.random_range(terrain.height_m * 0.05..terrain.height_m * 0.95);
                let slot = c_i - civic_mobile_count;
                let pick = slot % 4;
                if pick == 0 {
                    let is_ma = (slot / 4).is_multiple_of(2);
                    let board = if is_ma {
                        SimBoardTarget::XiaoEsp32S3WioSx1262
                    } else {
                        SimBoardTarget::XiaoNrf52840Sx1262
                    };
                    (
                        NodeRole::RooftopNode,
                        is_ma,
                        board,
                        x,
                        y,
                        rng_place.random_range(7.0..11.0),
                        21,
                        rng_rf.random_range(2.5..4.0),
                        rng_rf.random_range(1.0..3.0),
                        Vec::new(),
                        MobilityProfile::StaticMast,
                        if is_ma {
                            format!("CivicRoofMA-{id}")
                        } else {
                            format!("CivicRoof-{id}")
                        },
                    )
                } else if pick == 1 {
                    (
                        NodeRole::HandheldOutdoor,
                        false,
                        SimBoardTarget::LilyGoTEcho,
                        x,
                        y,
                        1.5,
                        20,
                        rng_rf.random_range(-2.5..0.0),
                        rng_rf.random_range(1.5..4.0),
                        Vec::new(),
                        MobilityProfile::StaticOutdoor,
                        format!("CivicHand-{id}"),
                    )
                } else {
                    (
                        NodeRole::IndoorNode,
                        false,
                        SimBoardTarget::XiaoNrf52840Sx1262,
                        x,
                        y,
                        rng_place.random_range(1.5..4.0),
                        20,
                        rng_rf.random_range(-13.0..-9.0),
                        rng_rf.random_range(5.0..9.0),
                        Vec::new(),
                        MobilityProfile::StaticIndoor,
                        format!("CivicIndoor-{id}"),
                    )
                }
            };
        let memberships = vec![SCOPE_PUBLIC];
        nodes.push(SimNode {
            id,
            node_uid,
            label,
            role,
            is_micro_anchor: is_ma,
            board,
            x_m: x,
            y_m: y,
            elev_m: terrain.elevation_at(x, y),
            mast_m,
            tx_power_dbm: tx_pwr,
            antenna_gain_dbi: gain_dbi,
            noise_floor_offset_db: nf_off,
            join_time_ms: 0,
            waypoints: wps,
            subscribed_scopes: Vec::new(),
        });
        personas.push(NodePersona {
            node_idx: id,
            node_uid,
            cohort: UserCohort::CivicPublic,
            radio_role: role,
            is_micro_anchor: is_ma,
            memberships: memberships.clone(),
            activity: ActivityProfile::CivicCasual,
            mobility,
        });
        node_cohorts.push(UserCohort::CivicPublic);
        node_scopes.push(memberships);
    }

    // 3. Optional mid-run joining civic client (joins at 40% of duration).
    if counts.civic_new_client == 1 {
        let id = nodes.len();
        let node_uid = 0x7000_0001;
        let x = rng_place.random_range(terrain.width_m * 0.25..terrain.width_m * 0.75);
        let y = rng_place.random_range(terrain.height_m * 0.25..terrain.height_m * 0.75);
        let join_time_ms = (duration_ms * 2) / 5;
        let memberships = vec![SCOPE_PUBLIC];
        nodes.push(SimNode {
            id,
            node_uid,
            label: "NewClient-0".to_string(),
            role: NodeRole::NewClient,
            is_micro_anchor: false,
            board: SimBoardTarget::XiaoNrf52840Sx1262,
            x_m: x,
            y_m: y,
            elev_m: terrain.elevation_at(x, y),
            mast_m: 1.5,
            tx_power_dbm: 20,
            antenna_gain_dbi: rng_rf.random_range(-2.0..-1.0),
            noise_floor_offset_db: rng_rf.random_range(2.5..3.5),
            join_time_ms,
            waypoints: Vec::new(),
            subscribed_scopes: Vec::new(),
        });
        personas.push(NodePersona {
            node_idx: id,
            node_uid,
            cohort: UserCohort::NewClient,
            radio_role: NodeRole::NewClient,
            is_micro_anchor: false,
            memberships: memberships.clone(),
            activity: ActivityProfile::CivicCasual,
            mobility: MobilityProfile::StaticOutdoor,
        });
        node_cohorts.push(UserCohort::NewClient);
        node_scopes.push(memberships);
    }

    // 4. Optional spammer (replaces 1 ordinary civic leaf; excluded from audience).
    if counts.spammer == 1 {
        let id = nodes.len();
        let node_uid = 0xDEAD_BEEF;
        let x = rng_place.random_range(terrain.width_m * 0.30..terrain.width_m * 0.70);
        let y = rng_place.random_range(terrain.height_m * 0.30..terrain.height_m * 0.70);
        let join_time_ms = duration_ms / 5;
        nodes.push(SimNode {
            id,
            node_uid,
            label: "Spammer-0".to_string(),
            role: NodeRole::Spammer,
            is_micro_anchor: false,
            board: SimBoardTarget::HeltecV3,
            x_m: x,
            y_m: y,
            elev_m: terrain.elevation_at(x, y),
            mast_m: 3.0,
            tx_power_dbm: 22,
            antenna_gain_dbi: rng_rf.random_range(1.5..2.5),
            noise_floor_offset_db: rng_rf.random_range(1.5..2.5),
            join_time_ms,
            waypoints: Vec::new(),
            subscribed_scopes: Vec::new(),
        });
        personas.push(NodePersona {
            node_idx: id,
            node_uid,
            cohort: UserCohort::Spammer,
            radio_role: NodeRole::Spammer,
            is_micro_anchor: false,
            memberships: Vec::new(),
            activity: ActivityProfile::AdversarialSpammer,
            mobility: MobilityProfile::StaticOutdoor,
        });
        node_cohorts.push(UserCohort::Spammer);
        node_scopes.push(Vec::new());
    }

    // 5. Tactical squads (4 squads, public scope 1 + scopes 101..=104, 1-3 km spatial clusters).
    let squad_centers = select_spatial_centers(terrain, opts.spatial_preset, &mut rng_place);
    let mut spatial_centers: Vec<ClusterCenterMeta> = Vec::with_capacity(COHORT_TACTICAL_SQUADS);
    let mut tactical_seen = 0usize;
    for (sq_idx, &sq_count) in counts.tactical_squads.iter().enumerate() {
        let primary_scope = SCOPE_SQUAD_BASE + sq_idx as u32;
        let (cx, cy, c_elev, c_relief, uphill_angle) = squad_centers[sq_idx];
        let cluster_radius_m: f64 = match opts.spatial_preset {
            SpatialPreset::Default => rng_place.random_range(1_000.0..3_000.0),
            SpatialPreset::Clustered => rng_place.random_range(1_000.0..2_000.0),
            SpatialPreset::CommonObstruction => rng_place.random_range(1_000.0..1_500.0),
            SpatialPreset::DifferingExposure => rng_place.random_range(1_200.0..2_800.0),
        };
        spatial_centers.push(ClusterCenterMeta {
            squad_id: sq_idx as u8 + 1,
            preset: opts.spatial_preset,
            x_m: cx.round() as u32,
            y_m: cy.round() as u32,
            elev_dm: (c_elev * 10.0).round() as i32,
            radius_m: cluster_radius_m.round() as u32,
            local_relief_dm: (c_relief * 10.0).round() as u32,
        });
        for member_i in 0..(sq_count as usize) {
            let id = nodes.len();
            let node_uid = 0x2000_0000 + id as u32;
            let (base_x, base_y) = match opts.spatial_preset {
                SpatialPreset::Default => {
                    let angle = rng_place.random_range(0.0..std::f64::consts::TAU);
                    let dist = rng_place.random_range(0.0..cluster_radius_m);
                    (
                        (cx + dist * angle.cos())
                            .clamp(terrain.width_m * 0.04, terrain.width_m * 0.96),
                        (cy + dist * angle.sin())
                            .clamp(terrain.height_m * 0.04, terrain.height_m * 0.96),
                    )
                }
                SpatialPreset::Clustered => {
                    let angle = rng_place.random_range(0.0..std::f64::consts::TAU);
                    let dist = rng_place.random_range(0.0..(cluster_radius_m * 0.85));
                    (
                        (cx + dist * angle.cos())
                            .clamp(terrain.width_m * 0.04, terrain.width_m * 0.96),
                        (cy + dist * angle.sin())
                            .clamp(terrain.height_m * 0.04, terrain.height_m * 0.96),
                    )
                }
                SpatialPreset::CommonObstruction => {
                    let mut best = (cx, cy, c_elev);
                    for _ in 0..4 {
                        let angle = rng_place.random_range(0.0..std::f64::consts::TAU);
                        let dist = rng_place.random_range(0.0..(cluster_radius_m * 0.65));
                        let px = (cx + dist * angle.cos())
                            .clamp(terrain.width_m * 0.04, terrain.width_m * 0.96);
                        let py = (cy + dist * angle.sin())
                            .clamp(terrain.height_m * 0.04, terrain.height_m * 0.96);
                        let pe = terrain.elevation_at(px, py);
                        if pe < best.2 {
                            best = (px, py, pe);
                        }
                    }
                    (best.0, best.1)
                }
                SpatialPreset::DifferingExposure => {
                    let flank = if member_i.is_multiple_of(2) {
                        uphill_angle
                    } else {
                        uphill_angle + std::f64::consts::PI
                    };
                    let jitter = rng_place.random_range(-0.45..0.45);
                    let dist = rng_place
                        .random_range((cluster_radius_m * 0.40)..(cluster_radius_m * 0.82));
                    let angle = flank + jitter;
                    (
                        (cx + dist * angle.cos())
                            .clamp(terrain.width_m * 0.04, terrain.width_m * 0.96),
                        (cy + dist * angle.sin())
                            .clamp(terrain.height_m * 0.04, terrain.height_m * 0.96),
                    )
                }
            };

            // Decoupled mobility chosen via activity/mobility streams (independent of radio role/membership).
            let rides_vehicle = rng_act.random_bool(0.15);
            let (x, y, wps, mobility) = if rides_vehicle {
                let road_idx = rng_mob.random_range(0..roadways.len());
                let reverse = rng_mob.random_bool(0.5);
                let speed_mps = rng_mob.random_range(14.0..24.0);
                let wps = build_vehicle_waypoints(&roadways[road_idx].points_m, speed_mps, reverse);
                let (x0, y0) = (wps[0].x_m, wps[0].y_m);
                (
                    x0,
                    y0,
                    wps,
                    MobilityProfile::VehicleRoadway {
                        roadway_idx: road_idx as u8,
                        speed_dm_s: (speed_mps * 10.0).round() as u16,
                    },
                )
            } else {
                let raw_walk_r: f64 = rng_mob.random_range(120.0..420.0);
                let walk_speed = rng_mob.random_range(1.2..1.8);
                let phase = rng_mob.random_range(0.0..std::f64::consts::TAU);
                let (walk_cx, walk_cy, walk_r) = if opts.spatial_preset == SpatialPreset::Default {
                    (base_x, base_y, raw_walk_r)
                } else {
                    let dx = base_x - cx;
                    let dy = base_y - cy;
                    let d = (dx * dx + dy * dy).sqrt();
                    let wr = raw_walk_r.min(cluster_radius_m * 0.16);
                    if d + wr > cluster_radius_m && d > 1.0 {
                        let scale = (cluster_radius_m - wr).max(0.0) / d;
                        (cx + dx * scale, cy + dy * scale, wr)
                    } else {
                        (base_x, base_y, wr)
                    }
                };
                let wps = build_pedestrian_waypoints(
                    walk_cx, walk_cy, walk_r, walk_speed, phase, terrain,
                );
                (
                    wps[0].x_m,
                    wps[0].y_m,
                    wps,
                    MobilityProfile::PedestrianCluster {
                        cluster_idx: sq_idx as u8,
                        radius_m: cluster_radius_m.round() as u32,
                    },
                )
            };

            let mut memberships = vec![SCOPE_PUBLIC, primary_scope];
            if tactical_seen < opts.overlapping_squad_count {
                let second_scope =
                    SCOPE_SQUAD_BASE + ((sq_idx + 1) % COHORT_TACTICAL_SQUADS) as u32;
                memberships.push(second_scope);
            }
            memberships.sort_unstable();
            memberships.dedup();
            tactical_seen += 1;

            let radio_role = if member_i.is_multiple_of(5) {
                NodeRole::RooftopNode
            } else {
                NodeRole::HandheldOutdoor
            };
            let cohort = UserCohort::TacticalSquad(sq_idx as u8 + 1);
            nodes.push(SimNode {
                id,
                node_uid,
                label: format!("Sq{}-{member_i}", sq_idx + 1),
                role: radio_role,
                is_micro_anchor: false,
                board: if member_i % 2 == 0 {
                    SimBoardTarget::XiaoNrf52840Sx1262
                } else {
                    SimBoardTarget::Rak4631WisBlock
                },
                x_m: x,
                y_m: y,
                elev_m: terrain.elevation_at(x, y),
                mast_m: if radio_role == NodeRole::RooftopNode {
                    8.5
                } else {
                    1.6
                },
                tx_power_dbm: 20,
                antenna_gain_dbi: rng_rf.random_range(-2.0..1.5),
                noise_floor_offset_db: rng_rf.random_range(1.5..4.0),
                join_time_ms: 0,
                waypoints: wps,
                subscribed_scopes: Vec::new(),
            });
            personas.push(NodePersona {
                node_idx: id,
                node_uid,
                cohort,
                radio_role,
                is_micro_anchor: false,
                memberships: memberships.clone(),
                activity: ActivityProfile::TacticalActive,
                mobility,
            });
            node_cohorts.push(cohort);
            node_scopes.push(memberships);
        }
    }

    // 6. Quiet battery-saver sensors (public scope 1 + sensor scope 200, static indoor/shadowed).
    for s_i in 0..(counts.quiet_sensors as usize) {
        let id = nodes.len();
        let node_uid = 0x4000_0000 + id as u32;
        let x = rng_place.random_range(terrain.width_m * 0.06..terrain.width_m * 0.94);
        let y = rng_place.random_range(terrain.height_m * 0.06..terrain.height_m * 0.94);
        let memberships = vec![SCOPE_PUBLIC, SCOPE_SENSOR];
        nodes.push(SimNode {
            id,
            node_uid,
            label: format!("Sensor-{s_i}"),
            role: NodeRole::IndoorNode,
            is_micro_anchor: false,
            board: SimBoardTarget::XiaoNrf52840Sx1262,
            x_m: x,
            y_m: y,
            elev_m: terrain.elevation_at(x, y),
            mast_m: rng_place.random_range(1.5..3.0),
            tx_power_dbm: 20,
            antenna_gain_dbi: rng_rf.random_range(-14.5..-10.5),
            noise_floor_offset_db: rng_rf.random_range(6.0..9.5),
            join_time_ms: 0,
            waypoints: Vec::new(),
            subscribed_scopes: Vec::new(),
        });
        personas.push(NodePersona {
            node_idx: id,
            node_uid,
            cohort: UserCohort::QuietSensor,
            radio_role: NodeRole::IndoorNode,
            is_micro_anchor: false,
            memberships: memberships.clone(),
            activity: ActivityProfile::QuietSensor,
            mobility: MobilityProfile::StaticIndoor,
        });
        node_cohorts.push(UserCohort::QuietSensor);
        node_scopes.push(memberships);
    }

    debug_assert_eq!(nodes.len(), opts.num_nodes);
    debug_assert_eq!(personas.len(), opts.num_nodes);

    // Exogenous digest strictly excludes traffic intensity, uniform_control, and map-slice toggle.
    let exogenous_digest = compute_exogenous_digest(terrain, opts, &nodes, &personas);

    // Gather stable role index slices for traffic emission (never mixes in anchors/spammers).
    let civic_joined_ids: Vec<usize> = personas
        .iter()
        .filter(|p| p.cohort == UserCohort::CivicPublic)
        .map(|p| p.node_idx)
        .collect();
    let new_client_ids: Vec<usize> = personas
        .iter()
        .filter(|p| p.cohort == UserCohort::NewClient)
        .map(|p| p.node_idx)
        .collect();
    let tactical_ids: Vec<usize> = personas
        .iter()
        .filter(|p| matches!(p.cohort, UserCohort::TacticalSquad(_)))
        .map(|p| p.node_idx)
        .collect();
    let sensor_ids: Vec<usize> = personas
        .iter()
        .filter(|p| p.cohort == UserCohort::QuietSensor)
        .map(|p| p.node_idx)
        .collect();
    let all_joined_leaf_ids: Vec<usize> = personas
        .iter()
        .filter(|p| {
            !matches!(
                p.cohort,
                UserCohort::Anchor | UserCohort::Spammer | UserCohort::NewClient
            )
        })
        .map(|p| p.node_idx)
        .collect();

    let mut raw_events: Vec<PendingEvent> = Vec::new();
    let mut thread_defs: Vec<(u32, u32, bool, Vec<usize>, u8)> = Vec::new();
    if duration_ms > 0 && opts.traffic_intensity_pct > 0 {
        let win_start = (duration_ms / 10).min(2_000);
        let win_end = duration_ms
            .saturating_sub((duration_ms / 10).min(5_000))
            .max(win_start.saturating_add(1))
            .min(duration_ms);
        let pick_time = |rng: &mut StdRng, start: u64, end: u64| -> u64 {
            if end <= start + 1 {
                start
            } else {
                rng.random_range(start..end)
            }
        };

        let mut next_eid = 1u32;
        let mut msg_seq = 1u32;
        let mut pos_ver_by_node = vec![0u16; nodes.len()];
        let mut tile_seq = 1u32;
        let mut telem_nonce = 1u32;

        // A. Compact 26 B ContactCard announcements for joined leaves (+ mid-run joiner after join).
        let ni_count = scale_count(all_joined_leaf_ids.len(), opts.traffic_intensity_pct)
            .min(all_joined_leaf_ids.len());
        let ni_end = win_start
            .saturating_add((win_end - win_start).min(40_000))
            .min(win_end);
        for (i, &nid) in all_joined_leaf_ids.iter().take(ni_count).enumerate() {
            let nd = &nodes[nid];
            let persona = &personas[nid];
            let uniform_t = pick_time(&mut rng_traffic, win_start, win_end);
            let t_cohort = if opts.uniform_control {
                uniform_t
            } else {
                let span = ni_end.saturating_sub(win_start).max(1);
                win_start + ((i as u64 * span) / ni_count.max(1) as u64)
            };
            let target_scope = if opts.uniform_control {
                SCOPE_PUBLIC
            } else {
                match persona.cohort {
                    UserCohort::TacticalSquad(sq) => SCOPE_SQUAD_BASE + (sq - 1) as u32,
                    UserCohort::QuietSensor => SCOPE_SENSOR,
                    _ => SCOPE_PUBLIC,
                }
            };
            let team_id = match persona.cohort {
                UserCohort::TacticalSquad(sq) => sq,
                UserCohort::QuietSensor => 200,
                _ => 1,
            };
            let mut short_name = [b'X'; 4];
            let lbl_bytes = nd.label.as_bytes();
            let s_len = lbl_bytes.len().min(4);
            short_name[..s_len].copy_from_slice(&lbl_bytes[..s_len]);
            let role_kind = match nd.role {
                NodeRole::RepeaterHilltop => NodeRoleKind::HilltopAnchor,
                NodeRole::RooftopNode if nd.is_micro_anchor => NodeRoleKind::MicroAnchor,
                NodeRole::MobileVehicle => NodeRoleKind::MobileFerry,
                _ => NodeRoleKind::BatteryLeaf,
            };
            let card = encode_contact_card_body(
                1,
                short_name,
                nd.board,
                role_kind,
                nd.node_uid,
                team_id,
                &nd.label,
            )?;
            let r_idx = node_info_record_index(
                nd.node_uid,
                target_scope,
                t_cohort as u32,
                1,
                card.len() as u16,
                &RustCryptoProvider,
            );
            push_checked_event(
                &mut raw_events,
                AppEvent {
                    event_id: next_eid,
                    tx_time_ms: t_cohort,
                    origin_idx: nid,
                    dest_idx: None,
                    priority: AppPriority::P2,
                    portnum: "NODEINFO_APP".to_string(),
                    payload_bytes: card.len(),
                    is_pli: false,
                    payload: card.to_vec(),
                    record_index: Some(r_idx),
                },
                Some(target_scope),
                "ContactCard",
            )?;
            next_eid += 1;
        }
        for &nc_id in &new_client_ids {
            let nd = &nodes[nc_id];
            if nd.join_time_ms < win_end {
                let t_ms = pick_time(&mut rng_traffic, nd.join_time_ms, win_end);
                let card = encode_contact_card_body(
                    1,
                    *b"NEW0",
                    nd.board,
                    NodeRoleKind::BatteryLeaf,
                    nd.node_uid,
                    1,
                    &nd.label,
                )?;
                let r_idx = node_info_record_index(
                    nd.node_uid,
                    SCOPE_PUBLIC,
                    t_ms as u32,
                    1,
                    card.len() as u16,
                    &RustCryptoProvider,
                );
                push_checked_event(
                    &mut raw_events,
                    AppEvent {
                        event_id: next_eid,
                        tx_time_ms: t_ms,
                        origin_idx: nc_id,
                        dest_idx: None,
                        priority: AppPriority::P2,
                        portnum: "NODEINFO_APP".to_string(),
                        payload_bytes: card.len(),
                        is_pli: false,
                        payload: card.to_vec(),
                        record_index: Some(r_idx),
                    },
                    Some(SCOPE_PUBLIC),
                    "NewClientContactCard",
                )?;
                next_eid += 1;
            }
        }

        // B. Latest-wins 20 B PositionFix PLI for mobile vehicles and tactical leaves.
        let base_pli_events = if opts.duration_s <= 300 {
            ((opts.duration_s as usize) / 20).clamp(1, 24)
        } else {
            ((opts.duration_s as usize) / 20).clamp(1, 180)
        };
        let pli_count = scale_count(base_pli_events, opts.traffic_intensity_pct);
        let pli_senders: Vec<usize> = personas
            .iter()
            .filter(|p| {
                matches!(p.cohort, UserCohort::TacticalSquad(_))
                    || (p.cohort == UserCohort::CivicPublic
                        && p.radio_role == NodeRole::MobileVehicle)
            })
            .map(|p| p.node_idx)
            .collect();
        if !pli_senders.is_empty() {
            for k in 0..pli_count {
                let nid = pli_senders[rng_traffic.random_range(0..pli_senders.len())];
                let nd = &nodes[nid];
                let persona = &personas[nid];
                let uniform_t = pick_time(&mut rng_traffic, win_start, win_end);
                let span = win_end.saturating_sub(win_start).max(1);
                let jitter = rng_traffic.random_range(0..=(span / pli_count.max(1) as u64));
                let t_ms = if opts.uniform_control {
                    uniform_t
                } else {
                    win_start
                        .saturating_add(((k as u64) * span) / pli_count.max(1) as u64)
                        .saturating_add(jitter)
                        .min(win_end.saturating_sub(1))
                };
                let squad_scopes: Vec<u32> = persona
                    .memberships
                    .iter()
                    .copied()
                    .filter(|&s| (SCOPE_SQUAD_BASE..SCOPE_SENSOR).contains(&s))
                    .collect();
                let squad_pick = if squad_scopes.is_empty() {
                    0
                } else {
                    rng_traffic.random_range(0..squad_scopes.len())
                };
                let target_scope = if opts.uniform_control {
                    SCOPE_PUBLIC
                } else if !squad_scopes.is_empty() {
                    squad_scopes[squad_pick]
                } else {
                    SCOPE_PUBLIC
                };
                let (x_m, y_m) = nd.pos_at(t_ms);
                let (lat, lon) = austin_xy_to_latlon(x_m, y_m, terrain);
                let (speed_cm_s, heading_x100) = nd.heading_and_speed_at(t_ms);
                let fix = encode_position_fix_body(
                    lat,
                    lon,
                    nd.elev_m,
                    speed_cm_s,
                    heading_x100,
                    (t_ms / 1_000) as u32,
                    !nd.waypoints.is_empty(),
                )?;
                pos_ver_by_node[nid] = pos_ver_by_node[nid].saturating_add(1);
                let r_idx = position_record_index(
                    nd.node_uid,
                    target_scope,
                    t_ms as u32,
                    pos_ver_by_node[nid],
                    fix.len() as u16,
                    &RustCryptoProvider,
                );
                push_checked_event(
                    &mut raw_events,
                    AppEvent {
                        event_id: next_eid,
                        tx_time_ms: t_ms,
                        origin_idx: nid,
                        dest_idx: None,
                        priority: AppPriority::P1,
                        portnum: "POSITION_APP".to_string(),
                        payload_bytes: fix.len(),
                        is_pli: true,
                        payload: fix.to_vec(),
                        record_index: Some(r_idx),
                    },
                    Some(target_scope),
                    "PositionFix",
                )?;
                next_eid += 1;
            }
        }

        // C. Thread-structured civic GeoChat, tactical squad GeoChat, occasional DMs, and rare P0 SOS (60..=150 B).
        //    Both uniform and burst schedules share this exact inventory (same event_id, origin, dest,
        //    scope, priority, portnum, payload, and RecordIndex); burst mode only reschedules tx_time_ms.
        let mut next_thread_id = 1u32;
        let mut global_turn_idx = 0usize;
        let base_threads_per_lane = if opts.duration_s < 300 {
            1usize
        } else if opts.duration_s == 300 {
            2usize
        } else {
            ((opts.duration_s as usize) / 115).clamp(2, 96)
        };
        let threads_per_lane = scale_count(base_threads_per_lane, opts.traffic_intensity_pct);
        let mut lanes: Vec<(u32, bool, Vec<usize>)> = Vec::new();
        if !civic_joined_ids.is_empty() {
            lanes.push((SCOPE_PUBLIC, false, civic_joined_ids.clone()));
        }
        for sq_idx in 0..COHORT_TACTICAL_SQUADS {
            let sq_scope = SCOPE_SQUAD_BASE + sq_idx as u32;
            let sq_members: Vec<usize> = personas
                .iter()
                .filter(|p| p.cohort == UserCohort::TacticalSquad(sq_idx as u8 + 1))
                .map(|p| p.node_idx)
                .collect();
            if !sq_members.is_empty() {
                lanes.push((sq_scope, true, sq_members));
            }
        }
        for (lane_scope, is_tactical, lane_members) in lanes {
            for _ in 0..threads_per_lane {
                let desired_p = rng_traffic
                    .random_range(BURST_PARTICIPANTS_MIN..=BURST_PARTICIPANTS_MAX)
                    as usize;
                let mut pool = lane_members.clone();
                for i in (1..pool.len()).rev() {
                    let j = rng_traffic.random_range(0..=i);
                    pool.swap(i, j);
                }
                let p_count = desired_p.min(pool.len()).max(1);
                pool.truncate(p_count);
                let planned_turns = rng_traffic.random_range(BURST_TURNS_MIN..=BURST_TURNS_MAX);
                let thread_id = next_thread_id;
                next_thread_id += 1;
                thread_defs.push((
                    thread_id,
                    lane_scope,
                    is_tactical,
                    pool.clone(),
                    planned_turns,
                ));

                for turn_idx in 0..planned_turns {
                    let origin_idx = pool[(turn_idx as usize) % p_count];
                    let origin_uid = nodes[origin_idx].node_uid;
                    let is_sos = !is_tactical && global_turn_idx.is_multiple_of(12);
                    let wants_dm = !is_sos
                        && !is_tactical
                        && global_turn_idx % 5 == 2
                        && all_joined_leaf_ids.len() >= 2;
                    global_turn_idx += 1;

                    let scoped_dest = if wants_dm {
                        let mut d = all_joined_leaf_ids
                            [rng_traffic.random_range(0..all_joined_leaf_ids.len())];
                        if d == origin_idx {
                            let pos = all_joined_leaf_ids
                                .iter()
                                .position(|&idx| idx == origin_idx)
                                .unwrap_or(0);
                            d = all_joined_leaf_ids[(pos + 1) % all_joined_leaf_ids.len()];
                        }
                        Some(d)
                    } else {
                        None
                    };
                    let dest_idx = if opts.uniform_control {
                        None
                    } else {
                        scoped_dest
                    };
                    let target_scope = if opts.uniform_control {
                        SCOPE_PUBLIC
                    } else {
                        lane_scope
                    };

                    let t_ms = pick_time(&mut rng_traffic, win_start, win_end);
                    let text_len =
                        rng_traffic.random_range(GEOCHAT_MIN_TEXT_LEN..=GEOCHAT_MAX_TEXT_LEN);
                    let (priority, portnum, tag) = if is_sos {
                        (AppPriority::P0, "SOS_ALERT", "SOS:")
                    } else if dest_idx.is_some() {
                        (AppPriority::P1, "DM_APP", "DM:")
                    } else if is_tactical {
                        (AppPriority::P1, "TEXT_MESSAGE_APP", "SQCHAT:")
                    } else {
                        (AppPriority::P1, "BOARD_POST", "CHAT:")
                    };
                    let body = encode_geochat_body(
                        target_scope,
                        origin_uid,
                        msg_seq,
                        t_ms,
                        text_len,
                        tag,
                    )?;
                    let recipient_tag = dest_idx.map(|d| nodes[d].node_uid ^ 0xA5A5_5A5A);
                    let mut r_idx = build_record_index(
                        RecordIndexSpec {
                            origin_uid,
                            ts_delta_ms: t_ms as u32,
                            kind: KIND_CHAT_MSG,
                            scope_id: target_scope,
                            key_and_version: Some((msg_seq, 1)),
                            recipient_tag,
                            encrypted: false,
                            authenticated: false,
                            tombstone: false,
                            latest_wins: false,
                            body_len: body.len() as u16,
                        },
                        &RustCryptoProvider,
                    );
                    if is_sos {
                        r_idx.flags |= RECORD_FLAG_PRIORITY_P0;
                    }
                    push_checked_thread_event(
                        &mut raw_events,
                        AppEvent {
                            event_id: next_eid,
                            tx_time_ms: t_ms,
                            origin_idx,
                            dest_idx,
                            priority,
                            portnum: portnum.to_string(),
                            payload_bytes: body.len(),
                            is_pli: false,
                            payload: body,
                            record_index: Some(r_idx),
                        },
                        Some(target_scope),
                        Some(thread_id),
                        Some(turn_idx),
                        "GeoChat",
                    )?;
                    msg_seq += 1;
                    next_eid += 1;
                }
            }
        }

        // D. Rare quiet-sensor threshold alerts (scope 200 unless uniform_control).
        if !sensor_ids.is_empty() {
            let base_alerts = if opts.duration_s <= 300 {
                2usize
            } else {
                ((opts.duration_s as usize) / 300).clamp(2, 24)
            };
            let alert_count = scale_count(
                base_alerts.min(sensor_ids.len()),
                opts.traffic_intensity_pct,
            );
            for _ in 0..alert_count {
                let origin_idx = sensor_ids[rng_traffic.random_range(0..sensor_ids.len())];
                let origin_uid = nodes[origin_idx].node_uid;
                let target_scope = if opts.uniform_control {
                    SCOPE_PUBLIC
                } else {
                    SCOPE_SENSOR
                };
                let t_ms = pick_time(&mut rng_traffic, win_start, win_end);
                let body = encode_geochat_body(
                    target_scope,
                    origin_uid,
                    msg_seq,
                    t_ms,
                    GEOCHAT_MIN_TEXT_LEN,
                    "SENS:",
                )?;
                let r_idx = build_record_index(
                    RecordIndexSpec {
                        origin_uid,
                        ts_delta_ms: t_ms as u32,
                        kind: KIND_CHAT_MSG,
                        scope_id: target_scope,
                        key_and_version: Some((msg_seq, 1)),
                        recipient_tag: None,
                        encrypted: false,
                        authenticated: false,
                        tombstone: false,
                        latest_wins: false,
                        body_len: body.len() as u16,
                    },
                    &RustCryptoProvider,
                );
                push_checked_event(
                    &mut raw_events,
                    AppEvent {
                        event_id: next_eid,
                        tx_time_ms: t_ms,
                        origin_idx,
                        dest_idx: None,
                        priority: AppPriority::P1,
                        portnum: "SENSOR_ALERT".to_string(),
                        payload_bytes: body.len(),
                        is_pli: false,
                        payload: body,
                        record_index: Some(r_idx),
                    },
                    Some(target_scope),
                    "SensorAlert",
                )?;
                msg_seq += 1;
                next_eid += 1;
            }
        }

        // E. Optional P2 map slices (16..=120 B synthetic MAP1 records).
        if opts.include_p2_map_slices && !tactical_ids.is_empty() {
            let base_maps = if opts.duration_s <= 300 {
                ((opts.duration_s as usize) / 60).clamp(1, 8)
            } else {
                ((opts.duration_s as usize) / 90).clamp(1, 48)
            };
            let map_count = scale_count(base_maps, opts.traffic_intensity_pct);
            for _ in 0..map_count {
                let origin_idx = tactical_ids[rng_traffic.random_range(0..tactical_ids.len())];
                let origin_uid = nodes[origin_idx].node_uid;
                let persona = &personas[origin_idx];
                let target_scope = if opts.uniform_control {
                    SCOPE_PUBLIC
                } else {
                    match persona.cohort {
                        UserCohort::TacticalSquad(sq) => SCOPE_SQUAD_BASE + (sq - 1) as u32,
                        _ => SCOPE_PUBLIC,
                    }
                };
                let t_ms = pick_time(&mut rng_traffic, win_start, win_end);
                let slice_len =
                    rng_traffic.random_range(MAP_SLICE_MIN_WIRE_LEN..=MAP_SLICE_MAX_WIRE_LEN);
                let body = encode_map_slice_body(target_scope, tile_seq, slice_len)?;
                let r_idx = build_record_index(
                    RecordIndexSpec {
                        origin_uid,
                        ts_delta_ms: t_ms as u32,
                        kind: KIND_MAP_SLICE_SYNTH,
                        scope_id: target_scope,
                        key_and_version: Some((tile_seq, 1)),
                        recipient_tag: None,
                        encrypted: false,
                        authenticated: false,
                        tombstone: false,
                        latest_wins: false,
                        body_len: body.len() as u16,
                    },
                    &RustCryptoProvider,
                );
                push_checked_event(
                    &mut raw_events,
                    AppEvent {
                        event_id: next_eid,
                        tx_time_ms: t_ms,
                        origin_idx,
                        dest_idx: None,
                        priority: AppPriority::P2,
                        portnum: "MAP_SLICE".to_string(),
                        payload_bytes: body.len(),
                        is_pli: false,
                        payload: body,
                        record_index: Some(r_idx),
                    },
                    Some(target_scope),
                    "MapSlice",
                )?;
                tile_seq += 1;
                next_eid += 1;
            }
        }

        // F. Strictly on-demand addressed TELEMETRY_REQ probes (0 unsolicited TELEMETRY_APP!).
        if all_joined_leaf_ids.len() >= 2 {
            let base_treq = if opts.duration_s <= 300 {
                ((opts.duration_s as usize) / 45).clamp(1, 8)
            } else {
                ((opts.duration_s as usize) / 75).clamp(1, 48)
            };
            let treq_count = scale_count(base_treq, opts.traffic_intensity_pct);
            let target_pool = if !sensor_ids.is_empty() {
                &sensor_ids
            } else {
                &all_joined_leaf_ids
            };
            for _ in 0..treq_count {
                let requester_pool = if !civic_joined_ids.is_empty() {
                    &civic_joined_ids
                } else {
                    &all_joined_leaf_ids
                };
                let origin_idx = requester_pool[rng_traffic.random_range(0..requester_pool.len())];
                let mut target_idx = target_pool[rng_traffic.random_range(0..target_pool.len())];
                if target_idx == origin_idx {
                    target_idx = all_joined_leaf_ids
                        .iter()
                        .copied()
                        .find(|&cand| cand != origin_idx)
                        .unwrap_or(target_idx);
                }
                if target_idx != origin_idx {
                    let t_ms = pick_time(&mut rng_traffic, win_start, win_end);
                    let origin_uid = nodes[origin_idx].node_uid;
                    let target_uid = nodes[target_idx].node_uid;
                    let body = encode_telemetry_req_body(telem_nonce, origin_uid, target_uid)?;
                    let target_scope = if opts.uniform_control || sensor_ids.is_empty() {
                        SCOPE_PUBLIC
                    } else {
                        SCOPE_SENSOR
                    };
                    let r_idx = build_record_index(
                        RecordIndexSpec {
                            origin_uid,
                            ts_delta_ms: t_ms as u32,
                            kind: KIND_TELEMETRY_REQ,
                            scope_id: target_scope,
                            key_and_version: Some((telem_nonce, 1)),
                            recipient_tag: Some(target_uid),
                            encrypted: false,
                            authenticated: false,
                            tombstone: false,
                            latest_wins: false,
                            body_len: body.len() as u16,
                        },
                        &RustCryptoProvider,
                    );
                    push_checked_event(
                        &mut raw_events,
                        AppEvent {
                            event_id: next_eid,
                            tx_time_ms: t_ms,
                            origin_idx,
                            dest_idx: Some(target_idx),
                            priority: AppPriority::P1,
                            portnum: "TELEMETRY_REQ".to_string(),
                            payload_bytes: body.len(),
                            is_pli: false,
                            payload: body.to_vec(),
                            record_index: Some(r_idx),
                        },
                        Some(target_scope),
                        "TelemetryReq",
                    )?;
                    telem_nonce += 1;
                    next_eid += 1;
                }
            }
        }

        // G. Optional spammer flood (strictly excluded from scoped audience scoring).
        if let Some(spammer) = nodes.iter().find(|n| n.role == NodeRole::Spammer) {
            let mut t = spammer.join_time_ms;
            let end = duration_ms.saturating_sub((duration_ms / 10).min(5_000));
            while t < end {
                let payload = vec![0xDE; SPAM_PAYLOAD_LEN];
                push_checked_event(
                    &mut raw_events,
                    AppEvent {
                        event_id: next_eid,
                        tx_time_ms: t,
                        origin_idx: spammer.id,
                        dest_idx: None,
                        priority: AppPriority::P2,
                        portnum: "SPAM_FLOOD".to_string(),
                        payload_bytes: payload.len(),
                        is_pli: false,
                        payload,
                        record_index: None,
                    },
                    None,
                    "SpamFlood",
                )?;
                next_eid += 1;
                t = t.saturating_add(1_500);
            }
        }
    }

    // Assign stable event_ids in the canonical uniform inventory order BEFORE burst rescheduling.
    raw_events.sort_by_key(|pe| (pe.ev.tx_time_ms, pe.ev.origin_idx, pe.ev.event_id));
    for (idx, pe) in raw_events.iter_mut().enumerate() {
        pe.ev.event_id = (idx + 1) as u32;
    }

    let mut threads_meta: Vec<ThreadSummaryMeta> = Vec::new();
    let mut truncated_event_count = 0usize;
    if opts.burst_threads && duration_ms > 0 {
        let mut rng_burst = StdRng::seed_from_u64(stream_seeds.burst);
        let win_start = (duration_ms / 10).min(2_000);
        let stagger_ms = (duration_ms / 100).min(3_000);

        let mut thread_slots: HashMap<u32, Vec<(u8, usize)>> = HashMap::new();
        for (pos, pe) in raw_events.iter().enumerate() {
            if let Some(tid) = pe.thread_id {
                thread_slots
                    .entry(tid)
                    .or_default()
                    .push((pe.turn_index.unwrap_or(0), pos));
            }
        }
        for slots in thread_slots.values_mut() {
            slots.sort_by_key(|&(turn_idx, _)| turn_idx);
        }

        let mut lane_order: BTreeMap<u32, usize> = BTreeMap::new();
        let mut lane_next_start: HashMap<u32, u64> = HashMap::new();
        let mut lane_prev_end: HashMap<u32, u64> = HashMap::new();
        let mut keep_mask = vec![true; raw_events.len()];

        for (thread_id, lane_scope, is_tactical, participant_indices, planned_turns) in thread_defs
        {
            let lane_slot = if let Some(&s) = lane_order.get(&lane_scope) {
                s
            } else {
                let s = lane_order.len();
                lane_order.insert(lane_scope, s);
                s
            };
            let start_cand = *lane_next_start.entry(lane_scope).or_insert_with(|| {
                win_start
                    .saturating_add((lane_slot as u64).saturating_mul(stagger_ms))
                    .min(duration_ms.saturating_sub(1))
            });
            let prev_end_opt = lane_prev_end.get(&lane_scope).copied();
            let quiet_gap_from_prev_ms = prev_end_opt
                .and_then(|pe_ms| check_burst_quiet_gap_ms(pe_ms, start_cand, duration_ms).ok());

            let slots = thread_slots.remove(&thread_id).unwrap_or_default();
            let mut emitted_turns = 0u8;
            let mut truncated_turns = 0u8;
            let mut first_ms: Option<u64> = None;
            let mut last_ms: Option<u64> = None;
            let mut stopped = start_cand >= duration_ms;

            for (turn_pos, &(_, raw_idx)) in slots.iter().enumerate() {
                if stopped {
                    keep_mask[raw_idx] = false;
                    truncated_turns = truncated_turns.saturating_add(1);
                    truncated_event_count = truncated_event_count.saturating_add(1);
                    continue;
                }
                let scheduled_opt = if turn_pos == 0 {
                    Some(start_cand)
                } else {
                    let gap_ms =
                        rng_burst.random_range(BURST_TURN_GAP_MIN_MS..=BURST_TURN_GAP_MAX_MS);
                    schedule_burst_turn_ms(last_ms.unwrap_or(start_cand), gap_ms, duration_ms)
                };
                match scheduled_opt {
                    Some(tx_ms) => {
                        raw_events[raw_idx].ev.tx_time_ms = tx_ms;
                        if first_ms.is_none() {
                            first_ms = Some(tx_ms);
                        }
                        last_ms = Some(tx_ms);
                        emitted_turns = emitted_turns.saturating_add(1);
                    }
                    None => {
                        stopped = true;
                        keep_mask[raw_idx] = false;
                        truncated_turns = truncated_turns.saturating_add(1);
                        truncated_event_count = truncated_event_count.saturating_add(1);
                    }
                }
            }

            if let Some(end_ms) = last_ms {
                let quiet_gap =
                    rng_burst.random_range(BURST_QUIET_GAP_MIN_MS..=BURST_QUIET_GAP_MAX_MS);
                lane_prev_end.insert(lane_scope, end_ms);
                lane_next_start.insert(lane_scope, end_ms.saturating_add(quiet_gap));
            } else {
                lane_next_start.insert(lane_scope, duration_ms);
            }

            threads_meta.push(ThreadSummaryMeta {
                thread_id,
                scope_id: lane_scope,
                is_tactical,
                participant_indices,
                planned_turns,
                emitted_turns,
                truncated_turns,
                start_ms: first_ms,
                end_ms: last_ms,
                quiet_gap_from_prev_ms,
            });
        }

        let mut kept = Vec::with_capacity(raw_events.len());
        for (pe, keep) in raw_events.into_iter().zip(keep_mask) {
            if keep {
                kept.push(pe);
            }
        }
        raw_events = kept;
        raw_events.sort_by_key(|pe| (pe.ev.tx_time_ms, pe.ev.origin_idx, pe.ev.event_id));
    }

    let mut events = Vec::with_capacity(raw_events.len());
    let mut event_scopes = Vec::with_capacity(raw_events.len());
    let mut event_schedule = Vec::with_capacity(raw_events.len());
    for pe in raw_events {
        event_schedule.push(EventScheduleEntry {
            event_id: pe.ev.event_id,
            tx_time_ms: pe.ev.tx_time_ms,
            scope_id: pe.scope_override,
            thread_id: if opts.burst_threads {
                pe.thread_id
            } else {
                None
            },
            turn_index: if opts.burst_threads {
                pe.turn_index
            } else {
                None
            },
            origin_idx: pe.ev.origin_idx,
        });
        events.push(pe.ev);
        event_scopes.push(pe.scope_override);
    }

    let inventory_digest =
        compute_inventory_digest(&exogenous_digest, opts, &events, &event_scopes);
    let workload_digest = compute_workload_digest(
        &exogenous_digest,
        &inventory_digest,
        opts,
        &events,
        &event_scopes,
        &event_schedule,
    );
    for (nd, scopes) in nodes.iter_mut().zip(node_scopes.iter()) {
        nd.subscribed_scopes = scopes.clone();
    }
    let scenario = Scenario {
        duration_ms,
        nodes,
        events,
        roadways,
    };
    let audience = AudienceMetadata::new(&scenario, node_cohorts, node_scopes, event_scopes);
    let codec_audit = build_codec_size_audit()?;

    Ok(CohortScenarioBundle {
        scenario,
        audience,
        meta: CohortScenarioMeta {
            counts: counts.into(),
            uniform_control: opts.uniform_control,
            burst_threads: opts.burst_threads,
            spatial_preset: opts.spatial_preset,
            traffic_intensity_pct: opts.traffic_intensity_pct,
            overlapping_squad_count: opts.overlapping_squad_count,
            include_p2_map_slices: opts.include_p2_map_slices,
            exogenous_digest,
            inventory_digest,
            workload_digest,
            stream_seeds,
            spatial_centers,
            event_schedule,
            threads: threads_meta,
            truncated_event_count,
            personas,
            codec_audit,
        },
    })
}
