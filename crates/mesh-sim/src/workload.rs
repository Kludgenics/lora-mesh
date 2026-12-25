//! Realistic 200-Node Austin Civic LoRa Mesh Scenario Generator & MQTT JSONL Trace Loader.
//! Models real Austin Westlake / Mount Bonnell / Loop 360 / MoPac / RM 2222 geography:
//!   - Hilltop / Building-Top Repeaters (elevated masts, +5 dBi omni)
//!   - Rooftop On-House Nodes (8-11 m roof height, +3 dBi omni; eligible `MicroAnchor` 1-hop proxies)
//!   - Outdoor Clear-Air Handhelds (1.5 m, -1.5 dBi body-attenuated stubby)
//!   - Indoor In-House Devices (2 m, -11..-14 dBi effective w/ wall penetration loss + indoor QRM,
//!     including permanently shadowed indoor leaves served via 1-hop `MicroAnchor` proxies)
//!   - Mobile Vehicles following real Austin roadways at realistic speeds (40-58 mph)
//!
//! Spec: `docs/01-architecture-and-reconciliation.md`, `docs/06-power-sleep-locks-amnesia-ulp-and-boards.md`,
//!       `docs/10-prior-art-simulation-and-optuna.md`
//! Formal: `formal/alloy/lora_topology_and_bridge.als` (`witness_micro_anchor_shadowed_leaf`,
//!         `NoMicroAnchorChaining`, `OpaqueMicroAnchorIsolation`)

use crate::terrain::TerrainGrid;
use meshanthrope_apps::location::{
    PositionFix, POS_FLAG_3D_FIX, POS_FLAG_HEADING_VALID, POS_FLAG_MOBILE, POS_FLAG_SPEED_VALID,
};
use meshanthrope_core::agent::APP_PAYLOAD_PLI_PREFIX;
use meshanthrope_core::boards::BoardTarget;
use meshanthrope_core::dtn::Priority;
use meshanthrope_core::records::RecordIndex;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

// Exact geographic bounds of cached AWS Terrarium tile z=12, x=935, y=1685 (West/Central Austin)
const TILE_LAT_S: f64 = 30.297_018;
const TILE_LAT_N: f64 = 30.372_875;
const TILE_LON_W: f64 = -97.822_266;
const TILE_LON_E: f64 = -97.734_375;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NodeRole {
    RepeaterHilltop,
    RooftopNode,
    HandheldOutdoor,
    IndoorNode,
    MobileVehicle,
    NewClient,
    Spammer,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum SimBoardTarget {
    #[default]
    XiaoNrf52840Sx1262,
    XiaoEsp32S3WioSx1262,
    HeltecV3,
    Rak4631WisBlock,
    LilyGoTBeam,
    LilyGoTEcho,
}

impl SimBoardTarget {
    pub fn to_core(self) -> BoardTarget {
        match self {
            Self::XiaoNrf52840Sx1262 => BoardTarget::XiaoNrf52840Sx1262,
            Self::XiaoEsp32S3WioSx1262 => BoardTarget::XiaoEsp32S3WioSx1262,
            Self::HeltecV3 => BoardTarget::HeltecV3,
            Self::Rak4631WisBlock => BoardTarget::Rak4631WisBlock,
            Self::LilyGoTBeam => BoardTarget::LilyGoTBeam,
            Self::LilyGoTEcho => BoardTarget::LilyGoTEcho,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Waypoint {
    pub time_ms: u64,
    pub x_m: f64,
    pub y_m: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Roadway {
    pub name: String,
    pub points_m: Vec<(f64, f64)>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SimNode {
    pub id: usize,
    pub node_uid: u32,
    pub label: String,
    pub role: NodeRole,
    #[serde(default)]
    pub is_micro_anchor: bool,
    #[serde(default)]
    pub board: SimBoardTarget,
    pub x_m: f64,
    pub y_m: f64,
    pub elev_m: f64,
    pub mast_m: f64,
    pub tx_power_dbm: i32,
    pub antenna_gain_dbi: f64,
    pub noise_floor_offset_db: f64,
    pub join_time_ms: u64,
    pub waypoints: Vec<Waypoint>,
    /// Node-owned subscribed scope IDs (empty = subscribe to all scopes).
    /// Stored on `SimNode` rather than read from passive `AudienceMetadata` so
    /// attaching read-only scoring observers never alters protocol behavior.
    #[serde(default)]
    pub subscribed_scopes: Vec<u32>,
}

impl SimNode {
    /// Interpolated position at time `t_ms` (loops smoothly along roadway if waypoints exist).
    pub fn pos_at(&self, t_ms: u64) -> (f64, f64) {
        if self.waypoints.len() < 2 {
            return (self.x_m, self.y_m);
        }
        let total_dur = self.waypoints.last().unwrap().time_ms.max(1);
        let t_mod = t_ms % total_dur;
        for w in self.waypoints.windows(2) {
            if t_mod >= w[0].time_ms && t_mod <= w[1].time_ms {
                let span = (w[1].time_ms - w[0].time_ms).max(1) as f64;
                let f = (t_mod - w[0].time_ms) as f64 / span;
                return (
                    w[0].x_m + (w[1].x_m - w[0].x_m) * f,
                    w[0].y_m + (w[1].y_m - w[0].y_m) * f,
                );
            }
        }
        let last = self.waypoints.last().unwrap();
        (last.x_m, last.y_m)
    }

    /// Instantaneous ground speed (`cm/s`) and compass heading (`deg * 100`, `0..36000`) at `t_ms`.
    pub fn heading_and_speed_at(&self, t_ms: u64) -> (u16, u16) {
        if self.waypoints.len() < 2 {
            return (0, 0);
        }
        let total_dur = self.waypoints.last().unwrap().time_ms.max(1);
        let t_mod = t_ms % total_dur;
        for w in self.waypoints.windows(2) {
            if t_mod >= w[0].time_ms && t_mod <= w[1].time_ms {
                let dt_s = ((w[1].time_ms - w[0].time_ms).max(1) as f64) / 1000.0;
                let dx = w[1].x_m - w[0].x_m;
                let dy = w[1].y_m - w[0].y_m;
                let dist_m = (dx * dx + dy * dy).sqrt();
                let speed_cm_s = ((dist_m / dt_s) * 100.0)
                    .round()
                    .clamp(0.0, u16::MAX as f64) as u16;
                // Map coords: +x is East, -y is North (row 0 is North)
                let bearing_rad = dx.atan2(-dy);
                let mut bearing_deg = bearing_rad.to_degrees();
                if bearing_deg < 0.0 {
                    bearing_deg += 360.0;
                }
                let heading_x100 = (bearing_deg * 100.0).round().clamp(0.0, 35_999.0) as u16;
                return (speed_cm_s, heading_x100);
            }
        }
        (0, 0)
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AppPriority {
    P0,
    P1,
    P2,
}

impl AppPriority {
    pub fn to_core(self) -> Priority {
        match self {
            Self::P0 => Priority::P0Sos,
            Self::P1 => Priority::P1Standard,
            Self::P2 => Priority::P2Backfill,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AppEvent {
    pub event_id: u32,
    pub tx_time_ms: u64,
    pub origin_idx: usize,
    pub dest_idx: Option<usize>,
    pub priority: AppPriority,
    pub portnum: String,
    pub payload_bytes: usize,
    pub is_pli: bool,
    /// Real application payload bytes carried end-to-end through `SimEther` and all agents.
    /// When empty (e.g. legacy synthetic fixtures), `effective_payload` synthesizes deterministic
    /// non-zero bytes of length `payload_bytes.clamp(1, 216)`.
    #[serde(default)]
    pub payload: Vec<u8>,
    /// Optional Spec 22 `RecordIndex` header; when `Some`, `SimEther` injects `NodeInput::RecordTx`.
    #[serde(skip)]
    pub record_index: Option<RecordIndex>,
}

impl AppEvent {
    /// Fill `buf` with the event's real payload bytes (never zero-filled) and return the length.
    pub fn effective_payload(&self, buf: &mut [u8; 216]) -> usize {
        if !self.payload.is_empty() {
            let len = self.payload.len().min(216);
            buf[..len].copy_from_slice(&self.payload[..len]);
            return len;
        }
        let len = self.payload_bytes.clamp(1, 216);
        let mut state: u32 = self
            .event_id
            .wrapping_mul(0x9E37_79B9)
            .wrapping_add((self.origin_idx as u32).wrapping_mul(0x85EB_CA6B))
            ^ 0xA5A5_5A5A;
        for b in self.portnum.bytes() {
            state = state.rotate_left(5) ^ u32::from(b);
        }
        for slot in &mut buf[..len] {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            let byte = (state & 0xFF) as u8;
            *slot = if byte == 0 { 0xA5 } else { byte };
        }
        if self.is_pli && len >= APP_PAYLOAD_PLI_PREFIX.len() {
            buf[..4].copy_from_slice(APP_PAYLOAD_PLI_PREFIX);
        } else if len >= 4 {
            buf[..4].copy_from_slice(&self.event_id.to_le_bytes());
        }
        len
    }
}

#[derive(Clone, Debug)]
pub struct Scenario {
    pub duration_ms: u64,
    pub nodes: Vec<SimNode>,
    pub events: Vec<AppEvent>,
    pub roadways: Vec<Roadway>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScenarioOptions {
    pub num_nodes: usize,
    pub num_repeaters: usize,
    pub duration_s: u64,
    pub seed: u64,
    pub inject_new_client: bool,
    pub inject_spammer: bool,
    pub custom_repeaters: Option<Vec<(f64, f64)>>,
}

impl Default for ScenarioOptions {
    fn default() -> Self {
        Self {
            num_nodes: 200,
            num_repeaters: 6,
            duration_s: 180,
            seed: 42,
            inject_new_client: true,
            inject_spammer: false,
            custom_repeaters: None,
        }
    }
}

/// Convert geographic `(lat, lon)` inside the Austin DEM tile into local `(x_m, y_m)`.
fn austin_latlon_to_xy(lat: f64, lon: f64, terrain: &TerrainGrid) -> (f64, f64) {
    let xn = ((lon - TILE_LON_W) / (TILE_LON_E - TILE_LON_W)).clamp(0.02, 0.98);
    // Row 0 is North (top of map), Row max is South (bottom of map)
    let yn = ((TILE_LAT_N - lat) / (TILE_LAT_N - TILE_LAT_S)).clamp(0.02, 0.98);
    (xn * terrain.width_m, yn * terrain.height_m)
}

/// Convert local `(x_m, y_m)` inside the Austin DEM tile back into geographic `(lat, lon)`.
pub fn austin_xy_to_latlon(x_m: f64, y_m: f64, terrain: &TerrainGrid) -> (f64, f64) {
    let xn = (x_m / terrain.width_m.max(1.0)).clamp(0.0, 1.0);
    let yn = (y_m / terrain.height_m.max(1.0)).clamp(0.0, 1.0);
    let lon = TILE_LON_W + xn * (TILE_LON_E - TILE_LON_W);
    let lat = TILE_LAT_N - yn * (TILE_LAT_N - TILE_LAT_S);
    (lat, lon)
}

/// Real Austin roadways inside tile z=12, x=935, y=1685.
pub fn austin_roadways(terrain: &TerrainGrid) -> Vec<Roadway> {
    let specs: &[(&str, &[(f64, f64)])] = &[
        (
            "Loop 360 (Capital of TX)",
            &[
                (30.2990, -97.8065),
                (30.3140, -97.8095),
                (30.3310, -97.8075),
                (30.3502, -97.7985), // Pennybacker Bridge
                (30.3620, -97.7920),
                (30.3715, -97.7850),
            ],
        ),
        (
            "MoPac (Loop 1)",
            &[
                (30.2985, -97.7685),
                (30.3150, -97.7615),
                (30.3320, -97.7560),
                (30.3520, -97.7505),
                (30.3715, -97.7455),
            ],
        ),
        (
            "RM 2222 / Allandale",
            &[
                (30.3710, -97.8190),
                (30.3635, -97.8080),
                (30.3560, -97.7960),
                (30.3470, -97.7790),
                (30.3385, -97.7555),
                (30.3340, -97.7365),
            ],
        ),
        (
            "US-183 (Research Blvd)",
            &[
                (30.3720, -97.7845),
                (30.3650, -97.7680),
                (30.3560, -97.7520),
                (30.3440, -97.7360),
            ],
        ),
    ];

    specs
        .iter()
        .map(|(name, pts)| Roadway {
            name: (*name).to_string(),
            points_m: pts
                .iter()
                .map(|&(lat, lon)| austin_latlon_to_xy(lat, lon, terrain))
                .collect(),
        })
        .collect()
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
            t_ms += ((dist / speed_mps) * 1000.0).round() as u64;
        }
        wps.push(Waypoint {
            time_ms: t_ms,
            x_m: x,
            y_m: y,
        });
    }
    wps
}

/// Canonical JSONL record format produced by `tools/mqtt-capture/` (Note 12).
#[derive(Debug, Deserialize)]
struct MqttTraceRecord {
    tx_time_ms: u64,
    origin_node: u32,
    dest_node: u32,
    priority: String,
    portnum: String,
    app_payload_bytes: usize,
}

pub fn build_scenario(
    terrain: &TerrainGrid,
    opts: &ScenarioOptions,
    trace_jsonl_path: Option<&Path>,
) -> Scenario {
    let mut rng = StdRng::seed_from_u64(opts.seed);
    let duration_ms = opts.duration_s * 1000;
    let num_repeaters = opts.num_repeaters.clamp(2, 12);
    let total_nodes = opts.num_nodes.clamp(20, 250);
    let roadways = austin_roadways(terrain);

    let mut nodes = Vec::with_capacity(total_nodes);

    // 1. Hilltop & Building-Top Repeaters
    let rep_sites = if let Some(custom) = &opts.custom_repeaters {
        custom
            .iter()
            .map(|&(x, y)| (x, y, terrain.elevation_at(x, y)))
            .collect::<Vec<_>>()
    } else {
        terrain.find_hilltops(num_repeaters, terrain.width_m * 0.24)
    };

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
    for (i, &(x, y, elev)) in rep_sites.iter().enumerate() {
        let label = rep_names
            .get(i)
            .map(|s| (*s).to_string())
            .unwrap_or_else(|| format!("R{i} Hilltop"));
        nodes.push(SimNode {
            id: i,
            node_uid: 0xA000_0000 + i as u32,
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
            noise_floor_offset_db: 0.5,
            join_time_ms: 0,
            waypoints: vec![],
            subscribed_scopes: Vec::new(),
        });
    }

    let rep_count = nodes.len();

    // 2. Mobile Vehicles following real Austin roadways
    let vehicle_specs: &[(&str, usize, f64, bool)] = &[
        ("Car-360N", 0, 23.0, false),
        ("Car-MoPac", 1, 26.0, true),
        ("Car-2222", 2, 18.0, false),
        ("Car-183", 3, 25.0, true),
    ];
    for (v_idx, &(label, road_i, speed_mps, rev)) in vehicle_specs.iter().enumerate() {
        if nodes.len() >= total_nodes {
            break;
        }
        let id = nodes.len();
        let wps = build_vehicle_waypoints(&roadways[road_i].points_m, speed_mps, rev);
        let (x0, y0) = (wps[0].x_m, wps[0].y_m);
        nodes.push(SimNode {
            id,
            node_uid: 0x3000_0000 + v_idx as u32,
            label: label.to_string(),
            role: NodeRole::MobileVehicle,
            is_micro_anchor: false,
            board: SimBoardTarget::LilyGoTBeam,
            x_m: x0,
            y_m: y0,
            elev_m: terrain.elevation_at(x0, y0),
            mast_m: 1.8,
            tx_power_dbm: 20,
            antenna_gain_dbi: 1.5,
            noise_floor_offset_db: 2.5,
            join_time_ms: 0,
            waypoints: wps,
            subscribed_scopes: Vec::new(),
        });
    }

    // 3. Optional Newly Arriving Client (joins at 40% of sim)
    if opts.inject_new_client && nodes.len() < total_nodes {
        let id = nodes.len();
        let (x, y) = austin_latlon_to_xy(30.335, -97.765, terrain);
        nodes.push(SimNode {
            id,
            node_uid: 0x7000_0001,
            label: "NewClient-0".to_string(),
            role: NodeRole::NewClient,
            is_micro_anchor: false,
            board: SimBoardTarget::XiaoNrf52840Sx1262,
            x_m: x,
            y_m: y,
            elev_m: terrain.elevation_at(x, y),
            mast_m: 1.5,
            tx_power_dbm: 20,
            antenna_gain_dbi: -1.5,
            noise_floor_offset_db: 3.0,
            join_time_ms: (duration_ms * 2) / 5,
            waypoints: vec![],
            subscribed_scopes: Vec::new(),
        });
    }

    // 4. Optional Sybil / RF Spammer
    if opts.inject_spammer && nodes.len() < total_nodes {
        let id = nodes.len();
        let (x, y) = austin_latlon_to_xy(30.342, -97.752, terrain);
        nodes.push(SimNode {
            id,
            node_uid: 0xDEAD_BEEF,
            label: "Spammer-0".to_string(),
            role: NodeRole::Spammer,
            is_micro_anchor: false,
            board: SimBoardTarget::HeltecV3,
            x_m: x,
            y_m: y,
            elev_m: terrain.elevation_at(x, y),
            mast_m: 3.0,
            tx_power_dbm: 22,
            antenna_gain_dbi: 2.0,
            noise_floor_offset_db: 2.0,
            join_time_ms: duration_ms / 5,
            waypoints: vec![],
            subscribed_scopes: Vec::new(),
        });
    }

    // 5. Realistic static Austin civic mesh mix:
    //    - 25% Rooftop On-House nodes (half mains-powered `MicroAnchor` 1-hop proxies, half battery)
    //    - 30% Outdoor Clear-Air Handhelds
    //    - 45% Indoor In-House devices (with ~25% of indoor devices near rooftop anchors in
    //          shadowed canyon/building pockets where 1-hop MicroAnchor proxy rescues them)
    let mut rooftop_coords: Vec<(f64, f64)> = Vec::new();
    let mut rooftop_idx = 0usize;
    let mut indoor_idx = 0usize;
    while nodes.len() < total_nodes {
        let id = nodes.len();
        let roll: f64 = rng.random();
        if roll < 0.25 {
            let x = rng.random_range(terrain.width_m * 0.05..terrain.width_m * 0.95);
            let y = rng.random_range(terrain.height_m * 0.05..terrain.height_m * 0.95);
            let is_ma = rooftop_idx.is_multiple_of(2);
            let board = if is_ma {
                if rooftop_idx.is_multiple_of(4) {
                    SimBoardTarget::XiaoEsp32S3WioSx1262
                } else {
                    SimBoardTarget::HeltecV3
                }
            } else {
                SimBoardTarget::XiaoNrf52840Sx1262
            };
            rooftop_idx += 1;
            rooftop_coords.push((x, y));
            nodes.push(SimNode {
                id,
                node_uid: 0x1000_0000 + id as u32,
                label: if is_ma {
                    format!("Roof-MA-{id}")
                } else {
                    format!("Roof-{id}")
                },
                role: NodeRole::RooftopNode,
                is_micro_anchor: is_ma,
                board,
                x_m: x,
                y_m: y,
                elev_m: terrain.elevation_at(x, y),
                mast_m: rng.random_range(7.0..11.0),
                tx_power_dbm: 21,
                antenna_gain_dbi: rng.random_range(2.5..4.0),
                noise_floor_offset_db: rng.random_range(1.0..3.0),
                join_time_ms: 0,
                waypoints: vec![],
                subscribed_scopes: Vec::new(),
            });
        } else if roll < 0.55 {
            let x = rng.random_range(terrain.width_m * 0.05..terrain.width_m * 0.95);
            let y = rng.random_range(terrain.height_m * 0.05..terrain.height_m * 0.95);
            let board = match id % 3 {
                0 => SimBoardTarget::XiaoNrf52840Sx1262,
                1 => SimBoardTarget::LilyGoTEcho,
                _ => SimBoardTarget::Rak4631WisBlock,
            };
            nodes.push(SimNode {
                id,
                node_uid: 0x1000_0000 + id as u32,
                label: format!("Handheld-{id}"),
                role: NodeRole::HandheldOutdoor,
                is_micro_anchor: false,
                board,
                x_m: x,
                y_m: y,
                elev_m: terrain.elevation_at(x, y),
                mast_m: 1.5,
                tx_power_dbm: 20,
                antenna_gain_dbi: rng.random_range(-2.5..0.0),
                noise_floor_offset_db: rng.random_range(1.5..4.0),
                join_time_ms: 0,
                waypoints: vec![],
                subscribed_scopes: Vec::new(),
            });
        } else {
            // Place ~30% of indoor devices near a neighbor rooftop micro-anchor with deeper indoor wall attenuation
            let (x, y, gain_dbi, nf_off) =
                if !rooftop_coords.is_empty() && indoor_idx.is_multiple_of(3) {
                    let (rx, ry) = rooftop_coords[indoor_idx % rooftop_coords.len()];
                    let dx = rng.random_range(-320.0..320.0);
                    let dy = rng.random_range(-320.0..320.0);
                    (
                        (rx + dx).clamp(terrain.width_m * 0.04, terrain.width_m * 0.96),
                        (ry + dy).clamp(terrain.height_m * 0.04, terrain.height_m * 0.96),
                        rng.random_range(-16.0..-12.0),
                        rng.random_range(6.5..10.5),
                    )
                } else {
                    (
                        rng.random_range(terrain.width_m * 0.05..terrain.width_m * 0.95),
                        rng.random_range(terrain.height_m * 0.05..terrain.height_m * 0.95),
                        rng.random_range(-13.0..-9.0),
                        rng.random_range(5.0..9.0),
                    )
                };
            indoor_idx += 1;
            let board = if indoor_idx.is_multiple_of(2) {
                SimBoardTarget::XiaoNrf52840Sx1262
            } else {
                SimBoardTarget::Rak4631WisBlock
            };
            nodes.push(SimNode {
                id,
                node_uid: 0x1000_0000 + id as u32,
                label: format!("Indoor-{id}"),
                role: NodeRole::IndoorNode,
                is_micro_anchor: false,
                board,
                x_m: x,
                y_m: y,
                elev_m: terrain.elevation_at(x, y),
                mast_m: rng.random_range(1.5..4.0),
                tx_power_dbm: 20,
                antenna_gain_dbi: gain_dbi,
                noise_floor_offset_db: nf_off,
                join_time_ms: 0,
                waypoints: vec![],
                subscribed_scopes: Vec::new(),
            });
        }
    }

    // Build realistic Austin community LoRa mesh traffic (or replay MQTT JSONL trace if provided)
    let mut events = Vec::new();
    if let Some(path) = trace_jsonl_path {
        if let Ok(file) = File::open(path) {
            let reader = BufReader::new(file);
            let mut base_ts: Option<u64> = None;
            let mut eid = 1u32;
            for line in reader.lines().map_while(Result::ok) {
                if let Ok(rec) = serde_json::from_str::<MqttTraceRecord>(&line) {
                    let t0 = *base_ts.get_or_insert(rec.tx_time_ms);
                    let rel_ms = rec.tx_time_ms.saturating_sub(t0);
                    if rel_ms >= duration_ms {
                        continue;
                    }
                    let origin_idx =
                        rep_count + (rec.origin_node as usize % (nodes.len() - rep_count));
                    let dest_idx = if rec.dest_node == u32::MAX {
                        None
                    } else {
                        Some(rep_count + (rec.dest_node as usize % (nodes.len() - rep_count)))
                    };
                    let priority = match rec.priority.as_str() {
                        "P0" => AppPriority::P0,
                        "P1" => AppPriority::P1,
                        _ => AppPriority::P2,
                    };
                    let is_pli = matches!(rec.portnum.as_str(), "POSITION_APP" | "NODEINFO_APP");
                    let plen = rec.app_payload_bytes.clamp(16, 196);
                    events.push(AppEvent {
                        event_id: eid,
                        tx_time_ms: rel_ms,
                        origin_idx,
                        dest_idx,
                        priority,
                        portnum: rec.portnum,
                        payload_bytes: plen,
                        is_pli,
                        payload: Vec::new(),
                        record_index: None,
                    });
                    eid += 1;
                }
            }
        }
    }

    if events.is_empty() {
        let mut eid = 1u32;
        let num_app_events = ((opts.duration_s as f64) * 0.75) as usize;
        let mobile_ids: Vec<usize> = nodes
            .iter()
            .filter(|n| n.role == NodeRole::MobileVehicle)
            .map(|n| n.id)
            .collect();

        for _ in 0..num_app_events {
            let t_ms = rng.random_range(2_000..duration_ms.saturating_sub(5_000).max(3_000));
            let roll: f64 = rng.random();
            let (origin_idx, dest_idx, priority, portnum, payload_bytes, is_pli) = if roll < 0.03 {
                let o = rng.random_range(rep_count..nodes.len());
                (o, None, AppPriority::P0, "SOS_ALERT".to_string(), 64, false)
            } else if roll < 0.38 {
                let o = rng.random_range(rep_count..nodes.len());
                let d = if rng.random_bool(0.45) {
                    let mut cand = rng.random_range(rep_count..nodes.len());
                    if cand == o {
                        cand = (cand + 1) % nodes.len();
                    }
                    Some(cand)
                } else {
                    None
                };
                (
                    o,
                    d,
                    AppPriority::P1,
                    "TEXT_MESSAGE_APP".to_string(),
                    rng.random_range(28..120),
                    false,
                )
            } else if roll < 0.60 {
                let o = if !mobile_ids.is_empty() && rng.random_bool(0.45) {
                    mobile_ids[rng.random_range(0..mobile_ids.len())]
                } else {
                    rng.random_range(rep_count..nodes.len())
                };
                (
                    o,
                    None,
                    AppPriority::P1,
                    "POSITION_APP".to_string(),
                    rng.random_range(28..52),
                    true,
                )
            } else {
                let o = rng.random_range(rep_count..nodes.len());
                (
                    o,
                    None,
                    AppPriority::P2,
                    if rng.random_bool(0.65) {
                        "TELEMETRY_APP".to_string()
                    } else {
                        "NODEINFO_APP".to_string()
                    },
                    rng.random_range(38..86),
                    false,
                )
            };

            if matches!(
                nodes[origin_idx].role,
                NodeRole::Spammer | NodeRole::NewClient
            ) {
                continue;
            }

            events.push(AppEvent {
                event_id: eid,
                tx_time_ms: t_ms,
                origin_idx,
                dest_idx,
                priority,
                portnum,
                payload_bytes,
                is_pli,
                payload: Vec::new(),
                record_index: None,
            });
            eid += 1;
        }

        if let Some(spammer) = nodes.iter().find(|n| n.role == NodeRole::Spammer) {
            let mut t = spammer.join_time_ms;
            while t < duration_ms.saturating_sub(5_000) {
                events.push(AppEvent {
                    event_id: eid,
                    tx_time_ms: t,
                    origin_idx: spammer.id,
                    dest_idx: None,
                    priority: AppPriority::P2,
                    portnum: "SPAM_FLOOD".to_string(),
                    payload_bytes: 180,
                    is_pli: false,
                    payload: Vec::new(),
                    record_index: None,
                });
                eid += 1;
                t += 1_500;
            }
        }
    }

    events.sort_by_key(|e| (e.tx_time_ms, e.event_id));
    Scenario {
        duration_ms,
        nodes,
        events,
        roadways,
    }
}

/// Realistic Austin civic mesh scenario builder (Phase C).
///
/// Replaces blind unsolicited periodic `TELEMETRY_APP` broadcasts with strictly on-demand
/// addressed telemetry requests (`TELEMETRY_REQ`), and emits real non-zero payloads for:
/// - `NODEINFO_APP` roster announcements (including `NewClient-0` after join),
/// - `BOARD_POST` / `BOARD_EDIT` / `BOARD_TOMBSTONE` / `TEXT_MESSAGE_APP` shared board traffic,
/// - `POSITION_APP` GNSS fixes (`is_pli = true`) for the 4 moving Austin vehicles every 15-30 s
///   plus static nodes,
/// - `KEY_ANNOUNCE` / `DM_APP` / `OWNER_CONTROL` crypto & pairwise messaging,
/// - `TELEMETRY_REQ` on-demand addressed telemetry probes (`0` unsolicited `TELEMETRY_APP`).
pub fn build_realistic_scenario(terrain: &TerrainGrid, opts: &ScenarioOptions) -> Scenario {
    let mut base = build_scenario(terrain, opts, None);
    let mut rng = StdRng::seed_from_u64(opts.seed ^ 0x5245_414C_4953_5449);
    let duration_ms = base.duration_ms;
    let nodes = &base.nodes;
    let rep_count = nodes
        .iter()
        .filter(|n| n.role == NodeRole::RepeaterHilltop)
        .count();
    let active_leaf_ids: Vec<usize> = nodes
        .iter()
        .filter(|n| {
            !matches!(
                n.role,
                NodeRole::RepeaterHilltop | NodeRole::Spammer | NodeRole::NewClient
            )
        })
        .map(|n| n.id)
        .collect();
    let mobile_ids: Vec<usize> = nodes
        .iter()
        .filter(|n| n.role == NodeRole::MobileVehicle)
        .map(|n| n.id)
        .collect();

    let mut events = Vec::new();
    let mut eid = 1u32;

    // 1. NodeInfo announcements (staggered across the first 40 s for active nodes)
    for (idx, &nid) in active_leaf_ids.iter().enumerate() {
        let t_ms = 1_500 + ((idx as u64 * 180) % 35_000);
        if t_ms < duration_ms.saturating_sub(5_000) {
            let nd = &nodes[nid];
            let mut payload = Vec::with_capacity(48);
            payload.extend_from_slice(b"NI\x01");
            payload.extend_from_slice(&nd.node_uid.to_le_bytes());
            let lbl = nd.label.as_bytes();
            let llen = lbl.len().min(24);
            payload.push(llen as u8);
            payload.extend_from_slice(&lbl[..llen]);
            payload.push(nd.board.to_core() as u8);
            let plen = payload.len();
            let r_idx = meshanthrope_apps::node_info_record_index(
                nd.node_uid,
                1,
                t_ms as u32,
                1,
                plen as u16,
                &meshanthrope_crypto::RustCryptoProvider,
            );
            events.push(AppEvent {
                event_id: eid,
                tx_time_ms: t_ms,
                origin_idx: nid,
                dest_idx: None,
                priority: AppPriority::P2,
                portnum: "NODEINFO_APP".to_string(),
                payload_bytes: plen,
                is_pli: false,
                payload,
                record_index: Some(r_idx),
            });
            eid += 1;
        }
    }

    // 2. Moving Austin vehicles: periodic GNSS POSITION_APP fixes every 20 s
    for (v_i, &vid) in mobile_ids.iter().enumerate() {
        let mut t_ms = 4_000 + (v_i as u64) * 3_500;
        let mut pos_ver = 1u16;
        while t_ms < duration_ms.saturating_sub(5_000) {
            let nd = &nodes[vid];
            let (x_m, y_m) = nd.pos_at(t_ms);
            let (lat, lon) = austin_xy_to_latlon(x_m, y_m, terrain);
            let (speed_cm_s, heading_x100) = nd.heading_and_speed_at(t_ms);
            let fix = PositionFix {
                lat_1e7: (lat * 1e7).round() as i32,
                lon_1e7: (lon * 1e7).round() as i32,
                alt_m: nd.elev_m.round() as i16,
                speed_cm_s,
                heading_deg_x100: heading_x100,
                fix_ts_s: (t_ms / 1000) as u32,
                flags: POS_FLAG_3D_FIX
                    | POS_FLAG_MOBILE
                    | POS_FLAG_HEADING_VALID
                    | POS_FLAG_SPEED_VALID,
            };
            let mut payload = Vec::with_capacity(24);
            payload.extend_from_slice(APP_PAYLOAD_PLI_PREFIX);
            if let Ok(fix_bytes) = fix.encode_array() {
                payload.extend_from_slice(&fix_bytes);
            }
            let plen = payload.len();
            let r_idx = meshanthrope_apps::position_record_index(
                nd.node_uid,
                2,
                t_ms as u32,
                pos_ver,
                plen as u16,
                &meshanthrope_crypto::RustCryptoProvider,
            );
            pos_ver = pos_ver.saturating_add(1);
            events.push(AppEvent {
                event_id: eid,
                tx_time_ms: t_ms,
                origin_idx: vid,
                dest_idx: None,
                priority: AppPriority::P1,
                portnum: "POSITION_APP".to_string(),
                payload_bytes: plen,
                is_pli: true,
                payload,
                record_index: Some(r_idx),
            });
            eid += 1;
            t_ms += 20_000;
        }
    }

    // 3. Static node GNSS position updates (subset staggered over the run)
    for (i, &nid) in active_leaf_ids.iter().step_by(6).enumerate() {
        if nodes[nid].role == NodeRole::MobileVehicle {
            continue;
        }
        let t_ms = 8_000 + ((i as u64 * 2_900) % duration_ms.saturating_sub(15_000).max(5_000));
        let nd = &nodes[nid];
        let (lat, lon) = austin_xy_to_latlon(nd.x_m, nd.y_m, terrain);
        let mut payload = Vec::with_capacity(24);
        payload.extend_from_slice(APP_PAYLOAD_PLI_PREFIX);
        payload.extend_from_slice(&((lat * 1e7).round() as i32).to_le_bytes());
        payload.extend_from_slice(&((lon * 1e7).round() as i32).to_le_bytes());
        payload.extend_from_slice(&(nd.elev_m.round() as i16).to_le_bytes());
        payload.extend_from_slice(&0u16.to_le_bytes());
        payload.extend_from_slice(&0u16.to_le_bytes());
        payload.extend_from_slice(&((t_ms / 1000) as u32).to_le_bytes());
        payload.extend_from_slice(&0u16.to_le_bytes());
        let plen = payload.len();
        let r_idx = meshanthrope_apps::position_record_index(
            nd.node_uid,
            2,
            t_ms as u32,
            1,
            plen as u16,
            &meshanthrope_crypto::RustCryptoProvider,
        );
        events.push(AppEvent {
            event_id: eid,
            tx_time_ms: t_ms,
            origin_idx: nid,
            dest_idx: None,
            priority: AppPriority::P1,
            portnum: "POSITION_APP".to_string(),
            payload_bytes: plen,
            is_pli: true,
            payload,
            record_index: Some(r_idx),
        });
        eid += 1;
    }

    // 4. Shared Message Board posts / edits / tombstones + SOS + DM + OwnerControl
    let num_board_events = ((opts.duration_s as f64) * 0.25).max(8.0) as usize;
    for i in 0..num_board_events {
        if active_leaf_ids.is_empty() {
            break;
        }
        let origin_idx = active_leaf_ids[rng.random_range(0..active_leaf_ids.len())];
        let t_ms = rng.random_range(5_000..duration_ms.saturating_sub(10_000).max(6_000));
        let (priority, portnum, dest_idx, text) = match i % 6 {
            0 => (
                AppPriority::P0,
                "SOS_ALERT",
                None,
                format!("SOS #{i} from {}", nodes[origin_idx].label),
            ),
            1 => (
                AppPriority::P1,
                "BOARD_POST",
                None,
                format!("Austin civic board post #{i}"),
            ),
            2 => (
                AppPriority::P1,
                "BOARD_EDIT",
                None,
                format!("Austin civic board edit #{i}"),
            ),
            3 => (
                AppPriority::P1,
                "BOARD_TOMBSTONE",
                None,
                format!("TOMB #{i}"),
            ),
            4 => {
                let d = active_leaf_ids[rng.random_range(0..active_leaf_ids.len())];
                let dest = if d == origin_idx {
                    active_leaf_ids[(i + 1) % active_leaf_ids.len()]
                } else {
                    d
                };
                (
                    AppPriority::P1,
                    "DM_APP",
                    Some(dest),
                    format!("Private DM #{i}"),
                )
            }
            _ => {
                let d = active_leaf_ids[(i + 3) % active_leaf_ids.len()];
                (
                    AppPriority::P1,
                    "OWNER_CONTROL",
                    Some(d),
                    format!("OWNER_CTL #{i}"),
                )
            }
        };
        let payload = text.into_bytes();
        let plen = payload.len();
        events.push(AppEvent {
            event_id: eid,
            tx_time_ms: t_ms,
            origin_idx,
            dest_idx,
            priority,
            portnum: portnum.to_string(),
            payload_bytes: plen,
            is_pli: false,
            payload,
            record_index: None,
        });
        eid += 1;
    }

    // 5. On-demand addressed telemetry probes (ZERO unsolicited TELEMETRY_APP broadcasts!)
    let num_telem_probes = (opts.duration_s / 30).clamp(3, 12) as usize;
    for p in 0..num_telem_probes {
        if active_leaf_ids.len() < 2 {
            break;
        }
        let requester = active_leaf_ids[(p * 7) % active_leaf_ids.len()];
        let target = if p % 2 == 0 && rep_count > 0 {
            p % rep_count
        } else {
            let idx = (p * 13 + 1) % active_leaf_ids.len();
            if active_leaf_ids[idx] == requester {
                active_leaf_ids[(idx + 1) % active_leaf_ids.len()]
            } else {
                active_leaf_ids[idx]
            }
        };
        let t_ms = 25_000
            + (p as u64) * ((duration_ms.saturating_sub(40_000)) / num_telem_probes.max(1) as u64);
        if t_ms < duration_ms.saturating_sub(10_000) {
            let mut payload = Vec::with_capacity(16);
            payload.extend_from_slice(b"TREQ");
            payload.extend_from_slice(&(p as u32 + 1).to_le_bytes()); // nonce
            payload.push(if p % 3 == 0 { 1 } else { 0 }); // detail_level: 0=public, 1=owner
            let plen = payload.len();
            events.push(AppEvent {
                event_id: eid,
                tx_time_ms: t_ms,
                origin_idx: requester,
                dest_idx: Some(target),
                priority: AppPriority::P1,
                portnum: "TELEMETRY_REQ".to_string(),
                payload_bytes: plen,
                is_pli: false,
                payload,
                record_index: None,
            });
            eid += 1;
        }
    }

    // 6. Optional Sybil / RF Spammer
    if let Some(spammer) = nodes.iter().find(|n| n.role == NodeRole::Spammer) {
        let mut t = spammer.join_time_ms;
        while t < duration_ms.saturating_sub(5_000) {
            let payload = vec![0xDE; 180];
            events.push(AppEvent {
                event_id: eid,
                tx_time_ms: t,
                origin_idx: spammer.id,
                dest_idx: None,
                priority: AppPriority::P2,
                portnum: "SPAM_FLOOD".to_string(),
                payload_bytes: 180,
                is_pli: false,
                payload,
                record_index: None,
            });
            eid += 1;
            t += 1_500;
        }
    }

    events.sort_by_key(|e| (e.tx_time_ms, e.event_id));
    base.events = events;
    base
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn realistic_scenario_has_zero_unsolicited_telemetry_and_real_payloads() {
        let terrain = TerrainGrid::procedural_hill_country(8_000.0, 8_000.0, 32, 32);
        let opts = ScenarioOptions {
            num_nodes: 200,
            num_repeaters: 6,
            duration_s: 180,
            seed: 42,
            inject_new_client: true,
            inject_spammer: true,
            custom_repeaters: None,
        };
        let sc = build_realistic_scenario(&terrain, &opts);
        assert_eq!(sc.nodes.len(), 200);
        assert!(
            !sc.events.iter().any(|e| e.portnum == "TELEMETRY_APP"),
            "realistic scenario must emit 0 unsolicited TELEMETRY_APP broadcasts"
        );
        assert!(
            sc.events
                .iter()
                .any(|e| e.portnum == "TELEMETRY_REQ" && e.dest_idx.is_some()),
            "realistic scenario must include on-demand addressed TELEMETRY_REQ probes"
        );
        assert!(sc.events.iter().any(|e| e.portnum == "NODEINFO_APP"));
        assert!(sc
            .events
            .iter()
            .any(|e| e.portnum == "POSITION_APP" && e.is_pli));
        assert!(sc.events.iter().any(|e| e.portnum == "BOARD_POST"));
        assert!(sc.events.iter().any(|e| e.portnum == "BOARD_EDIT"));
        assert!(sc.events.iter().any(|e| e.portnum == "BOARD_TOMBSTONE"));
        assert!(sc
            .events
            .iter()
            .any(|e| e.portnum == "DM_APP" && e.dest_idx.is_some()));
        assert!(sc
            .events
            .iter()
            .any(|e| e.portnum == "OWNER_CONTROL" && e.dest_idx.is_some()));

        let mut buf = [0u8; 216];
        for ev in &sc.events {
            let len = ev.effective_payload(&mut buf);
            assert!(len > 0);
            assert!(
                buf[..len].iter().any(|&b| b != 0),
                "event {} ({}) must not have an all-zero payload",
                ev.event_id,
                ev.portnum
            );
        }
    }

    #[test]
    fn austin_latlon_xy_roundtrip_is_accurate() {
        let terrain = TerrainGrid::procedural_hill_country(8_500.0, 8_400.0, 32, 32);
        let (x, y) = austin_latlon_to_xy(30.3502, -97.7985, &terrain);
        let (lat, lon) = austin_xy_to_latlon(x, y, &terrain);
        assert!((lat - 30.3502).abs() < 1e-4, "lat={lat}");
        assert!((lon - -97.7985).abs() < 1e-4, "lon={lon}");
    }
}
