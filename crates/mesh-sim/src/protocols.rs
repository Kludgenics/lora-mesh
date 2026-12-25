//! 3-Protocol Head-to-Head Discrete-Event LoRa RF Simulator Facade.
//!
//! Dispatches all three protocols over the exact same cheat-proof `SimEther`
//! physical channel (`sim_ether.rs`) and byte-only `NodeAgent` seam:
//!   1. `ManagedFloodingAgent` (Meshtastic Managed Flooding)
//!   2. `MeshCoreAgent` (MeshCore Repeater Source-Routing + Room Server poll)
//!   3. `AnchorBeaconedSimAgent` (wrapping `#![no_std]` `meshanthrope_core::agent::AnchorBeaconedAgent`)
//!
//! Spec: `docs/01-architecture-and-reconciliation.md`, `docs/08-rf-physics-and-regulations.md`,
//!       `docs/10-prior-art-simulation-and-optuna.md`, `docs/15-upstream-firmware-sil-integration.md`

use crate::agents::{
    AnchorBeaconedSimAgent, ExperimentalMeshtasticAgent, ManagedFloodingAgent, MeshCoreAgent,
    SimProtocolAgent,
};
use crate::radio::{PhyPreset, RegionConfig};
use crate::scoped_scoring::{AudienceMetadata, ScopedScoreReport};
use crate::sim_ether::{precompute_mobile_buckets, SimEther};
use crate::terrain::TerrainGrid;
use crate::workload::{NodeRole, Scenario};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

pub use crate::sim_ether::{compute_rf_matrices, compute_rf_matrices_flat};

/// Shared MMR log ring-buffer capacity for hilltop/micro-anchors and `SyncCursorReq` delta pulls
/// (matches `ESP32S3_ANCHOR_CAP_BYTES` `W=1024` budget in `meshanthrope-core/src/sram.rs`).
pub const ANCHOR_MMR_CAPACITY: usize = 1024;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolKind {
    ManagedFlooding,
    ExperimentalMeshtastic,
    MeshCore,
    AnchorBeaconed,
}

fn default_state_sync_max_items() -> u8 {
    15
}
fn default_backbone_period_ms() -> u32 {
    15_000
}
fn default_backbone_window_ms() -> u16 {
    1_500
}
fn default_circuit_p2_suppress_util_pct() -> u8 {
    30
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AnchorAlwaysOnProfile {
    pub beacon_interval_s: u64,
    pub inter_anchor_sync_interval_s: u64,
    pub bundle_max_items_per_frame: usize,
    pub bundle_burst_cap: usize,
    pub disc_dwell_ms: u32,
    pub p2_suppress_util_pct: u8,
    pub neg_mode1_split_k: usize,
    #[serde(default)]
    pub enable_inter_anchor_state_sync: bool,
    #[serde(default = "default_state_sync_max_items")]
    pub state_sync_max_items: u8,
    #[serde(default)]
    pub enable_fast_backbone: bool,
    #[serde(default)]
    pub backbone_phy_mode: u8,
    #[serde(default = "default_backbone_period_ms")]
    pub backbone_period_ms: u32,
    #[serde(default = "default_backbone_window_ms")]
    pub backbone_window_ms: u16,
    #[serde(default)]
    pub enable_sync_circuit: bool,
    #[serde(default = "default_circuit_p2_suppress_util_pct")]
    pub circuit_p2_suppress_util_pct: u8,
    #[serde(default)]
    pub enable_compact_bundle: bool,
    #[serde(default)]
    pub enable_xor_fec: bool,
    #[serde(default)]
    pub enable_iblt_sync: bool,
    #[serde(default = "default_immediate_flush_delay_ms")]
    pub immediate_flush_delay_ms: u64,
}

fn default_immediate_flush_delay_ms() -> u64 {
    meshanthrope_core::agent::IMMEDIATE_FLUSH_DELAY_MS
}

fn default_micro_anchor_coalesce_delay_ms() -> u64 {
    meshanthrope_core::agent::MICRO_ANCHOR_COALESCE_DELAY_MS
}

fn default_leaf_slot_rx_window_ms() -> u64 {
    meshanthrope_core::agent::LEAF_SLOT_RX_WINDOW_MS
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MicroAnchorProxyProfile {
    pub upstream_sync_interval_s: u64,
    pub pull_backoff_ms: u64,
    pub max_cached_items: usize,
    pub max_bundle_burst: usize,
    #[serde(default = "default_micro_anchor_coalesce_delay_ms")]
    pub micro_anchor_coalesce_delay_ms: u64,
    #[serde(default)]
    pub micro_pull_min_interval_ms: u64,
    #[serde(default)]
    pub ma_reply_cooldown_ms: u64,
    #[serde(default)]
    pub ma_suppress_when_hilltop_heard: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LeafHandheldBatteryProfile {
    pub wor_cad_interval_ms: u64,
    pub slotted_rx_stride: u8,
    pub cursor_backoff_base_ms: u64,
    pub cursor_backoff_snr_scale_ms: u64,
    pub anchor_hyst_db: f32,
    pub uplink_retry_limit: u8,
    pub p2_defer_backoff_ms: u64,
    pub direct_p2p_snr_margin_db: f32,
    #[serde(default)]
    pub cad_wake_window_ms: u64,
    #[serde(default)]
    pub cad_wake_cooldown_ms: u64,
    #[serde(default)]
    pub active_chat_hold_ms: u32,
    #[serde(default = "default_leaf_slot_rx_window_ms")]
    pub leaf_slot_rx_window_ms: u64,
    #[serde(default)]
    pub adaptive_phy_snr_margin_qdb: i16,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RoleTuningProfileSet {
    pub anchor_always_on: AnchorAlwaysOnProfile,
    pub micro_anchor_proxy: MicroAnchorProxyProfile,
    pub leaf_handheld_battery: LeafHandheldBatteryProfile,
}

impl Default for RoleTuningProfileSet {
    fn default() -> Self {
        Self::for_region(RegionConfig::Us915)
    }
}

impl RoleTuningProfileSet {
    /// Tuned regional defaults (`tools/optuna/best_profiles.json` verified across US915 & EU868).
    pub fn for_region(region: RegionConfig) -> Self {
        match region {
            RegionConfig::Us915 => Self {
                anchor_always_on: AnchorAlwaysOnProfile {
                    beacon_interval_s: 70,
                    inter_anchor_sync_interval_s: 22,
                    bundle_max_items_per_frame: 18,
                    bundle_burst_cap: 80,
                    disc_dwell_ms: 1_100,
                    p2_suppress_util_pct: 45,
                    neg_mode1_split_k: 6,
                    enable_inter_anchor_state_sync: false,
                    state_sync_max_items: 12,
                    enable_fast_backbone: false,
                    backbone_phy_mode: 0,
                    backbone_period_ms: 15_000,
                    backbone_window_ms: 1_500,
                    enable_sync_circuit: false,
                    circuit_p2_suppress_util_pct: 30,
                    enable_compact_bundle: true,
                    enable_xor_fec: false,
                    enable_iblt_sync: true,
                    immediate_flush_delay_ms: 250,
                },
                micro_anchor_proxy: MicroAnchorProxyProfile {
                    upstream_sync_interval_s: 16,
                    pull_backoff_ms: 180,
                    max_cached_items: 256,
                    max_bundle_burst: 28,
                    micro_anchor_coalesce_delay_ms: 300,
                    micro_pull_min_interval_ms: 15_000,
                    ma_reply_cooldown_ms: 0,
                    ma_suppress_when_hilltop_heard: false,
                },
                leaf_handheld_battery: LeafHandheldBatteryProfile {
                    wor_cad_interval_ms: 3_500,
                    slotted_rx_stride: 1,
                    cursor_backoff_base_ms: 120,
                    cursor_backoff_snr_scale_ms: 15,
                    anchor_hyst_db: 6.0,
                    uplink_retry_limit: 3,
                    p2_defer_backoff_ms: 2_500,
                    direct_p2p_snr_margin_db: 4.0,
                    cad_wake_window_ms: 120,
                    cad_wake_cooldown_ms: 1_500,
                    active_chat_hold_ms: 5_000,
                    leaf_slot_rx_window_ms: 1_600,
                    adaptive_phy_snr_margin_qdb: 16,
                },
            },
            RegionConfig::Eu868 => Self {
                anchor_always_on: AnchorAlwaysOnProfile {
                    beacon_interval_s: 85,
                    inter_anchor_sync_interval_s: 48,
                    bundle_max_items_per_frame: 20,
                    bundle_burst_cap: 64,
                    disc_dwell_ms: 1_100,
                    p2_suppress_util_pct: 45,
                    neg_mode1_split_k: 8,
                    enable_inter_anchor_state_sync: false,
                    state_sync_max_items: 16,
                    enable_fast_backbone: false,
                    backbone_phy_mode: 0,
                    backbone_period_ms: 15_000,
                    backbone_window_ms: 1_500,
                    enable_sync_circuit: false,
                    circuit_p2_suppress_util_pct: 30,
                    enable_compact_bundle: true,
                    enable_xor_fec: false,
                    enable_iblt_sync: true,
                    immediate_flush_delay_ms: 100,
                },
                micro_anchor_proxy: MicroAnchorProxyProfile {
                    upstream_sync_interval_s: 12,
                    pull_backoff_ms: 140,
                    max_cached_items: 256,
                    max_bundle_burst: 44,
                    micro_anchor_coalesce_delay_ms: 500,
                    micro_pull_min_interval_ms: 105_000,
                    ma_reply_cooldown_ms: 0,
                    ma_suppress_when_hilltop_heard: false,
                },
                leaf_handheld_battery: LeafHandheldBatteryProfile {
                    wor_cad_interval_ms: 3_500,
                    slotted_rx_stride: 1,
                    cursor_backoff_base_ms: 260,
                    cursor_backoff_snr_scale_ms: 50,
                    anchor_hyst_db: 3.5,
                    uplink_retry_limit: 3,
                    p2_defer_backoff_ms: 1_500,
                    direct_p2p_snr_margin_db: 6.0,
                    cad_wake_window_ms: 200,
                    cad_wake_cooldown_ms: 4_000,
                    active_chat_hold_ms: 3_000,
                    leaf_slot_rx_window_ms: 1_300,
                    adaptive_phy_snr_margin_qdb: 24,
                },
            },
        }
    }
}

fn default_tdma_overlap() -> u8 {
    2
}

fn default_true() -> bool {
    true
}

fn default_lbt_max_retries() -> u8 {
    4
}

fn default_lbt_backoff_max_ms() -> u16 {
    400
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SimConfig {
    pub region: RegionConfig,
    pub phy: PhyPreset,
    #[serde(default)]
    pub enable_fsk_local: bool,
    #[serde(default)]
    pub enable_cad_wake: bool,
    #[serde(default)]
    pub enable_adaptive_phy: bool,
    #[serde(default = "default_true")]
    pub enable_uplink_ack: bool,
    #[serde(default = "default_true")]
    pub enable_cell_tdma: bool,
    #[serde(default = "default_tdma_overlap")]
    pub tdma_overlap_beacons: u8,
    /// Standalone architectural investigation flag (kept outside Optuna):
    /// models `HilltopAnchor`s on SX1302/SX1303 multi-channel/multi-SF LoRaWAN concentrators
    /// (simultaneous RX across all channels/SFs, still half-duplex on TX & `check_tx_legal`-gated).
    #[serde(default)]
    pub enable_concentrator_anchors: bool,
    /// Optional partial-deployment percentage (`0..=100`, default `0`) of `HilltopAnchor`s
    /// equipped with SX1302 concentrators. When `0` and `enable_concentrator_anchors == true`,
    /// treated as `100%`. Spatially strided across hilltop anchors via `is_hilltop_concentrator`.
    #[serde(default)]
    pub concentrator_anchor_pct: u8,
    /// Opt-in 1-RTT 20-cell IBLT set reconciliation for inter-anchor sync (`false` by default).
    #[serde(default)]
    pub enable_iblt_sync: bool,
    /// Opt-in GF(256) RLNC coded parity chunks on multi-chunk `DataBundle` broadcasts (`false` by default).
    #[serde(default)]
    pub enable_rlnc_broadcast: bool,
    pub enable_sack_rlnc: bool,
    #[serde(skip)]
    pub coalesce_schedule: meshanthrope_core::agent::CoalesceSchedule,
    pub enable_ma_coalesce: bool,
    pub enable_eu_sf7_upshift: bool,
    #[serde(default)]
    pub enable_eu_ma_split_ch: bool,
    /// Opt-in EU868 `h1.7` dual-cell frequency reuse (`869.4625` / `869.5875 MHz`) + 2-slot
    /// Jump-Stay rotating inter-anchor sync on single-radio SX1262 (default: false).
    #[serde(default)]
    pub enable_eu_h17_dual_cell: bool,
    /// Opt-in SX1262 CAD Listen-Before-Talk (LBT) before non-beacon TX (default: false).
    #[serde(default)]
    pub enable_lbt_cad: bool,
    #[serde(default = "default_lbt_max_retries")]
    pub lbt_max_retries: u8,
    #[serde(default = "default_lbt_backoff_max_ms")]
    pub lbt_backoff_max_ms: u16,
    /// Phase 0A: Opt-in scope-filtered `SyncCursorReq`, anchor downlink `DataBundle`s, and
    /// scope-filtered inter-anchor `Iblt20` (`0x64`) / Rateless IBLT (`0x65`). Default: `false`.
    #[serde(default)]
    pub enable_scoped_sync: bool,
    /// Phase 0A Arm B: Opt-in integer-only Rateless IBLT (`0x65`) when `enable_scoped_sync` is on.
    #[serde(default)]
    pub enable_rateless_iblt: bool,
    /// Opt-in distance-2 RF interference graph coloring for hilltop beacon slot offsets (`false` by default).
    #[serde(default)]
    pub enable_graph_color_beacons: bool,
    pub beacon_interval_s: u64,
    #[serde(default)]
    pub profiles: RoleTuningProfileSet,
}

impl SimConfig {
    /// Effective concentrator deployment percentage (`0..=100`).
    pub fn effective_concentrator_pct(&self) -> u8 {
        if self.concentrator_anchor_pct > 0 {
            self.concentrator_anchor_pct.min(100)
        } else if self.enable_concentrator_anchors {
            100
        } else {
            0
        }
    }

    /// Single source of truth for whether `node_idx` is an SX1302 concentrator hilltop anchor.
    /// Uses evenly strided selection across all `RepeaterHilltop` nodes so partial deployments
    /// (e.g., 10%, 25%, 75%, 90%) are spatially distributed rather than clustered.
    pub fn is_hilltop_concentrator(&self, scenario: &Scenario, node_idx: usize) -> bool {
        let pct = self.effective_concentrator_pct();
        if pct == 0 || node_idx >= scenario.nodes.len() {
            return false;
        }
        if scenario.nodes[node_idx].role != NodeRole::RepeaterHilltop {
            return false;
        }
        if pct >= 100 {
            return true;
        }
        let total = scenario
            .nodes
            .iter()
            .filter(|n| n.role == NodeRole::RepeaterHilltop)
            .count();
        if total == 0 {
            return false;
        }
        let rank = scenario.nodes[..node_idx]
            .iter()
            .filter(|n| n.role == NodeRole::RepeaterHilltop)
            .count();
        let k = (((total * pct as usize) + 50) / 100).clamp(1, total);
        ((rank + 1) * k) / total > (rank * k) / total
    }

    /// Compute `(slot_i, total)` for a hilltop anchor's beacon schedule.
    /// When `enable_graph_color_beacons` is `false`, returns `fallback_slot` unchanged.
    /// When `true`, runs greedy distance-2 RF interference graph coloring over all
    /// `RepeaterHilltop` nodes (conflicting if `< 5 km` apart or sharing any node within
    /// `3.5 km`) and orders beacon slots by color group to maximize temporal separation.
    pub fn hilltop_beacon_slot(
        &self,
        scenario: &Scenario,
        node_idx: usize,
        fallback_slot: Option<(usize, usize)>,
    ) -> Option<(usize, usize)> {
        if !self.enable_graph_color_beacons {
            return fallback_slot;
        }
        let hilltops: Vec<usize> = scenario
            .nodes
            .iter()
            .enumerate()
            .filter_map(|(i, n)| (n.role == NodeRole::RepeaterHilltop).then_some(i))
            .collect();
        let m = hilltops.len();
        let my_pos = hilltops.iter().position(|&i| i == node_idx)?;
        if m <= 1 {
            return Some((0, m.max(1)));
        }
        // Build distance-2 interference adjacency matrix
        let mut adj = vec![vec![false; m]; m];
        for a in 0..m {
            for b in (a + 1)..m {
                let na = &scenario.nodes[hilltops[a]];
                let nb = &scenario.nodes[hilltops[b]];
                let dx = na.x_m - nb.x_m;
                let dy = na.y_m - nb.y_m;
                let mut conflict = (dx * dx + dy * dy) < (5_000.0 * 5_000.0);
                if !conflict {
                    for nd in &scenario.nodes {
                        if nd.role == NodeRole::RepeaterHilltop {
                            continue;
                        }
                        let da2 = (nd.x_m - na.x_m).powi(2) + (nd.y_m - na.y_m).powi(2);
                        let db2 = (nd.x_m - nb.x_m).powi(2) + (nd.y_m - nb.y_m).powi(2);
                        if da2 < (3_500.0 * 3_500.0) && db2 < (3_500.0 * 3_500.0) {
                            conflict = true;
                            break;
                        }
                    }
                }
                if conflict {
                    adj[a][b] = true;
                    adj[b][a] = true;
                }
            }
        }
        // Welsh-Powell greedy graph coloring (highest degree first)
        let mut order: Vec<usize> = (0..m).collect();
        order.sort_by(|&a, &b| {
            let da = adj[a].iter().filter(|&&x| x).count();
            let db = adj[b].iter().filter(|&&x| x).count();
            db.cmp(&da).then_with(|| a.cmp(&b))
        });
        let mut color = vec![usize::MAX; m];
        for &u in &order {
            let mut used = vec![false; m];
            for v in 0..m {
                if adj[u][v] && color[v] < m {
                    used[color[v]] = true;
                }
            }
            color[u] = used.iter().position(|&u_used| !u_used).unwrap_or(0);
        }
        // Interleave nodes by color class so different colors occupy distant slots
        let mut colored_order: Vec<usize> = (0..m).collect();
        colored_order.sort_by_key(|&u| (color[u], u));
        let slot_i = colored_order
            .iter()
            .position(|&u| u == my_pos)
            .unwrap_or(my_pos);
        Some((slot_i, m))
    }

    pub fn for_region(region: RegionConfig, phy: PhyPreset) -> Self {
        let profiles = RoleTuningProfileSet::for_region(region);
        Self {
            region,
            phy,
            enable_fsk_local: false,
            enable_cad_wake: false,
            enable_adaptive_phy: false,
            enable_uplink_ack: true,
            enable_cell_tdma: true,
            tdma_overlap_beacons: 2,
            enable_concentrator_anchors: false,
            concentrator_anchor_pct: 0,
            enable_iblt_sync: true,
            enable_rlnc_broadcast: false,
            enable_sack_rlnc: true,
            coalesce_schedule: match region {
                RegionConfig::Us915 => meshanthrope_core::agent::CoalesceSchedule::PostBeaconSlot,
                RegionConfig::Eu868 => meshanthrope_core::agent::CoalesceSchedule::NextBeaconEpoch,
            },
            enable_ma_coalesce: region == RegionConfig::Us915,
            enable_eu_sf7_upshift: false,
            enable_eu_ma_split_ch: false,
            enable_eu_h17_dual_cell: false,
            enable_lbt_cad: false,
            lbt_max_retries: 4,
            lbt_backoff_max_ms: 400,
            enable_scoped_sync: true,
            enable_rateless_iblt: false,
            enable_graph_color_beacons: false,
            beacon_interval_s: profiles.anchor_always_on.beacon_interval_s,
            profiles,
        }
    }
}

impl Default for SimConfig {
    fn default() -> Self {
        Self {
            region: RegionConfig::Us915,
            phy: PhyPreset::ShortFast,
            enable_fsk_local: false,
            enable_cad_wake: false,
            enable_adaptive_phy: false,
            enable_uplink_ack: true,
            enable_cell_tdma: true,
            tdma_overlap_beacons: 2,
            enable_concentrator_anchors: false,
            concentrator_anchor_pct: 0,
            enable_iblt_sync: false,
            enable_rlnc_broadcast: false,
            enable_sack_rlnc: true,
            coalesce_schedule: meshanthrope_core::agent::CoalesceSchedule::Immediate,
            enable_ma_coalesce: false,
            enable_eu_sf7_upshift: false,
            enable_eu_ma_split_ch: false,
            enable_eu_h17_dual_cell: false,
            enable_lbt_cad: false,
            lbt_max_retries: 4,
            lbt_backoff_max_ms: 400,
            enable_scoped_sync: true,
            enable_rateless_iblt: true,
            enable_graph_color_beacons: false,
            beacon_interval_s: 55,
            profiles: RoleTuningProfileSet::for_region(RegionConfig::Us915),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TxFlash {
    pub src: usize,
    pub dst: Option<usize>,
    pub kind: String, // "beacon" | "p0" | "p1" | "p2" | "sync" | "flood" | "ferry"
    pub collided: bool,
    pub radius_m: f32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TickFrame {
    pub time_s: u32,
    pub util_pct: f32,
    pub delivery_ratio_pct: f32,
    pub airtime_p0_ms: u64,
    pub airtime_p1_ms: u64,
    pub airtime_p2_ms: u64,
    pub airtime_ctrl_ms: u64,
    pub collisions_total: u64,
    pub active_txs: Vec<TxFlash>,
    /// Positions `[x_m, y_m]` of mobile nodes (ATAK + Ferries) at this tick.
    pub mobile_positions: Vec<(usize, f32, f32)>,
    /// Genuine per-second average convergence % across active nodes at this tick.
    pub avg_convergence_pct: f32,
    /// Genuine per-second new client convergence % (0..100).
    pub new_client_convergence_pct: f32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProtocolSummary {
    pub protocol: ProtocolKind,
    pub label: String,
    pub channel_util_pct: f64,
    pub beacon_airtime_pct: f64,
    pub delivery_ratio_pct: f64,
    pub p0_pdr_pct: f64,
    pub p1_pdr_pct: f64,
    pub p2_pdr_pct: f64,
    pub p95_latency_ms: u64,
    pub new_client_catchup_ms: Option<u64>,
    pub new_client_catchup_95_ms: Option<u64>,
    pub dead_zone_recovery_pct: f64,
    pub rooftop_reconstruction_pct: f64,
    pub rooftop_min_pct: f64,
    pub rooftop_max_pct: f64,
    pub shadowed_indoor_reconstruction_pct: f64,
    pub time_to_convergence_p50_ms: u64,
    pub time_to_convergence_p95_ms: u64,
    pub leaf_mah_per_day: f64,
    pub repeater_mah_per_day: f64,
    pub total_tx_count: u64,
    pub collisions: u64,
    pub legal_tx_violations: u64,
    pub rf_compliance_violations: u64,
    pub legal_tx_blocked: u64,
    pub spam_rejected: u64,
    pub airtime_p0_ms: u64,
    pub airtime_p1_ms: u64,
    pub airtime_p2_ms: u64,
    pub airtime_ctrl_ms: u64,
    #[serde(default)]
    pub phy_mismatch_drops: u64,
    #[serde(default)]
    pub targeted_phy_mismatch_drops: u64,
    /// Delivery % strictly over append-only / RPC messages (excluding latest-wins `POSITION_APP`/`NODEINFO_APP`).
    #[serde(default)]
    pub msg_pdr_pct: f64,
    /// Latest-wins state freshness %: fraction of leaf nodes holding the latest `POSITION_APP` / `NODEINFO_APP` per active origin.
    #[serde(default)]
    pub state_fresh_pct: f64,
    /// Useful unique deliveries (immutable messages + latest-wins state) per second of total RF airtime.
    #[serde(default)]
    pub goodput_per_toa_s: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProtocolRunResult {
    pub summary: ProtocolSummary,
    pub ticks: Vec<TickFrame>,
    /// Per-observer freshness lag in seconds (`node_freshness_s[u][v]`):
    /// `0..=N` = lag behind peer `v`'s latest event (0 = completely fresh),
    /// `-1` = unreconstructed (peer `v` sent data, `u` received none),
    /// `-2` = peer `v` originated no events.
    pub node_freshness_s: Vec<Vec<i16>>,
    /// Per-node overall % of legit mesh events reconstructed (`0..=100`).
    pub node_reconstructed_pct: Vec<u8>,
    /// Optional scoped delivery & freshness report, populated only when
    /// read-only `AudienceMetadata` is provided to `SimEther`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scoped_score: Option<ScopedScoreReport>,
    /// Optional passive awake-pair loss diagnostics (`MA-44`), populated only when requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pair_loss: Option<crate::loss_diagnostics::PairLossReport>,
    /// Optional causal sleep & catch-up report (`MA-46`), populated only when a
    /// [`crate::causal_sleep::UserActionSchedule`] is supplied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catchup_report: Option<crate::causal_sleep::CatchUpReport>,
    /// Optional passive two-record XOR repair opportunity report (`MA-45`), populated only when requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repair_opportunities: Option<crate::repair_observer::RepairOpportunityReport>,
}

/// Self-describing SHA-256 scenario digests attached to campaign manifests (`MA-48`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioDigests {
    pub exogenous: String,
    pub inventory: String,
    pub workload: String,
}

/// Optional observers and causal sleep controls passed to [`run_head_to_head_with_campaign_options`].
pub struct HeadToHeadCampaignOptions<'a> {
    pub audience: Option<&'a AudienceMetadata>,
    pub sample_ticks_ms: &'a [u64],
    pub collect_traces: bool,
    pub collect_pair_loss: bool,
    pub repair_observer_cfg: Option<&'a crate::repair_observer::RepairObserverConfig>,
    pub schedule: Option<&'a crate::causal_sleep::UserActionSchedule>,
    pub compare_awake_control: bool,
    /// Skip `ManagedFlooding` and `MeshCore` runs when iterating rapidly on `AnchorBeaconed`
    /// (reuse archived baseline summaries for the unchanged reference protocols).
    pub only_anchor: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HeadToHeadResult {
    pub config: SimConfig,
    pub duration_s: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terrain_source: Option<crate::terrain::TerrainSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scenario_digests: Option<ScenarioDigests>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_only: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub causal_absence_2h: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_summaries: Option<Vec<ProtocolSummary>>,
    pub runs: Vec<ProtocolRunResult>,
}

impl HeadToHeadResult {
    pub(crate) fn new(config: SimConfig, duration_s: u64, runs: Vec<ProtocolRunResult>) -> Self {
        Self {
            config,
            duration_s,
            seed: None,
            terrain_source: None,
            git_commit: None,
            scenario_digests: None,
            public_only: None,
            baseline_mode: None,
            causal_absence_2h: None,
            control_summaries: None,
            runs,
        }
    }
}

#[derive(Clone)]
pub(crate) struct LiveTickSnapshot {
    pub delivery_ratio_pct: f32,
    pub avg_convergence_pct: f32,
    pub new_client_convergence_pct: f32,
    pub airtime_p0_ms: u64,
    pub airtime_p1_ms: u64,
    pub airtime_p2_ms: u64,
    pub airtime_ctrl_ms: u64,
    pub collisions_total: u64,
}

fn build_agents_for_protocol(
    proto: ProtocolKind,
    scenario: &Scenario,
    cfg: &SimConfig,
) -> Vec<Box<dyn SimProtocolAgent>> {
    build_agents_for_protocol_with_audience(proto, scenario, cfg, None)
}

fn build_agents_for_protocol_with_audience(
    proto: ProtocolKind,
    scenario: &Scenario,
    cfg: &SimConfig,
    audience: Option<&AudienceMetadata>,
) -> Vec<Box<dyn SimProtocolAgent>> {
    build_builtin_assignment_with_audience(
        scenario,
        cfg,
        &vec![proto; scenario.nodes.len()],
        audience,
    )
}

fn build_builtin_assignment(
    scenario: &Scenario,
    cfg: &SimConfig,
    protocols: &[ProtocolKind],
) -> Vec<Box<dyn SimProtocolAgent>> {
    build_builtin_assignment_with_audience(scenario, cfg, protocols, None)
}

fn build_builtin_assignment_with_audience(
    scenario: &Scenario,
    cfg: &SimConfig,
    protocols: &[ProtocolKind],
    _audience: Option<&AudienceMetadata>,
) -> Vec<Box<dyn SimProtocolAgent>> {
    let repeaters: Vec<_> = scenario
        .nodes
        .iter()
        .zip(protocols)
        .filter(|(node, protocol)| {
            **protocol == ProtocolKind::AnchorBeaconed && node.role == NodeRole::RepeaterHilltop
        })
        .map(|(node, _)| node.id)
        .collect();
    scenario
        .nodes
        .iter()
        .zip(protocols)
        .map(|(nd, protocol)| -> Box<dyn SimProtocolAgent> {
            match protocol {
                ProtocolKind::ExperimentalMeshtastic => {
                    let role = if nd.role == NodeRole::RepeaterHilltop {
                        meshtastic_forwarding::Role::Router
                    } else {
                        meshtastic_forwarding::Role::Client
                    };
                    let channel = crate::agents::meshtastic_channel::Channel::new(
                        b"simulation",
                        crate::agents::meshtastic_channel::Psk::Aes128([7; 16]),
                    );
                    Box::new(
                        ExperimentalMeshtasticAgent::new(
                            nd.node_uid,
                            nd.join_time_ms,
                            scenario.duration_ms,
                            cfg.region,
                            cfg.phy.to_modulation(),
                            role,
                        )
                        .with_channel(channel),
                    )
                }
                ProtocolKind::ManagedFlooding => Box::new(ManagedFloodingAgent::for_node(
                    nd,
                    scenario.duration_ms,
                    cfg,
                )),
                ProtocolKind::MeshCore => {
                    Box::new(MeshCoreAgent::for_node(nd, scenario.duration_ms, cfg))
                }
                ProtocolKind::AnchorBeaconed => {
                    let slot = repeaters
                        .iter()
                        .position(|id| *id == nd.id)
                        .map(|i| (i, repeaters.len()));
                    let local_mask = if cfg.enable_scoped_sync && !nd.subscribed_scopes.is_empty() {
                        let mut m = meshanthrope_core::iblt::ScopeMask64::EMPTY;
                        for &s in &nd.subscribed_scopes {
                            m.insert(s);
                        }
                        m
                    } else {
                        meshanthrope_core::iblt::ScopeMask64::ALL
                    };
                    Box::new(AnchorBeaconedSimAgent::for_node_with_scope_mask(
                        nd, scenario, cfg, slot, local_mask,
                    ))
                }
            }
        })
        .collect()
}

/// A complete execution assignment for one world. Adapters can replace individual
/// agents while retaining the per-node protocol's radio and power accounting.
pub struct ExecutionPlan {
    pub label: String,
    protocols: Vec<ProtocolKind>,
    agents: Vec<Box<dyn SimProtocolAgent>>,
    tunnel_members: Vec<usize>,
    passive_nodes: Vec<usize>,
}

impl ExecutionPlan {
    pub fn new(label: String, nodes: Vec<(ProtocolKind, Box<dyn SimProtocolAgent>)>) -> Self {
        let (protocols, agents) = nodes.into_iter().unzip();
        Self {
            label,
            protocols,
            agents,
            tunnel_members: Vec::new(),
            passive_nodes: Vec::new(),
        }
    }

    pub fn with_passive_nodes(
        mut self,
        nodes: &[usize],
        silent: bool,
    ) -> Result<Self, &'static str> {
        if nodes.iter().any(|index| *index >= self.agents.len()) {
            return Err("passive node index is outside the scenario");
        }
        self.agents = self
            .agents
            .into_iter()
            .enumerate()
            .map(|(index, agent)| {
                if nodes.contains(&index) {
                    Box::new(crate::agents::workload_passive::WorkloadPassive { agent, silent })
                        as Box<dyn SimProtocolAgent>
                } else {
                    agent
                }
            })
            .collect();
        self.passive_nodes = nodes.to_vec();
        Ok(self)
    }

    /// Place Meshanthrope endpoints on a shared, one-relay Meshtastic carrier.
    pub fn meshtastic_tunnel(
        label: String,
        scenario: &Scenario,
        cfg: &SimConfig,
        members: &[usize],
    ) -> Result<Self, &'static str> {
        if members.is_empty() || members.iter().any(|index| *index >= scenario.nodes.len()) {
            return Err("tunnel members must be valid scenario node indices");
        }
        if scenario
            .events
            .iter()
            .any(|event| (0x8000_0000..0xff00_0000).contains(&event.event_id))
        {
            return Err("workload event IDs overlap the tunnel packet ID range");
        }
        let protocols = vec![ProtocolKind::ExperimentalMeshtastic; scenario.nodes.len()];
        let carriers = build_builtin_assignment(scenario, cfg, &protocols);
        let repeaters: Vec<_> = scenario
            .nodes
            .iter()
            .filter(|node| members.contains(&node.id) && node.role == NodeRole::RepeaterHilltop)
            .map(|node| node.id)
            .collect();
        let mut inner_cfg = cfg.clone();
        inner_cfg.enable_adaptive_phy = false;
        inner_cfg.enable_fsk_local = false;
        let agents = carriers
            .into_iter()
            .zip(&scenario.nodes)
            .map(|(carrier, node)| {
                if !members.contains(&node.id) {
                    return carrier;
                }
                let slot = repeaters
                    .iter()
                    .position(|id| *id == node.id)
                    .map(|i| (i, repeaters.len()));
                let inner = AnchorBeaconedSimAgent::for_node(node, scenario, &inner_cfg, slot);
                let channel = crate::agents::meshtastic_channel::Channel::new(
                    b"simulation",
                    crate::agents::meshtastic_channel::Psk::Aes128([7; 16]),
                );
                Box::new(crate::agents::meshtastic_tunnel::MeshtasticTunnel::new(
                    Box::new(inner),
                    carrier,
                    channel,
                    node.node_uid,
                    cfg.region.default_freq_hz(),
                    cfg.phy.to_modulation(),
                )) as Box<dyn SimProtocolAgent>
            })
            .collect();
        Ok(Self {
            label,
            protocols,
            agents,
            tunnel_members: members.to_vec(),
            passive_nodes: Vec::new(),
        })
    }

    pub fn built_in(
        label: String,
        scenario: &Scenario,
        cfg: &SimConfig,
        protocols: Vec<ProtocolKind>,
    ) -> Result<Self, &'static str> {
        if protocols.len() != scenario.nodes.len() {
            return Err("execution plan must assign one backend per scenario node");
        }
        let agents = build_builtin_assignment(scenario, cfg, &protocols);
        Ok(Self {
            label,
            protocols,
            agents,
            tunnel_members: Vec::new(),
            passive_nodes: Vec::new(),
        })
    }
}

#[derive(Serialize)]
pub struct ExecutionRun {
    pub label: String,
    pub node_protocols: Vec<ProtocolKind>,
    pub result: ProtocolRunResult,
    pub tunnel_members: Vec<usize>,
    pub passive_nodes: Vec<usize>,
    pub passive_transmissions: u64,
    pub tunnel_forwarding: Option<TunnelForwarding>,
}

#[derive(Default, Serialize)]
pub struct TunnelForwarding {
    pub originated: u64,
    pub paired_relays: u64,
    pub plain_relays: u64,
    pub unexpected_hop_fields: u64,
}

/// Evaluate standalone or paired assignments on the same workload and RF configuration.
/// Each assignment owns its own agents and RF event state.
pub fn run_execution_plans(
    terrain: &TerrainGrid,
    scenario: &Scenario,
    cfg: &SimConfig,
    plans: Vec<ExecutionPlan>,
) -> Result<Vec<ExecutionRun>, &'static str> {
    if scenario.nodes.is_empty()
        || plans
            .iter()
            .any(|plan| plan.protocols.len() != scenario.nodes.len())
    {
        return Err("execution plans require one backend per node in a nonempty scenario");
    }
    let (base_rssi, base_snr) = compute_rf_matrices_flat(terrain, scenario, cfg, 0);
    let mobile_indices: Vec<_> = scenario
        .nodes
        .iter()
        .filter(|node| !node.waypoints.is_empty())
        .map(|node| node.id)
        .collect();
    let mobile_patches = Arc::new(precompute_mobile_buckets(
        terrain,
        scenario,
        cfg,
        &mobile_indices,
    ));

    Ok(plans
        .into_par_iter()
        .map(|plan| {
            let mut forwarding = TunnelForwarding::default();
            let mut passive_transmissions = 0;
            let mut observe = |index: usize, bytes: &[u8]| {
                if plan.passive_nodes.contains(&index) {
                    passive_transmissions += 1;
                }
                if plan.tunnel_members.is_empty() {
                    return;
                }
                let Ok(header) = meshtastic_forwarding::Header::decode(bytes) else {
                    return;
                };
                if !(0x8000_0000..0xff00_0000).contains(&header.id) {
                    return;
                }
                let paired = plan.tunnel_members.contains(&index);
                let origin = header.origin == scenario.nodes[index].node_uid;
                if header.hop_start() != 1 || header.hop_limit() != u8::from(origin) {
                    forwarding.unexpected_hop_fields += 1;
                }
                if origin {
                    forwarding.originated += 1;
                } else if paired {
                    forwarding.paired_relays += 1;
                } else {
                    forwarding.plain_relays += 1;
                }
            };
            let mut result = SimEther::run(
                plan.protocols[0],
                terrain,
                scenario,
                cfg,
                base_rssi.clone(),
                base_snr.clone(),
                mobile_indices.clone(),
                Arc::clone(&mobile_patches),
                plan.agents,
                plan.protocols.clone(),
                (!plan.tunnel_members.is_empty() || !plan.passive_nodes.is_empty())
                    .then_some(&mut observe as &mut dyn FnMut(usize, &[u8])),
            );
            result.summary.label.clone_from(&plan.label);
            ExecutionRun {
                label: plan.label,
                node_protocols: plan.protocols,
                result,
                tunnel_forwarding: (!plan.tunnel_members.is_empty()).then_some(forwarding),
                tunnel_members: plan.tunnel_members,
                passive_nodes: plan.passive_nodes,
                passive_transmissions,
            }
        })
        .collect())
}

/// Run one backend on the same RF model used by the head-to-head comparison.
/// The experimental Meshtastic backend uses a public simulation-only PSK.
pub fn run_protocol(
    proto: ProtocolKind,
    terrain: &TerrainGrid,
    scenario: &Scenario,
    cfg: &SimConfig,
) -> ProtocolRunResult {
    let agents = build_agents_for_protocol(proto, scenario, cfg);
    SimEther::run_agents(proto, terrain, scenario, cfg, agents)
}

/// Run a single protocol while collecting full post-hoc Parquet trace tables.
pub fn run_protocol_with_trace(
    proto: ProtocolKind,
    terrain: &TerrainGrid,
    scenario: &Scenario,
    cfg: &SimConfig,
) -> (ProtocolRunResult, crate::parquet_report::SimTraceCollector) {
    let agents = build_agents_for_protocol(proto, scenario, cfg);
    let mut trace = crate::parquet_report::SimTraceCollector::new();
    let res = SimEther::run_agents_with_trace(proto, terrain, scenario, cfg, agents, &mut trace);
    (res, trace)
}

/// Run a single protocol while collecting full post-hoc Parquet trace tables and optional
/// read-only scoped/extended metrics.
pub fn run_protocol_with_trace_and_audience(
    proto: ProtocolKind,
    terrain: &TerrainGrid,
    scenario: &Scenario,
    cfg: &SimConfig,
    audience: &AudienceMetadata,
    sample_ticks_ms: &[u64],
) -> (ProtocolRunResult, crate::parquet_report::SimTraceCollector) {
    let agents = build_agents_for_protocol_with_audience(proto, scenario, cfg, Some(audience));
    let mut trace = crate::parquet_report::SimTraceCollector::new();
    let res = SimEther::run_agents_with_trace_and_audience(
        proto,
        terrain,
        scenario,
        cfg,
        agents,
        &mut trace,
        audience,
        sample_ticks_ms,
    );
    (res, trace)
}

/// Run a single protocol with the strictly passive `MA-45` two-record XOR repair observer.
pub fn run_protocol_with_repair_observer(
    proto: ProtocolKind,
    terrain: &TerrainGrid,
    scenario: &Scenario,
    cfg: &SimConfig,
    audience: Option<&AudienceMetadata>,
    observer_cfg: crate::repair_observer::RepairObserverConfig,
) -> ProtocolRunResult {
    let agents = build_agents_for_protocol_with_audience(proto, scenario, cfg, audience);
    let mut observer = crate::repair_observer::RepairOpportunityObserver::new(
        proto,
        scenario,
        audience,
        observer_cfg,
    );
    SimEther::run_agents_with_repair_observer(
        proto,
        terrain,
        scenario,
        cfg,
        agents,
        audience,
        &[],
        &mut observer,
    )
}

/// Run all three protocols head-to-head with the strictly passive `MA-45` repair observer.
pub fn run_head_to_head_with_repair_observer(
    terrain: &TerrainGrid,
    scenario: &Scenario,
    cfg: &SimConfig,
    audience: Option<&AudienceMetadata>,
    observer_cfg: &crate::repair_observer::RepairObserverConfig,
) -> HeadToHeadResult {
    let (base_rssi, base_snr) = compute_rf_matrices_flat(terrain, scenario, cfg, 0);
    let mobile_indices: Vec<usize> = scenario
        .nodes
        .iter()
        .filter(|nd| !nd.waypoints.is_empty())
        .map(|nd| nd.id)
        .collect();
    let mobile_patches = Arc::new(precompute_mobile_buckets(
        terrain,
        scenario,
        cfg,
        &mobile_indices,
    ));

    let runs: Vec<ProtocolRunResult> = [
        ProtocolKind::ManagedFlooding,
        ProtocolKind::MeshCore,
        ProtocolKind::AnchorBeaconed,
    ]
    .into_par_iter()
    .map(|proto| {
        let agents = build_agents_for_protocol_with_audience(proto, scenario, cfg, audience);
        let mut observer = crate::repair_observer::RepairOpportunityObserver::new(
            proto,
            scenario,
            audience,
            observer_cfg.clone(),
        );
        SimEther::run_with_repair_observer(
            proto,
            terrain,
            scenario,
            cfg,
            base_rssi.clone(),
            base_snr.clone(),
            mobile_indices.clone(),
            Arc::clone(&mobile_patches),
            agents,
            vec![proto; scenario.nodes.len()],
            audience,
            &[],
            &mut observer,
        )
    })
    .collect();

    HeadToHeadResult::new(cfg.clone(), scenario.duration_ms / 1000, runs)
}

/// Run all three protocols head-to-head while collecting full post-hoc Parquet trace tables
/// AND read-only scoped/extended metrics (sharing precomputed RF terrain matrices).
pub fn run_head_to_head_with_traces_and_audience(
    terrain: &TerrainGrid,
    scenario: &Scenario,
    cfg: &SimConfig,
    audience: &AudienceMetadata,
    sample_ticks_ms: &[u64],
) -> (
    HeadToHeadResult,
    Vec<(ProtocolKind, crate::parquet_report::SimTraceCollector)>,
) {
    let (base_rssi, base_snr) = compute_rf_matrices_flat(terrain, scenario, cfg, 0);
    let mobile_indices: Vec<usize> = scenario
        .nodes
        .iter()
        .filter(|nd| !nd.waypoints.is_empty())
        .map(|nd| nd.id)
        .collect();
    let mobile_patches = Arc::new(precompute_mobile_buckets(
        terrain,
        scenario,
        cfg,
        &mobile_indices,
    ));

    let pairs: Vec<(ProtocolRunResult, crate::parquet_report::SimTraceCollector)> = [
        ProtocolKind::ManagedFlooding,
        ProtocolKind::MeshCore,
        ProtocolKind::AnchorBeaconed,
    ]
    .into_par_iter()
    .map(|proto| {
        let agents = build_agents_for_protocol_with_audience(proto, scenario, cfg, Some(audience));
        let mut trace = crate::parquet_report::SimTraceCollector::new();
        let res = SimEther::run_with_trace_and_audience(
            proto,
            terrain,
            scenario,
            cfg,
            base_rssi.clone(),
            base_snr.clone(),
            mobile_indices.clone(),
            Arc::clone(&mobile_patches),
            agents,
            vec![proto; scenario.nodes.len()],
            &mut trace,
            Some(audience),
            sample_ticks_ms,
        );
        (res, trace)
    })
    .collect();

    let mut runs = Vec::with_capacity(pairs.len());
    let mut traces = Vec::with_capacity(pairs.len());
    for (run, trace) in pairs {
        let proto = run.summary.protocol;
        runs.push(run);
        traces.push((proto, trace));
    }

    (
        HeadToHeadResult::new(cfg.clone(), scenario.duration_ms / 1000, runs),
        traces,
    )
}

/// Run all three protocols head-to-head while collecting full post-hoc Parquet trace tables
/// for each protocol (sharing precomputed RF terrain matrices).
pub fn run_head_to_head_with_traces(
    terrain: &TerrainGrid,
    scenario: &Scenario,
    cfg: &SimConfig,
) -> (
    HeadToHeadResult,
    Vec<(ProtocolKind, crate::parquet_report::SimTraceCollector)>,
) {
    let pairs: Vec<(ProtocolRunResult, crate::parquet_report::SimTraceCollector)> = [
        ProtocolKind::ManagedFlooding,
        ProtocolKind::MeshCore,
        ProtocolKind::AnchorBeaconed,
    ]
    .into_par_iter()
    .map(|proto| run_protocol_with_trace(proto, terrain, scenario, cfg))
    .collect();

    let mut runs = Vec::with_capacity(pairs.len());
    let mut traces = Vec::with_capacity(pairs.len());
    for (run, trace) in pairs {
        let proto = run.summary.protocol;
        runs.push(run);
        traces.push((proto, trace));
    }

    (
        HeadToHeadResult::new(cfg.clone(), scenario.duration_ms / 1000, runs),
        traces,
    )
}

/// Run all three protocols head-to-head over the exact same scenario, terrain,
/// read-only [`AudienceMetadata`], and sampling ticks.
pub fn run_head_to_head_with_audience(
    terrain: &TerrainGrid,
    scenario: &Scenario,
    cfg: &SimConfig,
    audience: &AudienceMetadata,
    sample_ticks_ms: &[u64],
) -> HeadToHeadResult {
    run_comparison(terrain, scenario, cfg, Some(audience), sample_ticks_ms)
}

/// Run a single protocol with a protocol-neutral [`crate::causal_sleep::UserActionSchedule`].
pub fn run_protocol_with_schedule(
    proto: ProtocolKind,
    terrain: &TerrainGrid,
    scenario: &Scenario,
    cfg: &SimConfig,
    audience: Option<&AudienceMetadata>,
    sample_ticks_ms: &[u64],
    schedule: &crate::causal_sleep::UserActionSchedule,
) -> ProtocolRunResult {
    let agents = build_agents_for_protocol_with_audience(proto, scenario, cfg, audience);
    SimEther::run_agents_with_schedule(
        proto,
        terrain,
        scenario,
        cfg,
        agents,
        audience,
        sample_ticks_ms,
        schedule,
    )
}

/// Run all three protocols head-to-head with the exact same immutable
/// [`crate::causal_sleep::UserActionSchedule`], leaving legacy runs unchanged.
pub fn run_head_to_head_with_schedule(
    terrain: &TerrainGrid,
    scenario: &Scenario,
    cfg: &SimConfig,
    audience: Option<&AudienceMetadata>,
    sample_ticks_ms: &[u64],
    schedule: &crate::causal_sleep::UserActionSchedule,
) -> HeadToHeadResult {
    let (base_rssi, base_snr) = compute_rf_matrices_flat(terrain, scenario, cfg, 0);
    let mobile_indices: Vec<usize> = scenario
        .nodes
        .iter()
        .filter(|nd| !nd.waypoints.is_empty())
        .map(|nd| nd.id)
        .collect();
    let mobile_patches = Arc::new(precompute_mobile_buckets(
        terrain,
        scenario,
        cfg,
        &mobile_indices,
    ));

    let runs: Vec<ProtocolRunResult> = [
        ProtocolKind::ManagedFlooding,
        ProtocolKind::MeshCore,
        ProtocolKind::AnchorBeaconed,
    ]
    .into_par_iter()
    .map(|proto| {
        let agents = build_agents_for_protocol_with_audience(proto, scenario, cfg, audience);
        SimEther::run_with_schedule(
            proto,
            terrain,
            scenario,
            cfg,
            base_rssi.clone(),
            base_snr.clone(),
            mobile_indices.clone(),
            Arc::clone(&mobile_patches),
            agents,
            vec![proto; scenario.nodes.len()],
            audience,
            sample_ticks_ms,
            schedule,
        )
    })
    .collect();

    HeadToHeadResult::new(cfg.clone(), scenario.duration_ms / 1000, runs)
}

/// Run all three protocols with `schedule` alongside their paired always-awake controls
/// and populate `catchup_report.battery_mah_delta = scheduled.leaf_mah_per_day - control.leaf_mah_per_day`.
pub fn run_head_to_head_with_schedule_vs_control(
    terrain: &TerrainGrid,
    scenario: &Scenario,
    cfg: &SimConfig,
    audience: Option<&AudienceMetadata>,
    sample_ticks_ms: &[u64],
    schedule: &crate::causal_sleep::UserActionSchedule,
) -> (HeadToHeadResult, HeadToHeadResult) {
    let mut scheduled =
        run_head_to_head_with_schedule(terrain, scenario, cfg, audience, sample_ticks_ms, schedule);
    let control = run_comparison(terrain, scenario, cfg, audience, sample_ticks_ms);
    for (sched_run, ctrl_run) in scheduled.runs.iter_mut().zip(&control.runs) {
        if let Some(report) = sched_run.catchup_report.as_mut() {
            report.battery_mah_delta =
                Some(sched_run.summary.leaf_mah_per_day - ctrl_run.summary.leaf_mah_per_day);
        }
    }
    (scheduled, control)
}

/// Run all three protocols head-to-head over the exact same scenario and terrain.
pub fn run_head_to_head(
    terrain: &TerrainGrid,
    scenario: &Scenario,
    cfg: &SimConfig,
) -> HeadToHeadResult {
    run_comparison(terrain, scenario, cfg, None, &[])
}

fn run_comparison(
    terrain: &TerrainGrid,
    scenario: &Scenario,
    cfg: &SimConfig,
    audience: Option<&AudienceMetadata>,
    sample_ticks_ms: &[u64],
) -> HeadToHeadResult {
    let (base_rssi, base_snr) = compute_rf_matrices_flat(terrain, scenario, cfg, 0);
    let mobile_indices: Vec<usize> = scenario
        .nodes
        .iter()
        .filter(|nd| !nd.waypoints.is_empty())
        .map(|nd| nd.id)
        .collect();
    let mobile_patches = Arc::new(precompute_mobile_buckets(
        terrain,
        scenario,
        cfg,
        &mobile_indices,
    ));

    let runs: Vec<ProtocolRunResult> = [
        ProtocolKind::ManagedFlooding,
        ProtocolKind::MeshCore,
        ProtocolKind::AnchorBeaconed,
    ]
    .into_par_iter()
    .map(|proto| {
        let agents = build_agents_for_protocol_with_audience(proto, scenario, cfg, audience);
        SimEther::run_with_audience(
            proto,
            terrain,
            scenario,
            cfg,
            base_rssi.clone(),
            base_snr.clone(),
            mobile_indices.clone(),
            Arc::clone(&mobile_patches),
            agents,
            vec![proto; scenario.nodes.len()],
            audience,
            sample_ticks_ms,
        )
    })
    .collect();

    HeadToHeadResult::new(cfg.clone(), scenario.duration_ms / 1000, runs)
}

/// Run all three protocols in a single parallel pass per protocol with any combination of
/// trace collection, read-only audience scoring, passive `MA-45` repair observer, and `MA-46`
/// causal sleep schedule (plus optional paired always-awake control for `battery_mah_delta`).
pub fn run_head_to_head_with_campaign_options(
    terrain: &TerrainGrid,
    scenario: &Scenario,
    cfg: &SimConfig,
    opts: &HeadToHeadCampaignOptions<'_>,
) -> (
    HeadToHeadResult,
    Option<Vec<(ProtocolKind, crate::parquet_report::SimTraceCollector)>>,
) {
    let (base_rssi, base_snr) = compute_rf_matrices_flat(terrain, scenario, cfg, 0);
    let mobile_indices: Vec<usize> = scenario
        .nodes
        .iter()
        .filter(|nd| !nd.waypoints.is_empty())
        .map(|nd| nd.id)
        .collect();
    let mobile_patches = Arc::new(precompute_mobile_buckets(
        terrain,
        scenario,
        cfg,
        &mobile_indices,
    ));

    let active_protocols: &[ProtocolKind] = if opts.only_anchor {
        &[ProtocolKind::AnchorBeaconed]
    } else {
        &[
            ProtocolKind::ManagedFlooding,
            ProtocolKind::MeshCore,
            ProtocolKind::AnchorBeaconed,
        ]
    };

    let pairs: Vec<(
        ProtocolRunResult,
        Option<crate::parquet_report::SimTraceCollector>,
    )> = active_protocols
        .par_iter()
        .copied()
        .map(|proto| {
            let agents =
                build_agents_for_protocol_with_audience(proto, scenario, cfg, opts.audience);
            let mut trace = opts
                .collect_traces
                .then(crate::parquet_report::SimTraceCollector::new);
            let mut repair_observer = opts.repair_observer_cfg.map(|rcfg| {
                crate::repair_observer::RepairOpportunityObserver::new(
                    proto,
                    scenario,
                    opts.audience,
                    rcfg.clone(),
                )
            });
            let mut pair_loss_observer = opts.collect_pair_loss.then(|| {
                crate::loss_diagnostics::StreamingPairLossObserver::new(proto, opts.audience)
            });
            let mut res = SimEther::run_with_observers_and_schedule(
                proto,
                terrain,
                scenario,
                cfg,
                base_rssi.clone(),
                base_snr.clone(),
                mobile_indices.clone(),
                Arc::clone(&mobile_patches),
                agents,
                vec![proto; scenario.nodes.len()],
                trace.as_mut(),
                opts.audience,
                opts.sample_ticks_ms,
                opts.schedule,
                repair_observer.as_mut(),
                pair_loss_observer.as_mut(),
            );
            if let Some(pl) = pair_loss_observer {
                res.pair_loss = Some(pl.into_report());
            }
            (res, trace)
        })
        .collect();

    let mut runs = Vec::with_capacity(pairs.len());
    let mut traces = opts.collect_traces.then(|| Vec::with_capacity(pairs.len()));
    for (run, trace) in pairs {
        let proto = run.summary.protocol;
        runs.push(run);
        if let (Some(ts), Some(t)) = (traces.as_mut(), trace) {
            ts.push((proto, t));
        }
    }

    let mut h2h = HeadToHeadResult::new(cfg.clone(), scenario.duration_ms / 1000, runs);
    if opts.compare_awake_control && opts.schedule.is_some() {
        let control_runs: Vec<ProtocolRunResult> = active_protocols
            .par_iter()
            .copied()
            .map(|proto| {
                let agents =
                    build_agents_for_protocol_with_audience(proto, scenario, cfg, opts.audience);
                SimEther::run_with_audience(
                    proto,
                    terrain,
                    scenario,
                    cfg,
                    base_rssi.clone(),
                    base_snr.clone(),
                    mobile_indices.clone(),
                    Arc::clone(&mobile_patches),
                    agents,
                    vec![proto; scenario.nodes.len()],
                    opts.audience,
                    opts.sample_ticks_ms,
                )
            })
            .collect();
        let mut ctrl_summaries = Vec::with_capacity(control_runs.len());
        for (sched_run, ctrl_run) in h2h.runs.iter_mut().zip(&control_runs) {
            if let Some(report) = sched_run.catchup_report.as_mut() {
                report.battery_mah_delta =
                    Some(sched_run.summary.leaf_mah_per_day - ctrl_run.summary.leaf_mah_per_day);
            }
            ctrl_summaries.push(ctrl_run.summary.clone());
        }
        h2h.control_summaries = Some(ctrl_summaries);
    }

    (h2h, traces)
}

/// Precomputed RF pathloss & mobility matrices shared across an entire batch of
/// `AnchorBeaconed` evaluations (zero DEM/RF recomputation per trial).
pub struct PrecomputedScenario {
    base_rssi: Vec<f32>,
    base_snr: Vec<f32>,
    mobile_indices: Vec<usize>,
    mobile_patches: Arc<Vec<crate::sim_ether::MobileBucketPatch>>,
}

pub fn precompute_scenario(
    terrain: &TerrainGrid,
    scenario: &Scenario,
    base_cfg: &SimConfig,
) -> PrecomputedScenario {
    let (base_rssi, base_snr) = compute_rf_matrices_flat(terrain, scenario, base_cfg, 0);
    let mobile_indices: Vec<usize> = scenario
        .nodes
        .iter()
        .filter(|nd| !nd.waypoints.is_empty())
        .map(|nd| nd.id)
        .collect();
    let mobile_patches = Arc::new(precompute_mobile_buckets(
        terrain,
        scenario,
        base_cfg,
        &mobile_indices,
    ));
    PrecomputedScenario {
        base_rssi,
        base_snr,
        mobile_indices,
        mobile_patches,
    }
}

/// Evaluate a batch of `AnchorBeaconed` candidate configs in parallel over precomputed RF matrices.
pub fn run_anchor_batch_precomputed(
    terrain: &TerrainGrid,
    scenario: &Scenario,
    pre: &PrecomputedScenario,
    cfgs: &[SimConfig],
) -> Vec<ProtocolSummary> {
    cfgs.par_iter()
        .map(|cfg| {
            let agents = build_agents_for_protocol(ProtocolKind::AnchorBeaconed, scenario, cfg);
            SimEther::run_summary_only(
                ProtocolKind::AnchorBeaconed,
                terrain,
                scenario,
                cfg,
                pre.base_rssi.clone(),
                pre.base_snr.clone(),
                pre.mobile_indices.clone(),
                Arc::clone(&pre.mobile_patches),
                agents,
                vec![ProtocolKind::AnchorBeaconed; scenario.nodes.len()],
            )
        })
        .collect()
}

/// Evaluate a batch of `AnchorBeaconed` candidate configs in parallel with optional scoped audience
/// scoring (for `BatchEval --cohorts` / `--cohorts-burst`).
pub fn run_anchor_batch_precomputed_with_audience(
    terrain: &TerrainGrid,
    scenario: &Scenario,
    pre: &PrecomputedScenario,
    cfgs: &[SimConfig],
    audience: Option<&AudienceMetadata>,
) -> Vec<ProtocolRunResult> {
    cfgs.par_iter()
        .map(|cfg| {
            let agents = build_agents_for_protocol(ProtocolKind::AnchorBeaconed, scenario, cfg);
            let mut res = SimEther::run_with_audience(
                ProtocolKind::AnchorBeaconed,
                terrain,
                scenario,
                cfg,
                pre.base_rssi.clone(),
                pre.base_snr.clone(),
                pre.mobile_indices.clone(),
                Arc::clone(&pre.mobile_patches),
                agents,
                vec![ProtocolKind::AnchorBeaconed; scenario.nodes.len()],
                audience,
                &[],
            );
            res.ticks.clear();
            res
        })
        .collect()
}
