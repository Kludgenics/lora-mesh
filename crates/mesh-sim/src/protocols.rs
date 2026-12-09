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
    AnchorBeaconedSimAgent, ManagedFloodingAgent, MeshCoreAgent, SimProtocolAgent,
};
use crate::radio::{PhyPreset, RegionConfig};
use crate::sim_ether::{precompute_mobile_buckets, SimEther};
use crate::terrain::TerrainGrid;
use crate::workload::{NodeRole, Scenario};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;

pub use crate::sim_ether::{compute_rf_matrices, compute_rf_matrices_flat};

/// Shared MMR log ring-buffer capacity for hilltop/micro-anchors and `SyncCursorReq` delta pulls.
pub const ANCHOR_MMR_CAPACITY: usize = 512;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolKind {
    ManagedFlooding,
    MeshCore,
    AnchorBeaconed,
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
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MicroAnchorProxyProfile {
    pub upstream_sync_interval_s: u64,
    pub pull_backoff_ms: u64,
    pub max_cached_items: usize,
    pub max_bundle_burst: usize,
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
                    inter_anchor_sync_interval_s: 20,
                    bundle_max_items_per_frame: 10,
                    bundle_burst_cap: 40,
                    disc_dwell_ms: 1_100,
                    p2_suppress_util_pct: 40,
                    neg_mode1_split_k: 6,
                },
                micro_anchor_proxy: MicroAnchorProxyProfile {
                    upstream_sync_interval_s: 26,
                    pull_backoff_ms: 180,
                    max_cached_items: 256,
                    max_bundle_burst: 32,
                },
                leaf_handheld_battery: LeafHandheldBatteryProfile {
                    wor_cad_interval_ms: 3_500,
                    slotted_rx_stride: 1,
                    cursor_backoff_base_ms: 120,
                    cursor_backoff_snr_scale_ms: 15,
                    anchor_hyst_db: 5.0,
                    uplink_retry_limit: 2,
                    p2_defer_backoff_ms: 2_500,
                    direct_p2p_snr_margin_db: 4.0,
                    cad_wake_window_ms: 200,
                    cad_wake_cooldown_ms: 4_250,
                },
            },
            RegionConfig::Eu868 => Self {
                anchor_always_on: AnchorAlwaysOnProfile {
                    beacon_interval_s: 65,
                    inter_anchor_sync_interval_s: 30,
                    bundle_max_items_per_frame: 12,
                    bundle_burst_cap: 40,
                    disc_dwell_ms: 1_100,
                    p2_suppress_util_pct: 40,
                    neg_mode1_split_k: 6,
                },
                micro_anchor_proxy: MicroAnchorProxyProfile {
                    upstream_sync_interval_s: 20,
                    pull_backoff_ms: 140,
                    max_cached_items: 256,
                    max_bundle_burst: 56,
                },
                leaf_handheld_battery: LeafHandheldBatteryProfile {
                    wor_cad_interval_ms: 3_500,
                    slotted_rx_stride: 1,
                    cursor_backoff_base_ms: 40,
                    cursor_backoff_snr_scale_ms: 50,
                    anchor_hyst_db: 2.5,
                    uplink_retry_limit: 2,
                    p2_defer_backoff_ms: 1_500,
                    direct_p2p_snr_margin_db: 6.0,
                    cad_wake_window_ms: 120,
                    cad_wake_cooldown_ms: 1_250,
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
    pub beacon_interval_s: u64,
    #[serde(default)]
    pub profiles: RoleTuningProfileSet,
}

impl SimConfig {
    pub fn for_region(region: RegionConfig, phy: PhyPreset) -> Self {
        let profiles = RoleTuningProfileSet::for_region(region);
        Self {
            region,
            phy,
            enable_fsk_local: false,
            enable_cad_wake: false,
            enable_adaptive_phy: region == RegionConfig::Eu868,
            enable_uplink_ack: true,
            enable_cell_tdma: true,
            tdma_overlap_beacons: 2,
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
    /// Sum of every `AgentStats` counter across all agents (self-maintaining; see `agent_stats!`).
    pub agent_stats: std::collections::BTreeMap<String, u64>,
    /// Array counters keyed by name, each a map of wire message type -> count (non-zero only).
    pub agent_stat_arrays: std::collections::BTreeMap<String, std::collections::BTreeMap<String, u64>>,
    pub airtime_p0_ms: u64,
    pub airtime_p1_ms: u64,
    pub airtime_p2_ms: u64,
    pub airtime_ctrl_ms: u64,
    #[serde(default)]
    pub phy_mismatch_drops: u64,
    #[serde(default)]
    pub targeted_phy_mismatch_drops: u64,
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
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HeadToHeadResult {
    pub config: SimConfig,
    pub duration_s: u64,
    pub runs: Vec<ProtocolRunResult>,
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
    match proto {
        ProtocolKind::ManagedFlooding => scenario
            .nodes
            .iter()
            .map(|nd| {
                Box::new(ManagedFloodingAgent::for_node(
                    nd,
                    scenario.duration_ms,
                    cfg,
                )) as Box<dyn SimProtocolAgent>
            })
            .collect(),
        ProtocolKind::MeshCore => scenario
            .nodes
            .iter()
            .map(|nd| {
                Box::new(MeshCoreAgent::for_node(nd, scenario.duration_ms, cfg))
                    as Box<dyn SimProtocolAgent>
            })
            .collect(),
        ProtocolKind::AnchorBeaconed => {
            let rep_indices: Vec<usize> = scenario
                .nodes
                .iter()
                .filter(|nd| nd.role == NodeRole::RepeaterHilltop)
                .map(|nd| nd.id)
                .collect();
            let num_reps = rep_indices.len();
            let mut rep_slot_map = HashMap::with_capacity(num_reps);
            for (slot_i, &id) in rep_indices.iter().enumerate() {
                rep_slot_map.insert(id, (slot_i, num_reps));
            }
            scenario
                .nodes
                .iter()
                .map(|nd| {
                    let rep_slot = rep_slot_map.get(&nd.id).copied();
                    Box::new(AnchorBeaconedSimAgent::for_node(
                        nd, scenario, cfg, rep_slot,
                    )) as Box<dyn SimProtocolAgent>
                })
                .collect()
        }
    }
}

/// Run all three protocols head-to-head over the exact same scenario and terrain.
pub fn run_head_to_head(
    terrain: &TerrainGrid,
    scenario: &Scenario,
    cfg: &SimConfig,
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
        let agents = build_agents_for_protocol(proto, scenario, cfg);
        SimEther::run(
            proto,
            terrain,
            scenario,
            cfg,
            base_rssi.clone(),
            base_snr.clone(),
            mobile_indices.clone(),
            Arc::clone(&mobile_patches),
            agents,
        )
    })
    .collect();

    HeadToHeadResult {
        config: cfg.clone(),
        duration_s: scenario.duration_ms / 1000,
        runs,
    }
}
