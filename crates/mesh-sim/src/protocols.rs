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
use meshanthrope_core::agent::{
    AnchorAgentConfig, ChunkParityMode, CoalesceSchedule, InterAnchorReconcileMode,
    RegionalChannelPlan,
};
use meshanthrope_core::reconcile::NodeRoleKind;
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

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SimReconcileMode {
    Negentropy,
    UnfilteredIblt20,
    ScopedIblt20,
    RatelessIblt,
}

impl SimReconcileMode {
    pub const fn to_core(self) -> InterAnchorReconcileMode {
        match self {
            Self::Negentropy => InterAnchorReconcileMode::Negentropy,
            Self::UnfilteredIblt20 => InterAnchorReconcileMode::UnfilteredIblt20,
            Self::ScopedIblt20 => InterAnchorReconcileMode::ScopedIblt20,
            Self::RatelessIblt => InterAnchorReconcileMode::RatelessIblt,
        }
    }

    pub const fn from_core(mode: InterAnchorReconcileMode) -> Self {
        match mode {
            InterAnchorReconcileMode::Negentropy => Self::Negentropy,
            InterAnchorReconcileMode::UnfilteredIblt20 => Self::UnfilteredIblt20,
            InterAnchorReconcileMode::ScopedIblt20 => Self::ScopedIblt20,
            InterAnchorReconcileMode::RatelessIblt => Self::RatelessIblt,
        }
    }

    pub const fn uses_iblt(self) -> bool {
        !matches!(self, Self::Negentropy)
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SimChunkParityMode {
    None,
    XorFec,
    RlncBroadcast,
}

impl SimChunkParityMode {
    pub const fn to_core(self) -> ChunkParityMode {
        match self {
            Self::None => ChunkParityMode::None,
            Self::XorFec => ChunkParityMode::XorFec,
            Self::RlncBroadcast => ChunkParityMode::RlncBroadcast,
        }
    }

    pub const fn from_core(mode: ChunkParityMode) -> Self {
        match mode {
            ChunkParityMode::None => Self::None,
            ChunkParityMode::XorFec => Self::XorFec,
            ChunkParityMode::RlncBroadcast => Self::RlncBroadcast,
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SimChannelPlan {
    Us915Fhss,
    Eu868H17Single,
    Eu868H17MaSplit125k,
    Eu868H17DualCell125k,
}

impl SimChannelPlan {
    pub const fn to_core(self) -> RegionalChannelPlan {
        match self {
            Self::Us915Fhss => RegionalChannelPlan::Us915Fhss,
            Self::Eu868H17Single => RegionalChannelPlan::Eu868H17Single,
            Self::Eu868H17MaSplit125k => RegionalChannelPlan::Eu868H17MaSplit125k,
            Self::Eu868H17DualCell125k => RegionalChannelPlan::Eu868H17DualCell125k,
        }
    }

    pub const fn from_core(plan: RegionalChannelPlan) -> Self {
        match plan {
            RegionalChannelPlan::Us915Fhss => Self::Us915Fhss,
            RegionalChannelPlan::Eu868H17Single => Self::Eu868H17Single,
            RegionalChannelPlan::Eu868H17MaSplit125k => Self::Eu868H17MaSplit125k,
            RegionalChannelPlan::Eu868H17DualCell125k => Self::Eu868H17DualCell125k,
        }
    }

    pub const fn default_for_region(region: RegionConfig) -> Self {
        match region {
            RegionConfig::Us915 => Self::Us915Fhss,
            RegionConfig::Eu868 => Self::Eu868H17Single,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum SimCoalesceSchedule {
    #[default]
    Immediate,
    #[serde(alias = "next_beacon_epoch", alias = "next_beacon")]
    NextBeacon,
    #[serde(alias = "post_beacon_slot", alias = "post_beacon")]
    PostBeacon,
}

impl SimCoalesceSchedule {
    pub const fn to_core(self) -> CoalesceSchedule {
        match self {
            Self::Immediate => CoalesceSchedule::Immediate,
            Self::NextBeacon => CoalesceSchedule::NextBeaconEpoch,
            Self::PostBeacon => CoalesceSchedule::PostBeaconSlot,
        }
    }

    pub const fn from_core(s: CoalesceSchedule) -> Self {
        match s {
            CoalesceSchedule::Immediate => Self::Immediate,
            CoalesceSchedule::NextBeaconEpoch => Self::NextBeacon,
            CoalesceSchedule::PostBeaconSlot => Self::PostBeacon,
        }
    }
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
    /// Optional canonical parity mode override (takes precedence over legacy `enable_xor_fec`,
    /// rejecting conflicting explicit combinations at validation boundaries).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunk_parity_mode: Option<SimChunkParityMode>,
    /// Optional canonical inter-anchor reconciliation mode override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconcile_mode: Option<SimReconcileMode>,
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

fn default_ferry_sync_interval_ms() -> u64 {
    18_000
}

fn default_alligator_cooldown_ms() -> u64 {
    30_000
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
    #[serde(default = "default_ferry_sync_interval_ms")]
    pub ferry_sync_interval_ms: u64,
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
    #[serde(default = "default_alligator_cooldown_ms")]
    pub alligator_cooldown_ms: u64,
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
    /// Regional defaults derived directly from `meshanthrope_core::agent::AnchorAgentConfig`
    /// (`default_us915` / `default_eu868` — single regional preset SSOT).
    pub fn for_region(region: RegionConfig) -> Self {
        let base = match region {
            RegionConfig::Us915 => {
                AnchorAgentConfig::default_us915(0, 0, NodeRoleKind::HilltopAnchor)
            }
            RegionConfig::Eu868 => {
                AnchorAgentConfig::default_eu868(0, 0, NodeRoleKind::HilltopAnchor)
            }
        };
        let pull_backoff_ms = match region {
            RegionConfig::Us915 => 180,
            RegionConfig::Eu868 => 140,
        };
        Self {
            anchor_always_on: AnchorAlwaysOnProfile {
                beacon_interval_s: base.beacon_interval_s,
                inter_anchor_sync_interval_s: base.inter_anchor_sync_interval_s,
                bundle_max_items_per_frame: base.bundle_max_items_per_frame,
                bundle_burst_cap: base.bundle_burst_cap,
                disc_dwell_ms: base.disc_dwell_ms,
                p2_suppress_util_pct: base.p2_suppress_util_pct,
                neg_mode1_split_k: base.neg_mode1_split_k,
                enable_inter_anchor_state_sync: base.enable_inter_anchor_state_sync,
                state_sync_max_items: base.state_sync_max_items,
                enable_fast_backbone: base.enable_fast_backbone,
                backbone_phy_mode: base.backbone_phy_mode,
                backbone_period_ms: base.backbone_period_ms,
                backbone_window_ms: base.backbone_window_ms,
                enable_sync_circuit: base.enable_sync_circuit,
                circuit_p2_suppress_util_pct: base.circuit_p2_suppress_util_pct,
                enable_compact_bundle: base.enable_compact_bundle,
                enable_xor_fec: base.chunk_parity_mode == ChunkParityMode::XorFec,
                enable_iblt_sync: base.reconcile_mode.uses_iblt(),
                chunk_parity_mode: None,
                reconcile_mode: None,
                immediate_flush_delay_ms: base.immediate_flush_delay_ms,
            },
            micro_anchor_proxy: MicroAnchorProxyProfile {
                upstream_sync_interval_s: base.upstream_sync_interval_s,
                pull_backoff_ms,
                max_cached_items: 256,
                max_bundle_burst: base.ma_bundle_burst_cap,
                micro_anchor_coalesce_delay_ms: base.micro_anchor_coalesce_delay_ms,
                micro_pull_min_interval_ms: base.micro_pull_min_interval_ms,
                ma_reply_cooldown_ms: base.ma_reply_cooldown_ms,
                ma_suppress_when_hilltop_heard: base.ma_suppress_when_hilltop_heard,
                ferry_sync_interval_ms: base.ferry_sync_interval_ms,
            },
            leaf_handheld_battery: LeafHandheldBatteryProfile {
                wor_cad_interval_ms: 3_500,
                slotted_rx_stride: 1,
                cursor_backoff_base_ms: base.cursor_backoff_base_ms,
                cursor_backoff_snr_scale_ms: base.cursor_backoff_snr_scale_ms,
                anchor_hyst_db: f32::from(base.anchor_hyst_db_x4) / 4.0,
                uplink_retry_limit: base.uplink_retry_limit,
                p2_defer_backoff_ms: base.p2_defer_backoff_ms,
                direct_p2p_snr_margin_db: f32::from(base.direct_p2p_snr_margin_db_x4) / 4.0,
                cad_wake_window_ms: base.cad_wake_window_ms,
                cad_wake_cooldown_ms: base.cad_wake_cooldown_ms,
                active_chat_hold_ms: base.active_chat_hold_ms,
                leaf_slot_rx_window_ms: base.leaf_slot_rx_window_ms,
                adaptive_phy_snr_margin_qdb: base.adaptive_phy_snr_margin_qdb,
                alligator_cooldown_ms: base.alligator_cooldown_ms,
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
    /// Canonical mutually-exclusive inter-anchor set-reconciliation wire mode.
    #[serde(default = "default_reconcile_mode")]
    pub reconcile_mode: SimReconcileMode,
    /// Canonical mutually-exclusive multi-chunk `DataBundle` parity mode (`None | XorFec | RlncBroadcast`).
    #[serde(default = "default_chunk_parity_mode")]
    pub chunk_parity_mode: SimChunkParityMode,
    /// Independent SACK-driven 1-TX GF(256) IDNC coded repair (composable with any `chunk_parity_mode`).
    pub enable_sack_rlnc: bool,
    #[serde(default, with = "coalesce_schedule_serde")]
    pub coalesce_schedule: meshanthrope_core::agent::CoalesceSchedule,
    pub enable_ma_coalesce: bool,
    /// Independent EU868 short-range adaptive link PHY upshift to SF7 (`Eu868` only).
    pub enable_eu_sf7_upshift: bool,
    /// Canonical mutually-exclusive regional channel plan (`Us915Fhss` or `Eu868H17*`).
    #[serde(default = "default_channel_plan")]
    pub channel_plan: SimChannelPlan,
    /// Opt-in SX1262 CAD Listen-Before-Talk (LBT) before non-beacon TX (default: false).
    #[serde(default)]
    pub enable_lbt_cad: bool,
    #[serde(default = "default_lbt_max_retries")]
    pub lbt_max_retries: u8,
    #[serde(default = "default_lbt_backoff_max_ms")]
    pub lbt_backoff_max_ms: u16,
    /// Phase 0A: Independent opt-in scope-filtered `SyncCursorReq` and anchor downlink filtering.
    #[serde(default)]
    pub enable_scoped_sync: bool,
    /// Opt-in distance-2 RF interference graph coloring for hilltop beacon slot offsets (`false` by default).
    #[serde(default)]
    pub enable_graph_color_beacons: bool,
    pub beacon_interval_s: u64,
    #[serde(default)]
    pub profiles: RoleTuningProfileSet,
}

fn default_reconcile_mode() -> SimReconcileMode {
    SimReconcileMode::UnfilteredIblt20
}

fn default_chunk_parity_mode() -> SimChunkParityMode {
    SimChunkParityMode::None
}

fn default_channel_plan() -> SimChannelPlan {
    SimChannelPlan::Us915Fhss
}

mod coalesce_schedule_serde {
    use super::SimCoalesceSchedule;
    use meshanthrope_core::agent::CoalesceSchedule;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(val: &CoalesceSchedule, s: S) -> Result<S::Ok, S::Error> {
        SimCoalesceSchedule::from_core(*val).serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<CoalesceSchedule, D::Error> {
        SimCoalesceSchedule::deserialize(d).map(SimCoalesceSchedule::to_core)
    }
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

    /// Validate simulator configuration against the single `meshanthrope_core::agent::AnchorAgentConfig::validate`
    /// SSOT plus explicit range checks and `RoleTuningProfileSet` internal consistency.
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=3).contains(&self.tdma_overlap_beacons) {
            return Err(format!(
                "invalid field tdma_overlap_beacons={}: must be in 1..=3",
                self.tdma_overlap_beacons
            ));
        }
        if !(1..=8).contains(&self.lbt_max_retries) {
            return Err(format!(
                "invalid field lbt_max_retries={}: must be in 1..=8",
                self.lbt_max_retries
            ));
        }
        if !(80..=2_000).contains(&self.lbt_backoff_max_ms) {
            return Err(format!(
                "invalid field lbt_backoff_max_ms={}: must be in 80..=2000",
                self.lbt_backoff_max_ms
            ));
        }
        if self.concentrator_anchor_pct > 100 {
            return Err(format!(
                "invalid field concentrator_anchor_pct={}: must be in 0..=100",
                self.concentrator_anchor_pct
            ));
        }
        if let Some(prof_parity) = self.profiles.anchor_always_on.chunk_parity_mode {
            if self.profiles.anchor_always_on.enable_xor_fec
                && prof_parity != SimChunkParityMode::XorFec
            {
                return Err(format!(
                    "conflicting profile fields: profiles.anchor_always_on.chunk_parity_mode={prof_parity:?} conflicts with legacy enable_xor_fec=true"
                ));
            }
            if prof_parity != self.chunk_parity_mode {
                return Err(format!(
                    "conflicting fields: SimConfig.chunk_parity_mode={:?} conflicts with profiles.anchor_always_on.chunk_parity_mode={prof_parity:?}",
                    self.chunk_parity_mode
                ));
            }
        }
        if let Some(prof_rec) = self.profiles.anchor_always_on.reconcile_mode {
            if self.profiles.anchor_always_on.enable_iblt_sync && !prof_rec.uses_iblt() {
                return Err(format!(
                    "conflicting profile fields: profiles.anchor_always_on.reconcile_mode={prof_rec:?} conflicts with legacy enable_iblt_sync=true"
                ));
            }
            if prof_rec != self.reconcile_mode {
                return Err(format!(
                    "conflicting fields: SimConfig.reconcile_mode={:?} conflicts with profiles.anchor_always_on.reconcile_mode={prof_rec:?}",
                    self.reconcile_mode
                ));
            }
        }
        let mut probe = match self.region {
            RegionConfig::Us915 => {
                AnchorAgentConfig::default_us915(0, 0, NodeRoleKind::HilltopAnchor)
            }
            RegionConfig::Eu868 => {
                AnchorAgentConfig::default_eu868(0, 0, NodeRoleKind::HilltopAnchor)
            }
        };
        probe.base_phy = self.phy.to_modulation();
        probe.channel_plan = self.channel_plan.to_core();
        probe.reconcile_mode = self.reconcile_mode.to_core();
        probe.chunk_parity_mode = self.chunk_parity_mode.to_core();
        probe.enable_scoped_sync = self.enable_scoped_sync;
        probe.enable_eu_sf7_upshift = self.enable_eu_sf7_upshift;
        probe
            .into_validated()
            .map(|_| ())
            .map_err(|err| format!("invalid SimConfig ({err:?})"))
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
            reconcile_mode: SimReconcileMode::ScopedIblt20,
            chunk_parity_mode: SimChunkParityMode::None,
            enable_sack_rlnc: true,
            coalesce_schedule: match region {
                RegionConfig::Us915 => meshanthrope_core::agent::CoalesceSchedule::PostBeaconSlot,
                RegionConfig::Eu868 => meshanthrope_core::agent::CoalesceSchedule::NextBeaconEpoch,
            },
            enable_ma_coalesce: region == RegionConfig::Us915,
            enable_eu_sf7_upshift: false,
            channel_plan: SimChannelPlan::default_for_region(region),
            enable_lbt_cad: false,
            lbt_max_retries: 4,
            lbt_backoff_max_ms: 400,
            enable_scoped_sync: true,
            enable_graph_color_beacons: false,
            beacon_interval_s: profiles.anchor_always_on.beacon_interval_s,
            profiles,
        }
    }
}

impl Default for SimConfig {
    fn default() -> Self {
        let profiles = RoleTuningProfileSet::for_region(RegionConfig::Us915);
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
            reconcile_mode: SimReconcileMode::RatelessIblt,
            chunk_parity_mode: SimChunkParityMode::None,
            enable_sack_rlnc: true,
            coalesce_schedule: meshanthrope_core::agent::CoalesceSchedule::Immediate,
            enable_ma_coalesce: false,
            enable_eu_sf7_upshift: false,
            channel_plan: SimChannelPlan::Us915Fhss,
            enable_lbt_cad: false,
            lbt_max_retries: 4,
            lbt_backoff_max_ms: 400,
            enable_scoped_sync: true,
            enable_graph_color_beacons: false,
            beacon_interval_s: profiles.anchor_always_on.beacon_interval_s,
            profiles,
        }
    }
}

/// Single-boundary JSON schema for `mesh-sim batch-eval` candidates (and Optuna trials).
///
/// Accepts both the canonical algebraic enums (`reconcile_mode`, `chunk_parity_mode`,
/// `channel_plan`) and legacy boolean flags (`enable_iblt_sync`, `enable_rateless_iblt`,
/// `enable_rlnc_broadcast`, `enable_eu_ma_split_ch`, `enable_eu_h17_dual_cell`), translating
/// legacy fields once at deserialization and explicitly rejecting conflicting old/new fields
/// or illegal PHY/channel-plan combinations with field-specific diagnostics.
#[derive(Clone, Debug, Deserialize)]
pub struct BatchCandidateSpec {
    #[serde(default)]
    pub id: usize,
    #[serde(default = "default_true")]
    pub enable_cell_tdma: bool,
    #[serde(default = "default_tdma_overlap")]
    pub tdma_overlap_beacons: u8,
    #[serde(default = "default_true")]
    pub enable_uplink_ack: bool,
    #[serde(default)]
    pub enable_adaptive_phy: bool,
    #[serde(default)]
    pub enable_fsk_local: bool,
    #[serde(default)]
    pub enable_cad_wake: bool,
    #[serde(default)]
    pub reconcile_mode: Option<SimReconcileMode>,
    #[serde(default)]
    pub chunk_parity_mode: Option<SimChunkParityMode>,
    #[serde(default)]
    pub channel_plan: Option<SimChannelPlan>,
    #[serde(default)]
    pub enable_iblt_sync: Option<bool>,
    #[serde(default)]
    pub enable_rlnc_broadcast: Option<bool>,
    #[serde(default)]
    pub enable_scoped_sync: Option<bool>,
    #[serde(default)]
    pub enable_rateless_iblt: Option<bool>,
    #[serde(default = "default_true")]
    pub enable_sack_rlnc: bool,
    #[serde(default)]
    pub coalesce_mode: SimCoalesceSchedule,
    #[serde(default)]
    pub enable_ma_coalesce: bool,
    #[serde(default)]
    pub enable_eu_sf7_upshift: bool,
    #[serde(default)]
    pub enable_eu_ma_split_ch: Option<bool>,
    #[serde(default)]
    pub enable_eu_h17_dual_cell: Option<bool>,
    #[serde(default)]
    pub enable_lbt_cad: bool,
    #[serde(default = "default_lbt_max_retries")]
    pub lbt_max_retries: u8,
    #[serde(default = "default_lbt_backoff_max_ms")]
    pub lbt_backoff_max_ms: u16,
    #[serde(default)]
    pub enable_graph_color_beacons: bool,
    pub profiles: RoleTuningProfileSet,
}

impl BatchCandidateSpec {
    /// Resolve and validate a `BatchCandidateSpec` into a canonical `SimConfig`.
    /// Preserves explicit `"enable_scoped_sync": false` so contradictory combinations
    /// (e.g. `enable_scoped_sync=false` with `reconcile_mode=rateless_iblt`) fail closed.
    pub fn into_sim_config(
        self,
        region: RegionConfig,
        phy: PhyPreset,
    ) -> Result<SimConfig, String> {
        // 1. Resolve `enable_scoped_sync` identically to CLI: omitted (`None`) defaults to `true`,
        //    explicit `Some(false)` is preserved verbatim so contradictory modes fail closed.
        let enable_scoped_sync = self.enable_scoped_sync.unwrap_or(true);
        let reconcile_mode = resolve_reconcile_mode(
            self.reconcile_mode,
            self.profiles.anchor_always_on.reconcile_mode,
            enable_scoped_sync,
            self.enable_iblt_sync,
            self.enable_rateless_iblt,
            self.profiles.anchor_always_on.enable_iblt_sync,
        )?;

        // 2. Resolve `chunk_parity_mode`
        let chunk_parity_mode = resolve_chunk_parity_mode(
            self.chunk_parity_mode,
            self.profiles.anchor_always_on.chunk_parity_mode,
            self.enable_rlnc_broadcast,
            self.profiles.anchor_always_on.enable_xor_fec,
        )?;

        // 3. Resolve `channel_plan`
        let channel_plan = resolve_channel_plan(
            region,
            self.channel_plan,
            self.enable_eu_ma_split_ch,
            self.enable_eu_h17_dual_cell,
        )?;

        // Canonicalize legacy booleans inside `profiles.anchor_always_on` from resolved enums.
        let mut profiles = self.profiles;
        profiles.anchor_always_on.enable_xor_fec = chunk_parity_mode == SimChunkParityMode::XorFec;
        profiles.anchor_always_on.enable_iblt_sync = reconcile_mode.uses_iblt();

        let cfg = SimConfig {
            region,
            phy,
            enable_cell_tdma: self.enable_cell_tdma,
            tdma_overlap_beacons: self.tdma_overlap_beacons,
            enable_concentrator_anchors: false,
            concentrator_anchor_pct: 0,
            reconcile_mode,
            chunk_parity_mode,
            enable_sack_rlnc: self.enable_sack_rlnc,
            coalesce_schedule: self.coalesce_mode.to_core(),
            enable_ma_coalesce: self.enable_ma_coalesce,
            enable_eu_sf7_upshift: self.enable_eu_sf7_upshift,
            channel_plan,
            enable_lbt_cad: self.enable_lbt_cad,
            lbt_max_retries: self.lbt_max_retries,
            lbt_backoff_max_ms: self.lbt_backoff_max_ms,
            enable_scoped_sync,
            enable_graph_color_beacons: self.enable_graph_color_beacons,
            enable_uplink_ack: self.enable_uplink_ack,
            enable_adaptive_phy: self.enable_adaptive_phy,
            enable_fsk_local: self.enable_fsk_local,
            enable_cad_wake: self.enable_cad_wake,
            beacon_interval_s: profiles.anchor_always_on.beacon_interval_s,
            profiles,
        };
        cfg.validate()?;
        Ok(cfg)
    }
}

/// Resolve a mutually exclusive positive/negative CLI boolean flag pair, rejecting when both are set.
pub fn resolve_bool_pair(
    pos: bool,
    neg: bool,
    pos_flag: &str,
    neg_flag: &str,
    default_val: bool,
) -> Result<bool, String> {
    if pos && neg {
        return Err(format!(
            "conflicting CLI flags: {pos_flag} and {neg_flag} cannot both be set"
        ));
    }
    if pos {
        Ok(true)
    } else if neg {
        Ok(false)
    } else {
        Ok(default_val)
    }
}

/// Structured CLI inputs for building and validating a `SimConfig` through the exact same
/// resolution & validation boundary as `BatchCandidateSpec`.
#[derive(Clone, Debug)]
pub struct CliSimConfigInputs {
    pub region: RegionConfig,
    pub phy: PhyPreset,
    pub fsk_local: bool,
    pub no_fsk_local: bool,
    pub cad_wake: bool,
    pub adaptive_phy: bool,
    pub no_adaptive_phy: bool,
    pub uplink_ack: bool,
    pub no_uplink_ack: bool,
    pub cell_tdma: bool,
    pub no_cell_tdma: bool,
    pub tdma_overlap: u8,
    pub concentrator_anchors: bool,
    pub concentrator_pct: u8,
    pub reconcile_mode: Option<SimReconcileMode>,
    pub chunk_parity_mode: Option<SimChunkParityMode>,
    pub channel_plan: Option<SimChannelPlan>,
    pub iblt_sync: bool,
    pub rlnc_broadcast: bool,
    pub no_sack_rlnc: bool,
    pub coalesce_mode: SimCoalesceSchedule,
    pub ma_coalesce: bool,
    pub eu_sf7_upshift: bool,
    pub eu_ma_split_ch: bool,
    pub eu_h17_dual_cell: bool,
    pub lbt_cad: bool,
    pub lbt_max_retries: u8,
    pub lbt_backoff_max_ms: u16,
    pub scoped_sync: bool,
    pub no_scoped_sync: bool,
    pub rateless_iblt: bool,
    pub no_rateless_iblt: bool,
    pub graph_color_beacons: bool,
    pub profiles: RoleTuningProfileSet,
}

/// Build and validate a `SimConfig` from CLI flags, rejecting conflicting flag pairs,
/// conflicting legacy/canonical fields, out-of-range integers, and illegal PHY/channel combos.
pub fn build_sim_config_from_cli(inputs: CliSimConfigInputs) -> Result<SimConfig, String> {
    let enable_fsk_local = resolve_bool_pair(
        inputs.fsk_local,
        inputs.no_fsk_local,
        "--fsk-local",
        "--no-fsk-local",
        false,
    )?;
    let default_adaptive_phy = match inputs.region {
        RegionConfig::Us915 => false,
        RegionConfig::Eu868 => !enable_fsk_local,
    };
    let enable_adaptive_phy = resolve_bool_pair(
        inputs.adaptive_phy,
        inputs.no_adaptive_phy,
        "--adaptive-phy",
        "--no-adaptive-phy",
        default_adaptive_phy,
    )?;
    let enable_uplink_ack = resolve_bool_pair(
        inputs.uplink_ack,
        inputs.no_uplink_ack,
        "--uplink-ack",
        "--no-uplink-ack",
        true,
    )?;
    let enable_cell_tdma = resolve_bool_pair(
        inputs.cell_tdma,
        inputs.no_cell_tdma,
        "--cell-tdma",
        "--no-cell-tdma",
        true,
    )?;
    let enable_scoped_sync = resolve_bool_pair(
        inputs.scoped_sync,
        inputs.no_scoped_sync,
        "--scoped-sync",
        "--no-scoped-sync",
        true,
    )?;
    if inputs.rateless_iblt && inputs.no_rateless_iblt {
        return Err(
            "conflicting CLI flags: --rateless-iblt and --no-rateless-iblt cannot both be set"
                .to_string(),
        );
    }
    let legacy_rateless = if inputs.rateless_iblt {
        Some(true)
    } else if inputs.no_rateless_iblt {
        Some(false)
    } else {
        None
    };

    let reconcile_mode = resolve_reconcile_mode(
        inputs.reconcile_mode,
        inputs.profiles.anchor_always_on.reconcile_mode,
        enable_scoped_sync,
        inputs.iblt_sync.then_some(true),
        legacy_rateless,
        inputs.profiles.anchor_always_on.enable_iblt_sync,
    )?;
    let chunk_parity_mode = resolve_chunk_parity_mode(
        inputs.chunk_parity_mode,
        inputs.profiles.anchor_always_on.chunk_parity_mode,
        inputs.rlnc_broadcast.then_some(true),
        inputs.profiles.anchor_always_on.enable_xor_fec,
    )?;
    let channel_plan = resolve_channel_plan(
        inputs.region,
        inputs.channel_plan,
        inputs.eu_ma_split_ch.then_some(true),
        inputs.eu_h17_dual_cell.then_some(true),
    )?;
    if inputs.concentrator_pct > 100 {
        return Err(format!(
            "invalid field --concentrator-pct={}: must be in 0..=100",
            inputs.concentrator_pct
        ));
    }
    let concentrator_anchor_pct = if inputs.concentrator_pct > 0 {
        inputs.concentrator_pct
    } else if inputs.concentrator_anchors {
        100
    } else {
        0
    };
    // Canonicalize legacy booleans inside `profiles.anchor_always_on` from resolved enums.
    let mut profiles = inputs.profiles;
    profiles.anchor_always_on.enable_xor_fec = chunk_parity_mode == SimChunkParityMode::XorFec;
    profiles.anchor_always_on.enable_iblt_sync = reconcile_mode.uses_iblt();

    let cfg = SimConfig {
        region: inputs.region,
        phy: inputs.phy,
        enable_fsk_local,
        enable_cad_wake: inputs.cad_wake,
        enable_adaptive_phy,
        enable_uplink_ack,
        enable_cell_tdma,
        tdma_overlap_beacons: inputs.tdma_overlap,
        enable_concentrator_anchors: inputs.concentrator_anchors || inputs.concentrator_pct > 0,
        concentrator_anchor_pct,
        reconcile_mode,
        chunk_parity_mode,
        enable_sack_rlnc: !inputs.no_sack_rlnc,
        coalesce_schedule: inputs.coalesce_mode.to_core(),
        enable_ma_coalesce: inputs.ma_coalesce,
        enable_eu_sf7_upshift: inputs.eu_sf7_upshift,
        channel_plan,
        enable_lbt_cad: inputs.lbt_cad,
        lbt_max_retries: inputs.lbt_max_retries,
        lbt_backoff_max_ms: inputs.lbt_backoff_max_ms,
        enable_scoped_sync,
        enable_graph_color_beacons: inputs.graph_color_beacons,
        beacon_interval_s: profiles.anchor_always_on.beacon_interval_s,
        profiles,
    };
    cfg.validate()?;
    Ok(cfg)
}

/// Resolve canonical `SimReconcileMode` from optional canonical enum + optional legacy booleans,
/// rejecting conflicting explicit combinations.
pub fn resolve_reconcile_mode(
    canonical: Option<SimReconcileMode>,
    profile_canonical: Option<SimReconcileMode>,
    enable_scoped_sync: bool,
    legacy_iblt_sync: Option<bool>,
    legacy_rateless_iblt: Option<bool>,
    profile_legacy_iblt_sync: bool,
) -> Result<SimReconcileMode, String> {
    if let (Some(c), Some(p)) = (canonical, profile_canonical) {
        if c != p {
            return Err(format!(
                "conflicting fields: reconcile_mode={c:?} conflicts with profiles.anchor_always_on.reconcile_mode={p:?}"
            ));
        }
    }
    if let Some(p) = profile_canonical {
        if profile_legacy_iblt_sync && !p.uses_iblt() {
            return Err(format!(
                "conflicting profile fields: profiles.anchor_always_on.reconcile_mode={p:?} conflicts with legacy enable_iblt_sync=true"
            ));
        }
    }
    if let Some(mode) = canonical.or(profile_canonical) {
        if let Some(rl) = legacy_rateless_iblt {
            if rl != (mode == SimReconcileMode::RatelessIblt) {
                return Err(format!(
                    "conflicting fields: reconcile_mode={mode:?} conflicts with legacy enable_rateless_iblt={rl}"
                ));
            }
        }
        if let Some(iblt) = legacy_iblt_sync {
            if iblt != mode.uses_iblt() {
                return Err(format!(
                    "conflicting fields: reconcile_mode={mode:?} conflicts with legacy enable_iblt_sync={iblt}"
                ));
            }
        }
        return Ok(mode);
    }
    let use_rateless = legacy_rateless_iblt.unwrap_or(enable_scoped_sync);
    let use_iblt = legacy_iblt_sync.unwrap_or(profile_legacy_iblt_sync);
    if use_rateless && !enable_scoped_sync {
        return Err(
            "conflicting legacy fields: enable_rateless_iblt=true requires enable_scoped_sync=true"
                .to_string(),
        );
    }
    Ok(SimReconcileMode::from_core(
        InterAnchorReconcileMode::from_legacy_flags(enable_scoped_sync, use_iblt, use_rateless),
    ))
}

/// Resolve canonical `SimChunkParityMode` from optional canonical enum + optional legacy booleans,
/// rejecting conflicting explicit combinations.
/// Top-level `canonical` cleanly overrides `profiles.anchor_always_on.enable_xor_fec`, while
/// conflicts within `profiles.anchor_always_on` or between top-level fields fail closed.
pub fn resolve_chunk_parity_mode(
    canonical: Option<SimChunkParityMode>,
    profile_canonical: Option<SimChunkParityMode>,
    legacy_rlnc_broadcast: Option<bool>,
    profile_legacy_xor_fec: bool,
) -> Result<SimChunkParityMode, String> {
    if let (Some(c), Some(p)) = (canonical, profile_canonical) {
        if c != p {
            return Err(format!(
                "conflicting fields: chunk_parity_mode={c:?} conflicts with profiles.anchor_always_on.chunk_parity_mode={p:?}"
            ));
        }
    }
    if let Some(p) = profile_canonical {
        if profile_legacy_xor_fec && p != SimChunkParityMode::XorFec {
            return Err(format!(
                "conflicting profile fields: profiles.anchor_always_on.chunk_parity_mode={p:?} conflicts with legacy enable_xor_fec=true"
            ));
        }
    }
    if let Some(mode) = canonical.or(profile_canonical) {
        if let Some(rlnc) = legacy_rlnc_broadcast {
            if rlnc != (mode == SimChunkParityMode::RlncBroadcast) {
                return Err(format!(
                    "conflicting fields: chunk_parity_mode={mode:?} conflicts with legacy enable_rlnc_broadcast={rlnc}"
                ));
            }
        }
        return Ok(mode);
    }
    let rlnc = legacy_rlnc_broadcast.unwrap_or(false);
    if rlnc && profile_legacy_xor_fec {
        return Err(
            "conflicting legacy fields: enable_rlnc_broadcast=true and profiles.anchor_always_on.enable_xor_fec=true are mutually exclusive"
                .to_string(),
        );
    }
    Ok(if rlnc {
        SimChunkParityMode::RlncBroadcast
    } else if profile_legacy_xor_fec {
        SimChunkParityMode::XorFec
    } else {
        SimChunkParityMode::None
    })
}

/// Resolve canonical `SimChannelPlan` from optional canonical enum + optional legacy booleans,
/// rejecting conflicting explicit combinations.
pub fn resolve_channel_plan(
    region: RegionConfig,
    canonical: Option<SimChannelPlan>,
    legacy_eu_ma_split_ch: Option<bool>,
    legacy_eu_h17_dual_cell: Option<bool>,
) -> Result<SimChannelPlan, String> {
    if let Some(plan) = canonical {
        if let Some(split) = legacy_eu_ma_split_ch {
            if split != (plan == SimChannelPlan::Eu868H17MaSplit125k) {
                return Err(format!(
                    "conflicting fields: channel_plan={plan:?} conflicts with legacy enable_eu_ma_split_ch={split}"
                ));
            }
        }
        if let Some(dual) = legacy_eu_h17_dual_cell {
            if dual != (plan == SimChannelPlan::Eu868H17DualCell125k) {
                return Err(format!(
                    "conflicting fields: channel_plan={plan:?} conflicts with legacy enable_eu_h17_dual_cell={dual}"
                ));
            }
        }
        return Ok(plan);
    }
    let split = legacy_eu_ma_split_ch.unwrap_or(false);
    let dual = legacy_eu_h17_dual_cell.unwrap_or(false);
    if split && dual {
        return Err(
            "conflicting legacy fields: enable_eu_ma_split_ch=true and enable_eu_h17_dual_cell=true are mutually exclusive"
                .to_string(),
        );
    }
    if dual {
        Ok(SimChannelPlan::Eu868H17DualCell125k)
    } else if split {
        Ok(SimChannelPlan::Eu868H17MaSplit125k)
    } else {
        Ok(SimChannelPlan::default_for_region(region))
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
