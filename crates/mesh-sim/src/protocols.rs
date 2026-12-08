//! 3-Protocol Head-to-Head Discrete-Event LoRa RF Simulator Engine.
//! Runs the exact same 200-node terrain, continuous 5 s mobility trajectories, non-cheating
//! RF physical channel (`radio.rs`), and event trace across:
//!   1. Meshtastic Managed Flooding (SNR-weighted rebroadcast delay + hop limit)
//!   2. MeshCore Repeater Source-Routing (flood-discover + cached hop path + RF Room Server poll)
//!   3. Meshanthrope Anchor-Beaconed Set Reconciliation (staggered 24/32 B beacons + MMR-Cursor /
//!      multi-hop inter-anchor Negentropy-LoRa + chunked `DATA_BUNDLE` + 1-hop `MicroAnchor` proxy
//!      + DTN P0>P1>P2 token bucket & deferred queue + 1-hop `DirectP2p` + `FerrySync` + ULP/SleepLock)
//!
//! Directly invokes `meshanthrope-core` codec, chunker/reassembler, reconciliation, DTN,
//! mailbox, `MicroAnchorProxyPolicy`, `PowerState`/`SleepLockTable`, `RendezvousState`,
//! `ulp::evaluate_ulp_beacon_check`, and `check_tx_legal`.
//!
//! Spec: `docs/01-architecture-and-reconciliation.md`, `docs/06-power-sleep-locks-amnesia-ulp-and-boards.md`,
//!       `docs/08-rf-physics-and-regulations.md`, `docs/10-prior-art-simulation-and-optuna.md`
//! Formal: `formal/alloy/lora_topology_and_bridge.als`, `formal/quint/lora_reconcile.qnt`,
//!         `crates/meshanthrope-core/src/kani_proofs.rs`

use crate::radio::{
    evaluate_reception_flat_mw, AirTransmission, NodeRadioState, PhyPreset, RegionConfig,
};
use crate::terrain::TerrainGrid;
use crate::workload::{AppEvent, AppPriority, NodeRole, Scenario};
use meshanthrope_core::codec::{
    decode_frame, encode_frame, BeaconFrame, ChunkHeader, DataBundleChunker, DataBundleHeader,
    DataBundleReassembler, FrameHeader, HeaderProfile, MsgType, SyncCursorReq, TransportAdapter,
    BEACON_EXT_LEN, BEACON_MIN_LEN, DATA_BUNDLE_HDR_LEN, MAX_INNER_MTU, NEGENTROPY_VERSION,
};
use meshanthrope_core::discovery::{
    RendezvousPhase, SignedDiscoveryAdvert, SIGNED_DISCOVERY_ADVERT_LEN,
};
use meshanthrope_core::dtn::{AirtimeBucket, DtnPriorityQueue, Priority, P2_UTIL_SUPPRESS_PCT};
use meshanthrope_core::mailbox::{insert_mailbox_generic, MailboxSlot, RecipientBloom64, RepTier};
use meshanthrope_core::persistence::{TtlLeaseMeta, WorkingCellLease, MAX_WORKING_CELL_TTL_S};
use meshanthrope_core::power::{PowerState, SleepLockKind};
use meshanthrope_core::reconcile::{
    decode_neg_mode1_with_skip, decode_neg_mode2, encode_neg_mode1_with_skip, encode_neg_mode2,
    max_mode2_ids, negentropy_mode2_wire_bytes, MicroAnchorProxyPolicy, MmrError, MmrLog, NegMode,
    NegRangeFp, NegStepAction, NegentropyStore, NodeRoleKind, SyncItem, MAX_EPOCH_TS_DELTA_MS,
};
use meshanthrope_core::ulp::{evaluate_ulp_beacon_check, UlpWakeDecision};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap};
use std::sync::Arc;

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
                    beacon_interval_s: 55,
                    inter_anchor_sync_interval_s: 8,
                    bundle_max_items_per_frame: 12,
                    bundle_burst_cap: 128,
                    disc_dwell_ms: 600,
                    p2_suppress_util_pct: 37,
                    neg_mode1_split_k: 4,
                },
                micro_anchor_proxy: MicroAnchorProxyProfile {
                    upstream_sync_interval_s: 10,
                    pull_backoff_ms: 300,
                    max_cached_items: 256,
                    max_bundle_burst: 32,
                },
                leaf_handheld_battery: LeafHandheldBatteryProfile {
                    wor_cad_interval_ms: 3_000,
                    slotted_rx_stride: 1,
                    cursor_backoff_base_ms: 80,
                    cursor_backoff_snr_scale_ms: 20,
                    anchor_hyst_db: 4.5,
                    uplink_retry_limit: 2,
                    p2_defer_backoff_ms: 2_000,
                    direct_p2p_snr_margin_db: 7.0,
                },
            },
            RegionConfig::Eu868 => Self {
                anchor_always_on: AnchorAlwaysOnProfile {
                    beacon_interval_s: 85,
                    inter_anchor_sync_interval_s: 30,
                    bundle_max_items_per_frame: 14,
                    bundle_burst_cap: 32,
                    disc_dwell_ms: 1_200,
                    p2_suppress_util_pct: 37,
                    neg_mode1_split_k: 2,
                },
                micro_anchor_proxy: MicroAnchorProxyProfile {
                    upstream_sync_interval_s: 18,
                    pull_backoff_ms: 120,
                    max_cached_items: 256,
                    max_bundle_burst: 56,
                },
                leaf_handheld_battery: LeafHandheldBatteryProfile {
                    wor_cad_interval_ms: 1_500,
                    slotted_rx_stride: 1,
                    cursor_backoff_base_ms: 100,
                    cursor_backoff_snr_scale_ms: 45,
                    anchor_hyst_db: 5.0,
                    uplink_retry_limit: 3,
                    p2_defer_backoff_ms: 2_500,
                    direct_p2p_snr_margin_db: 7.0,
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
    pub enable_fsk_local: bool,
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

impl Default for SimConfig {
    fn default() -> Self {
        Self {
            region: RegionConfig::Us915,
            phy: PhyPreset::ShortFast,
            enable_fsk_local: false,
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
    pub airtime_p0_ms: u64,
    pub airtime_p1_ms: u64,
    pub airtime_p2_ms: u64,
    pub airtime_ctrl_ms: u64,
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

#[derive(Clone, Debug)]
struct DesEvent {
    time_ms: u64,
    seq: u64,
    kind: DesEventKind,
}

#[derive(Clone, Debug)]
enum AirAction {
    AppOrigin {
        ev_idx: usize,
        is_direct_p2p: bool,
    },
    FloodRelay {
        event_idx: usize,
        hops_left: u8,
    },
    AnchorBeacon {
        repeater_idx: usize,
        beacon_seq: u16,
        head_seq: u32,
        mmr_fp: u64,
        bloom_val: u64,
        bcast_base_seq: Option<u32>,
    },
    DiscoveryAdvert {
        repeater_idx: usize,
    },
    SyncCursorReq {
        leaf_idx: usize,
        repeater_idx: usize,
        req_bytes: Vec<u8>,
        is_micro_anchor_pull: bool,
        requested_phy: PhyPreset,
    },
    DataBundleChunk {
        sender_idx: usize,
        target_idx: Option<usize>,
        is_inter_anchor: bool,
        is_micro_anchor_pull: bool,
        is_sparse_fallback: bool,
        frame_bytes: Vec<u8>,
    },
    InterAnchorNegSync {
        src_anchor: usize,
        dst_anchor: usize,
        lo_ts: u32,
        frame_bytes: Vec<u8>,
        depth: u8,
        requested_bundle_phy: Option<PhyPreset>,
    },
    InterAnchorAck {
        src_anchor: usize,
        dst_anchor: usize,
        fp: [u8; 16],
    },
    FerryNegSync {
        src_idx: usize,
        dst_idx: usize,
        lo_ts: u32,
        frame_bytes: Vec<u8>,
        depth: u8,
        requested_bundle_phy: Option<PhyPreset>,
    },
    MeshCoreRoomPollReq {
        leaf_idx: usize,
        repeater_idx: usize,
    },
    MeshCoreRoomPollResp {
        repeater_idx: usize,
        leaf_idx: usize,
        ev_indices: Vec<usize>,
    },
    LinkAck {
        dst_idx: usize,
        ev_idx: usize,
        head_seq: u32,
        is_direct_p2p: bool,
    },
}

#[derive(Clone, Debug)]
enum DesEventKind {
    AppOrigin(usize),
    AppOriginRetry {
        ev_idx: usize,
        attempt: u8,
    },
    UplinkAckCheck {
        src_idx: usize,
        ev_idx: usize,
        attempt: u8,
    },
    FloodRelay {
        event_idx: usize,
        node_idx: usize,
        hops_left: u8,
    },
    AnchorBeacon {
        repeater_idx: usize,
        beacon_seq: u16,
    },
    PostBeaconBroadcast {
        repeater_idx: usize,
        base_seq: u32,
        end_seq: u32,
        is_micro_anchor: bool,
    },
    FlushCoalescedSync {
        repeater_idx: usize,
    },
    DiscoveryBeacon {
        repeater_idx: usize,
    },
    LeafCursorSync {
        leaf_idx: usize,
        repeater_idx: usize,
        target_seq: u32,
        attempt: u8,
    },
    CursorSyncTimeout {
        leaf_idx: usize,
        repeater_idx: usize,
        target_seq: u32,
        attempt: u8,
        is_micro_anchor_pull: bool,
        sent_at_ms: u64,
    },
    MicroAnchorPull {
        leaf_idx: usize,
        micro_anchor_idx: usize,
        attempt: u8,
        is_periodic: bool,
    },
    MicroAnchorUpstreamSync {
        micro_anchor_idx: usize,
    },
    InterAnchorSync {
        src_anchor: usize,
        dst_anchor: Option<usize>,
    },
    DataBundleChunkTx {
        sender_idx: usize,
        target_idx: Option<usize>,
        is_inter_anchor: bool,
        is_micro_anchor_pull: bool,
        is_sparse_fallback: bool,
        frame_bytes: Vec<u8>,
        phy: PhyPreset,
    },
    ReleaseSleepLock {
        node_idx: usize,
        lock_kind: SleepLockKind,
    },
    ReapSleepLocks {
        node_idx: usize,
    },
    DtnDrain {
        node_idx: usize,
    },
    P2pFallbackCheck {
        src_idx: usize,
        ev_idx: usize,
    },
    DiscoveryScan {
        node_idx: usize,
    },
    FerrySync {
        ferry_idx: usize,
    },
    MeshCoreRoomPoll {
        leaf_idx: usize,
    },
    MeshCoreRoomPollRespTx {
        repeater_idx: usize,
        leaf_idx: usize,
        ev_indices: Vec<usize>,
    },
    AirEnd {
        tx: AirTransmission,
        action: AirAction,
        flash_kind: &'static str,
        flash_radius_m: f32,
    },
}

impl PartialEq for DesEvent {
    fn eq(&self, other: &Self) -> bool {
        self.time_ms == other.time_ms && self.seq == other.seq
    }
}
impl Eq for DesEvent {}
impl PartialOrd for DesEvent {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for DesEvent {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .time_ms
            .cmp(&self.time_ms)
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

/// Precompute directional flattened RSSI & SNR matrices (`n * n`, row-major) at `t_ms` using `rayon`.
pub fn compute_rf_matrices_flat(
    terrain: &TerrainGrid,
    scenario: &Scenario,
    cfg: &SimConfig,
    t_ms: u64,
) -> (Vec<f32>, Vec<f32>) {
    let n = scenario.nodes.len();
    let mut rssi = vec![-160.0f32; n * n];
    let mut snr = vec![-40.0f32; n * n];
    let freq_mhz = (cfg.region.default_freq_hz() as f64) / 1_000_000.0;
    let base_nf = cfg.phy.noise_floor_dbm(6.0);

    let positions: Vec<(f64, f64)> = scenario.nodes.iter().map(|nd| nd.pos_at(t_ms)).collect();

    let rows: Vec<Vec<(f32, f32, f32, f32)>> = (0..n)
        .into_par_iter()
        .map(|i| {
            let a = &scenario.nodes[i];
            let (ax, ay) = positions[i];
            let nf_a = base_nf + a.noise_floor_offset_db;
            let mut row = Vec::with_capacity(n - i - 1);
            for j in (i + 1)..n {
                let b = &scenario.nodes[j];
                let (bx, by) = positions[j];
                let nf_b = base_nf + b.noise_floor_offset_db;

                let lm = terrain.compute_link_metrics(
                    ax,
                    ay,
                    a.mast_m,
                    a.tx_power_dbm as f64,
                    a.antenna_gain_dbi,
                    nf_a,
                    bx,
                    by,
                    b.mast_m,
                    b.tx_power_dbm as f64,
                    b.antenna_gain_dbi,
                    nf_b,
                    freq_mhz,
                    (i as u64) * 1009 + (j as u64),
                );
                row.push((
                    lm.rssi_a_to_b_dbm as f32,
                    lm.snr_a_to_b_db as f32,
                    lm.rssi_b_to_a_dbm as f32,
                    lm.snr_b_to_a_db as f32,
                ));
            }
            row
        })
        .collect();

    for (i, row) in rows.into_iter().enumerate() {
        for (off, (r_ab, s_ab, r_ba, s_ba)) in row.into_iter().enumerate() {
            let j = i + 1 + off;
            rssi[i * n + j] = r_ab;
            snr[i * n + j] = s_ab;
            rssi[j * n + i] = r_ba;
            snr[j * n + i] = s_ba;
        }
    }
    (rssi, snr)
}

/// Precompute directional RSSI & SNR matrices at a given simulation time `t_ms`.
pub fn compute_rf_matrices(
    terrain: &TerrainGrid,
    scenario: &Scenario,
    cfg: &SimConfig,
    t_ms: u64,
) -> (Vec<Vec<f32>>, Vec<Vec<f32>>) {
    let n = scenario.nodes.len();
    let (flat_rssi, flat_snr) = compute_rf_matrices_flat(terrain, scenario, cfg, t_ms);
    let rssi = flat_rssi.chunks(n).map(|c| c.to_vec()).collect();
    let snr = flat_snr.chunks(n).map(|c| c.to_vec()).collect();
    (rssi, snr)
}

/// Precomputed mobile-link row/col patch for a single 5-second mobility bucket (`bucket >= 1`).
struct MobileBucketPatch {
    rows_rssi: Vec<f32>,
    rows_snr: Vec<f32>,
    cols_rssi: Vec<f32>,
    cols_snr: Vec<f32>,
}

fn precompute_mobile_buckets(
    terrain: &TerrainGrid,
    scenario: &Scenario,
    cfg: &SimConfig,
    mobile_indices: &[usize],
) -> Vec<MobileBucketPatch> {
    if mobile_indices.is_empty() {
        return Vec::new();
    }
    let n = scenario.nodes.len();
    let m_len = mobile_indices.len();
    let max_bucket = (scenario.duration_ms / 5_000) as usize;
    if max_bucket == 0 {
        return Vec::new();
    }
    let freq_mhz = (cfg.region.default_freq_hz() as f64) / 1_000_000.0;
    let base_nf = cfg.phy.noise_floor_dbm(6.0);

    let mut mobile_pos = vec![None; n];
    for (mi, &m_idx) in mobile_indices.iter().enumerate() {
        mobile_pos[m_idx] = Some(mi);
    }

    (1..=max_bucket)
        .into_par_iter()
        .map(|bucket| {
            let eval_ms = (bucket as u64) * 5_000 + 2_500;
            let positions: Vec<(f64, f64)> =
                scenario.nodes.iter().map(|nd| nd.pos_at(eval_ms)).collect();
            let mut rows_rssi = vec![-160.0f32; m_len * n];
            let mut rows_snr = vec![-40.0f32; m_len * n];
            let mut cols_rssi = vec![-160.0f32; m_len * n];
            let mut cols_snr = vec![-40.0f32; m_len * n];

            // Apply in `mobile_indices` order so any `(m1, m2)` pair preserves `m2 > m1` overwrite precedence.
            for (mi, &m_idx) in mobile_indices.iter().enumerate() {
                let a = &scenario.nodes[m_idx];
                let (ax, ay) = positions[m_idx];
                let nf_a = base_nf + a.noise_floor_offset_db;
                for j in 0..n {
                    if j == m_idx {
                        continue;
                    }
                    let b = &scenario.nodes[j];
                    let (bx, by) = positions[j];
                    let nf_b = base_nf + b.noise_floor_offset_db;
                    let (lo, hi) = if m_idx < j { (m_idx, j) } else { (j, m_idx) };
                    let lm = terrain.compute_link_metrics(
                        ax,
                        ay,
                        a.mast_m,
                        a.tx_power_dbm as f64,
                        a.antenna_gain_dbi,
                        nf_a,
                        bx,
                        by,
                        b.mast_m,
                        b.tx_power_dbm as f64,
                        b.antenna_gain_dbi,
                        nf_b,
                        freq_mhz,
                        (lo as u64) * 1009 + (hi as u64),
                    );
                    let r_ab = lm.rssi_a_to_b_dbm as f32;
                    let s_ab = lm.snr_a_to_b_db as f32;
                    let r_ba = lm.rssi_b_to_a_dbm as f32;
                    let s_ba = lm.snr_b_to_a_db as f32;
                    rows_rssi[mi * n + j] = r_ab;
                    rows_snr[mi * n + j] = s_ab;
                    cols_rssi[mi * n + j] = r_ba;
                    cols_snr[mi * n + j] = s_ba;
                    if let Some(mj) = mobile_pos[j] {
                        rows_rssi[mj * n + m_idx] = r_ba;
                        rows_snr[mj * n + m_idx] = s_ba;
                        cols_rssi[mj * n + m_idx] = r_ab;
                        cols_snr[mj * n + m_idx] = s_ab;
                    }
                }
            }

            MobileBucketPatch {
                rows_rssi,
                rows_snr,
                cols_rssi,
                cols_snr,
            }
        })
        .collect()
}

/// Continuously-updated 5-second-bucket RF matrix cache so moving vehicles update smoothly
/// without recomputing static-to-static links.
struct DynamicRfField<'a> {
    terrain: &'a TerrainGrid,
    scenario: &'a Scenario,
    cfg: &'a SimConfig,
    n_nodes: usize,
    rssi: Vec<f32>,
    rssi_mw: Vec<f64>,
    snr: Vec<f32>,
    audible: Vec<Vec<usize>>,
    min_audible_snr: f32,
    mobile_indices: Vec<usize>,
    mobile_patches: Arc<Vec<MobileBucketPatch>>,
    last_bucket_5s: u64,
}

impl<'a> DynamicRfField<'a> {
    fn new(
        terrain: &'a TerrainGrid,
        scenario: &'a Scenario,
        cfg: &'a SimConfig,
        base_rssi: Vec<f32>,
        base_snr: Vec<f32>,
        mobile_indices: Vec<usize>,
        mobile_patches: Arc<Vec<MobileBucketPatch>>,
    ) -> Self {
        let n_nodes = scenario.nodes.len();
        let rssi_mw: Vec<f64> = base_rssi
            .iter()
            .map(|&r| 10.0_f64.powf((r as f64) / 10.0))
            .collect();
        let min_audible_snr = if !cfg.enable_adaptive_phy && !cfg.enable_fsk_local {
            (cfg.phy.demod_snr_db().min(-7.5) - 7.0) as f32
        } else {
            -25.0f32
        };
        let mut field = Self {
            terrain,
            scenario,
            cfg,
            n_nodes,
            rssi: base_rssi,
            rssi_mw,
            snr: base_snr,
            audible: (0..n_nodes).map(|_| Vec::with_capacity(n_nodes)).collect(),
            min_audible_snr,
            mobile_indices,
            mobile_patches,
            last_bucket_5s: 0,
        };
        field.rebuild_audible();
        field
    }

    fn rebuild_audible(&mut self) {
        let n = self.n_nodes;
        let thresh = self.min_audible_snr;
        for src in 0..n {
            let list = &mut self.audible[src];
            list.clear();
            let row = &self.snr[src * n..(src + 1) * n];
            for (rx, &s) in row.iter().enumerate() {
                if rx != src && s >= thresh {
                    list.push(rx);
                }
            }
        }
    }

    fn ensure_time(&mut self, now_ms: u64) {
        let bucket = now_ms / 5_000;
        if bucket == self.last_bucket_5s || self.mobile_indices.is_empty() {
            return;
        }
        self.last_bucket_5s = bucket;
        let n = self.n_nodes;
        if bucket >= 1 {
            if let Some(patch) = self.mobile_patches.get((bucket - 1) as usize) {
                for (mi, &m_idx) in self.mobile_indices.iter().enumerate() {
                    let row_off = m_idx * n;
                    let p_off = mi * n;
                    self.rssi[row_off..row_off + n]
                        .copy_from_slice(&patch.rows_rssi[p_off..p_off + n]);
                    for j in 0..n {
                        self.rssi_mw[row_off + j] =
                            10.0_f64.powf((self.rssi[row_off + j] as f64) / 10.0);
                    }
                    self.snr[row_off..row_off + n]
                        .copy_from_slice(&patch.rows_snr[p_off..p_off + n]);
                    for j in 0..n {
                        if j != m_idx {
                            let r = patch.cols_rssi[p_off + j];
                            self.rssi[j * n + m_idx] = r;
                            self.rssi_mw[j * n + m_idx] = 10.0_f64.powf((r as f64) / 10.0);
                            self.snr[j * n + m_idx] = patch.cols_snr[p_off + j];
                        }
                    }
                }
                self.rebuild_audible();
                return;
            }
        }

        let eval_ms = bucket * 5_000 + 2_500;
        let freq_mhz = (self.cfg.region.default_freq_hz() as f64) / 1_000_000.0;
        let base_nf = self.cfg.phy.noise_floor_dbm(6.0);

        for &m_idx in &self.mobile_indices {
            let a = &self.scenario.nodes[m_idx];
            let (ax, ay) = a.pos_at(eval_ms);
            let nf_a = base_nf + a.noise_floor_offset_db;
            for j in 0..n {
                if j == m_idx {
                    continue;
                }
                let b = &self.scenario.nodes[j];
                let (bx, by) = b.pos_at(eval_ms);
                let nf_b = base_nf + b.noise_floor_offset_db;
                let (lo, hi) = if m_idx < j { (m_idx, j) } else { (j, m_idx) };
                let lm = self.terrain.compute_link_metrics(
                    ax,
                    ay,
                    a.mast_m,
                    a.tx_power_dbm as f64,
                    a.antenna_gain_dbi,
                    nf_a,
                    bx,
                    by,
                    b.mast_m,
                    b.tx_power_dbm as f64,
                    b.antenna_gain_dbi,
                    nf_b,
                    freq_mhz,
                    (lo as u64) * 1009 + (hi as u64),
                );
                let r_ab = lm.rssi_a_to_b_dbm as f32;
                let r_ba = lm.rssi_b_to_a_dbm as f32;
                self.rssi[m_idx * n + j] = r_ab;
                self.rssi_mw[m_idx * n + j] = 10.0_f64.powf((r_ab as f64) / 10.0);
                self.snr[m_idx * n + j] = lm.snr_a_to_b_db as f32;
                self.rssi[j * n + m_idx] = r_ba;
                self.rssi_mw[j * n + m_idx] = 10.0_f64.powf((r_ba as f64) / 10.0);
                self.snr[j * n + m_idx] = lm.snr_b_to_a_db as f32;
            }
        }
        self.rebuild_audible();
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
        run_single_protocol(
            proto,
            terrain,
            scenario,
            cfg,
            base_rssi.clone(),
            base_snr.clone(),
            mobile_indices.clone(),
            Arc::clone(&mobile_patches),
        )
    })
    .collect();

    HeadToHeadResult {
        config: cfg.clone(),
        duration_s: scenario.duration_ms / 1000,
        runs,
    }
}

/// Construct canonical `(ts_delta_ms, id)` `SyncItem` identically on anchors, micro-anchors, and ferries.
fn make_sync_item(scenario: &Scenario, ev_idx: usize) -> SyncItem {
    let app = &scenario.events[ev_idx];
    let mut id16 = [0u8; 16];
    id16[0..4].copy_from_slice(&app.event_id.to_le_bytes());
    id16[4..8].copy_from_slice(&scenario.nodes[app.origin_idx].node_uid.to_le_bytes());
    SyncItem {
        ts_delta_ms: (app.tx_time_ms as u32).min(MAX_EPOCH_TS_DELTA_MS.saturating_sub(1)),
        id: id16,
    }
}

/// Unified RX-window lock owner for battery leaves so ACK checks / early releases
/// never clobber an active post-beacon broadcast or coalesced bundle window.
#[allow(clippy::too_many_arguments)]
fn extend_rx_window(
    node_idx: usize,
    now_ms: u64,
    until_ms: u64,
    leaf_snoop_until_ms: &mut [u64],
    radios: &mut [NodeRadioState],
    next_seq: &mut u64,
    heap: &mut BinaryHeap<DesEvent>,
) {
    if until_ms <= now_ms {
        return;
    }
    if until_ms > leaf_snoop_until_ms[node_idx] {
        leaf_snoop_until_ms[node_idx] = until_ms;
    }
    let target_until = leaf_snoop_until_ms[node_idx];
    let dur_ms = target_until.saturating_sub(now_ms).min(u32::MAX as u64) as u32;
    if dur_ms > 0 {
        radios[node_idx].acquire_lock(SleepLockKind::RadioRxWindow, now_ms, dur_ms, false);
        *next_seq += 1;
        heap.push(DesEvent {
            time_ms: target_until + 1,
            seq: *next_seq,
            kind: DesEventKind::ReapSleepLocks { node_idx },
        });
    }
}

/// Pack `(batch_end_seq, event_ids)` into compact `DataBundle` payload bytes for `DataBundleChunker`.
fn pack_bundle_payload(batch_end_seq: u32, event_ids: &[u32], item_pad_bytes: usize) -> Vec<u8> {
    let pad = item_pad_bytes.min(u8::MAX as usize);
    let cnt = event_ids.len().min(u16::MAX as usize) as u16;
    let mut out = Vec::with_capacity(7 + (cnt as usize) * (4 + pad));
    out.extend_from_slice(&batch_end_seq.to_le_bytes());
    out.extend_from_slice(&cnt.to_le_bytes());
    out.push(pad as u8);
    for &eid in event_ids.iter().take(cnt as usize) {
        out.extend_from_slice(&eid.to_le_bytes());
        out.resize(out.len() + pad, 0xA5);
    }
    out
}

/// Unpack `(batch_end_seq, event_ids)` strictly from reassembled `DataBundle` wire bytes.
fn unpack_bundle_payload(bytes: &[u8]) -> Option<(u32, Vec<u32>)> {
    if bytes.len() < 7 {
        return None;
    }
    let batch_end_seq = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let cnt = u16::from_le_bytes([bytes[4], bytes[5]]) as usize;
    let pad = bytes[6] as usize;
    let stride = 4 + pad;
    let mut res = Vec::with_capacity(cnt);
    let mut pos = 7usize;
    for _ in 0..cnt {
        if pos + 4 > bytes.len() {
            break;
        }
        let eid = u32::from_le_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]);
        res.push(eid);
        pos += stride;
    }
    Some((batch_end_seq, res))
}

/// Select per-link data-bundle PHY based on receiver-measured SNR and regional compliance rules.
/// Control planes (beacons, discovery, `SyncCursorReq`) stay on the common `base_phy`.
fn select_link_phy(
    region: RegionConfig,
    base_phy: PhyPreset,
    snr_db: f32,
    enable_fsk_local: bool,
    enable_adaptive_phy: bool,
) -> PhyPreset {
    if !enable_adaptive_phy {
        return if enable_fsk_local && snr_db >= 12.0 {
            PhyPreset::Fsk50k
        } else {
            base_phy
        };
    }
    match region {
        RegionConfig::Us915 => {
            if snr_db >= 12.0 {
                PhyPreset::Fsk50k
            } else if snr_db >= 1.0 {
                PhyPreset::ShortTurbo
            } else if snr_db >= -5.5 {
                PhyPreset::ShortFast
            } else {
                PhyPreset::Sf8_250
            }
        }
        RegionConfig::Eu868 => {
            if snr_db >= 12.0 {
                PhyPreset::Fsk50k
            } else {
                base_phy
            }
        }
    }
}

#[inline]
fn record_rx_snr(
    measured: &mut [HashMap<usize, (f32, u64)>],
    rx: usize,
    peer: usize,
    snr_db: f32,
    now_ms: u64,
) {
    measured[rx]
        .entry(peer)
        .and_modify(|(prev, ts)| {
            if now_ms.saturating_sub(*ts) < 60_000 {
                *prev = (*prev * 0.5) + (snr_db * 0.5);
            } else {
                *prev = snr_db;
            }
            *ts = now_ms;
        })
        .or_insert((snr_db, now_ms));
}

#[inline]
fn lookup_measured_snr(
    measured: &[HashMap<usize, (f32, u64)>],
    rx: usize,
    peer: usize,
    now_ms: u64,
    is_mobile: bool,
) -> Option<f32> {
    let &(snr, ts) = measured[rx].get(&peer)?;
    if now_ms.saturating_sub(ts) > 120_000 {
        return None;
    }
    Some(if is_mobile { snr - 2.5 } else { snr })
}

/// Encode a genuine `<= 237 B` `MsgType::NegSyncFrame` (`Mode 1` k-split or `Mode 2` `IdList`)
/// for `[lo_ts, hi_ts)` using `meshanthrope_core::reconcile`.
#[allow(clippy::too_many_arguments)]
fn encode_neg_sync_frame(
    store: &NegentropyStore<512>,
    lo_ts: u32,
    hi_ts: u32,
    peer_fp: &[u8; 16],
    split_k: usize,
    force_mode2_if_small: bool,
    src_uid: u32,
    dst_uid: u32,
) -> Option<Vec<u8>> {
    let hi_clamped = hi_ts.clamp(lo_ts.saturating_add(1), MAX_EPOCH_TS_DELTA_MS);
    let mut body_buf = [0u8; MAX_INNER_MTU];
    let body_len = if force_mode2_if_small {
        let mut ids = [[0u8; 16]; 12];
        let mut cnt = 0usize;
        for it in store.as_slice() {
            if it.ts_delta_ms >= lo_ts && it.ts_delta_ms < hi_clamped {
                if cnt < max_mode2_ids(HeaderProfile::Baseline) {
                    ids[cnt] = it.id;
                    cnt += 1;
                } else {
                    cnt = usize::MAX;
                    break;
                }
            }
        }
        if cnt <= max_mode2_ids(HeaderProfile::Baseline) {
            encode_neg_mode2(
                HeaderProfile::Baseline,
                hi_clamped as u64,
                &ids[..cnt],
                &mut body_buf,
            )
            .ok()?
        } else {
            encode_neg_mode1_split(store, lo_ts, hi_clamped, split_k, &mut body_buf)?
        }
    } else {
        match store.reconcile_step(
            HeaderProfile::Baseline,
            lo_ts,
            hi_clamped,
            peer_fp,
            &mut body_buf,
            &meshanthrope_crypto::RustCryptoProvider,
        ) {
            Ok(NegStepAction::Converged) => return None,
            Ok(NegStepAction::EmitMode2Ids { count }) => negentropy_mode2_wire_bytes(count),
            Ok(NegStepAction::EmitMode1Ranges { .. }) => {
                encode_neg_mode1_split(store, lo_ts, hi_clamped, split_k, &mut body_buf)?
            }
            Err(_) => return None,
        }
    };

    let hdr = FrameHeader {
        msg_type: MsgType::NegSyncFrame as u8,
        proto_ver: 1,
        src_node: src_uid,
        dst_node: dst_uid,
        epoch: 1,
        flags_suite: 0x01,
        scope_id: None,
    };
    let mut wire = [0u8; MAX_INNER_MTU];
    let wire_len = encode_frame(
        HeaderProfile::Baseline,
        &hdr,
        &body_buf[..body_len],
        &mut wire,
    )
    .ok()?;
    Some(wire[..wire_len].to_vec())
}

fn encode_neg_mode1_split(
    store: &NegentropyStore<512>,
    lo_ts: u32,
    hi_ts: u32,
    split_k: usize,
    out_body: &mut [u8; MAX_INNER_MTU],
) -> Option<usize> {
    let span = hi_ts.saturating_sub(lo_ts);
    let max_k = if lo_ts > 0 { 7 } else { 8 };
    let k = split_k.clamp(2, max_k).min(span as usize);
    if k >= 2 && span >= k as u32 {
        let mut ranges: Vec<NegRangeFp> = Vec::with_capacity(k);
        let mut prev_t = lo_ts;
        for i in 1..=k {
            let up_t = if i == k {
                hi_ts
            } else {
                let candidate = lo_ts + ((span as u64 * i as u64) / (k as u64)) as u32;
                candidate.max(prev_t + 1).min(hi_ts - (k - i) as u32)
            };
            let fp = store.fingerprint_range_bound(
                prev_t,
                [0; 4],
                up_t,
                [0; 4],
                &meshanthrope_crypto::RustCryptoProvider,
            );
            ranges.push(NegRangeFp {
                upper_ts_delta_ms: up_t,
                id_prefix: [0; 4],
                fingerprint: fp,
            });
            prev_t = up_t;
        }
        encode_neg_mode1_with_skip(HeaderProfile::Baseline, lo_ts, [0; 4], &ranges, out_body).ok()
    } else {
        let mid_p = [0x80, 0x00, 0x00, 0x00];
        let ranges = [
            NegRangeFp {
                upper_ts_delta_ms: lo_ts,
                id_prefix: mid_p,
                fingerprint: store.fingerprint_range_bound(
                    lo_ts,
                    [0; 4],
                    lo_ts,
                    mid_p,
                    &meshanthrope_crypto::RustCryptoProvider,
                ),
            },
            NegRangeFp {
                upper_ts_delta_ms: hi_ts,
                id_prefix: [0; 4],
                fingerprint: store.fingerprint_range_bound(
                    lo_ts,
                    mid_p,
                    hi_ts,
                    [0; 4],
                    &meshanthrope_crypto::RustCryptoProvider,
                ),
            },
        ];
        encode_neg_mode1_with_skip(HeaderProfile::Baseline, lo_ts, [0; 4], &ranges, out_body).ok()
    }
}

#[derive(Clone)]
struct LiveTickSnapshot {
    delivery_ratio_pct: f32,
    avg_convergence_pct: f32,
    new_client_convergence_pct: f32,
    airtime_p0_ms: u64,
    airtime_p1_ms: u64,
    airtime_p2_ms: u64,
    airtime_ctrl_ms: u64,
    collisions_total: u64,
}

const ZERO_APP_PAYLOAD: [u8; 216] = [0u8; 216];

#[inline]
fn bit_mark(bits: &mut [u64], words: usize, node: usize, ev_idx: usize) -> bool {
    let w = node * words + (ev_idx >> 6);
    let mask = 1u64 << (ev_idx & 63);
    if (bits[w] & mask) == 0 {
        bits[w] |= mask;
        true
    } else {
        false
    }
}

#[inline]
fn bit_has(bits: &[u64], words: usize, node: usize, ev_idx: usize) -> bool {
    (bits[node * words + (ev_idx >> 6)] & (1u64 << (ev_idx & 63))) != 0
}

#[inline]
fn mark_rx(
    bits: &mut [u64],
    counts: &mut [usize],
    words: usize,
    node: usize,
    ev_idx: usize,
) -> bool {
    if bit_mark(bits, words, node, ev_idx) {
        counts[node] += 1;
        true
    } else {
        false
    }
}

#[allow(clippy::too_many_arguments)]
fn run_single_protocol(
    proto: ProtocolKind,
    terrain: &TerrainGrid,
    scenario: &Scenario,
    cfg: &SimConfig,
    base_rssi: Vec<f32>,
    base_snr: Vec<f32>,
    mobile_indices: Vec<usize>,
    mobile_patches: Arc<Vec<MobileBucketPatch>>,
) -> ProtocolRunResult {
    let n = scenario.nodes.len();
    let mut rf = DynamicRfField::new(
        terrain,
        scenario,
        cfg,
        base_rssi,
        base_snr,
        mobile_indices,
        mobile_patches,
    );

    let rep_indices: Vec<usize> = scenario
        .nodes
        .iter()
        .filter(|nd| nd.role == NodeRole::RepeaterHilltop)
        .map(|nd| nd.id)
        .collect();
    let ma_indices: Vec<usize> = scenario
        .nodes
        .iter()
        .filter(|nd| nd.is_micro_anchor)
        .map(|nd| nd.id)
        .collect();
    let new_client_idx = scenario
        .nodes
        .iter()
        .find(|nd| nd.role == NodeRole::NewClient)
        .map(|nd| nd.id);

    let prof = &cfg.profiles;
    let demod_floor = cfg.phy.demod_snr_db() as f32;

    let mut radios: Vec<NodeRadioState> = scenario
        .nodes
        .iter()
        .map(|nd| {
            let is_always_on = nd.role == NodeRole::RepeaterHilltop
                || (proto == ProtocolKind::AnchorBeaconed && nd.is_micro_anchor);
            let ppm = 20 + ((nd.id as u32 * 7) % 31); // 20..50 ppm crystal variance
            NodeRadioState::with_profile(nd.board.to_core(), is_always_on, ppm)
        })
        .collect();

    // Track node TX intervals `[last_tx_start_ms, tx_busy_until_ms)` for exact AirEnd deafness
    let mut last_tx_start_ms: Vec<u64> = vec![0; n];
    let mut active_air: Vec<AirTransmission> = Vec::new();
    let mut next_tx_id = 1u64;
    let mut next_seq = 1u64;
    let mut next_bundle_id = 1u16;

    // Per-node received application events (dense bitset) and first delivery latency
    let num_events = scenario.events.len();
    let ev_words = num_events.div_ceil(64).max(1);
    let mut node_rx_bits: Vec<u64> = vec![0u64; n * ev_words];
    let mut node_rx_counts: Vec<usize> = vec![0usize; n];
    let mut event_latencies: Vec<Option<u64>> = vec![None; num_events];
    let mut event_delivered_nodes: Vec<usize> = vec![0usize; num_events];
    let mut event_rx_times: Vec<Vec<u64>> = vec![Vec::new(); num_events];

    // Protocol-specific state
    // (A) ManagedFlooding: rebroadcast dedup
    let mut flood_relayed_bits: Vec<u64> = vec![0u64; n * ev_words];

    // (B) MeshCore: cached best repeater per leaf + repeater room server mailbox
    let mut meshcore_route: Vec<Option<usize>> = vec![None; n];
    let mut meshcore_room_store: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut meshcore_seen_bits: Vec<u64> = vec![0u64; n * ev_words];

    // (C) Anchor-Beaconed: directly backed by `meshanthrope-core`
    let mut anchor_mmr: Vec<Option<Box<MmrLog<ANCHOR_MMR_CAPACITY>>>> = (0..n).map(|_| None).collect();
    let mut anchor_neg: Vec<Option<Box<NegentropyStore<512>>>> = (0..n).map(|_| None).collect();
    let mut anchor_events: Vec<Option<Vec<usize>>> = vec![None; n];
    for &r in rep_indices.iter().chain(ma_indices.iter()) {
        anchor_mmr[r] = Some(Box::new(MmrLog::new(r as u32 + 1)));
        anchor_neg[r] = Some(Box::new(NegentropyStore::new()));
        anchor_events[r] = Some(Vec::new());
    }
    let mut anchor_mailbox: Vec<Option<Box<[MailboxSlot; 64]>>> = (0..n).map(|_| None).collect();
    let mut anchor_bloom: Vec<Option<RecipientBloom64>> = vec![None; n];
    for &r in &rep_indices {
        anchor_mailbox[r] = Some(Box::new([MailboxSlot::EMPTY; 64]));
        anchor_bloom[r] = Some(RecipientBloom64::new());
    }
    // Map event_id -> scenario ev_idx for Negentropy lookup
    let mut ev_id_to_idx: HashMap<u32, usize> = HashMap::with_capacity(scenario.events.len());
    for (idx, ev) in scenario.events.iter().enumerate() {
        ev_id_to_idx.insert(ev.event_id, idx);
    }

    let mut micro_policies: Vec<Option<MicroAnchorProxyPolicy>> = vec![None; n];
    let mut micro_upstream: Vec<Option<usize>> = vec![None; n];

    // Track per-anchor latest PLI event index for coalescing
    let mut anchor_latest_pli: HashMap<(usize, usize), usize> = HashMap::new();
    // Per-node DTN bucket + deferred P2 priority queue
    let mut node_dtn_bucket: Vec<AirtimeBucket> = (0..n)
        .map(|_| {
            let cap = match cfg.region {
                RegionConfig::Eu868 => 360_000,
                RegionConfig::Us915 => 60_000,
            };
            AirtimeBucket::new(cap)
        })
        .collect();
    let mut node_dtn_queue: Vec<DtnPriorityQueue<64>> =
        (0..n).map(|_| DtnPriorityQueue::new()).collect();
    let mut last_bucket_refill_ms = 0u64;

    let mut leaf_cursor: Vec<HashMap<usize, u32>> = (0..n).map(|_| HashMap::new()).collect();
    // Bounded post-beacon snooping window per battery leaf (`now_ms <= until` -> awake & listening)
    let mut leaf_snoop_until_ms: Vec<u64> = vec![0; n];
    // Last beacon `(head_seq, state_fp)` actually received over RF per `(leaf, anchor)`
    let mut leaf_seen_beacon_state: Vec<HashMap<usize, (u32, u64)>> =
        (0..n).map(|_| HashMap::new()).collect();
    // Single-radio RX PHY lease `(tuned_phy, expires_ms)` per node (`None` => `cfg.phy`)
    let mut rx_phy_lease: Vec<Option<(PhyPreset, u64)>> = vec![None; n];
    // Receiver-measured SNR cache `(snr_db, timestamp_ms)` per `(rx, peer)` (non-oracle)
    let mut measured_rx_snr: Vec<HashMap<usize, (f32, u64)>> =
        (0..n).map(|_| HashMap::new()).collect();
    // Completed `(batch_base_seq, batch_end_seq)` ranges per `(rx, sender)` so cursor advances strictly contiguously
    let mut completed_cursor_batches: HashMap<(usize, usize), Vec<(u32, u32)>> = HashMap::new();
    let mut leaf_best_anchor: Vec<Option<(usize, f32)>> = vec![None; n];
    let mut leaf_best_micro: Vec<Option<usize>> = vec![None; n];
    let mut micro_pull_scheduled_for: Vec<Option<usize>> = vec![None; n];
    // Bidirectional uplink EWMA (`0.0..=1.0`, initialized optimistic `0.75`)
    let mut uplink_ok_ewma: Vec<HashMap<usize, f32>> = (0..n).map(|_| HashMap::new()).collect();
    // Multi-bundle reassemblers per receiver `(bundle_id, DataBundleReassembler)` so interleaved senders never clobber
    let mut reassemblers: Vec<Vec<(u16, DataBundleReassembler<2048, 32>)>> =
        (0..n).map(|_| Vec::new()).collect();
    // Track DirectP2p and 1-hop uplink ACK state
    let mut p2p_acked: Vec<bool> = vec![false; num_events];
    let mut uplink_acked: Vec<bool> = vec![false; num_events];
    let mut last_ma_sync_sched_ms: Vec<u64> = vec![0; n];
    let mut direct_p2p_recent_link: HashMap<(usize, usize), u64> = HashMap::new();
    let mut last_inter_anchor_sync_ms: Vec<u64> = vec![0; n];
    let mut inter_anchor_rr: Vec<usize> = vec![0; n];
    let mut anchor_peer_fp: HashMap<(usize, usize), [u8; 16]> = HashMap::new();
    let mut sync_retry_count: HashMap<(usize, usize), u8> = HashMap::new();
    let mut pending_cursor_req_ms: Vec<HashMap<usize, u64>> =
        (0..n).map(|_| HashMap::new()).collect();
    let mut anchor_bcast_hist: Vec<[u32; 4]> = vec![[0; 4]; n];
    let mut pending_fallback_coalesce: Vec<Option<(u32, usize)>> = vec![None; n];
    let mut ferry_neg: Vec<Option<Box<NegentropyStore<512>>>> = (0..n).map(|_| None).collect();
    for nd in &scenario.nodes {
        if nd.role == NodeRole::MobileVehicle {
            ferry_neg[nd.id] = Some(Box::new(NegentropyStore::new()));
        }
    }

    // Metrics accumulators
    let mut total_tx_count = 0u64;
    let mut dbg_counts: [u64; 10] = [0; 10]; // 0:AppOrigin,1:Beacon,2:Disc,3:CursorReq,4:BundleLeaf,5:BundleIA,6:IANeg,7:Ferry,8:Other,9:MAPull
    let mut collisions = 0u64;
    let mut legal_tx_violations = 0u64;
    let mut spam_rejected = 0u64;
    let mut airtime_p0_ms = 0u64;
    let mut airtime_p1_ms = 0u64;
    let mut airtime_p2_ms = 0u64;
    let mut airtime_ctrl_ms = 0u64;
    let mut beacon_airtime_ms = 0u64;
    let mut new_client_catchup_ms: Option<u64> = None;
    let mut new_client_catchup_95_ms: Option<u64> = None;

    // Per-second playback frames (genuine telemetry recorded live!)
    let total_ticks = (scenario.duration_ms / 1000).max(1) as usize;
    let mut tick_txs: Vec<Vec<TxFlash>> = vec![Vec::new(); total_ticks];
    let mut tick_airtime_ms: Vec<u64> = vec![0; total_ticks];
    let mut tick_snapshots: Vec<Option<LiveTickSnapshot>> = vec![None; total_ticks];
    let mut next_snapshot_s = 0usize;

    let leaf_total_denom = scenario
        .nodes
        .iter()
        .filter(|nd| !matches!(nd.role, NodeRole::RepeaterHilltop | NodeRole::Spammer))
        .count()
        .max(1);

    // Schedule initial application events
    let mut heap = BinaryHeap::new();
    for (idx, ev) in scenario.events.iter().enumerate() {
        next_seq += 1;
        heap.push(DesEvent {
            time_ms: ev.tx_time_ms,
            seq: next_seq,
            kind: DesEventKind::AppOrigin(idx),
        });
    }

    // Protocol-specific periodic schedules
    if proto == ProtocolKind::AnchorBeaconed {
        let num_reps = rep_indices.len().max(1);
        let max_bcn_toa_ms = (cfg.phy.toa_us(BEACON_EXT_LEN) / 1000).max(1);
        let total_budget_ms = (scenario.duration_ms * 48) / 10_000;
        let rep_budget_ms = if ma_indices.is_empty() {
            total_budget_ms
        } else {
            (total_budget_ms * 75) / 100
        };
        // Enforce `< 0.5%` total mesh beacon airtime across ALL PHYs (including slower 125 kHz presets like `eu_def_fast`)
        let min_interval_half_pct_s = if ma_indices.is_empty() {
            ((num_reps as u64) * max_bcn_toa_ms * 225)
                .div_ceil(1_000)
                .max(30)
        } else {
            ((num_reps as u64) * max_bcn_toa_ms * 300)
                .div_ceil(1_000)
                .max(30)
        };
        let effective_beacon_interval_s = prof
            .anchor_always_on
            .beacon_interval_s
            .clamp(30, 600)
            .max(min_interval_half_pct_s);
        let interval_ms = effective_beacon_interval_s * 1000;
        let mut scheduled_rep_beacons = 0u64;
        for (slot_i, &r_idx) in rep_indices.iter().enumerate() {
            let phase_offset = (slot_i as u64 * interval_ms) / (num_reps as u64);
            let mut t = 1_000 + phase_offset;
            let mut bseq = 1u16;
            while t < scenario.duration_ms {
                if (scheduled_rep_beacons + 1) * max_bcn_toa_ms <= rep_budget_ms {
                    scheduled_rep_beacons += 1;
                    next_seq += 1;
                    heap.push(DesEvent {
                        time_ms: t,
                        seq: next_seq,
                        kind: DesEventKind::AnchorBeacon {
                            repeater_idx: r_idx,
                            beacon_seq: bseq,
                        },
                    });
                }
                t += interval_ms;
                bseq = bseq.wrapping_add(1);
            }
            // Periodic unkeyed discovery adverts on regional discovery channel (h1.5 on EU868)
            let mut td = 2_000 + phase_offset;
            while td < scenario.duration_ms {
                next_seq += 1;
                heap.push(DesEvent {
                    time_ms: td,
                    seq: next_seq,
                    kind: DesEventKind::DiscoveryBeacon {
                        repeater_idx: r_idx,
                    },
                });
                td += interval_ms;
            }
        }

        // Staggered 16 B MicroAnchor beacons strictly within remaining `< 0.5%` total beacon airtime budget
        if !ma_indices.is_empty() {
            let ma_budget_ms =
                total_budget_ms.saturating_sub(scheduled_rep_beacons * max_bcn_toa_ms);
            let ma_bcn_toa_ms = (cfg.phy.toa_us(BEACON_MIN_LEN) / 1000).max(1);
            let max_ma_slots_in_sim = (ma_budget_ms / ma_bcn_toa_ms) as usize;
            if max_ma_slots_in_sim > 0 {
                let ma_len = ma_indices.len();
                let round0_span_ms = (scenario.duration_ms / 6).clamp(1_000, 25_000);
                let ma_interval_ms = (scenario.duration_ms * ma_len as u64)
                    .div_ceil(max_ma_slots_in_sim as u64)
                    .max(effective_beacon_interval_s * 1000);
                let mut emitted_ma = 0usize;
                let mut round = 0u64;
                let mut ma_bseq = 1u16;
                'ma_sched: loop {
                    let mut any_in_round = false;
                    for (slot_i, &ma_idx) in ma_indices.iter().enumerate() {
                        if emitted_ma >= max_ma_slots_in_sim {
                            break 'ma_sched;
                        }
                        let t = if round == 0 {
                            1_500 + ((slot_i as u64 * round0_span_ms) / (ma_len as u64))
                        } else {
                            1_500
                                + round0_span_ms
                                + (round - 1) * ma_interval_ms
                                + ((slot_i as u64 * ma_interval_ms) / (ma_len as u64))
                        };
                        if t < scenario.duration_ms {
                            any_in_round = true;
                            emitted_ma += 1;
                            next_seq += 1;
                            heap.push(DesEvent {
                                time_ms: t,
                                seq: next_seq,
                                kind: DesEventKind::AnchorBeacon {
                                    repeater_idx: ma_idx,
                                    beacon_seq: ma_bseq,
                                },
                            });
                        }
                    }
                    if !any_in_round {
                        break;
                    }
                    round += 1;
                    ma_bseq = ma_bseq.wrapping_add(1);
                }
            }
        }

        // Periodic multi-hop Inter-Anchor Negentropy reconciliation
        let inter_ms = prof
            .anchor_always_on
            .inter_anchor_sync_interval_s
            .clamp(4, 60)
            * 1000;
        for (i, &r_idx) in rep_indices.iter().enumerate() {
            let mut t = 3_000 + (i as u64 * inter_ms) / (rep_indices.len().max(1) as u64);
            while t < scenario.duration_ms {
                next_seq += 1;
                heap.push(DesEvent {
                    time_ms: t,
                    seq: next_seq,
                    kind: DesEventKind::InterAnchorSync {
                        src_anchor: r_idx,
                        dst_anchor: None,
                    },
                });
                t += inter_ms;
            }
        }

        // Active scheduled FerrySync for MobileVehicles (25 s on EU868, 18 s on US915)
        let ferry_interval_ms = if matches!(cfg.region, RegionConfig::Eu868) {
            25_000
        } else {
            18_000
        };
        for nd in &scenario.nodes {
            if nd.role == NodeRole::MobileVehicle {
                let mut t = 12_000 + ((nd.id as u64) * 1_700);
                while t < scenario.duration_ms {
                    next_seq += 1;
                    heap.push(DesEvent {
                        time_ms: t,
                        seq: next_seq,
                        kind: DesEventKind::FerrySync { ferry_idx: nd.id },
                    });
                    t += ferry_interval_ms;
                }
            }
        }

        // Initial NewClient discovery scan when it joins
        if let Some(nc) = new_client_idx {
            next_seq += 1;
            heap.push(DesEvent {
                time_ms: scenario.nodes[nc].join_time_ms + 250,
                seq: next_seq,
                kind: DesEventKind::DiscoveryScan { node_idx: nc },
            });
        }
    }

    if proto == ProtocolKind::MeshCore {
        for nd in &scenario.nodes {
            if matches!(nd.role, NodeRole::MobileVehicle | NodeRole::NewClient) {
                let mut t = nd.join_time_ms + 30_000;
                while t < scenario.duration_ms {
                    next_seq += 1;
                    heap.push(DesEvent {
                        time_ms: t,
                        seq: next_seq,
                        kind: DesEventKind::MeshCoreRoomPoll { leaf_idx: nd.id },
                    });
                    t += 45_000;
                }
            }
        }
    }

    let calc_util_pct = |now_ms: u64, tick_air: &[u64]| -> u8 {
        let cur_s = (now_ms / 1000) as usize;
        let start_s = cur_s.saturating_sub(15);
        let span_s = (cur_s - start_s + 1).max(1) as u64;
        let num_ch = cfg.phy.legal_fhss_channels(cfg.region).max(1) as u64;
        let sum_ms: u64 = tick_air[start_s..=cur_s.min(tick_air.len() - 1)]
            .iter()
            .sum();
        ((sum_ms * 100) / (span_s * 1000 * num_ch)).min(100) as u8
    };

    let is_leaf_node: Vec<bool> = scenario
        .nodes
        .iter()
        .map(|nd| !matches!(nd.role, NodeRole::RepeaterHilltop | NodeRole::Spammer))
        .collect();
    let is_spammer_node: Vec<bool> = scenario
        .nodes
        .iter()
        .map(|nd| nd.role == NodeRole::Spammer)
        .collect();
    let legit_event_times: Vec<u64> = scenario
        .events
        .iter()
        .filter(|e| !is_spammer_node[e.origin_idx])
        .map(|e| e.tx_time_ms)
        .collect();
    let legit_times_sorted = legit_event_times.windows(2).all(|w| w[0] <= w[1]);
    let mut issued_events_scratch: Vec<(usize, bool)> = Vec::with_capacity(num_events);
    let mut active_leaf_scratch: Vec<usize> = Vec::with_capacity(n);
    let mut sync_out = vec![SyncItem::EMPTY; ANCHOR_MMR_CAPACITY];
    let mut overlapping_air: Vec<AirTransmission> = Vec::with_capacity(32);

    let record_live_snapshots_up_to = |up_to_s: usize,
                                       next_s: &mut usize,
                                       snaps: &mut [Option<LiveTickSnapshot>],
                                       node_rx_bits: &[u64],
                                       issued_events: &mut Vec<(usize, bool)>,
                                       active_leaves: &mut Vec<usize>,
                                       a_p0: u64,
                                       a_p1: u64,
                                       a_p2: u64,
                                       a_ctrl: u64,
                                       cols: u64| {
        let limit = up_to_s.min(snaps.len().saturating_sub(1));
        while *next_s <= limit {
            let t_ms = (*next_s as u64 + 1) * 1000;
            issued_events.clear();
            for (ev_idx, e) in scenario.events.iter().enumerate() {
                if e.tx_time_ms < t_ms && !is_spammer_node[e.origin_idx] {
                    issued_events.push((ev_idx, e.dest_idx.is_some()));
                }
            }
            active_leaves.clear();
            for (i, nd) in scenario.nodes.iter().enumerate() {
                if is_leaf_node[i] && nd.join_time_ms < t_ms {
                    active_leaves.push(i);
                }
            }
            let (delivery_ratio_pct, avg_convergence_pct) = if issued_events.is_empty() {
                (100.0f32, 100.0f32)
            } else {
                let mut sum_pdr = 0.0f64;
                for &(ev_idx, has_dest) in issued_events.iter() {
                    let target = if has_dest {
                        1.0
                    } else {
                        leaf_total_denom as f64
                    };
                    let mut got = 0usize;
                    for &i in active_leaves.iter() {
                        if bit_has(node_rx_bits, ev_words, i, ev_idx) {
                            got += 1;
                        }
                    }
                    sum_pdr += (got as f64 / target).min(1.0);
                }
                let pdr = ((sum_pdr / issued_events.len() as f64) * 100.0) as f32;
                let mut leaf_conv_sum = 0.0f64;
                let active_leaf_cnt = active_leaves.len();
                for &i in active_leaves.iter() {
                    let mut got = 0usize;
                    for &(ev_idx, _) in issued_events.iter() {
                        if bit_has(node_rx_bits, ev_words, i, ev_idx) {
                            got += 1;
                        }
                    }
                    leaf_conv_sum += got as f64 / issued_events.len() as f64;
                }
                let avg_c = ((leaf_conv_sum / active_leaf_cnt.max(1) as f64) * 100.0) as f32;
                (pdr, avg_c)
            };

            let nc_conv = if let Some(nc) = new_client_idx {
                let join_ms = scenario.nodes[nc].join_time_ms;
                if t_ms <= join_ms || issued_events.is_empty() {
                    0.0
                } else {
                    let mut got = 0usize;
                    for &(ev_idx, _) in issued_events.iter() {
                        if bit_has(node_rx_bits, ev_words, nc, ev_idx) {
                            got += 1;
                        }
                    }
                    ((got as f32 / issued_events.len() as f32) * 100.0).min(100.0)
                }
            } else {
                0.0
            };

            snaps[*next_s] = Some(LiveTickSnapshot {
                delivery_ratio_pct,
                avg_convergence_pct,
                new_client_convergence_pct: nc_conv,
                airtime_p0_ms: a_p0,
                airtime_p1_ms: a_p1,
                airtime_p2_ms: a_p2,
                airtime_ctrl_ms: a_ctrl,
                collisions_total: cols,
            });
            *next_s += 1;
        }
    };

    // Helper to enqueue a transmission through `authorize_tx` + `active_air` + `AirEnd`
    #[allow(clippy::too_many_arguments)]
    let schedule_tx = |now_ms: u64,
                       src: usize,
                       dst: Option<usize>,
                       phy: PhyPreset,
                       payload_bytes: usize,
                       is_p2: bool,
                       is_discovery: bool,
                       util_pct: u8,
                       action: AirAction,
                       flash_kind: &'static str,
                       flash_radius_m: f32,
                       prio_tag: Option<AppPriority>,
                       radios: &mut [NodeRadioState],
                       last_tx_start: &mut [u64],
                       active_air: &mut Vec<AirTransmission>,
                       next_tx_id: &mut u64,
                       next_seq: &mut u64,
                       heap: &mut BinaryHeap<DesEvent>,
                       total_tx_count: &mut u64,
                       dbg_counts: &mut [u64; 10],
                       tick_airtime_ms: &mut [u64],
                       airtime_p0_ms: &mut u64,
                       airtime_p1_ms: &mut u64,
                       airtime_p2_ms: &mut u64,
                       airtime_ctrl_ms: &mut u64,
                       beacon_airtime_ms: &mut u64,
                       legal_tx_violations: &mut u64,
                       spam_rejected: &mut u64|
     -> Option<u64> {
        let nd = &scenario.nodes[src];
        let is_rep = nd.role == NodeRole::RepeaterHilltop;
        // Half-duplex self-guard: defer slightly if radio is actively transmitting
        let start_ms = now_ms.max(radios[src].tx_busy_until_ms);
        if start_ms >= scenario.duration_ms {
            return None;
        }
        let eff_power_dbm = if is_discovery && matches!(cfg.region, RegionConfig::Eu868) {
            (16 - nd.antenna_gain_dbi.ceil() as i32).clamp(0, nd.tx_power_dbm)
        } else {
            nd.tx_power_dbm
        };
        let grant = match radios[src].authorize_tx_mode(
            start_ms,
            cfg.region,
            phy,
            payload_bytes,
            eff_power_dbm,
            nd.antenna_gain_dbi,
            util_pct,
            is_p2,
            is_discovery,
        ) {
            Ok(g) => g,
            Err(_) => {
                if proto != ProtocolKind::AnchorBeaconed {
                    *legal_tx_violations += 1;
                } else if nd.role == NodeRole::Spammer {
                    *spam_rejected += 1;
                }
                return None;
            }
        };

        let toa_ms = (grant.toa_us / 1000).max(1);
        let end_ms = start_ms + toa_ms;
        if proto == ProtocolKind::AnchorBeaconed
            && !is_rep
            && !nd.is_micro_anchor
            && matches!(
                radios[src].power_state,
                PowerState::DeepSleep | PowerState::PowerDown
            )
        {
            let mut c = radios[src].cold;
            radios[src].wake_from_sleep(&mut c, start_ms, false);
            radios[src].cold = c;
        }
        radios[src].acquire_lock(
            SleepLockKind::RadioTxActive,
            start_ms,
            toa_ms as u32 + 2,
            is_rep || (proto == ProtocolKind::AnchorBeaconed && nd.is_micro_anchor),
        );
        last_tx_start[src] = start_ms;
        radios[src].tx_busy_until_ms = end_ms + 1;
        radios[src].total_tx_ms += toa_ms;
        *total_tx_count += 1;
        let dbg_slot = match &action {
            AirAction::AppOrigin { .. } => 0,
            AirAction::AnchorBeacon { .. } => 1,
            AirAction::DiscoveryAdvert { .. } => 2,
            AirAction::SyncCursorReq {
                is_micro_anchor_pull: true,
                ..
            } => 9,
            AirAction::SyncCursorReq { .. } => 3,
            AirAction::DataBundleChunk {
                is_inter_anchor: true,
                ..
            } => 5,
            AirAction::DataBundleChunk { .. } => 4,
            AirAction::InterAnchorNegSync { .. } => 6,
            AirAction::FerryNegSync { .. } => 7,
            _ => 8,
        };
        dbg_counts[dbg_slot] += 1;
        let ti = ((start_ms / 1000) as usize).min(tick_airtime_ms.len() - 1);
        // EU868 discovery (h1.5 868.100 MHz) runs on a separate RF channel from h1.7 working (869.525 MHz)
        if !(is_discovery && matches!(cfg.region, RegionConfig::Eu868)) {
            tick_airtime_ms[ti] += toa_ms;
        }

        if matches!(action, AirAction::AnchorBeacon { .. }) {
            *beacon_airtime_ms += toa_ms;
            *airtime_ctrl_ms += toa_ms;
        } else {
            match prio_tag {
                Some(AppPriority::P0) => *airtime_p0_ms += toa_ms,
                Some(AppPriority::P1) => *airtime_p1_ms += toa_ms,
                Some(AppPriority::P2) => *airtime_p2_ms += toa_ms,
                None => *airtime_ctrl_ms += toa_ms,
            }
        }

        *next_tx_id += 1;
        let tx = AirTransmission {
            tx_id: *next_tx_id,
            src_idx: src,
            dst_idx: dst,
            start_ms,
            end_ms,
            freq_hz: grant.freq_hz,
            phy,
            payload_bytes,
        };
        active_air.push(tx.clone());
        *next_seq += 1;
        heap.push(DesEvent {
            time_ms: end_ms,
            seq: *next_seq,
            kind: DesEventKind::AirEnd {
                tx,
                action,
                flash_kind,
                flash_radius_m,
            },
        });
        Some(toa_ms)
    };

    // Main discrete-event loop
    while let Some(ev) = heap.pop() {
        let now_ms = ev.time_ms;
        if now_ms >= scenario.duration_ms {
            break;
        }

        // Capture genuine per-second snapshots as simulation clock crosses second boundaries
        let cur_s = (now_ms / 1000) as usize;
        if cur_s > next_snapshot_s {
            record_live_snapshots_up_to(
                cur_s - 1,
                &mut next_snapshot_s,
                &mut tick_snapshots,
                &node_rx_bits,
                &mut issued_events_scratch,
                &mut active_leaf_scratch,
                airtime_p0_ms,
                airtime_p1_ms,
                airtime_p2_ms,
                airtime_ctrl_ms,
                collisions,
            );
        }

        // Update 5-second continuous mobility RF field & prune old airframes
        rf.ensure_time(now_ms);
        active_air.retain(|a| a.end_ms + 3_000 > now_ms);

        // Refill DTN airtime buckets proportionally with elapsed time
        if now_ms > last_bucket_refill_ms {
            let delta = (now_ms - last_bucket_refill_ms) as u32;
            last_bucket_refill_ms = now_ms;
            for b in &mut node_dtn_bucket {
                b.refill(delta / 2);
            }
        }

        let util_pct = calc_util_pct(now_ms, &tick_airtime_ms);
        let tick_i = cur_s.min(tick_txs.len() - 1);

        match ev.kind {
            DesEventKind::AppOrigin(ev_idx) | DesEventKind::AppOriginRetry { ev_idx, .. } => {
                let attempt = match ev.kind {
                    DesEventKind::AppOriginRetry { attempt, .. } => attempt,
                    _ => 0,
                };
                let app = &scenario.events[ev_idx];
                let src = app.origin_idx;
                let nd = &scenario.nodes[src];

                if proto == ProtocolKind::AnchorBeaconed
                    && cfg.enable_cell_tdma
                    && !matches!(nd.role, NodeRole::RepeaterHilltop | NodeRole::Spammer)
                    && !nd.is_micro_anchor
                    && now_ms < leaf_snoop_until_ms[src]
                {
                    let defer_at = leaf_snoop_until_ms[src]
                        + 40
                        + ((src as u64 * 43 + attempt as u64 * 97) % 240);
                    next_seq += 1;
                    heap.push(DesEvent {
                        time_ms: defer_at,
                        seq: next_seq,
                        kind: DesEventKind::AppOriginRetry { ev_idx, attempt },
                    });
                    continue;
                }

                if proto == ProtocolKind::AnchorBeaconed {
                    // Latest-wins PLI coalescing before TX if an updated PLI supersedes an older queued one
                    let phy = if cfg.enable_fsk_local && app.priority == AppPriority::P2 {
                        PhyPreset::Fsk50k
                    } else {
                        cfg.phy
                    };
                    let toa_ms = (phy.toa_us(app.payload_bytes + 21) / 1000).max(1) as u32;
                    let effective_util = if util_pct
                        >= prof
                            .anchor_always_on
                            .p2_suppress_util_pct
                            .min(P2_UTIL_SUPPRESS_PCT)
                    {
                        P2_UTIL_SUPPRESS_PCT
                    } else {
                        util_pct
                    };

                    if !node_dtn_bucket[src].admit(app.priority.to_core(), toa_ms, effective_util) {
                        if nd.role == NodeRole::Spammer {
                            spam_rejected += 1;
                        } else if app.priority == AppPriority::P2 {
                            // Queue deferred P2 in bounded `DtnPriorityQueue` instead of dropping permanently!
                            if node_dtn_queue[src].enqueue(
                                Priority::P2Backfill,
                                toa_ms as u16,
                                ev_idx as u32,
                                now_ms,
                            ) {
                                next_seq += 1;
                                heap.push(DesEvent {
                                    time_ms: now_ms
                                        + prof.leaf_handheld_battery.p2_defer_backoff_ms,
                                    seq: next_seq,
                                    kind: DesEventKind::DtnDrain { node_idx: src },
                                });
                            }
                        }
                        continue;
                    }
                }

                // Encode real 237 B MTU frame via `meshanthrope-core`
                let mut frame_buf = [0u8; MAX_INNER_MTU];
                let is_direct_p2p = proto == ProtocolKind::AnchorBeaconed
                    && app
                        .dest_idx
                        .map(|d| {
                            let recent_ok = direct_p2p_recent_link
                                .get(&(src, d))
                                .map(|&t| now_ms.saturating_sub(t) <= 180_000)
                                .unwrap_or(true);
                            let measured_ok = measured_rx_snr[src]
                                .get(&d)
                                .map(|&(snr, ts)| {
                                    now_ms.saturating_sub(ts) <= 180_000
                                        && snr
                                            >= demod_floor
                                                + prof.leaf_handheld_battery.direct_p2p_snr_margin_db
                                })
                                .unwrap_or(false);
                            recent_ok && measured_ok
                        })
                        .unwrap_or(false);

                let msg_type = if is_direct_p2p {
                    MsgType::DirectP2p
                } else {
                    MsgType::DataBundle
                };
                let hdr = FrameHeader {
                    msg_type: msg_type as u8,
                    proto_ver: 1,
                    src_node: nd.node_uid,
                    dst_node: app
                        .dest_idx
                        .map(|d| scenario.nodes[d].node_uid)
                        .unwrap_or(u32::MAX),
                    epoch: 1,
                    flags_suite: 0x01,
                    scope_id: None,
                };
                let dummy_payload = &ZERO_APP_PAYLOAD[..app.payload_bytes.min(216)];
                let wire_len = encode_frame(
                    HeaderProfile::Baseline,
                    &hdr,
                    dummy_payload,
                    &mut frame_buf,
                )
                .unwrap_or(MAX_INNER_MTU);

                let dst_hint = match proto {
                    ProtocolKind::AnchorBeaconed => {
                        if is_direct_p2p {
                            app.dest_idx
                        } else {
                            leaf_best_anchor[src]
                                .map(|(r, _)| r)
                                .or(leaf_best_micro[src])
                        }
                    }
                    ProtocolKind::MeshCore => meshcore_route[src],
                    ProtocolKind::ManagedFlooding => None,
                };

                let flash_kind = match app.priority {
                    AppPriority::P0 => "p0",
                    AppPriority::P1 => "p1",
                    AppPriority::P2 => "p2",
                };
                let flash_rad = if nd.role == NodeRole::RepeaterHilltop {
                    2200.0
                } else {
                    950.0
                };

                if let Some(toa_ms) = schedule_tx(
                    now_ms,
                    src,
                    dst_hint,
                    cfg.phy,
                    wire_len,
                    proto == ProtocolKind::AnchorBeaconed && app.priority == AppPriority::P2,
                    false,
                    util_pct,
                    AirAction::AppOrigin {
                        ev_idx,
                        is_direct_p2p,
                    },
                    flash_kind,
                    flash_rad,
                    Some(app.priority),
                    &mut radios,
                    &mut last_tx_start_ms,
                    &mut active_air,
                    &mut next_tx_id,
                    &mut next_seq,
                    &mut heap,
                    &mut total_tx_count,
                    &mut dbg_counts,
                    &mut tick_airtime_ms,
                    &mut airtime_p0_ms,
                    &mut airtime_p1_ms,
                    &mut airtime_p2_ms,
                    &mut airtime_ctrl_ms,
                    &mut beacon_airtime_ms,
                    &mut legal_tx_violations,
                    &mut spam_rejected,
                ) {
                    mark_rx(&mut node_rx_bits, &mut node_rx_counts, ev_words, src, ev_idx);
                    if proto == ProtocolKind::AnchorBeaconed
                        && scenario.nodes[src].role == NodeRole::MobileVehicle
                    {
                        if let Some(fn_store) = ferry_neg[src].as_deref_mut() {
                            fn_store.insert(make_sync_item(scenario, ev_idx));
                        }
                    }
                    if is_direct_p2p {
                        radios[src].acquire_lock(
                            SleepLockKind::RadioRxWindow,
                            now_ms,
                            (toa_ms + 450) as u32,
                            false,
                        );
                        next_seq += 1;
                        heap.push(DesEvent {
                            time_ms: now_ms + toa_ms + 450,
                            seq: next_seq,
                            kind: DesEventKind::P2pFallbackCheck {
                                src_idx: src,
                                ev_idx,
                            },
                        });
                    } else if proto == ProtocolKind::AnchorBeaconed
                        && cfg.enable_uplink_ack
                        && matches!(app.priority, AppPriority::P0 | AppPriority::P1)
                        && !matches!(nd.role, NodeRole::RepeaterHilltop | NodeRole::Spammer)
                    {
                        extend_rx_window(
                            src,
                            now_ms,
                            now_ms + toa_ms + 250,
                            &mut leaf_snoop_until_ms,
                            &mut radios,
                            &mut next_seq,
                            &mut heap,
                        );
                        next_seq += 1;
                        heap.push(DesEvent {
                            time_ms: now_ms + toa_ms + 250,
                            seq: next_seq,
                            kind: DesEventKind::UplinkAckCheck {
                                src_idx: src,
                                ev_idx,
                                attempt,
                            },
                        });
                    }
                } else if proto == ProtocolKind::AnchorBeaconed
                    && cfg.enable_uplink_ack
                    && !is_direct_p2p
                    && matches!(app.priority, AppPriority::P0 | AppPriority::P1)
                    && !matches!(nd.role, NodeRole::RepeaterHilltop | NodeRole::Spammer)
                {
                    let max_retries = match app.priority {
                        AppPriority::P0 | AppPriority::P1 => 2,
                        AppPriority::P2 => 1,
                    };
                    if attempt < max_retries {
                        next_seq += 1;
                        heap.push(DesEvent {
                            time_ms: now_ms + 450 + ((src as u64 * 97) % 900),
                            seq: next_seq,
                            kind: DesEventKind::AppOriginRetry {
                                ev_idx,
                                attempt: attempt + 1,
                            },
                        });
                    }
                }
            }

            DesEventKind::DtnDrain { node_idx } => {
                if node_dtn_queue[node_idx].is_empty() {
                    continue;
                }
                if let Some(item) =
                    node_dtn_queue[node_idx].pop_admitted(&mut node_dtn_bucket[node_idx], util_pct)
                {
                    let ev_idx = item.event_id as usize;
                    next_seq += 1;
                    heap.push(DesEvent {
                        time_ms: now_ms + 50,
                        seq: next_seq,
                        kind: DesEventKind::AppOrigin(ev_idx),
                    });
                } else if now_ms + prof.leaf_handheld_battery.p2_defer_backoff_ms
                    < scenario.duration_ms
                {
                    next_seq += 1;
                    heap.push(DesEvent {
                        time_ms: now_ms + prof.leaf_handheld_battery.p2_defer_backoff_ms,
                        seq: next_seq,
                        kind: DesEventKind::DtnDrain { node_idx },
                    });
                }
            }

            DesEventKind::UplinkAckCheck {
                src_idx,
                ev_idx,
                attempt,
            } => {
                if now_ms >= leaf_snoop_until_ms[src_idx] {
                    radios[src_idx].release_lock(SleepLockKind::RadioRxWindow, now_ms, false);
                }
                if uplink_acked[ev_idx] {
                    continue;
                }
                if let Some((cur_r, _)) = leaf_best_anchor[src_idx] {
                    let e = uplink_ok_ewma[src_idx].entry(cur_r).or_insert(0.75);
                    *e = (*e * 0.7).max(0.05);
                }
                let max_retries = match scenario.events[ev_idx].priority {
                    AppPriority::P0 | AppPriority::P1 => 2,
                    AppPriority::P2 => 1,
                };
                if attempt < max_retries {
                    next_seq += 1;
                    heap.push(DesEvent {
                        time_ms: now_ms + 350 + ((src_idx as u64 * 131 + attempt as u64 * 257) % 1_100),
                        seq: next_seq,
                        kind: DesEventKind::AppOriginRetry {
                            ev_idx,
                            attempt: attempt + 1,
                        },
                    });
                }
            }

            DesEventKind::P2pFallbackCheck { src_idx, ev_idx } => {
                radios[src_idx].release_lock(SleepLockKind::RadioRxWindow, now_ms, false);
                if p2p_acked[ev_idx] {
                    continue;
                }
                // 1-hop DirectP2p ACK missed -> fallback upload to highest-SNR anchor
                let app = &scenario.events[ev_idx];
                let nd = &scenario.nodes[src_idx];
                let mut frame_buf = [0u8; MAX_INNER_MTU];
                let hdr = FrameHeader {
                    msg_type: MsgType::DataBundle as u8,
                    proto_ver: 1,
                    src_node: nd.node_uid,
                    dst_node: app
                        .dest_idx
                        .map(|d| scenario.nodes[d].node_uid)
                        .unwrap_or(u32::MAX),
                    epoch: 1,
                    flags_suite: 0x01,
                    scope_id: None,
                };
                let wire_len = encode_frame(
                    HeaderProfile::Baseline,
                    &hdr,
                    &ZERO_APP_PAYLOAD[..app.payload_bytes.min(216)],
                    &mut frame_buf,
                )
                .unwrap_or(MAX_INNER_MTU);
                let dst_hint = leaf_best_anchor[src_idx]
                    .map(|(r, _)| r)
                    .or(leaf_best_micro[src_idx]);
                let _ = schedule_tx(
                    now_ms,
                    src_idx,
                    dst_hint,
                    cfg.phy,
                    wire_len,
                    app.priority == AppPriority::P2,
                    false,
                    util_pct,
                    AirAction::AppOrigin {
                        ev_idx,
                        is_direct_p2p: false,
                    },
                    "p1",
                    950.0,
                    Some(app.priority),
                    &mut radios,
                    &mut last_tx_start_ms,
                    &mut active_air,
                    &mut next_tx_id,
                    &mut next_seq,
                    &mut heap,
                    &mut total_tx_count,
                    &mut dbg_counts,
                    &mut tick_airtime_ms,
                    &mut airtime_p0_ms,
                    &mut airtime_p1_ms,
                    &mut airtime_p2_ms,
                    &mut airtime_ctrl_ms,
                    &mut beacon_airtime_ms,
                    &mut legal_tx_violations,
                    &mut spam_rejected,
                );
            }

            DesEventKind::FloodRelay {
                event_idx,
                node_idx,
                hops_left,
            } => {
                let app = &scenario.events[event_idx];
                let wire_len = (app.payload_bytes + 21).min(MAX_INNER_MTU);
                let _ = schedule_tx(
                    now_ms,
                    node_idx,
                    None,
                    cfg.phy,
                    wire_len,
                    false,
                    false,
                    util_pct,
                    AirAction::FloodRelay {
                        event_idx,
                        hops_left,
                    },
                    "flood",
                    if scenario.nodes[node_idx].role == NodeRole::RepeaterHilltop {
                        2100.0
                    } else {
                        800.0
                    },
                    None,
                    &mut radios,
                    &mut last_tx_start_ms,
                    &mut active_air,
                    &mut next_tx_id,
                    &mut next_seq,
                    &mut heap,
                    &mut total_tx_count,
                    &mut dbg_counts,
                    &mut tick_airtime_ms,
                    &mut airtime_p0_ms,
                    &mut airtime_p1_ms,
                    &mut airtime_p2_ms,
                    &mut airtime_ctrl_ms,
                    &mut beacon_airtime_ms,
                    &mut legal_tx_violations,
                    &mut spam_rejected,
                );
            }

            DesEventKind::AnchorBeacon {
                repeater_idx,
                beacon_seq,
            } => {
                let mmr = anchor_mmr[repeater_idx].as_deref();
                let fp = mmr.map(|m| m.state_fp).unwrap_or(0);
                let head_seq = mmr.map(|m| m.head_seq).unwrap_or(0);
                let bloom_val = anchor_bloom[repeater_idx].as_ref().map(|b| b.0).unwrap_or(0);
                let is_ma = scenario.nodes[repeater_idx].is_micro_anchor;
                let beacon = BeaconFrame {
                    ver_flags: 0x10,
                    cell_id: repeater_idx as u32 + 1,
                    beacon_seq,
                    epoch: 1,
                    util_pct,
                    active_cnt: (n / rep_indices.len().max(1)) as u16,
                    cell_state_fp: fp,
                    mac_trunc: 0xA5A5_5A5A,
                    ext_mailbox_bloom: if !is_ma && bloom_val != 0 {
                        Some(bloom_val)
                    } else {
                        None
                    },
                };
                let blen = if is_ma {
                    let mut bbuf_min = [0u8; BEACON_MIN_LEN];
                    beacon.encode_minimal(&mut bbuf_min)
                } else {
                    let mut bbuf = [0u8; BEACON_EXT_LEN];
                    beacon.encode(&mut bbuf)
                };
                let burst_cap_u32 = if is_ma {
                    prof.micro_anchor_proxy.max_bundle_burst as u32
                } else {
                    prof.anchor_always_on.bundle_burst_cap as u32
                };
                let allow_overlap = match cfg.region {
                    RegionConfig::Us915 => true,
                    RegionConfig::Eu868 => util_pct < 25,
                };
                let overlap_idx = if allow_overlap {
                    (cfg.tdma_overlap_beacons.clamp(1, 3) - 1) as usize
                } else {
                    0
                };
                let hist = anchor_bcast_hist[repeater_idx];
                let latest_bcast = hist[0];
                let raw_base = hist[overlap_idx];
                let bcast_base_seq = if cfg.enable_cell_tdma
                    && (head_seq > latest_bcast || (allow_overlap && latest_bcast > raw_base))
                {
                    // Never starve newest items: always reach `head_seq` within `burst_cap`
                    Some(raw_base.max(head_seq.saturating_sub(burst_cap_u32)))
                } else {
                    None
                };
                if let Some(bcn_toa) = schedule_tx(
                    now_ms,
                    repeater_idx,
                    None,
                    cfg.phy,
                    blen,
                    false,
                    false,
                    util_pct,
                    AirAction::AnchorBeacon {
                        repeater_idx,
                        beacon_seq,
                        head_seq,
                        mmr_fp: fp,
                        bloom_val: if is_ma { 0 } else { bloom_val },
                        bcast_base_seq,
                    },
                    "beacon",
                    if is_ma { 1000.0 } else { 2400.0 },
                    None,
                    &mut radios,
                    &mut last_tx_start_ms,
                    &mut active_air,
                    &mut next_tx_id,
                    &mut next_seq,
                    &mut heap,
                    &mut total_tx_count,
                    &mut dbg_counts,
                    &mut tick_airtime_ms,
                    &mut airtime_p0_ms,
                    &mut airtime_p1_ms,
                    &mut airtime_p2_ms,
                    &mut airtime_ctrl_ms,
                    &mut beacon_airtime_ms,
                    &mut legal_tx_violations,
                    &mut spam_rejected,
                ) {
                    if let Some(base_seq) = bcast_base_seq {
                        next_seq += 1;
                        heap.push(DesEvent {
                            time_ms: now_ms + bcn_toa + 80,
                            seq: next_seq,
                            kind: DesEventKind::PostBeaconBroadcast {
                                repeater_idx,
                                base_seq,
                                end_seq: head_seq,
                                is_micro_anchor: is_ma,
                            },
                        });
                    }
                }
            }

            DesEventKind::PostBeaconBroadcast {
                repeater_idx,
                base_seq,
                end_seq,
                is_micro_anchor,
            } => {
                let Some(ev_list) = anchor_events[repeater_idx].as_ref() else {
                    continue;
                };
                let burst_cap = if is_micro_anchor {
                    prof.micro_anchor_proxy.max_bundle_burst
                } else {
                    prof.anchor_always_on.bundle_burst_cap
                };
                let mut to_send: Vec<(usize, u32)> = Vec::new();
                let mut is_sparse_fallback = false;
                if let Some(mmr) = anchor_mmr[repeater_idx].as_deref() {
                    match mmr.deltas_since(base_seq, &mut sync_out) {
                        Ok(cnt) => {
                            for (offset_i, item) in sync_out[..cnt].iter().enumerate() {
                                let item_seq = base_seq.wrapping_add(offset_i as u32 + 1);
                                let eid = u32::from_le_bytes([
                                    item.id[0], item.id[1], item.id[2], item.id[3],
                                ]);
                                if let Some(&e_idx) = ev_id_to_idx.get(&eid) {
                                    to_send.push((e_idx, item_seq));
                                }
                            }
                        }
                        Err(MmrError::HistoryEvicted) => {
                            is_sparse_fallback = true;
                            let start = ev_list.len().saturating_sub(burst_cap);
                            for (i, &e_idx) in ev_list.iter().enumerate().skip(start) {
                                to_send.push((e_idx, (i + 1) as u32));
                            }
                        }
                        Err(_) => {}
                    }
                }
                if to_send.is_empty() {
                    let new_head = anchor_bcast_hist[repeater_idx][0].max(end_seq);
                    anchor_bcast_hist[repeater_idx].rotate_right(1);
                    anchor_bcast_hist[repeater_idx][0] = new_head;
                    continue;
                }
                let more_remain = to_send.len() > burst_cap;
                if more_remain {
                    to_send.truncate(burst_cap);
                }
                let head_seq = anchor_mmr[repeater_idx]
                    .as_deref()
                    .map(|m| m.head_seq)
                    .unwrap_or(end_seq);
                let max_per_frame = prof
                    .anchor_always_on
                    .bundle_max_items_per_frame
                    .clamp(4, 24);
                let chunks: Vec<&[(usize, u32)]> = to_send.chunks(max_per_frame).collect();
                let num_chunks = chunks.len();
                let mut cur_batch_base = base_seq;
                let mut t_off = 0u64;
                for (ci, chunk_items) in chunks.into_iter().enumerate() {
                    let is_last_batch = ci + 1 == num_chunks;
                    let batch_end_seq = if is_last_batch && !more_remain {
                        head_seq.max(
                            chunk_items
                                .last()
                                .map(|&(_, s)| s)
                                .unwrap_or(cur_batch_base),
                        )
                    } else {
                        chunk_items
                            .last()
                            .map(|&(_, s)| s)
                            .unwrap_or(cur_batch_base)
                            .max(cur_batch_base)
                    };
                    let batch_eids: Vec<u32> = chunk_items
                        .iter()
                        .map(|&(idx, _)| scenario.events[idx].event_id)
                        .collect();
                    let payload = pack_bundle_payload(batch_end_seq, &batch_eids, 6);
                    let bid = next_bundle_id;
                    next_bundle_id = next_bundle_id.wrapping_add(1);
                    if let Ok(mut chunker) = DataBundleChunker::new(
                        HeaderProfile::Baseline,
                        TransportAdapter::NativeLora,
                        repeater_idx as u32 + 1,
                        cur_batch_base,
                        bid,
                        &payload,
                    ) {
                        let mut fbuf = [0u8; MAX_INNER_MTU];
                        while let Ok(Some(flen)) = chunker.next_frame(
                            scenario.nodes[repeater_idx].node_uid,
                            u32::MAX,
                            1,
                            0x01,
                            None,
                            &mut fbuf,
                        ) {
                            let c_toa = (cfg.phy.toa_us(flen) / 1000).max(1);
                            next_seq += 1;
                            heap.push(DesEvent {
                                time_ms: now_ms + t_off,
                                seq: next_seq,
                                kind: DesEventKind::DataBundleChunkTx {
                                    sender_idx: repeater_idx,
                                    target_idx: None,
                                    is_inter_anchor: false,
                                    is_micro_anchor_pull: is_micro_anchor,
                                    is_sparse_fallback,
                                    frame_bytes: fbuf[..flen].to_vec(),
                                    phy: cfg.phy,
                                },
                            });
                            t_off += c_toa + 8;
                        }
                    }
                    cur_batch_base = batch_end_seq;
                }
                let new_head = anchor_bcast_hist[repeater_idx][0].max(cur_batch_base);
                anchor_bcast_hist[repeater_idx].rotate_right(1);
                anchor_bcast_hist[repeater_idx][0] = new_head;
            }

            DesEventKind::FlushCoalescedSync { repeater_idx } => {
                let Some((min_seq, first_leaf)) = pending_fallback_coalesce[repeater_idx].take()
                else {
                    continue;
                };
                let Some(ev_list) = anchor_events[repeater_idx].as_ref() else {
                    continue;
                };
                let burst_cap = prof.anchor_always_on.bundle_burst_cap;
                let mut to_send: Vec<(usize, u32)> = Vec::new();
                let mut is_sparse_fallback = false;
                if let Some(mmr) = anchor_mmr[repeater_idx].as_deref() {
                    match mmr.deltas_since(min_seq, &mut sync_out) {
                        Ok(cnt) => {
                            for (offset_i, item) in sync_out[..cnt].iter().enumerate() {
                                let item_seq = min_seq.wrapping_add(offset_i as u32 + 1);
                                let eid = u32::from_le_bytes([
                                    item.id[0], item.id[1], item.id[2], item.id[3],
                                ]);
                                if let Some(&e_idx) = ev_id_to_idx.get(&eid) {
                                    to_send.push((e_idx, item_seq));
                                }
                            }
                        }
                        Err(MmrError::HistoryEvicted) => {
                            is_sparse_fallback = true;
                            let start = ev_list.len().saturating_sub(burst_cap);
                            for (i, &e_idx) in ev_list.iter().enumerate().skip(start) {
                                to_send.push((e_idx, (i + 1) as u32));
                            }
                        }
                        Err(_) => {}
                    }
                }
                let head_seq = anchor_mmr[repeater_idx]
                    .as_deref()
                    .map(|m| m.head_seq)
                    .unwrap_or(0);
                if to_send.is_empty() {
                    if head_seq > min_seq {
                        let payload = pack_bundle_payload(head_seq, &[], 0);
                        let bid = next_bundle_id;
                        next_bundle_id = next_bundle_id.wrapping_add(1);
                        if let Ok(mut chunker) = DataBundleChunker::new(
                            HeaderProfile::Baseline,
                            TransportAdapter::NativeLora,
                            repeater_idx as u32 + 1,
                            min_seq,
                            bid,
                            &payload,
                        ) {
                            let mut fbuf = [0u8; MAX_INNER_MTU];
                            if let Ok(Some(flen)) = chunker.next_frame(
                                scenario.nodes[repeater_idx].node_uid,
                                scenario.nodes[first_leaf].node_uid,
                                1,
                                0x01,
                                None,
                                &mut fbuf,
                            ) {
                                next_seq += 1;
                                heap.push(DesEvent {
                                    time_ms: now_ms + 6,
                                    seq: next_seq,
                                    kind: DesEventKind::DataBundleChunkTx {
                                        sender_idx: repeater_idx,
                                        target_idx: None,
                                        is_inter_anchor: false,
                                        is_micro_anchor_pull: false,
                                        is_sparse_fallback: false,
                                        frame_bytes: fbuf[..flen].to_vec(),
                                        phy: cfg.phy,
                                    },
                                });
                            }
                        }
                    }
                    continue;
                }
                let more_remain = to_send.len() > burst_cap;
                if more_remain {
                    to_send.truncate(burst_cap);
                }
                let max_per_frame = prof
                    .anchor_always_on
                    .bundle_max_items_per_frame
                    .clamp(4, 24);
                let chunks: Vec<&[(usize, u32)]> = to_send.chunks(max_per_frame).collect();
                let num_chunks = chunks.len();
                let mut cur_batch_base = min_seq;
                let mut t_off = 6u64;
                for (ci, chunk_items) in chunks.into_iter().enumerate() {
                    let is_last_batch = ci + 1 == num_chunks;
                    let batch_end_seq = if is_last_batch && !more_remain {
                        head_seq.max(
                            chunk_items
                                .last()
                                .map(|&(_, s)| s)
                                .unwrap_or(cur_batch_base),
                        )
                    } else {
                        chunk_items
                            .last()
                            .map(|&(_, s)| s)
                            .unwrap_or(cur_batch_base)
                            .max(cur_batch_base)
                    };
                    let batch_eids: Vec<u32> = chunk_items
                        .iter()
                        .map(|&(idx, _)| scenario.events[idx].event_id)
                        .collect();
                    let payload = pack_bundle_payload(batch_end_seq, &batch_eids, 6);
                    let bid = next_bundle_id;
                    next_bundle_id = next_bundle_id.wrapping_add(1);
                    if let Ok(mut chunker) = DataBundleChunker::new(
                        HeaderProfile::Baseline,
                        TransportAdapter::NativeLora,
                        repeater_idx as u32 + 1,
                        cur_batch_base,
                        bid,
                        &payload,
                    ) {
                        let mut fbuf = [0u8; MAX_INNER_MTU];
                        while let Ok(Some(flen)) = chunker.next_frame(
                            scenario.nodes[repeater_idx].node_uid,
                            u32::MAX,
                            1,
                            0x01,
                            None,
                            &mut fbuf,
                        ) {
                            let c_toa = (cfg.phy.toa_us(flen) / 1000).max(1);
                            next_seq += 1;
                            heap.push(DesEvent {
                                time_ms: now_ms + t_off,
                                seq: next_seq,
                                kind: DesEventKind::DataBundleChunkTx {
                                    sender_idx: repeater_idx,
                                    target_idx: None,
                                    is_inter_anchor: false,
                                    is_micro_anchor_pull: false,
                                    is_sparse_fallback,
                                    frame_bytes: fbuf[..flen].to_vec(),
                                    phy: cfg.phy,
                                },
                            });
                            t_off += c_toa + 8;
                        }
                    }
                    cur_batch_base = batch_end_seq;
                }
            }

            DesEventKind::DiscoveryBeacon { repeater_idx } => {
                // `90 B` `SignedDiscoveryAdvert` transmitted on regional discovery sub-band/channel
                let adv = SignedDiscoveryAdvert {
                    repeater_id: repeater_idx as u32 + 1,
                    working_freq_hz: cfg.region.default_freq_hz(),
                    working_phy: 1,
                    tdma_phase_ms: (now_ms % 60_000) as u32,
                    frame_len_ms: 60_000,
                    epoch: 1,
                    pow_bits: 8,
                    epoch_challenge: [1, 2, 3],
                    cap_bitmap: 0x0F,
                    ed25519_sig: [0x5A; 64],
                };
                let mut wire = [0u8; SIGNED_DISCOVERY_ADVERT_LEN];
                adv.encode(&mut wire);
                let disc_phy = match cfg.region {
                    RegionConfig::Eu868 => PhyPreset::EuDefFast, // SF7 / 125 kHz on h1.5
                    RegionConfig::Us915 => cfg.phy,
                };
                let _ = schedule_tx(
                    now_ms,
                    repeater_idx,
                    None,
                    disc_phy,
                    wire.len(),
                    false,
                    true,
                    util_pct,
                    AirAction::DiscoveryAdvert { repeater_idx },
                    "beacon",
                    2100.0,
                    None,
                    &mut radios,
                    &mut last_tx_start_ms,
                    &mut active_air,
                    &mut next_tx_id,
                    &mut next_seq,
                    &mut heap,
                    &mut total_tx_count,
                    &mut dbg_counts,
                    &mut tick_airtime_ms,
                    &mut airtime_p0_ms,
                    &mut airtime_p1_ms,
                    &mut airtime_p2_ms,
                    &mut airtime_ctrl_ms,
                    &mut beacon_airtime_ms,
                    &mut legal_tx_violations,
                    &mut spam_rejected,
                );
            }

            DesEventKind::DiscoveryScan { node_idx } => {
                let dwell_ms = prof.anchor_always_on.disc_dwell_ms.min(2_000);
                let mut c = radios[node_idx].cold;
                radios[node_idx].wake_from_sleep(&mut c, now_ms, false);
                radios[node_idx].cold = c;
                radios[node_idx].acquire_lock(
                    SleepLockKind::DiscoveryDwell,
                    now_ms,
                    dwell_ms,
                    false,
                );
                next_seq += 1;
                heap.push(DesEvent {
                    time_ms: now_ms + dwell_ms as u64 + 1,
                    seq: next_seq,
                    kind: DesEventKind::ReapSleepLocks { node_idx },
                });
                radios[node_idx].rendezvous.force_discovery_reset();
            }

            DesEventKind::ReleaseSleepLock {
                node_idx,
                lock_kind,
            } => {
                let is_infra = scenario.nodes[node_idx].role == NodeRole::RepeaterHilltop
                    || (proto == ProtocolKind::AnchorBeaconed
                        && scenario.nodes[node_idx].is_micro_anchor);
                if lock_kind != SleepLockKind::RadioRxWindow
                    || now_ms >= leaf_snoop_until_ms[node_idx]
                {
                    radios[node_idx].release_lock(lock_kind, now_ms, is_infra);
                }
            }

            DesEventKind::ReapSleepLocks { node_idx } => {
                let is_infra = scenario.nodes[node_idx].role == NodeRole::RepeaterHilltop
                    || (proto == ProtocolKind::AnchorBeaconed
                        && scenario.nodes[node_idx].is_micro_anchor);
                radios[node_idx].advance_sleep_timers(now_ms, is_infra);
            }

            DesEventKind::LeafCursorSync {
                leaf_idx,
                repeater_idx,
                target_seq,
                attempt,
            } => {
                let known_seq = *leaf_cursor[leaf_idx].get(&repeater_idx).unwrap_or(&0);
                if known_seq >= target_seq {
                    continue;
                }
                let requested_phy = cfg.phy;
                let mmr_tip_trunc = leaf_seen_beacon_state[leaf_idx]
                    .get(&repeater_idx)
                    .map(|&(_, fp)| (fp & 0xFFFF) as u16)
                    .unwrap_or(0);
                let req = SyncCursorReq {
                    cell_id: repeater_idx as u32 + 1,
                    last_seq: known_seq,
                    mmr_tip_trunc,
                };
                let mut req_buf = [0u8; MAX_INNER_MTU];
                let req_len = req
                    .encode_full(
                        scenario.nodes[leaf_idx].node_uid,
                        scenario.nodes[repeater_idx].node_uid,
                        1,
                        0x01,
                        &mut req_buf,
                    )
                    .unwrap_or(31);
                let mut c = radios[leaf_idx].cold;
                radios[leaf_idx].wake_from_sleep(&mut c, now_ms, false);
                radios[leaf_idx].cold = c;
                let rx_win_ms: u32 = if cfg.enable_cell_tdma { 2_000 } else { 1_500 };
                extend_rx_window(
                    leaf_idx,
                    now_ms,
                    now_ms + rx_win_ms as u64,
                    &mut leaf_snoop_until_ms,
                    &mut radios,
                    &mut next_seq,
                    &mut heap,
                );
                if let Some(req_toa) = schedule_tx(
                    now_ms,
                    leaf_idx,
                    Some(repeater_idx),
                    cfg.phy,
                    req_len,
                    false,
                    false,
                    util_pct,
                    AirAction::SyncCursorReq {
                        leaf_idx,
                        repeater_idx,
                        req_bytes: req_buf[..req_len].to_vec(),
                        is_micro_anchor_pull: false,
                        requested_phy,
                    },
                    "sync",
                    1200.0,
                    None,
                    &mut radios,
                    &mut last_tx_start_ms,
                    &mut active_air,
                    &mut next_tx_id,
                    &mut next_seq,
                    &mut heap,
                    &mut total_tx_count,
                    &mut dbg_counts,
                    &mut tick_airtime_ms,
                    &mut airtime_p0_ms,
                    &mut airtime_p1_ms,
                    &mut airtime_p2_ms,
                    &mut airtime_ctrl_ms,
                    &mut beacon_airtime_ms,
                    &mut legal_tx_violations,
                    &mut spam_rejected,
                ) {
                    pending_cursor_req_ms[leaf_idx].insert(repeater_idx, now_ms);
                    let timeout_ms: u64 = if cfg.enable_cell_tdma { 1_800 } else { 1_200 };
                    next_seq += 1;
                    heap.push(DesEvent {
                        time_ms: now_ms + timeout_ms,
                        seq: next_seq,
                        kind: DesEventKind::CursorSyncTimeout {
                            leaf_idx,
                            repeater_idx,
                            target_seq,
                            attempt,
                            is_micro_anchor_pull: false,
                            sent_at_ms: now_ms,
                        },
                    });
                    if requested_phy != cfg.phy {
                        let chunk_ms = (requested_phy.toa_us(MAX_INNER_MTU) / 1000).max(20);
                        rx_phy_lease[leaf_idx] =
                            Some((requested_phy, now_ms + req_toa + chunk_ms + 200));
                    }
                } else if attempt < prof.leaf_handheld_battery.uplink_retry_limit {
                    next_seq += 1;
                    heap.push(DesEvent {
                        time_ms: now_ms + 800,
                        seq: next_seq,
                        kind: DesEventKind::LeafCursorSync {
                            leaf_idx,
                            repeater_idx,
                            target_seq,
                            attempt: attempt + 1,
                        },
                    });
                }
            }

            DesEventKind::CursorSyncTimeout {
                leaf_idx,
                repeater_idx,
                target_seq,
                attempt,
                is_micro_anchor_pull,
                sent_at_ms,
            } => {
                if pending_cursor_req_ms[leaf_idx].get(&repeater_idx) != Some(&sent_at_ms) {
                    continue;
                }
                pending_cursor_req_ms[leaf_idx].remove(&repeater_idx);
                let known_seq = *leaf_cursor[leaf_idx].get(&repeater_idx).unwrap_or(&0);
                let seen_head = leaf_seen_beacon_state[leaf_idx]
                    .get(&repeater_idx)
                    .map(|&(h, _)| h)
                    .unwrap_or(0);
                if is_micro_anchor_pull && seen_head <= known_seq {
                    continue;
                }
                let e = uplink_ok_ewma[leaf_idx].entry(repeater_idx).or_insert(0.75);
                *e *= 0.5;
                if !is_micro_anchor_pull
                    && !scenario.nodes[leaf_idx].is_micro_anchor
                    && known_seq < target_seq
                    && attempt < prof.leaf_handheld_battery.uplink_retry_limit
                {
                    let next_attempt = attempt + 1;
                    sync_retry_count.insert((leaf_idx, repeater_idx), next_attempt);
                    let r_backoff = 900 + ((leaf_idx as u64 * 173 + now_ms) % 1_600);
                    let latest_target = if seen_head > 0 { seen_head } else { target_seq };
                    next_seq += 1;
                    heap.push(DesEvent {
                        time_ms: now_ms + r_backoff,
                        seq: next_seq,
                        kind: DesEventKind::LeafCursorSync {
                            leaf_idx,
                            repeater_idx,
                            target_seq: latest_target,
                            attempt: next_attempt,
                        },
                    });
                }
            }

            DesEventKind::MicroAnchorUpstreamSync { micro_anchor_idx } => {
                let Some(up_rep) = micro_upstream[micro_anchor_idx] else {
                    continue;
                };
                let known_seq = *leaf_cursor[micro_anchor_idx].get(&up_rep).unwrap_or(&0);
                let (head_seq, mmr_fp) = leaf_seen_beacon_state[micro_anchor_idx]
                    .get(&up_rep)
                    .copied()
                    .unwrap_or((0, 0));
                if head_seq <= known_seq {
                    continue;
                }
                let req = SyncCursorReq {
                    cell_id: up_rep as u32 + 1,
                    last_seq: known_seq,
                    mmr_tip_trunc: (mmr_fp & 0xFFFF) as u16,
                };
                let mut req_buf = [0u8; MAX_INNER_MTU];
                let req_len = req
                    .encode_full(
                        scenario.nodes[micro_anchor_idx].node_uid,
                        scenario.nodes[up_rep].node_uid,
                        1,
                        0x01,
                        &mut req_buf,
                    )
                    .unwrap_or(31);
                let requested_phy = cfg.phy;
                if schedule_tx(
                    now_ms,
                    micro_anchor_idx,
                    Some(up_rep),
                    cfg.phy,
                    req_len,
                    false,
                    false,
                    util_pct,
                    AirAction::SyncCursorReq {
                        leaf_idx: micro_anchor_idx,
                        repeater_idx: up_rep,
                        req_bytes: req_buf[..req_len].to_vec(),
                        is_micro_anchor_pull: false,
                        requested_phy,
                    },
                    "sync",
                    1000.0,
                    None,
                    &mut radios,
                    &mut last_tx_start_ms,
                    &mut active_air,
                    &mut next_tx_id,
                    &mut next_seq,
                    &mut heap,
                    &mut total_tx_count,
                    &mut dbg_counts,
                    &mut tick_airtime_ms,
                    &mut airtime_p0_ms,
                    &mut airtime_p1_ms,
                    &mut airtime_p2_ms,
                    &mut airtime_ctrl_ms,
                    &mut beacon_airtime_ms,
                    &mut legal_tx_violations,
                    &mut spam_rejected,
                )
                .is_some()
                {
                    pending_cursor_req_ms[micro_anchor_idx].insert(up_rep, now_ms);
                    next_seq += 1;
                    heap.push(DesEvent {
                        time_ms: now_ms + 1_200,
                        seq: next_seq,
                        kind: DesEventKind::CursorSyncTimeout {
                            leaf_idx: micro_anchor_idx,
                            repeater_idx: up_rep,
                            target_seq: head_seq,
                            attempt: 0,
                            is_micro_anchor_pull: false,
                            sent_at_ms: now_ms,
                        },
                    });
                    let _ = requested_phy;
                }
            }

            DesEventKind::MicroAnchorPull {
                leaf_idx,
                micro_anchor_idx,
                attempt,
                is_periodic,
            } => {
                // 1-hop Micro-Anchor unicast pull for permanently shadowed indoor leaves
                if leaf_best_micro[leaf_idx] != Some(micro_anchor_idx) {
                    continue;
                }
                if is_periodic {
                    let ma_ms = prof
                        .micro_anchor_proxy
                        .upstream_sync_interval_s
                        .clamp(5, 60)
                        * 1000;
                    if now_ms + ma_ms < scenario.duration_ms {
                        next_seq += 1;
                        heap.push(DesEvent {
                            time_ms: now_ms + ma_ms,
                            seq: next_seq,
                            kind: DesEventKind::MicroAnchorPull {
                                leaf_idx,
                                micro_anchor_idx,
                                attempt: 0,
                                is_periodic: true,
                            },
                        });
                    }
                }
                let has_healthy_hilltop = leaf_best_anchor[leaf_idx]
                    .map(|(r, _)| *uplink_ok_ewma[leaf_idx].get(&r).unwrap_or(&0.75) >= 0.45)
                    .unwrap_or(false);
                if has_healthy_hilltop {
                    continue;
                }
                let known_seq = *leaf_cursor[leaf_idx].get(&micro_anchor_idx).unwrap_or(&0);
                let (seen_head, mmr_fp) = leaf_seen_beacon_state[leaf_idx]
                    .get(&micro_anchor_idx)
                    .copied()
                    .unwrap_or((0, 0));
                let req = SyncCursorReq {
                    cell_id: micro_anchor_idx as u32 + 1,
                    last_seq: known_seq,
                    mmr_tip_trunc: (mmr_fp & 0xFFFF) as u16,
                };
                let mut req_buf = [0u8; MAX_INNER_MTU];
                let req_len = req
                    .encode_full(
                        scenario.nodes[leaf_idx].node_uid,
                        scenario.nodes[micro_anchor_idx].node_uid,
                        1,
                        0x01,
                        &mut req_buf,
                    )
                    .unwrap_or(31);
                let mut c = radios[leaf_idx].cold;
                radios[leaf_idx].wake_from_sleep(&mut c, now_ms, false);
                radios[leaf_idx].cold = c;
                let rx_win_ms: u32 = if cfg.enable_cell_tdma { 2_000 } else { 1_500 };
                extend_rx_window(
                    leaf_idx,
                    now_ms,
                    now_ms + rx_win_ms as u64,
                    &mut leaf_snoop_until_ms,
                    &mut radios,
                    &mut next_seq,
                    &mut heap,
                );
                let requested_phy = if let Some(snr) = lookup_measured_snr(
                    &measured_rx_snr,
                    leaf_idx,
                    micro_anchor_idx,
                    now_ms,
                    scenario.nodes[leaf_idx].role == NodeRole::MobileVehicle,
                ) {
                    select_link_phy(
                        cfg.region,
                        cfg.phy,
                        snr,
                        cfg.enable_fsk_local,
                        cfg.enable_adaptive_phy,
                    )
                } else {
                    cfg.phy
                };
                if let Some(req_toa) = schedule_tx(
                    now_ms,
                    leaf_idx,
                    Some(micro_anchor_idx),
                    cfg.phy,
                    req_len,
                    false,
                    false,
                    util_pct,
                    AirAction::SyncCursorReq {
                        leaf_idx,
                        repeater_idx: micro_anchor_idx,
                        req_bytes: req_buf[..req_len].to_vec(),
                        is_micro_anchor_pull: true,
                        requested_phy,
                    },
                    "sync",
                    650.0,
                    None,
                    &mut radios,
                    &mut last_tx_start_ms,
                    &mut active_air,
                    &mut next_tx_id,
                    &mut next_seq,
                    &mut heap,
                    &mut total_tx_count,
                    &mut dbg_counts,
                    &mut tick_airtime_ms,
                    &mut airtime_p0_ms,
                    &mut airtime_p1_ms,
                    &mut airtime_p2_ms,
                    &mut airtime_ctrl_ms,
                    &mut beacon_airtime_ms,
                    &mut legal_tx_violations,
                    &mut spam_rejected,
                ) {
                    pending_cursor_req_ms[leaf_idx].insert(micro_anchor_idx, now_ms);
                    next_seq += 1;
                    heap.push(DesEvent {
                        time_ms: now_ms + 1_200,
                        seq: next_seq,
                        kind: DesEventKind::CursorSyncTimeout {
                            leaf_idx,
                            repeater_idx: micro_anchor_idx,
                            target_seq: seen_head,
                            attempt,
                            is_micro_anchor_pull: true,
                            sent_at_ms: now_ms,
                        },
                    });
                    if requested_phy != cfg.phy {
                        let chunk_ms = (requested_phy.toa_us(MAX_INNER_MTU) / 1000).max(20);
                        rx_phy_lease[leaf_idx] =
                            Some((requested_phy, now_ms + req_toa + chunk_ms + 200));
                    }
                } else if attempt < prof.leaf_handheld_battery.uplink_retry_limit {
                    next_seq += 1;
                    heap.push(DesEvent {
                        time_ms: now_ms + prof.micro_anchor_proxy.pull_backoff_ms,
                        seq: next_seq,
                        kind: DesEventKind::MicroAnchorPull {
                            leaf_idx,
                            micro_anchor_idx,
                            attempt: attempt + 1,
                            is_periodic: false,
                        },
                    });
                }
            }

            DesEventKind::InterAnchorSync {
                src_anchor,
                dst_anchor,
            } => {
                // Multi-hop Inter-Anchor Negentropy Reconciliation (ZERO teleportation!)
                let audible_peers: Vec<usize> = rep_indices
                    .iter()
                    .copied()
                    .filter(|&r| {
                        r != src_anchor
                            && measured_rx_snr[src_anchor]
                                .get(&r)
                                .map(|&(snr, ts)| {
                                    now_ms.saturating_sub(ts) <= 240_000 && snr >= demod_floor
                                })
                                .unwrap_or(false)
                    })
                    .collect();
                if audible_peers.is_empty() {
                    continue;
                }
                let Some(src_store) = anchor_neg[src_anchor].as_deref() else {
                    continue;
                };
                if src_store.is_empty() {
                    continue;
                }
                let src_full_fp = src_store.fingerprint_range(
                    0,
                    u32::MAX,
                    &meshanthrope_crypto::RustCryptoProvider,
                );
                let target_r = match dst_anchor {
                    Some(d) if audible_peers.contains(&d) => d,
                    _ => {
                        let len = audible_peers.len();
                        let start = inter_anchor_rr[src_anchor] % len;
                        let mut chosen = None;
                        for offset in 0..len {
                            let cand = audible_peers[(start + offset) % len];
                            if anchor_peer_fp
                                .get(&(src_anchor, cand))
                                .copied()
                                .unwrap_or([0u8; 16])
                                != src_full_fp
                            {
                                chosen = Some(cand);
                                inter_anchor_rr[src_anchor] = (start + offset + 1) % len;
                                break;
                            }
                        }
                        let Some(c) = chosen else {
                            continue;
                        };
                        c
                    }
                };
                let hi_ts = ((now_ms as u32).saturating_add(10)).min(MAX_EPOCH_TS_DELTA_MS);
                let peer_fp = anchor_peer_fp
                    .get(&(src_anchor, target_r))
                    .copied()
                    .unwrap_or([0u8; 16]);
                let Some(frame_bytes) = encode_neg_sync_frame(
                    src_store,
                    0,
                    hi_ts,
                    &peer_fp,
                    prof.anchor_always_on.neg_mode1_split_k,
                    false,
                    scenario.nodes[src_anchor].node_uid,
                    scenario.nodes[target_r].node_uid,
                ) else {
                    continue;
                };
                let requested_bundle_phy: Option<PhyPreset> = None;
                if let Some(req_toa) = schedule_tx(
                    now_ms,
                    src_anchor,
                    Some(target_r),
                    cfg.phy,
                    frame_bytes.len().clamp(24, MAX_INNER_MTU),
                    false,
                    false,
                    util_pct,
                    AirAction::InterAnchorNegSync {
                        src_anchor,
                        dst_anchor: target_r,
                        lo_ts: 0,
                        frame_bytes,
                        depth: 0,
                        requested_bundle_phy,
                    },
                    "sync",
                    2200.0,
                    None,
                    &mut radios,
                    &mut last_tx_start_ms,
                    &mut active_air,
                    &mut next_tx_id,
                    &mut next_seq,
                    &mut heap,
                    &mut total_tx_count,
                    &mut dbg_counts,
                    &mut tick_airtime_ms,
                    &mut airtime_p0_ms,
                    &mut airtime_p1_ms,
                    &mut airtime_p2_ms,
                    &mut airtime_ctrl_ms,
                    &mut beacon_airtime_ms,
                    &mut legal_tx_violations,
                    &mut spam_rejected,
                ) {
                    if let Some(p) = requested_bundle_phy {
                        if p != cfg.phy {
                            rx_phy_lease[src_anchor] = Some((p, now_ms + req_toa + 400));
                        }
                    }
                }
                last_inter_anchor_sync_ms[src_anchor] = now_ms;
            }

            DesEventKind::DataBundleChunkTx {
                sender_idx,
                target_idx,
                is_inter_anchor,
                is_micro_anchor_pull,
                is_sparse_fallback,
                frame_bytes,
                phy,
            } => {
                let _ = schedule_tx(
                    now_ms,
                    sender_idx,
                    target_idx,
                    phy,
                    frame_bytes.len().clamp(24, MAX_INNER_MTU),
                    false,
                    false,
                    util_pct,
                    AirAction::DataBundleChunk {
                        sender_idx,
                        target_idx,
                        is_inter_anchor,
                        is_micro_anchor_pull,
                        is_sparse_fallback,
                        frame_bytes,
                    },
                    "sync",
                    if is_inter_anchor { 2200.0 } else { 1400.0 },
                    Some(AppPriority::P1),
                    &mut radios,
                    &mut last_tx_start_ms,
                    &mut active_air,
                    &mut next_tx_id,
                    &mut next_seq,
                    &mut heap,
                    &mut total_tx_count,
                    &mut dbg_counts,
                    &mut tick_airtime_ms,
                    &mut airtime_p0_ms,
                    &mut airtime_p1_ms,
                    &mut airtime_p2_ms,
                    &mut airtime_ctrl_ms,
                    &mut beacon_airtime_ms,
                    &mut legal_tx_violations,
                    &mut spam_rejected,
                );
            }

            DesEventKind::FerrySync { ferry_idx } => {
                let best_r = rep_indices
                    .iter()
                    .copied()
                    .filter_map(|r| {
                        measured_rx_snr[ferry_idx]
                            .get(&r)
                            .and_then(|&(snr, ts)| {
                                if now_ms.saturating_sub(ts) <= 60_000 && snr >= demod_floor {
                                    Some((r, snr))
                                } else {
                                    None
                                }
                            })
                    })
                    .max_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(Ordering::Equal))
                    .map(|(r, _)| r);
                if let Some(r_idx) = best_r {
                    let hi_ts = ((now_ms as u32).saturating_add(10)).min(MAX_EPOCH_TS_DELTA_MS);
                    let Some(f_store) = ferry_neg[ferry_idx].as_deref() else {
                        continue;
                    };
                    // Encode real `NEG_SYNC_FRAME` from ferry's own `NegentropyStore`
                    // (force Mode-2 empty `IdList` if ferry store is empty so anchor knows ferry needs items!)
                    let mut sentinel_fp = [0xFFu8; 16];
                    if f_store.fingerprint_range(0, hi_ts, &meshanthrope_crypto::RustCryptoProvider)
                        == sentinel_fp
                    {
                        sentinel_fp[0] ^= 0x01;
                    }
                    let Some(frame_bytes) = encode_neg_sync_frame(
                        f_store,
                        0,
                        hi_ts,
                        &sentinel_fp,
                        prof.anchor_always_on.neg_mode1_split_k,
                        f_store.is_empty(),
                        scenario.nodes[ferry_idx].node_uid,
                        scenario.nodes[r_idx].node_uid,
                    ) else {
                        continue;
                    };
                    let mut c = radios[ferry_idx].cold;
                    radios[ferry_idx].wake_from_sleep(&mut c, now_ms, false);
                    radios[ferry_idx].cold = c;
                    radios[ferry_idx].acquire_lock(
                        SleepLockKind::RadioRxWindow,
                        now_ms,
                        1_500,
                        false,
                    );
                    next_seq += 1;
                    heap.push(DesEvent {
                        time_ms: now_ms + 1_501,
                        seq: next_seq,
                        kind: DesEventKind::ReapSleepLocks {
                            node_idx: ferry_idx,
                        },
                    });
                    let requested_bundle_phy: Option<PhyPreset> = None;
                    if let Some(req_toa) = schedule_tx(
                        now_ms,
                        ferry_idx,
                        Some(r_idx),
                        cfg.phy,
                        frame_bytes.len().clamp(24, MAX_INNER_MTU),
                        false,
                        false,
                        util_pct,
                        AirAction::FerryNegSync {
                            src_idx: ferry_idx,
                            dst_idx: r_idx,
                            lo_ts: 0,
                            frame_bytes,
                            depth: 0,
                            requested_bundle_phy,
                        },
                        "ferry",
                        1500.0,
                        None,
                        &mut radios,
                        &mut last_tx_start_ms,
                        &mut active_air,
                        &mut next_tx_id,
                        &mut next_seq,
                        &mut heap,
                        &mut total_tx_count,
                        &mut dbg_counts,
                        &mut tick_airtime_ms,
                        &mut airtime_p0_ms,
                        &mut airtime_p1_ms,
                        &mut airtime_p2_ms,
                        &mut airtime_ctrl_ms,
                        &mut beacon_airtime_ms,
                        &mut legal_tx_violations,
                        &mut spam_rejected,
                    ) {
                        if let Some(p) = requested_bundle_phy {
                            if p != cfg.phy {
                                rx_phy_lease[ferry_idx] = Some((p, now_ms + req_toa + 400));
                            }
                        }
                    }
                }
            }

            DesEventKind::MeshCoreRoomPoll { leaf_idx } => {
                let best_r = rep_indices
                    .iter()
                    .copied()
                    .filter_map(|r| {
                        measured_rx_snr[leaf_idx]
                            .get(&r)
                            .and_then(|&(snr, ts)| {
                                if now_ms.saturating_sub(ts) <= 180_000 && snr >= demod_floor {
                                    Some((r, snr))
                                } else {
                                    None
                                }
                            })
                    })
                    .max_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(Ordering::Equal))
                    .map(|(r, _)| r)
                    .or(meshcore_route[leaf_idx]);
                if let Some(r_idx) = best_r {
                    // Non-cheating RF: MeshCore poll request MUST go through authorize_tx + active_air + AirEnd!
                    let _ = schedule_tx(
                        now_ms,
                        leaf_idx,
                        Some(r_idx),
                        cfg.phy,
                        28,
                        false,
                        false,
                        util_pct,
                        AirAction::MeshCoreRoomPollReq {
                            leaf_idx,
                            repeater_idx: r_idx,
                        },
                        "sync",
                        1100.0,
                        None,
                        &mut radios,
                        &mut last_tx_start_ms,
                        &mut active_air,
                        &mut next_tx_id,
                        &mut next_seq,
                        &mut heap,
                        &mut total_tx_count,
                        &mut dbg_counts,
                        &mut tick_airtime_ms,
                        &mut airtime_p0_ms,
                        &mut airtime_p1_ms,
                        &mut airtime_p2_ms,
                        &mut airtime_ctrl_ms,
                        &mut beacon_airtime_ms,
                        &mut legal_tx_violations,
                        &mut spam_rejected,
                    );
                }
            }

            DesEventKind::MeshCoreRoomPollRespTx {
                repeater_idx,
                leaf_idx,
                ev_indices,
            } => {
                if ev_indices.is_empty() {
                    continue;
                }
                let payload_bytes = (24 + ev_indices.len() * 16).min(MAX_INNER_MTU);
                let _ = schedule_tx(
                    now_ms,
                    repeater_idx,
                    Some(leaf_idx),
                    cfg.phy,
                    payload_bytes,
                    false,
                    false,
                    util_pct,
                    AirAction::MeshCoreRoomPollResp {
                        repeater_idx,
                        leaf_idx,
                        ev_indices,
                    },
                    "sync",
                    1600.0,
                    Some(AppPriority::P1),
                    &mut radios,
                    &mut last_tx_start_ms,
                    &mut active_air,
                    &mut next_tx_id,
                    &mut next_seq,
                    &mut heap,
                    &mut total_tx_count,
                    &mut dbg_counts,
                    &mut tick_airtime_ms,
                    &mut airtime_p0_ms,
                    &mut airtime_p1_ms,
                    &mut airtime_p2_ms,
                    &mut airtime_ctrl_ms,
                    &mut beacon_airtime_ms,
                    &mut legal_tx_violations,
                    &mut spam_rejected,
                );
            }

            DesEventKind::AirEnd {
                tx,
                action,
                flash_kind,
                flash_radius_m,
            } => {
                let src = tx.src_idx;
                let toa_ms = tx.end_ms.saturating_sub(tx.start_ms).max(1);
                let src_is_rep = scenario.nodes[src].role == NodeRole::RepeaterHilltop;
                radios[src].release_lock(SleepLockKind::RadioTxActive, now_ms, src_is_rep);

                // Helper to evaluate reception with single-radio PHY tuning & half-duplex deafness check
                let eval_rx = |rx: usize,
                               radios: &[NodeRadioState],
                               last_tx_start: &[u64],
                               n_nodes: usize,
                               rssi_m: &[f32],
                               rssi_mw_m: &[f64],
                               snr_m: &[f32],
                               air: &[AirTransmission],
                               rx_leases: &[Option<(PhyPreset, u64)>]|
                 -> Result<f32, &'static str> {
                    let tuned_phy = match rx_leases[rx] {
                        Some((p, until)) if tx.start_ms < until => p,
                        _ => cfg.phy,
                    };
                    let rx_busy = if last_tx_start[rx] < tx.end_ms
                        && radios[rx].tx_busy_until_ms > tx.start_ms
                    {
                        radios[rx].tx_busy_until_ms.max(tx.start_ms + 1)
                    } else {
                        0
                    };
                    evaluate_reception_flat_mw(
                        &tx,
                        rx,
                        rx_busy,
                        n_nodes,
                        rssi_m,
                        rssi_mw_m,
                        snr_m,
                        air,
                        tuned_phy,
                        cfg.phy,
                    )
                };

                let mut any_collision = false;

                match action {
                    AirAction::AppOrigin {
                        ev_idx,
                        is_direct_p2p,
                    } => {
                        let app = &scenario.events[ev_idx];
                        let nd = &scenario.nodes[src];
                        overlapping_air.clear();
                        for other in &active_air {
                            if other.tx_id != tx.tx_id
                                && other.freq_hz == tx.freq_hz
                                && other.start_ms < tx.end_ms
                                && other.end_ms > tx.start_ms
                            {
                                overlapping_air.push(other.clone());
                            }
                        }
                        for &rx in &rf.audible[src] {
                            if scenario.nodes[rx].join_time_ms > now_ms {
                                continue;
                            }
                            if proto == ProtocolKind::AnchorBeaconed {
                                let rx_nd = &scenario.nodes[rx];
                                let listening = rx_nd.role == NodeRole::RepeaterHilltop
                                    || rx_nd.is_micro_anchor
                                    || radios[rx].power_state == PowerState::Active;
                                if !listening {
                                    continue;
                                }
                            }
                            match eval_rx(
                                rx,
                                &radios,
                                &last_tx_start_ms,
                                n,
                                &rf.rssi,
                                &rf.rssi_mw,
                                &rf.snr,
                                &overlapping_air,
                                &rx_phy_lease,
                            ) {
                                Ok(rx_snr) => {
                                    record_rx_snr(&mut measured_rx_snr, rx, src, rx_snr, now_ms);
                                    radios[rx].total_rx_ms += toa_ms;
                                    let newly_rx = mark_rx(
                                        &mut node_rx_bits,
                                        &mut node_rx_counts,
                                        ev_words,
                                        rx,
                                        ev_idx,
                                    );
                                    if newly_rx {
                                        if event_latencies[ev_idx].is_none() {
                                            event_latencies[ev_idx] =
                                                Some(now_ms.saturating_sub(app.tx_time_ms));
                                        }
                                        event_delivered_nodes[ev_idx] += 1;
                                        event_rx_times[ev_idx].push(now_ms);
                                    }

                                    match proto {
                                        ProtocolKind::ManagedFlooding => {
                                            if newly_rx
                                                && bit_mark(
                                                    &mut flood_relayed_bits,
                                                    ev_words,
                                                    rx,
                                                    ev_idx,
                                                )
                                            {
                                                let snr_norm = ((20.0 - rx_snr.clamp(-20.0, 20.0))
                                                    / 40.0)
                                                    .clamp(0.05, 1.0);
                                                let delay_ms = (80.0 + snr_norm * 450.0) as u64;
                                                next_seq += 1;
                                                heap.push(DesEvent {
                                                    time_ms: now_ms + delay_ms,
                                                    seq: next_seq,
                                                    kind: DesEventKind::FloodRelay {
                                                        event_idx: ev_idx,
                                                        node_idx: rx,
                                                        hops_left: 2,
                                                    },
                                                });
                                            }
                                        }
                                        ProtocolKind::MeshCore => {
                                            if scenario.nodes[src].role == NodeRole::RepeaterHilltop
                                            {
                                                meshcore_route[rx] = Some(src);
                                            }
                                            if scenario.nodes[rx].role == NodeRole::RepeaterHilltop
                                            {
                                                meshcore_room_store[rx].push(ev_idx);
                                                if newly_rx
                                                    && bit_mark(
                                                        &mut flood_relayed_bits,
                                                        ev_words,
                                                        rx,
                                                        ev_idx,
                                                    )
                                                {
                                                    let delay_ms = 60 + ((rx as u64 * 37) % 180);
                                                    next_seq += 1;
                                                    heap.push(DesEvent {
                                                        time_ms: now_ms + delay_ms,
                                                        seq: next_seq,
                                                        kind: DesEventKind::FloodRelay {
                                                            event_idx: ev_idx,
                                                            node_idx: rx,
                                                            hops_left: 2,
                                                        },
                                                    });
                                                }
                                            }
                                        }
                                        ProtocolKind::AnchorBeaconed => {
                                            if is_direct_p2p && app.dest_idx == Some(rx) {
                                                let _ = schedule_tx(
                                                    now_ms + 8,
                                                    rx,
                                                    Some(src),
                                                    cfg.phy,
                                                    21,
                                                    false,
                                                    false,
                                                    util_pct,
                                                    AirAction::LinkAck {
                                                        dst_idx: src,
                                                        ev_idx,
                                                        head_seq: 0,
                                                        is_direct_p2p: true,
                                                    },
                                                    "sync",
                                                    700.0,
                                                    None,
                                                    &mut radios,
                                                    &mut last_tx_start_ms,
                                                    &mut active_air,
                                                    &mut next_tx_id,
                                                    &mut next_seq,
                                                    &mut heap,
                                                    &mut total_tx_count,
                                                    &mut dbg_counts,
                                                    &mut tick_airtime_ms,
                                                    &mut airtime_p0_ms,
                                                    &mut airtime_p1_ms,
                                                    &mut airtime_p2_ms,
                                                    &mut airtime_ctrl_ms,
                                                    &mut beacon_airtime_ms,
                                                    &mut legal_tx_violations,
                                                    &mut spam_rejected,
                                                );
                                            } else if scenario.nodes[rx].role
                                                == NodeRole::RepeaterHilltop
                                                || scenario.nodes[rx].is_micro_anchor
                                            {
                                                if scenario.nodes[rx].role
                                                    == NodeRole::RepeaterHilltop
                                                {
                                                    let tier = if nd.role == NodeRole::Spammer {
                                                        RepTier::Unverified
                                                    } else {
                                                        RepTier::Allowlisted
                                                    };
                                                    let recipient_tag = app
                                                        .dest_idx
                                                        .map(|d| scenario.nodes[d].node_uid as u64)
                                                        .unwrap_or(0);
                                                    if nd.role == NodeRole::Spammer
                                                        || recipient_tag != 0
                                                    {
                                                        let accepted = if let Some(slots) =
                                                            anchor_mailbox[rx].as_deref_mut()
                                                        {
                                                            insert_mailbox_generic(
                                                                slots,
                                                                nd.node_uid,
                                                                recipient_tag,
                                                                app.priority == AppPriority::P0,
                                                                tier,
                                                            )
                                                        } else {
                                                            true
                                                        };
                                                        if !accepted {
                                                            spam_rejected += 1;
                                                            continue;
                                                        }
                                                        if recipient_tag != 0 {
                                                            if let Some(bloom) =
                                                                anchor_bloom[rx].as_mut()
                                                            {
                                                                bloom.insert(recipient_tag);
                                                            }
                                                        }
                                                    }
                                                }

                                                // Active PLI latest-wins replacement
                                                if app.is_pli {
                                                    if let Some(&old_ev) =
                                                        anchor_latest_pli.get(&(rx, src))
                                                    {
                                                        if let Some(list) =
                                                            anchor_events[rx].as_mut()
                                                        {
                                                            list.retain(|&x| x != old_ev);
                                                        }
                                                    }
                                                    anchor_latest_pli.insert((rx, src), ev_idx);
                                                }

                                                let item = make_sync_item(scenario, ev_idx);
                                                if let Some(mmr) = anchor_mmr[rx].as_deref_mut() {
                                                    mmr.append(
                                                        item,
                                                        &meshanthrope_crypto::RustCryptoProvider,
                                                    );
                                                }
                                                if let Some(neg) = anchor_neg[rx].as_deref_mut() {
                                                    neg.insert(item);
                                                }
                                                let list =
                                                    anchor_events[rx].get_or_insert_with(Vec::new);
                                                if !list.contains(&ev_idx) {
                                                    list.push(ev_idx);
                                                }
                                                if cfg.enable_uplink_ack
                                                    && tx.dst_idx == Some(rx)
                                                    && matches!(
                                                        app.priority,
                                                        AppPriority::P0 | AppPriority::P1
                                                    )
                                                    && !matches!(
                                                        nd.role,
                                                        NodeRole::RepeaterHilltop
                                                            | NodeRole::Spammer
                                                    )
                                                {
                                                    let ack_head_seq = anchor_mmr[rx]
                                                        .as_deref()
                                                        .map(|m| m.head_seq)
                                                        .unwrap_or(0);
                                                    let _ = schedule_tx(
                                                        now_ms + 8,
                                                        rx,
                                                        Some(src),
                                                        cfg.phy,
                                                        29,
                                                        false,
                                                        false,
                                                        util_pct,
                                                        AirAction::LinkAck {
                                                            dst_idx: src,
                                                            ev_idx,
                                                            head_seq: ack_head_seq,
                                                            is_direct_p2p: false,
                                                        },
                                                        "sync",
                                                        1400.0,
                                                        None,
                                                        &mut radios,
                                                        &mut last_tx_start_ms,
                                                        &mut active_air,
                                                        &mut next_tx_id,
                                                        &mut next_seq,
                                                        &mut heap,
                                                        &mut total_tx_count,
                                                        &mut dbg_counts,
                                                        &mut tick_airtime_ms,
                                                        &mut airtime_p0_ms,
                                                        &mut airtime_p1_ms,
                                                        &mut airtime_p2_ms,
                                                        &mut airtime_ctrl_ms,
                                                        &mut beacon_airtime_ms,
                                                        &mut legal_tx_violations,
                                                        &mut spam_rejected,
                                                    );
                                                }

                                                // Trigger staggered RF inter-anchor Negentropy sync (zero teleportation!)
                                                if scenario.nodes[rx].role
                                                    == NodeRole::RepeaterHilltop
                                                {
                                                    let last_s = last_inter_anchor_sync_ms[rx];
                                                    let min_gap = prof
                                                        .anchor_always_on
                                                        .inter_anchor_sync_interval_s
                                                        .saturating_mul(1_000)
                                                        .max(6_000);
                                                    if now_ms.saturating_sub(last_s) >= min_gap {
                                                        last_inter_anchor_sync_ms[rx] = now_ms;
                                                        next_seq += 1;
                                                        heap.push(DesEvent {
                                                            time_ms: now_ms
                                                                + 300
                                                                + ((rx as u64 * 430) % 2_000),
                                                            seq: next_seq,
                                                            kind: DesEventKind::InterAnchorSync {
                                                                src_anchor: rx,
                                                                dst_anchor: None,
                                                            },
                                                        });
                                                    }
                                                } else if scenario.nodes[rx].is_micro_anchor
                                                    && tx.dst_idx == Some(rx)
                                                    && !scenario.nodes[src].is_micro_anchor
                                                    && scenario.nodes[src].role
                                                        != NodeRole::RepeaterHilltop
                                                {
                                                    // Micro-Anchor forwards opaque uplink 1-hop only for its shadowed leaves
                                                    if let Some(up_rep) = micro_upstream[rx] {
                                                        let payload = pack_bundle_payload(
                                                            0,
                                                            &[app.event_id],
                                                            8,
                                                        );
                                                        if let Ok(mut chunker) =
                                                            DataBundleChunker::new(
                                                                HeaderProfile::Baseline,
                                                                TransportAdapter::NativeLora,
                                                                rx as u32 + 1,
                                                                1,
                                                                next_bundle_id,
                                                                &payload,
                                                            )
                                                        {
                                                            next_bundle_id =
                                                                next_bundle_id.wrapping_add(1);
                                                            let mut fbuf = [0u8; MAX_INNER_MTU];
                                                            if let Ok(Some(flen)) = chunker
                                                                .next_frame(
                                                                    scenario.nodes[rx].node_uid,
                                                                    scenario.nodes[up_rep].node_uid,
                                                                    1,
                                                                    0x01,
                                                                    None,
                                                                    &mut fbuf,
                                                                )
                                                            {
                                                                next_seq += 1;
                                                                heap.push(DesEvent {
                                                                    time_ms: now_ms + 60,
                                                                    seq: next_seq,
                                                                    kind: DesEventKind::DataBundleChunkTx {
                                                                        sender_idx: rx,
                                                                        target_idx: Some(up_rep),
                                                                        is_inter_anchor: false,
                                                                        is_micro_anchor_pull: false,
                                                                        is_sparse_fallback: false,
                                                                        frame_bytes: fbuf[..flen].to_vec(),
                                                                        phy: cfg.phy,
                                                                    },
                                                                });
                                                            }
                                                        }
                                                    }
                                                }
                                            } else if scenario.nodes[rx].role
                                                == NodeRole::MobileVehicle
                                            {
                                                if let Some(fn_store) =
                                                    ferry_neg[rx].as_deref_mut()
                                                {
                                                    fn_store
                                                        .insert(make_sync_item(scenario, ev_idx));
                                                }
                                            }
                                        }
                                    }
                                }
                                Err("co_sf_collision") | Err("inter_sf_collision") => {
                                    collisions += 1;
                                    any_collision = true;
                                }
                                Err(_) => {}
                            }
                        }
                    }

                    AirAction::FloodRelay {
                        event_idx,
                        hops_left,
                    } => {
                        let app = &scenario.events[event_idx];
                        overlapping_air.clear();
                        for other in &active_air {
                            if other.tx_id != tx.tx_id
                                && other.freq_hz == tx.freq_hz
                                && other.start_ms < tx.end_ms
                                && other.end_ms > tx.start_ms
                            {
                                overlapping_air.push(other.clone());
                            }
                        }
                        for &rx in &rf.audible[src] {
                            if scenario.nodes[rx].join_time_ms > now_ms {
                                continue;
                            }
                            match eval_rx(
                                rx,
                                &radios,
                                &last_tx_start_ms,
                                n,
                                &rf.rssi,
                                &rf.rssi_mw,
                                &rf.snr,
                                &overlapping_air,
                                &rx_phy_lease,
                            ) {
                                Ok(rx_snr) => {
                                    record_rx_snr(&mut measured_rx_snr, rx, src, rx_snr, now_ms);
                                    radios[rx].total_rx_ms += toa_ms;
                                    let newly_rx = mark_rx(
                                        &mut node_rx_bits,
                                        &mut node_rx_counts,
                                        ev_words,
                                        rx,
                                        event_idx,
                                    );
                                    if proto == ProtocolKind::MeshCore
                                        && scenario.nodes[src].role == NodeRole::RepeaterHilltop
                                    {
                                        meshcore_route[rx] = Some(src);
                                    }
                                    if newly_rx {
                                        if event_latencies[event_idx].is_none() {
                                            event_latencies[event_idx] =
                                                Some(now_ms.saturating_sub(app.tx_time_ms));
                                        }
                                        event_delivered_nodes[event_idx] += 1;
                                        event_rx_times[event_idx].push(now_ms);
                                        if hops_left > 1 {
                                            let should_relay = match proto {
                                                ProtocolKind::ManagedFlooding => true,
                                                ProtocolKind::MeshCore => {
                                                    scenario.nodes[rx].role
                                                        == NodeRole::RepeaterHilltop
                                                }
                                                ProtocolKind::AnchorBeaconed => false,
                                            };
                                            if should_relay
                                                && bit_mark(
                                                    &mut flood_relayed_bits,
                                                    ev_words,
                                                    rx,
                                                    event_idx,
                                                )
                                            {
                                                let snr_norm = ((20.0 - rx_snr.clamp(-20.0, 20.0))
                                                    / 40.0)
                                                    .clamp(0.05, 1.0);
                                                let delay_ms = (90.0 + snr_norm * 400.0) as u64;
                                                next_seq += 1;
                                                heap.push(DesEvent {
                                                    time_ms: now_ms + delay_ms,
                                                    seq: next_seq,
                                                    kind: DesEventKind::FloodRelay {
                                                        event_idx,
                                                        node_idx: rx,
                                                        hops_left: hops_left - 1,
                                                    },
                                                });
                                            }
                                        }
                                    }
                                }
                                Err("co_sf_collision") | Err("inter_sf_collision") => {
                                    collisions += 1;
                                    any_collision = true;
                                }
                                Err(_) => {}
                            }
                        }
                    }

                    AirAction::AnchorBeacon {
                        repeater_idx,
                        beacon_seq,
                        head_seq,
                        mmr_fp,
                        bloom_val,
                        bcast_base_seq,
                    } => {
                        let tx_is_ma = scenario.nodes[repeater_idx].is_micro_anchor;
                        let beacon = BeaconFrame {
                            ver_flags: 0x10,
                            cell_id: repeater_idx as u32 + 1,
                            beacon_seq,
                            epoch: 1,
                            util_pct,
                            active_cnt: 25,
                            cell_state_fp: mmr_fp,
                            mac_trunc: 0xA5A5_5A5A,
                            ext_mailbox_bloom: if !tx_is_ma && bloom_val != 0 {
                                Some(bloom_val)
                            } else {
                                None
                            },
                        };

                        overlapping_air.clear();
                        for other in &active_air {
                            if other.tx_id != tx.tx_id
                                && other.freq_hz == tx.freq_hz
                                && other.start_ms < tx.end_ms
                                && other.end_ms > tx.start_ms
                            {
                                overlapping_air.push(other.clone());
                            }
                        }
                        for &rx in &rf.audible[repeater_idx] {
                            if scenario.nodes[rx].join_time_ms > now_ms {
                                continue;
                            }
                            let rx_is_rep = scenario.nodes[rx].role == NodeRole::RepeaterHilltop;
                            let rx_is_ma = scenario.nodes[rx].is_micro_anchor;
                            if tx_is_ma && (rx_is_rep || rx_is_ma) {
                                continue;
                            }
                            match eval_rx(
                                rx,
                                &radios,
                                &last_tx_start_ms,
                                n,
                                &rf.rssi,
                                &rf.rssi_mw,
                                &rf.snr,
                                &overlapping_air,
                                &rx_phy_lease,
                            ) {
                                Ok(rx_snr) => {
                                    // 1. RepeaterHilltop receiver hearing RepeaterHilltop beacon (R2-7)
                                    if rx_is_rep {
                                        if !tx_is_ma {
                                            record_rx_snr(
                                                &mut measured_rx_snr,
                                                rx,
                                                repeater_idx,
                                                rx_snr,
                                                now_ms,
                                            );
                                        }
                                        radios[rx].total_rx_ms += toa_ms;
                                        continue;
                                    }

                                    record_rx_snr(
                                        &mut measured_rx_snr,
                                        rx,
                                        repeater_idx,
                                        rx_snr,
                                        now_ms,
                                    );
                                    leaf_seen_beacon_state[rx]
                                        .insert(repeater_idx, (head_seq, mmr_fp));
                                    radios[rx].total_rx_ms += toa_ms;

                                    // 2. MicroAnchor sender -> battery leaf (bypass hilltop ULP / leaf_best_anchor)
                                    if tx_is_ma {
                                        let rx_best_ewma = leaf_best_anchor[rx]
                                            .and_then(|(cur_r, _)| {
                                                uplink_ok_ewma[rx].get(&cur_r).copied()
                                            })
                                            .unwrap_or(0.75);
                                        let eligible_for_ma =
                                            scenario.nodes[rx].role == NodeRole::IndoorNode
                                                || (now_ms >= 30_000
                                                    && leaf_best_anchor[rx].is_none())
                                                || rx_best_ewma < 0.45;
                                        if eligible_for_ma {
                                            let update_ma = match leaf_best_micro[rx] {
                                                None => true,
                                                Some(cur_ma) => {
                                                    if cur_ma == repeater_idx {
                                                        false
                                                    } else {
                                                        let cur_snr = measured_rx_snr[rx]
                                                            .get(&cur_ma)
                                                            .map(|&(s, _)| s)
                                                            .unwrap_or(-100.0);
                                                        rx_snr
                                                            >= cur_snr
                                                                + prof
                                                                    .leaf_handheld_battery
                                                                    .anchor_hyst_db
                                                    }
                                                }
                                            };
                                            if update_ma {
                                                leaf_best_micro[rx] = Some(repeater_idx);
                                                if micro_pull_scheduled_for[rx]
                                                    != Some(repeater_idx)
                                                {
                                                    micro_pull_scheduled_for[rx] =
                                                        Some(repeater_idx);
                                                    let pull_delay = if cfg.enable_cell_tdma
                                                        && bcast_base_seq.is_some()
                                                    {
                                                        let snoop_ms = 1_800u64;
                                                        extend_rx_window(
                                                            rx,
                                                            now_ms,
                                                            now_ms + snoop_ms,
                                                            &mut leaf_snoop_until_ms,
                                                            &mut radios,
                                                            &mut next_seq,
                                                            &mut heap,
                                                        );
                                                        let slot_hash = (scenario.nodes[rx].node_uid
                                                            as u64)
                                                            .wrapping_mul(2_654_435_761)
                                                            ^ (beacon_seq as u64)
                                                                .wrapping_mul(40_503);
                                                        2_000 + (slot_hash % 16) * 80
                                                    } else {
                                                        300 + ((rx as u64 * 173) % 1_200)
                                                    };
                                                    next_seq += 1;
                                                    heap.push(DesEvent {
                                                        time_ms: now_ms + pull_delay,
                                                        seq: next_seq,
                                                        kind: DesEventKind::MicroAnchorPull {
                                                            leaf_idx: rx,
                                                            micro_anchor_idx: repeater_idx,
                                                            attempt: 0,
                                                            is_periodic: true,
                                                        },
                                                    });
                                                }
                                            }
                                        }
                                        continue;
                                    }

                                    // 3. MicroAnchor receiver hearing RepeaterHilltop beacon (always-on, skip ULP/drift)
                                    if rx_is_ma {
                                        radios[rx].integrate_power_to(now_ms, true);
                                        let up_ewma =
                                            *uplink_ok_ewma[rx].get(&repeater_idx).unwrap_or(&0.75);
                                        let score = rx_snr + 12.0 * (up_ewma - 0.5);
                                        let update_up = match micro_upstream[rx] {
                                            None => true,
                                            Some(cur_up) => {
                                                if cur_up == repeater_idx {
                                                    false
                                                } else {
                                                    let cur_snr = measured_rx_snr[rx]
                                                        .get(&cur_up)
                                                        .map(|&(s, _)| s)
                                                        .unwrap_or(-100.0);
                                                    let cur_ewma = *uplink_ok_ewma[rx]
                                                        .get(&cur_up)
                                                        .unwrap_or(&0.75);
                                                    let cur_score =
                                                        cur_snr + 12.0 * (cur_ewma - 0.5);
                                                    (cur_ewma < 0.35 && up_ewma > cur_ewma + 0.15)
                                                        || score
                                                            >= cur_score
                                                                + prof
                                                                    .leaf_handheld_battery
                                                                    .anchor_hyst_db
                                                }
                                            }
                                        };
                                        if update_up {
                                            micro_upstream[rx] = Some(repeater_idx);
                                            micro_policies[rx] =
                                                Some(MicroAnchorProxyPolicy::new_micro_anchor(
                                                    scenario.nodes[rx].node_uid,
                                                    scenario.nodes[repeater_idx].node_uid,
                                                ));
                                        }
                                        if micro_upstream[rx] == Some(repeater_idx) {
                                            let known_seq =
                                                *leaf_cursor[rx].get(&repeater_idx).unwrap_or(&0);
                                            if head_seq > known_seq {
                                                let ma_sync_delay = if cfg.enable_cell_tdma
                                                    && bcast_base_seq
                                                        .is_some_and(|b| known_seq >= b)
                                                {
                                                    4_500 + ((rx as u64 * 271) % 6_000)
                                                } else {
                                                    3_500 + ((rx as u64 * 271) % 6_000)
                                                };
                                                next_seq += 1;
                                                heap.push(DesEvent {
                                                    time_ms: now_ms + ma_sync_delay,
                                                    seq: next_seq,
                                                    kind: DesEventKind::MicroAnchorUpstreamSync {
                                                        micro_anchor_idx: rx,
                                                    },
                                                });
                                            }
                                        }
                                        continue;
                                    }

                                    // 4. Battery leaf hearing RepeaterHilltop beacon
                                    radios[rx].integrate_power_to(now_ms, false);
                                    if matches!(
                                        radios[rx].power_state,
                                        PowerState::DeepSleep | PowerState::PowerDown
                                    ) {
                                        let mut c = radios[rx].cold;
                                        radios[rx].wake_from_sleep(&mut c, now_ms, false);
                                        radios[rx].cold = c;
                                    }
                                    // Crystal/temp drift check across sleep interval
                                    let elapsed_s = (now_ms.saturating_sub(radios[rx].last_sync_ms)
                                        / 1000)
                                        as u32;
                                    if radios[rx].rendezvous.phase
                                        == RendezvousPhase::LocalWorkingSlot
                                        && elapsed_s > 0
                                        && radios[rx]
                                            .advance_drift_and_sleep(now_ms, false, elapsed_s)
                                    {
                                        // Drift exceeded guard window -> enter UnkeyedDiscovery scan!
                                        next_seq += 1;
                                        heap.push(DesEvent {
                                            time_ms: now_ms + 300,
                                            seq: next_seq,
                                            kind: DesEventKind::DiscoveryScan { node_idx: rx },
                                        });
                                        continue;
                                    }

                                    // ULP beacon fingerprint offload check
                                    let r_uid = scenario.nodes[rx].node_uid as u64;
                                    let drift_now = radios[rx].rendezvous.drift_accum_ms;
                                    let guard_now = radios[rx].rendezvous.max_guard_ms;
                                    let ulp_decision = evaluate_ulp_beacon_check(
                                        &mut radios[rx].ulp_cache.inner,
                                        &beacon,
                                        1,
                                        Some(r_uid),
                                        drift_now,
                                        guard_now,
                                    );
                                    if matches!(ulp_decision, UlpWakeDecision::StayInLowPower) {
                                        radios[rx].ulp_silent_skips += 1;
                                        radios[rx].last_sync_ms = now_ms;
                                        continue;
                                    }
                                    radios[rx].ulp_main_wakes += 1;
                                    radios[rx].total_active_ms += 2;
                                    radios[rx].last_sync_ms = now_ms;
                                    radios[rx]
                                        .rendezvous
                                        .record_beacon_lock(repeater_idx as u32 + 1, 1);
                                    radios[rx].warm.cached_working_cell = Some(WorkingCellLease {
                                        cell_id: repeater_idx as u32 + 1,
                                        working_freq_hz: cfg.region.default_freq_hz(),
                                        epoch: 1,
                                        meta: TtlLeaseMeta {
                                            issued_at_s: now_ms / 1000,
                                            ttl_s: MAX_WORKING_CELL_TTL_S,
                                        },
                                    });
                                    radios[rx].advance_sleep_timers(now_ms, false);

                                    // Bidirectional anchor selection: combine downlink SNR with uplink_ok_ewma
                                    let up_ewma =
                                        *uplink_ok_ewma[rx].get(&repeater_idx).unwrap_or(&0.75);
                                    let score = rx_snr + 12.0 * (up_ewma - 0.5);
                                    let update_anchor = match leaf_best_anchor[rx] {
                                        None => true,
                                        Some((cur_r, cur_score)) => {
                                            let cur_ewma =
                                                *uplink_ok_ewma[rx].get(&cur_r).unwrap_or(&0.75);
                                            cur_r == repeater_idx
                                                || (cur_ewma < 0.35 && up_ewma > cur_ewma + 0.15)
                                                || score
                                                    >= cur_score
                                                        + prof.leaf_handheld_battery.anchor_hyst_db
                                        }
                                    };
                                    if update_anchor {
                                        leaf_best_anchor[rx] = Some((repeater_idx, score));
                                        radios[rx].ulp_cache.inner.cell_id =
                                            repeater_idx as u32 + 1;
                                    }
                                    if leaf_best_anchor[rx].map(|(r, _)| r) != Some(repeater_idx) {
                                        continue;
                                    }

                                    let known_seq =
                                        *leaf_cursor[rx].get(&repeater_idx).unwrap_or(&0);
                                    if head_seq > known_seq {
                                        sync_retry_count.insert((rx, repeater_idx), 0);
                                        let (snoop_ms, jitter_ms) = if cfg.enable_cell_tdma {
                                            let slot_hash = (scenario.nodes[rx].node_uid as u64)
                                                .wrapping_mul(2_654_435_761)
                                                ^ (beacon_seq as u64).wrapping_mul(40_503);
                                            let slot_idx = slot_hash % 32;
                                            if let Some(bcast_base) = bcast_base_seq {
                                                let delay = if known_seq >= bcast_base {
                                                    2_400 + slot_idx * 120
                                                } else {
                                                    2_200 + slot_idx * 60
                                                };
                                                (2_200u64, delay)
                                            } else {
                                                (1_500u64, 100 + slot_idx * 60)
                                            }
                                        } else {
                                            // Pure local SNR-weighted deterministic backoff + bounded snooping window
                                            let snr_excess = (rx_snr - demod_floor).clamp(0.0, 55.0);
                                            let scale = prof
                                                .leaf_handheld_battery
                                                .cursor_backoff_snr_scale_ms
                                                as f32;
                                            let delay = if snr_excess >= 43.0 {
                                                prof.leaf_handheld_battery.cursor_backoff_base_ms
                                                    + (((55.0 - snr_excess) * scale * 2.0) as u64)
                                                    + ((rx as u64 * 173 + beacon_seq as u64 * 43)
                                                        % 700)
                                            } else {
                                                2_500
                                                    + (((43.0 - snr_excess) * scale * 8.0) as u64)
                                                    + ((rx as u64 * 317 + beacon_seq as u64 * 41)
                                                        % 9_000)
                                            };
                                            (1_200u64, delay)
                                        };
                                        extend_rx_window(
                                            rx,
                                            now_ms,
                                            now_ms + snoop_ms,
                                            &mut leaf_snoop_until_ms,
                                            &mut radios,
                                            &mut next_seq,
                                            &mut heap,
                                        );
                                        next_seq += 1;
                                        heap.push(DesEvent {
                                            time_ms: now_ms + jitter_ms,
                                            seq: next_seq,
                                            kind: DesEventKind::LeafCursorSync {
                                                leaf_idx: rx,
                                                repeater_idx,
                                                target_seq: head_seq,
                                                attempt: 0,
                                            },
                                        });
                                    } else {
                                        radios[rx].ulp_cache.inner.cached_state_fp = mmr_fp;
                                    }
                                }
                                Err("co_sf_collision") | Err("inter_sf_collision") => {
                                    collisions += 1;
                                    any_collision = true;
                                }
                                Err(_) => {}
                            }
                        }
                    }

                    AirAction::DiscoveryAdvert { repeater_idx } => {
                        overlapping_air.clear();
                        for other in &active_air {
                            if other.tx_id != tx.tx_id
                                && other.freq_hz == tx.freq_hz
                                && other.start_ms < tx.end_ms
                                && other.end_ms > tx.start_ms
                            {
                                overlapping_air.push(other.clone());
                            }
                        }
                        for &rx in &rf.audible[repeater_idx] {
                            if scenario.nodes[rx].role == NodeRole::RepeaterHilltop
                                || scenario.nodes[rx].join_time_ms > now_ms
                            {
                                continue;
                            }
                            if radios[rx].rendezvous.phase != RendezvousPhase::LocalWorkingSlot {
                                if let Ok(rx_snr) = eval_rx(
                                    rx,
                                    &radios,
                                    &last_tx_start_ms,
                                    n,
                                    &rf.rssi,
                                    &rf.rssi_mw,
                                    &rf.snr,
                                    &overlapping_air,
                                    &rx_phy_lease,
                                ) {
                                    radios[rx].total_rx_ms += toa_ms;
                                    radios[rx].last_sync_ms = now_ms;
                                    radios[rx]
                                        .rendezvous
                                        .record_beacon_lock(repeater_idx as u32 + 1, 1);
                                    radios[rx].warm.cached_working_cell = Some(WorkingCellLease {
                                        cell_id: repeater_idx as u32 + 1,
                                        working_freq_hz: cfg.region.default_freq_hz(),
                                        epoch: 1,
                                        meta: TtlLeaseMeta {
                                            issued_at_s: now_ms / 1000,
                                            ttl_s: MAX_WORKING_CELL_TTL_S,
                                        },
                                    });
                                    leaf_best_anchor[rx].get_or_insert((repeater_idx, rx_snr));
                                    radios[rx].release_lock(
                                        SleepLockKind::DiscoveryDwell,
                                        now_ms,
                                        false,
                                    );
                                    let seen_head = leaf_seen_beacon_state[rx]
                                        .get(&repeater_idx)
                                        .map(|&(h, _)| h)
                                        .unwrap_or(0);
                                    let known_seq =
                                        *leaf_cursor[rx].get(&repeater_idx).unwrap_or(&0);
                                    let target_seq = if seen_head > known_seq {
                                        Some(seen_head)
                                    } else if known_seq == 0 {
                                        Some(1)
                                    } else {
                                        None
                                    };
                                    if let Some(t_seq) = target_seq {
                                        sync_retry_count.insert((rx, repeater_idx), 0);
                                        next_seq += 1;
                                        heap.push(DesEvent {
                                            time_ms: now_ms + 90 + ((rx as u64 * 41) % 300),
                                            seq: next_seq,
                                            kind: DesEventKind::LeafCursorSync {
                                                leaf_idx: rx,
                                                repeater_idx,
                                                target_seq: t_seq,
                                                attempt: 0,
                                            },
                                        });
                                    }
                                }
                            }
                        }
                    }

                    AirAction::SyncCursorReq {
                        leaf_idx,
                        repeater_idx,
                        req_bytes,
                        is_micro_anchor_pull,
                        requested_phy,
                    } => {
                        let got_req = eval_rx(
                            repeater_idx,
                            &radios,
                            &last_tx_start_ms,
                            n,
                            &rf.rssi,
                            &rf.rssi_mw,
                            &rf.snr,
                            &active_air,
                            &rx_phy_lease,
                        );
                        match got_req {
                            Ok(req_snr) => {
                                record_rx_snr(
                                    &mut measured_rx_snr,
                                    repeater_idx,
                                    leaf_idx,
                                    req_snr,
                                    now_ms,
                                );
                                let decoded_req = decode_frame(HeaderProfile::Baseline, &req_bytes)
                                    .ok()
                                    .and_then(|(_, b)| SyncCursorReq::decode_body(b).ok());
                                let known_seq = decoded_req.as_ref().map(|r| r.last_seq).unwrap_or(0);
                                radios[repeater_idx].total_rx_ms += toa_ms;
                                if is_micro_anchor_pull {
                                    let Some(policy) = micro_policies[repeater_idx].as_ref() else {
                                        continue;
                                    };
                                    let sender_role = if scenario.nodes[leaf_idx].is_micro_anchor {
                                        NodeRoleKind::MicroAnchor
                                    } else {
                                        NodeRoleKind::BatteryLeaf
                                    };
                                    if policy
                                        .validate_unicast_pull(
                                            sender_role,
                                            0,
                                            MsgType::SyncCursorReq,
                                            false,
                                            decoded_req.as_ref(),
                                        )
                                        .is_err()
                                    {
                                        continue;
                                    }
                                }

                                if cfg.enable_cell_tdma
                                    && !is_micro_anchor_pull
                                    && requested_phy == cfg.phy
                                {
                                    match &mut pending_fallback_coalesce[repeater_idx] {
                                        None => {
                                            pending_fallback_coalesce[repeater_idx] =
                                                Some((known_seq, leaf_idx));
                                            next_seq += 1;
                                            heap.push(DesEvent {
                                                time_ms: now_ms + 350,
                                                seq: next_seq,
                                                kind: DesEventKind::FlushCoalescedSync {
                                                    repeater_idx,
                                                },
                                            });
                                        }
                                        Some((min_seq, _)) => {
                                            *min_seq = (*min_seq).min(known_seq);
                                        }
                                    }
                                    continue;
                                }

                                // Gather missing deltas via `MmrLog::deltas_since` or fallback to `anchor_events`
                                let Some(ev_list) = anchor_events[repeater_idx].as_ref() else {
                                    continue;
                                };
                                let burst_cap = if is_micro_anchor_pull {
                                    prof.micro_anchor_proxy.max_bundle_burst
                                } else {
                                    prof.anchor_always_on.bundle_burst_cap
                                };
                                let mut to_send: Vec<(usize, u32)> = Vec::new();
                                let mut is_sparse_fallback = false;
                                if let Some(mmr) = anchor_mmr[repeater_idx].as_deref() {
                                    match mmr.deltas_since(known_seq, &mut sync_out) {
                                        Ok(cnt) => {
                                            for (offset_i, item) in
                                                sync_out[..cnt].iter().enumerate()
                                            {
                                                let item_seq =
                                                    known_seq.wrapping_add(offset_i as u32 + 1);
                                                let eid = u32::from_le_bytes([
                                                    item.id[0], item.id[1], item.id[2], item.id[3],
                                                ]);
                                                if let Some(&e_idx) = ev_id_to_idx.get(&eid) {
                                                    to_send.push((e_idx, item_seq));
                                                }
                                            }
                                        }
                                        Err(MmrError::HistoryEvicted) => {
                                            is_sparse_fallback = true;
                                            let start = ev_list.len().saturating_sub(burst_cap);
                                            for (i, &e_idx) in ev_list.iter().enumerate().skip(start)
                                            {
                                                to_send.push((e_idx, (i + 1) as u32));
                                            }
                                        }
                                        Err(_) => {}
                                    }
                                }
                                let head_seq = anchor_mmr[repeater_idx]
                                    .as_deref()
                                    .map(|m| m.head_seq)
                                    .unwrap_or(0);
                                if to_send.is_empty() {
                                    // Send caught-up cursor ack bundle over RF (no out-of-band cursor write)
                                    if head_seq > known_seq {
                                        let payload = pack_bundle_payload(head_seq, &[], 0);
                                        let bid = next_bundle_id;
                                        next_bundle_id = next_bundle_id.wrapping_add(1);
                                        if let Ok(mut chunker) = DataBundleChunker::new(
                                            HeaderProfile::Baseline,
                                            TransportAdapter::NativeLora,
                                            repeater_idx as u32 + 1,
                                            known_seq,
                                            bid,
                                            &payload,
                                        ) {
                                            let mut fbuf = [0u8; MAX_INNER_MTU];
                                            if let Ok(Some(flen)) = chunker.next_frame(
                                                scenario.nodes[repeater_idx].node_uid,
                                                scenario.nodes[leaf_idx].node_uid,
                                                1,
                                                0x01,
                                                None,
                                                &mut fbuf,
                                            ) {
                                                next_seq += 1;
                                                heap.push(DesEvent {
                                                    time_ms: now_ms + 6,
                                                    seq: next_seq,
                                                    kind: DesEventKind::DataBundleChunkTx {
                                                        sender_idx: repeater_idx,
                                                        target_idx: Some(leaf_idx),
                                                        is_inter_anchor: false,
                                                        is_micro_anchor_pull,
                                                        is_sparse_fallback: false,
                                                        frame_bytes: fbuf[..flen].to_vec(),
                                                        phy: cfg.phy,
                                                    },
                                                });
                                            }
                                        }
                                    }
                                    continue;
                                }
                                let more_remain = to_send.len() > burst_cap;
                                if more_remain {
                                    to_send.truncate(burst_cap);
                                }
                                let bundle_phy = requested_phy;

                                // Chunk into <= 237 B `DataBundle` frames via `DataBundleChunker`
                                let max_per_frame = prof
                                    .anchor_always_on
                                    .bundle_max_items_per_frame
                                    .clamp(4, 24);
                                let chunks: Vec<&[(usize, u32)]> =
                                    to_send.chunks(max_per_frame).collect();
                                let num_chunks = chunks.len();
                                let mut cur_batch_base = known_seq;
                                let mut t_off = 6u64;
                                for (ci, chunk_items) in chunks.into_iter().enumerate() {
                                    let is_last_batch = ci + 1 == num_chunks;
                                    let batch_end_seq = if is_last_batch && !more_remain {
                                        head_seq.max(
                                            chunk_items
                                                .last()
                                                .map(|&(_, s)| s)
                                                .unwrap_or(cur_batch_base),
                                        )
                                    } else {
                                        chunk_items
                                            .last()
                                            .map(|&(_, s)| s)
                                            .unwrap_or(cur_batch_base)
                                            .max(cur_batch_base)
                                    };
                                    let batch_eids: Vec<u32> = chunk_items
                                        .iter()
                                        .map(|&(idx, _)| scenario.events[idx].event_id)
                                        .collect();
                                    let payload =
                                        pack_bundle_payload(batch_end_seq, &batch_eids, 6);
                                    let bid = next_bundle_id;
                                    next_bundle_id = next_bundle_id.wrapping_add(1);
                                    if let Ok(mut chunker) = DataBundleChunker::new(
                                        HeaderProfile::Baseline,
                                        TransportAdapter::NativeLora,
                                        repeater_idx as u32 + 1,
                                        cur_batch_base,
                                        bid,
                                        &payload,
                                    ) {
                                        let mut fbuf = [0u8; MAX_INNER_MTU];
                                        while let Ok(Some(flen)) = chunker.next_frame(
                                            scenario.nodes[repeater_idx].node_uid,
                                            scenario.nodes[leaf_idx].node_uid,
                                            1,
                                            0x01,
                                            None,
                                            &mut fbuf,
                                        ) {
                                            let c_toa = (bundle_phy.toa_us(flen) / 1000).max(1);
                                            next_seq += 1;
                                            heap.push(DesEvent {
                                                time_ms: now_ms + t_off,
                                                seq: next_seq,
                                                kind: DesEventKind::DataBundleChunkTx {
                                                    sender_idx: repeater_idx,
                                                    target_idx: Some(leaf_idx),
                                                    is_inter_anchor: false,
                                                    is_micro_anchor_pull,
                                                    is_sparse_fallback,
                                                    frame_bytes: fbuf[..flen].to_vec(),
                                                    phy: bundle_phy,
                                                },
                                            });
                                            t_off += c_toa + 8;
                                        }
                                    }
                                    cur_batch_base = batch_end_seq;
                                }
                                if more_remain {
                                    next_seq += 1;
                                    heap.push(DesEvent {
                                        time_ms: now_ms + t_off + 250,
                                        seq: next_seq,
                                        kind: if is_micro_anchor_pull {
                                            DesEventKind::MicroAnchorPull {
                                                leaf_idx,
                                                micro_anchor_idx: repeater_idx,
                                                attempt: 0,
                                                is_periodic: false,
                                            }
                                        } else {
                                            DesEventKind::LeafCursorSync {
                                                leaf_idx,
                                                repeater_idx,
                                                target_seq: head_seq,
                                                attempt: 0,
                                            }
                                        },
                                    });
                                }
                            }
                            Err(reason) => {
                                if reason == "co_sf_collision" || reason == "inter_sf_collision" {
                                    collisions += 1;
                                    any_collision = true;
                                }
                            }
                        }
                    }

                    AirAction::DataBundleChunk {
                        sender_idx,
                        target_idx,
                        is_inter_anchor,
                        is_micro_anchor_pull,
                        is_sparse_fallback,
                        frame_bytes,
                    } => {
                        let Ok((_, body)) = decode_frame(HeaderProfile::Baseline, &frame_bytes)
                        else {
                            continue;
                        };
                        let Ok(bh) = DataBundleHeader::decode(body) else {
                            continue;
                        };
                        let bundle_base_seq = bh.base_seq;
                        let Ok(ch) = ChunkHeader::decode(&body[DATA_BUNDLE_HDR_LEN..]) else {
                            continue;
                        };
                        let bundle_id = ch.bundle_id;
                        overlapping_air.clear();
                        for other in &active_air {
                            if other.tx_id != tx.tx_id
                                && other.freq_hz == tx.freq_hz
                                && other.start_ms < tx.end_ms
                                && other.end_ms > tx.start_ms
                            {
                                overlapping_air.push(other.clone());
                            }
                        }
                        for &rx in &rf.audible[sender_idx] {
                            if scenario.nodes[rx].join_time_ms > now_ms {
                                continue;
                            }
                            let is_target = target_idx == Some(rx);
                            let eligible_snooper = if is_inter_anchor {
                                scenario.nodes[rx].role == NodeRole::RepeaterHilltop
                            } else if is_micro_anchor_pull {
                                is_target
                                    || (target_idx.is_none()
                                        && scenario.nodes[rx].role != NodeRole::RepeaterHilltop
                                        && (radios[rx].power_state == PowerState::Active
                                            || (leaf_best_micro[rx] == Some(sender_idx)
                                                && now_ms <= leaf_snoop_until_ms[rx])))
                            } else {
                                is_target
                                    || (scenario.nodes[rx].role != NodeRole::RepeaterHilltop
                                        && (scenario.nodes[rx].is_micro_anchor
                                            || radios[rx].power_state == PowerState::Active
                                            || (leaf_best_anchor[rx].map(|(r, _)| r)
                                                == Some(sender_idx)
                                                && now_ms <= leaf_snoop_until_ms[rx])))
                            };
                            if !eligible_snooper {
                                continue;
                            }

                            match eval_rx(
                                rx,
                                &radios,
                                &last_tx_start_ms,
                                n,
                                &rf.rssi,
                                &rf.rssi_mw,
                                &rf.snr,
                                &overlapping_air,
                                &rx_phy_lease,
                            ) {
                                Ok(rx_snr) => {
                                    record_rx_snr(
                                        &mut measured_rx_snr,
                                        rx,
                                        sender_idx,
                                        rx_snr,
                                        now_ms,
                                    );
                                    radios[rx].total_rx_ms += toa_ms;
                                    if (is_target || target_idx.is_none())
                                        && !is_inter_anchor
                                        && pending_cursor_req_ms[rx].remove(&sender_idx).is_some()
                                    {
                                        let e = uplink_ok_ewma[rx].entry(sender_idx).or_insert(0.75);
                                        *e = (*e * 0.7) + 0.3;
                                        sync_retry_count.insert((rx, sender_idx), 0);
                                    }
                                    if is_target && tx.phy != cfg.phy {
                                        let chunk_ms =
                                            (tx.phy.toa_us(MAX_INNER_MTU) / 1000).max(20);
                                        rx_phy_lease[rx] =
                                            Some((tx.phy, now_ms + chunk_ms + 80));
                                    }
                                    if cfg.enable_cell_tdma
                                        && !is_inter_anchor
                                        && scenario.nodes[rx].role != NodeRole::RepeaterHilltop
                                        && !scenario.nodes[rx].is_micro_anchor
                                    {
                                        extend_rx_window(
                                            rx,
                                            now_ms,
                                            now_ms + 450,
                                            &mut leaf_snoop_until_ms,
                                            &mut radios,
                                            &mut next_seq,
                                            &mut heap,
                                        );
                                    }
                                    // Find or allocate per-(rx, bundle_id) `DataBundleReassembler`
                                    let reasm = if let Some(pos) =
                                        reassemblers[rx].iter().position(|(id, _)| *id == bundle_id)
                                    {
                                        &mut reassemblers[rx][pos].1
                                    } else {
                                        if reassemblers[rx].len() >= 8 {
                                            reassemblers[rx].remove(0);
                                        }
                                        reassemblers[rx]
                                            .push((bundle_id, DataBundleReassembler::new()));
                                        let last = reassemblers[rx].len() - 1;
                                        &mut reassemblers[rx][last].1
                                    };

                                    // Deliver ONLY when `DataBundleReassembler::ingest_body` completes!
                                    let Ok(Some(_)) = reasm.ingest_body(body) else {
                                        continue;
                                    };
                                    let Some((batch_end_seq, delivered_eids)) =
                                        unpack_bundle_payload(reasm.reassembled_bytes())
                                    else {
                                        continue;
                                    };

                                    // Advance cursor strictly contiguously: never skip an earlier lost batch!
                                    if batch_end_seq > 0
                                        && !is_inter_anchor
                                        && (!is_sparse_fallback || is_target)
                                        && scenario.nodes[rx].role != NodeRole::RepeaterHilltop
                                    {
                                        let batches = completed_cursor_batches
                                            .entry((rx, sender_idx))
                                            .or_default();
                                        batches.push((bundle_base_seq, batch_end_seq));
                                        let mut cur =
                                            leaf_cursor[rx].get(&sender_idx).copied().unwrap_or(0);
                                        loop {
                                            let mut best_next: Option<u32> = None;
                                            for &(b_start, b_end) in batches.iter() {
                                                if b_start <= cur && b_end > cur {
                                                    best_next = Some(
                                                        best_next.map_or(b_end, |m| m.max(b_end)),
                                                    );
                                                }
                                            }
                                            if let Some(nxt) = best_next {
                                                cur = nxt;
                                            } else {
                                                break;
                                            }
                                        }
                                        batches.retain(|&(_, b_end)| b_end > cur);
                                        leaf_cursor[rx].insert(sender_idx, cur);
                                        if let Some(&(seen_head, seen_fp)) =
                                            leaf_seen_beacon_state[rx].get(&sender_idx)
                                        {
                                            if cur >= seen_head {
                                                radios[rx].ulp_cache.inner.cached_state_fp =
                                                    seen_fp;
                                            }
                                        }
                                        if is_target && !scenario.nodes[rx].is_micro_anchor {
                                            next_seq += 1;
                                            heap.push(DesEvent {
                                                time_ms: now_ms + 2,
                                                seq: next_seq,
                                                kind: DesEventKind::ReleaseSleepLock {
                                                    node_idx: rx,
                                                    lock_kind: SleepLockKind::RadioRxWindow,
                                                },
                                            });
                                        }
                                    }

                                    for eid in delivered_eids {
                                        let Some(&e_idx) = ev_id_to_idx.get(&eid) else {
                                            continue;
                                        };
                                        let app = &scenario.events[e_idx];
                                        if mark_rx(
                                            &mut node_rx_bits,
                                            &mut node_rx_counts,
                                            ev_words,
                                            rx,
                                            e_idx,
                                        ) {
                                            if event_latencies[e_idx].is_none() {
                                                event_latencies[e_idx] =
                                                    Some(now_ms.saturating_sub(app.tx_time_ms));
                                            }
                                            event_delivered_nodes[e_idx] += 1;
                                            event_rx_times[e_idx].push(now_ms);
                                        }
                                        if scenario.nodes[rx].role == NodeRole::RepeaterHilltop
                                            || scenario.nodes[rx].is_micro_anchor
                                        {
                                            let item = make_sync_item(scenario, e_idx);
                                            if let Some(mmr) = anchor_mmr[rx].as_deref_mut() {
                                                mmr.append(
                                                    item,
                                                    &meshanthrope_crypto::RustCryptoProvider,
                                                );
                                            }
                                            if let Some(neg) = anchor_neg[rx].as_deref_mut() {
                                                neg.insert(item);
                                            }
                                            let list =
                                                anchor_events[rx].get_or_insert_with(Vec::new);
                                            if !list.contains(&e_idx) {
                                                list.push(e_idx);
                                            }
                                        }
                                        if scenario.nodes[rx].role == NodeRole::MobileVehicle {
                                            if let Some(fn_store) = ferry_neg[rx].as_deref_mut() {
                                                fn_store.insert(make_sync_item(scenario, e_idx));
                                            }
                                        }
                                    }

                                    // If final batch of an inter-anchor Negentropy transfer completed on target,
                                    // acknowledge current fingerprint back over RF (never prematurely!)
                                    if is_inter_anchor
                                        && is_target
                                        && batch_end_seq == 1
                                        && scenario.nodes[rx].role == NodeRole::RepeaterHilltop
                                    {
                                        if let Some(rx_store) = anchor_neg[rx].as_deref() {
                                            let ack_fp = rx_store.fingerprint_range(
                                                0,
                                                u32::MAX,
                                                &meshanthrope_crypto::RustCryptoProvider,
                                            );
                                            let _ = schedule_tx(
                                                now_ms + 8,
                                                rx,
                                                Some(sender_idx),
                                                cfg.phy,
                                                24,
                                                false,
                                                false,
                                                util_pct,
                                                AirAction::InterAnchorAck {
                                                    src_anchor: rx,
                                                    dst_anchor: sender_idx,
                                                    fp: ack_fp,
                                                },
                                                "sync",
                                                1800.0,
                                                None,
                                                &mut radios,
                                                &mut last_tx_start_ms,
                                                &mut active_air,
                                                &mut next_tx_id,
                                                &mut next_seq,
                                                &mut heap,
                                                &mut total_tx_count,
                                                &mut dbg_counts,
                                                &mut tick_airtime_ms,
                                                &mut airtime_p0_ms,
                                                &mut airtime_p1_ms,
                                                &mut airtime_p2_ms,
                                                &mut airtime_ctrl_ms,
                                                &mut beacon_airtime_ms,
                                                &mut legal_tx_violations,
                                                &mut spam_rejected,
                                            );
                                        }
                                    }
                                }
                                Err("co_sf_collision") | Err("inter_sf_collision") => {
                                    collisions += 1;
                                    any_collision = true;
                                }
                                Err(_) => {}
                            }
                        }
                    }

                    AirAction::InterAnchorNegSync {
                        src_anchor,
                        dst_anchor,
                        lo_ts,
                        frame_bytes,
                        depth,
                        requested_bundle_phy,
                    } => {
                        match eval_rx(
                            dst_anchor,
                            &radios,
                            &last_tx_start_ms,
                            n,
                            &rf.rssi,
                            &rf.rssi_mw,
                            &rf.snr,
                            &active_air,
                            &rx_phy_lease,
                        ) {
                            Ok(rx_snr) => {
                                record_rx_snr(
                                    &mut measured_rx_snr,
                                    dst_anchor,
                                    src_anchor,
                                    rx_snr,
                                    now_ms,
                                );
                                radios[dst_anchor].total_rx_ms += toa_ms;
                                let Ok((hdr, body)) =
                                    decode_frame(HeaderProfile::Baseline, &frame_bytes)
                                else {
                                    continue;
                                };
                                if hdr.msg_type != MsgType::NegSyncFrame as u8
                                    || body.is_empty()
                                    || body[0] != NEGENTROPY_VERSION
                                {
                                    continue;
                                }
                                let Some(dst_store) = anchor_neg[dst_anchor].as_deref() else {
                                    continue;
                                };

                                if body.len() >= 9 && body[7] == NegMode::IdList as u8 {
                                    let mut peer_ids = [[0u8; 16]; 16];
                                    let Ok((ub_ms, id_cnt)) = decode_neg_mode2(body, &mut peer_ids)
                                    else {
                                        continue;
                                    };
                                    let sub_hi =
                                        (ub_ms as u32).clamp(lo_ts + 1, MAX_EPOCH_TS_DELTA_MS);
                                    let mut missing_from_dst = [[0u8; 16]; 64];
                                    let mut needed_by_src = [[0u8; 16]; 64];
                                    let (miss_cnt, need_cnt) = dst_store.diff_mode2_ids(
                                        lo_ts,
                                        sub_hi,
                                        &peer_ids[..id_cnt],
                                        &mut missing_from_dst,
                                        &mut needed_by_src,
                                    );

                                    if need_cnt > 0 {
                                        let push_eids: Vec<u32> = needed_by_src[..need_cnt]
                                            .iter()
                                            .take(prof.anchor_always_on.bundle_burst_cap)
                                            .map(|id| {
                                                u32::from_le_bytes([id[0], id[1], id[2], id[3]])
                                            })
                                            .collect();
                                        let max_per_frame = prof
                                            .anchor_always_on
                                            .bundle_max_items_per_frame
                                            .clamp(4, 24);
                                        let batches: Vec<&[u32]> =
                                            push_eids.chunks(max_per_frame).collect();
                                        let num_batches = batches.len();
                                        let mut t_off = 12u64;
                                        for (bi, batch_eids) in batches.into_iter().enumerate() {
                                            let is_final =
                                                if bi + 1 == num_batches { 1 } else { 0 };
                                            let payload =
                                                pack_bundle_payload(is_final, batch_eids, 6);
                                            let bid = next_bundle_id;
                                            next_bundle_id = next_bundle_id.wrapping_add(1);
                                            if let Ok(mut chunker) = DataBundleChunker::new(
                                                HeaderProfile::Baseline,
                                                TransportAdapter::NativeLora,
                                                dst_anchor as u32 + 1,
                                                0,
                                                bid,
                                                &payload,
                                            ) {
                                                let mut fbuf = [0u8; MAX_INNER_MTU];
                                                let ia_bundle_phy =
                                                    requested_bundle_phy.unwrap_or(cfg.phy);
                                                while let Ok(Some(flen)) = chunker.next_frame(
                                                    scenario.nodes[dst_anchor].node_uid,
                                                    scenario.nodes[src_anchor].node_uid,
                                                    1,
                                                    0x01,
                                                    None,
                                                    &mut fbuf,
                                                ) {
                                                    let c_toa =
                                                        (ia_bundle_phy.toa_us(flen) / 1000).max(1);
                                                    next_seq += 1;
                                                    heap.push(DesEvent {
                                                        time_ms: now_ms + t_off,
                                                        seq: next_seq,
                                                        kind: DesEventKind::DataBundleChunkTx {
                                                            sender_idx: dst_anchor,
                                                            target_idx: Some(src_anchor),
                                                            is_inter_anchor: true,
                                                            is_micro_anchor_pull: false,
                                                            is_sparse_fallback: false,
                                                            frame_bytes: fbuf[..flen].to_vec(),
                                                            phy: ia_bundle_phy,
                                                        },
                                                    });
                                                    t_off += c_toa + 8;
                                                }
                                            }
                                        }
                                    }

                                    if miss_cnt > 0 && depth < 2 {
                                        if let Some(reply_wire) = encode_neg_sync_frame(
                                            dst_store,
                                            lo_ts,
                                            sub_hi,
                                            &[0xFF; 16],
                                            prof.anchor_always_on.neg_mode1_split_k,
                                            true,
                                            scenario.nodes[dst_anchor].node_uid,
                                            scenario.nodes[src_anchor].node_uid,
                                        ) {
                                            let _ = schedule_tx(
                                                now_ms + 18,
                                                dst_anchor,
                                                Some(src_anchor),
                                                cfg.phy,
                                                reply_wire.len().clamp(24, MAX_INNER_MTU),
                                                false,
                                                false,
                                                util_pct,
                                                AirAction::InterAnchorNegSync {
                                                    src_anchor: dst_anchor,
                                                    dst_anchor: src_anchor,
                                                    lo_ts,
                                                    frame_bytes: reply_wire,
                                                    depth: depth.saturating_add(1),
                                                    requested_bundle_phy: None,
                                                },
                                                "sync",
                                                2200.0,
                                                None,
                                                &mut radios,
                                                &mut last_tx_start_ms,
                                                &mut active_air,
                                                &mut next_tx_id,
                                                &mut next_seq,
                                                &mut heap,
                                                &mut total_tx_count,
                                                &mut dbg_counts,
                                                &mut tick_airtime_ms,
                                                &mut airtime_p0_ms,
                                                &mut airtime_p1_ms,
                                                &mut airtime_p2_ms,
                                                &mut airtime_ctrl_ms,
                                                &mut beacon_airtime_ms,
                                                &mut legal_tx_violations,
                                                &mut spam_rejected,
                                            );
                                        }
                                    } else if miss_cnt == 0 && need_cnt == 0 && lo_ts == 0 {
                                        let ack_fp = dst_store.fingerprint_range(
                                            0,
                                            u32::MAX,
                                            &meshanthrope_crypto::RustCryptoProvider,
                                        );
                                        let _ = schedule_tx(
                                            now_ms + 8,
                                            dst_anchor,
                                            Some(src_anchor),
                                            cfg.phy,
                                            24,
                                            false,
                                            false,
                                            util_pct,
                                            AirAction::InterAnchorAck {
                                                src_anchor: dst_anchor,
                                                dst_anchor: src_anchor,
                                                fp: ack_fp,
                                            },
                                            "sync",
                                            1800.0,
                                            None,
                                            &mut radios,
                                            &mut last_tx_start_ms,
                                            &mut active_air,
                                            &mut next_tx_id,
                                            &mut next_seq,
                                            &mut heap,
                                            &mut total_tx_count,
                                            &mut dbg_counts,
                                            &mut tick_airtime_ms,
                                            &mut airtime_p0_ms,
                                            &mut airtime_p1_ms,
                                            &mut airtime_p2_ms,
                                            &mut airtime_ctrl_ms,
                                            &mut beacon_airtime_ms,
                                            &mut legal_tx_violations,
                                            &mut spam_rejected,
                                        );
                                    }
                                } else {
                                    // Mode-1: decode self-describing Skip + range fingerprints from wire bytes
                                    let mut ranges = [NegRangeFp::ZERO; 8];
                                    let Ok((wire_lo_ts, wire_lo_p, r_cnt)) =
                                        decode_neg_mode1_with_skip(body, &mut ranges)
                                    else {
                                        continue;
                                    };
                                    let mut cur_ts = wire_lo_ts;
                                    let mut cur_p = wire_lo_p;
                                    let mut mismatches: Vec<(u32, u32, [u8; 16])> = Vec::new();
                                    for r in &ranges[..r_cnt] {
                                        let dst_fp = dst_store.fingerprint_range_bound(
                                            cur_ts,
                                            cur_p,
                                            r.upper_ts_delta_ms,
                                            r.id_prefix,
                                            &meshanthrope_crypto::RustCryptoProvider,
                                        );
                                        if dst_fp != r.fingerprint {
                                            let sub_hi =
                                                r.upper_ts_delta_ms.max(cur_ts.saturating_add(1));
                                            mismatches.push((cur_ts, sub_hi, r.fingerprint));
                                        }
                                        cur_ts = r.upper_ts_delta_ms;
                                        cur_p = r.id_prefix;
                                    }
                                    let any_mismatch = !mismatches.is_empty();
                                    if any_mismatch && depth < 3 {
                                        let span_lo = mismatches[0].0;
                                        let span_hi = mismatches[mismatches.len() - 1].1;
                                        let span_cnt = dst_store
                                            .as_slice()
                                            .iter()
                                            .filter(|it| {
                                                it.ts_delta_ms >= span_lo
                                                    && it.ts_delta_ms < span_hi
                                            })
                                            .count();
                                        let mut sent_mode1 = false;
                                        let mut replies_sent = 0usize;
                                        let mut reply_off = 14u64;
                                        let targets: Vec<(u32, u32, [u8; 16])> =
                                            if span_cnt <= max_mode2_ids(HeaderProfile::Baseline) {
                                                vec![(span_lo, span_hi, [0xFF; 16])]
                                            } else {
                                                mismatches
                                            };
                                        for (m_lo, m_hi, m_fp) in targets {
                                            if replies_sent >= 4 {
                                                break;
                                            }
                                            let cnt_in_sub = dst_store
                                                .as_slice()
                                                .iter()
                                                .filter(|it| {
                                                    it.ts_delta_ms >= m_lo && it.ts_delta_ms < m_hi
                                                })
                                                .count();
                                            let is_mode1_sub =
                                                cnt_in_sub > max_mode2_ids(HeaderProfile::Baseline);
                                            if is_mode1_sub && (sent_mode1 || depth >= 2) {
                                                continue;
                                            }
                                            if let Some(reply_wire) = encode_neg_sync_frame(
                                                dst_store,
                                                m_lo,
                                                m_hi,
                                                &m_fp,
                                                prof.anchor_always_on.neg_mode1_split_k,
                                                true,
                                                scenario.nodes[dst_anchor].node_uid,
                                                scenario.nodes[src_anchor].node_uid,
                                            ) {
                                                let r_len =
                                                    reply_wire.len().clamp(24, MAX_INNER_MTU);
                                                let r_toa = (cfg.phy.toa_us(r_len) / 1000).max(1);
                                                let _ = schedule_tx(
                                                    now_ms + reply_off,
                                                    dst_anchor,
                                                    Some(src_anchor),
                                                    cfg.phy,
                                                    r_len,
                                                    false,
                                                    false,
                                                    util_pct,
                                                    AirAction::InterAnchorNegSync {
                                                        src_anchor: dst_anchor,
                                                        dst_anchor: src_anchor,
                                                        lo_ts: m_lo,
                                                        frame_bytes: reply_wire,
                                                        depth: depth.saturating_add(1),
                                                        requested_bundle_phy: None,
                                                    },
                                                    "sync",
                                                    2200.0,
                                                    None,
                                                    &mut radios,
                                                    &mut last_tx_start_ms,
                                                    &mut active_air,
                                                    &mut next_tx_id,
                                                    &mut next_seq,
                                                    &mut heap,
                                                    &mut total_tx_count,
                                                    &mut dbg_counts,
                                                    &mut tick_airtime_ms,
                                                    &mut airtime_p0_ms,
                                                    &mut airtime_p1_ms,
                                                    &mut airtime_p2_ms,
                                                    &mut airtime_ctrl_ms,
                                                    &mut beacon_airtime_ms,
                                                    &mut legal_tx_violations,
                                                    &mut spam_rejected,
                                                );
                                                reply_off += r_toa + 16;
                                                replies_sent += 1;
                                                if is_mode1_sub {
                                                    sent_mode1 = true;
                                                }
                                            }
                                        }
                                    }
                                    if !any_mismatch && lo_ts == 0 {
                                        let ack_fp = dst_store.fingerprint_range(
                                            0,
                                            u32::MAX,
                                            &meshanthrope_crypto::RustCryptoProvider,
                                        );
                                        let _ = schedule_tx(
                                            now_ms + 8,
                                            dst_anchor,
                                            Some(src_anchor),
                                            cfg.phy,
                                            24,
                                            false,
                                            false,
                                            util_pct,
                                            AirAction::InterAnchorAck {
                                                src_anchor: dst_anchor,
                                                dst_anchor: src_anchor,
                                                fp: ack_fp,
                                            },
                                            "sync",
                                            1800.0,
                                            None,
                                            &mut radios,
                                            &mut last_tx_start_ms,
                                            &mut active_air,
                                            &mut next_tx_id,
                                            &mut next_seq,
                                            &mut heap,
                                            &mut total_tx_count,
                                            &mut dbg_counts,
                                            &mut tick_airtime_ms,
                                            &mut airtime_p0_ms,
                                            &mut airtime_p1_ms,
                                            &mut airtime_p2_ms,
                                            &mut airtime_ctrl_ms,
                                            &mut beacon_airtime_ms,
                                            &mut legal_tx_violations,
                                            &mut spam_rejected,
                                        );
                                    }
                                }
                            }
                            Err("co_sf_collision") | Err("inter_sf_collision") => {
                                collisions += 1;
                                any_collision = true;
                            }
                            Err(_) => {}
                        }
                    }

                    AirAction::InterAnchorAck {
                        src_anchor,
                        dst_anchor,
                        fp,
                    } => {
                        match eval_rx(
                            dst_anchor,
                            &radios,
                            &last_tx_start_ms,
                            n,
                            &rf.rssi,
                            &rf.rssi_mw,
                            &rf.snr,
                            &active_air,
                            &rx_phy_lease,
                        ) {
                            Ok(_) => {
                                radios[dst_anchor].total_rx_ms += toa_ms;
                                anchor_peer_fp.insert((dst_anchor, src_anchor), fp);
                            }
                            Err("co_sf_collision") | Err("inter_sf_collision") => {
                                collisions += 1;
                                any_collision = true;
                            }
                            Err(_) => {}
                        }
                    }

                    AirAction::FerryNegSync {
                        src_idx,
                        dst_idx,
                        lo_ts,
                        frame_bytes,
                        depth,
                        requested_bundle_phy,
                    } => {
                        match eval_rx(
                            dst_idx,
                            &radios,
                            &last_tx_start_ms,
                            n,
                            &rf.rssi,
                            &rf.rssi_mw,
                            &rf.snr,
                            &active_air,
                            &rx_phy_lease,
                        ) {
                            Ok(rx_snr) => {
                                record_rx_snr(
                                    &mut measured_rx_snr,
                                    dst_idx,
                                    src_idx,
                                    rx_snr,
                                    now_ms,
                                );
                                radios[dst_idx].total_rx_ms += toa_ms;
                                let Ok((hdr, body)) =
                                    decode_frame(HeaderProfile::Baseline, &frame_bytes)
                                else {
                                    continue;
                                };
                                if hdr.msg_type != MsgType::NegSyncFrame as u8
                                    || body.is_empty()
                                    || body[0] != NEGENTROPY_VERSION
                                {
                                    continue;
                                }
                                let dst_store =
                                    if scenario.nodes[dst_idx].role == NodeRole::MobileVehicle {
                                        ferry_neg[dst_idx].as_deref()
                                    } else {
                                        anchor_neg[dst_idx].as_deref()
                                    };
                                let Some(dst_store) = dst_store else {
                                    continue;
                                };
                                let dst_is_rep =
                                    scenario.nodes[dst_idx].role == NodeRole::RepeaterHilltop;

                                if body.len() >= 9 && body[7] == NegMode::IdList as u8 {
                                    let mut peer_ids = [[0u8; 16]; 16];
                                    let Ok((ub_ms, id_cnt)) = decode_neg_mode2(body, &mut peer_ids)
                                    else {
                                        continue;
                                    };
                                    let sub_hi =
                                        (ub_ms as u32).clamp(lo_ts + 1, MAX_EPOCH_TS_DELTA_MS);
                                    let mut missing_from_dst = [[0u8; 16]; 64];
                                    let mut needed_by_src = [[0u8; 16]; 64];
                                    let (miss_cnt, need_cnt) = dst_store.diff_mode2_ids(
                                        lo_ts,
                                        sub_hi,
                                        &peer_ids[..id_cnt],
                                        &mut missing_from_dst,
                                        &mut needed_by_src,
                                    );
                                    let mut t_off = 12u64;
                                    if need_cnt > 0 {
                                        let push_eids: Vec<u32> = needed_by_src[..need_cnt]
                                            .iter()
                                            .take(24)
                                            .map(|id| {
                                                u32::from_le_bytes([id[0], id[1], id[2], id[3]])
                                            })
                                            .collect();
                                        let max_per_frame = prof
                                            .anchor_always_on
                                            .bundle_max_items_per_frame
                                            .clamp(4, 24);
                                        for batch_eids in push_eids.chunks(max_per_frame) {
                                            let payload = pack_bundle_payload(0, batch_eids, 8);
                                            let bid = next_bundle_id;
                                            next_bundle_id = next_bundle_id.wrapping_add(1);
                                            if let Ok(mut chunker) = DataBundleChunker::new(
                                                HeaderProfile::Baseline,
                                                TransportAdapter::NativeLora,
                                                dst_idx as u32 + 1,
                                                0,
                                                bid,
                                                &payload,
                                            ) {
                                                let mut fbuf = [0u8; MAX_INNER_MTU];
                                                let ferry_bundle_phy =
                                                    requested_bundle_phy.unwrap_or(cfg.phy);
                                                while let Ok(Some(flen)) = chunker.next_frame(
                                                    scenario.nodes[dst_idx].node_uid,
                                                    scenario.nodes[src_idx].node_uid,
                                                    1,
                                                    0x01,
                                                    None,
                                                    &mut fbuf,
                                                ) {
                                                    let c_toa =
                                                        (ferry_bundle_phy.toa_us(flen) / 1000).max(1);
                                                    next_seq += 1;
                                                    heap.push(DesEvent {
                                                        time_ms: now_ms + t_off,
                                                        seq: next_seq,
                                                        kind: DesEventKind::DataBundleChunkTx {
                                                            sender_idx: dst_idx,
                                                            target_idx: Some(src_idx),
                                                            is_inter_anchor: !dst_is_rep,
                                                            is_micro_anchor_pull: dst_is_rep,
                                                            is_sparse_fallback: false,
                                                            frame_bytes: fbuf[..flen].to_vec(),
                                                            phy: ferry_bundle_phy,
                                                        },
                                                    });
                                                    t_off += c_toa + 8;
                                                }
                                            }
                                        }
                                    }
                                    if miss_cnt > 0 && depth < 2 {
                                        if let Some(reply_wire) = encode_neg_sync_frame(
                                            dst_store,
                                            lo_ts,
                                            sub_hi,
                                            &[0xFF; 16],
                                            prof.anchor_always_on.neg_mode1_split_k,
                                            true,
                                            scenario.nodes[dst_idx].node_uid,
                                            scenario.nodes[src_idx].node_uid,
                                        ) {
                                            let _ = schedule_tx(
                                                now_ms + t_off + 10,
                                                dst_idx,
                                                Some(src_idx),
                                                cfg.phy,
                                                reply_wire.len().clamp(24, MAX_INNER_MTU),
                                                false,
                                                false,
                                                util_pct,
                                                AirAction::FerryNegSync {
                                                    src_idx: dst_idx,
                                                    dst_idx: src_idx,
                                                    lo_ts,
                                                    frame_bytes: reply_wire,
                                                    depth: depth.saturating_add(1),
                                                    requested_bundle_phy: None,
                                                },
                                                "ferry",
                                                1500.0,
                                                None,
                                                &mut radios,
                                                &mut last_tx_start_ms,
                                                &mut active_air,
                                                &mut next_tx_id,
                                                &mut next_seq,
                                                &mut heap,
                                                &mut total_tx_count,
                                                &mut dbg_counts,
                                                &mut tick_airtime_ms,
                                                &mut airtime_p0_ms,
                                                &mut airtime_p1_ms,
                                                &mut airtime_p2_ms,
                                                &mut airtime_ctrl_ms,
                                                &mut beacon_airtime_ms,
                                                &mut legal_tx_violations,
                                                &mut spam_rejected,
                                            );
                                        }
                                    }
                                } else {
                                    let mut ranges = [NegRangeFp::ZERO; 8];
                                    let Ok((wire_lo_ts, wire_lo_p, r_cnt)) =
                                        decode_neg_mode1_with_skip(body, &mut ranges)
                                    else {
                                        continue;
                                    };
                                    let mut cur_ts = wire_lo_ts;
                                    let mut cur_p = wire_lo_p;
                                    let mut mismatches: Vec<(u32, u32, [u8; 16])> = Vec::new();
                                    for r in &ranges[..r_cnt] {
                                        let dst_fp = dst_store.fingerprint_range_bound(
                                            cur_ts,
                                            cur_p,
                                            r.upper_ts_delta_ms,
                                            r.id_prefix,
                                            &meshanthrope_crypto::RustCryptoProvider,
                                        );
                                        if dst_fp != r.fingerprint {
                                            let sub_hi =
                                                r.upper_ts_delta_ms.max(cur_ts.saturating_add(1));
                                            mismatches.push((cur_ts, sub_hi, r.fingerprint));
                                        }
                                        cur_ts = r.upper_ts_delta_ms;
                                        cur_p = r.id_prefix;
                                    }
                                    if !mismatches.is_empty() && depth < 3 {
                                        let span_lo = mismatches[0].0;
                                        let span_hi = mismatches[mismatches.len() - 1].1;
                                        let span_cnt = dst_store
                                            .as_slice()
                                            .iter()
                                            .filter(|it| {
                                                it.ts_delta_ms >= span_lo
                                                    && it.ts_delta_ms < span_hi
                                            })
                                            .count();
                                        let targets: Vec<(u32, u32, [u8; 16])> =
                                            if span_cnt <= max_mode2_ids(HeaderProfile::Baseline) {
                                                vec![(span_lo, span_hi, [0xFF; 16])]
                                            } else {
                                                mismatches
                                            };
                                        let mut sent_mode1 = false;
                                        let mut replies_sent = 0usize;
                                        let mut reply_off = 14u64;
                                        for (m_lo, m_hi, m_fp) in targets {
                                            if replies_sent >= 4 {
                                                break;
                                            }
                                            let cnt_in_sub = dst_store
                                                .as_slice()
                                                .iter()
                                                .filter(|it| {
                                                    it.ts_delta_ms >= m_lo && it.ts_delta_ms < m_hi
                                                })
                                                .count();
                                            let is_mode1_sub =
                                                cnt_in_sub > max_mode2_ids(HeaderProfile::Baseline);
                                            if is_mode1_sub && (sent_mode1 || depth >= 2) {
                                                continue;
                                            }
                                            if let Some(reply_wire) = encode_neg_sync_frame(
                                                dst_store,
                                                m_lo,
                                                m_hi,
                                                &m_fp,
                                                prof.anchor_always_on.neg_mode1_split_k,
                                                true,
                                                scenario.nodes[dst_idx].node_uid,
                                                scenario.nodes[src_idx].node_uid,
                                            ) {
                                                let r_len =
                                                    reply_wire.len().clamp(24, MAX_INNER_MTU);
                                                let r_toa = (cfg.phy.toa_us(r_len) / 1000).max(1);
                                                let _ = schedule_tx(
                                                    now_ms + reply_off,
                                                    dst_idx,
                                                    Some(src_idx),
                                                    cfg.phy,
                                                    r_len,
                                                    false,
                                                    false,
                                                    util_pct,
                                                    AirAction::FerryNegSync {
                                                        src_idx: dst_idx,
                                                        dst_idx: src_idx,
                                                        lo_ts: m_lo,
                                                        frame_bytes: reply_wire,
                                                        depth: depth.saturating_add(1),
                                                        requested_bundle_phy: None,
                                                    },
                                                    "ferry",
                                                    1500.0,
                                                    None,
                                                    &mut radios,
                                                    &mut last_tx_start_ms,
                                                    &mut active_air,
                                                    &mut next_tx_id,
                                                    &mut next_seq,
                                                    &mut heap,
                                                    &mut total_tx_count,
                                                    &mut dbg_counts,
                                                    &mut tick_airtime_ms,
                                                    &mut airtime_p0_ms,
                                                    &mut airtime_p1_ms,
                                                    &mut airtime_p2_ms,
                                                    &mut airtime_ctrl_ms,
                                                    &mut beacon_airtime_ms,
                                                    &mut legal_tx_violations,
                                                    &mut spam_rejected,
                                                );
                                                reply_off += r_toa + 16;
                                                replies_sent += 1;
                                                if is_mode1_sub {
                                                    sent_mode1 = true;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            Err("co_sf_collision") | Err("inter_sf_collision") => {
                                collisions += 1;
                                any_collision = true;
                            }
                            Err(_) => {}
                        }
                    }

                    AirAction::MeshCoreRoomPollReq {
                        leaf_idx,
                        repeater_idx,
                    } => {
                        match eval_rx(
                            repeater_idx,
                            &radios,
                            &last_tx_start_ms,
                            n,
                            &rf.rssi,
                            &rf.rssi_mw,
                            &rf.snr,
                            &active_air,
                            &rx_phy_lease,
                        ) {
                            Ok(_) => {
                                radios[repeater_idx].total_rx_ms += toa_ms;
                                let stored = &meshcore_room_store[repeater_idx];
                                if !stored.is_empty() {
                                    let missing: Vec<usize> = stored
                                        .iter()
                                        .rev()
                                        .copied()
                                        .filter(|&e_idx| {
                                            !bit_has(
                                                &meshcore_seen_bits,
                                                ev_words,
                                                leaf_idx,
                                                e_idx,
                                            )
                                        })
                                        .take(12)
                                        .collect();
                                    if !missing.is_empty() {
                                        next_seq += 1;
                                        heap.push(DesEvent {
                                            time_ms: now_ms + 15,
                                            seq: next_seq,
                                            kind: DesEventKind::MeshCoreRoomPollRespTx {
                                                repeater_idx,
                                                leaf_idx,
                                                ev_indices: missing,
                                            },
                                        });
                                    }
                                }
                            }
                            Err("co_sf_collision") | Err("inter_sf_collision") => {
                                collisions += 1;
                                any_collision = true;
                            }
                            Err(_) => {}
                        }
                    }

                    AirAction::MeshCoreRoomPollResp {
                        repeater_idx,
                        leaf_idx,
                        ev_indices,
                    } => {
                        match eval_rx(
                            leaf_idx,
                            &radios,
                            &last_tx_start_ms,
                            n,
                            &rf.rssi,
                            &rf.rssi_mw,
                            &rf.snr,
                            &active_air,
                            &rx_phy_lease,
                        ) {
                            Ok(rx_snr) => {
                                record_rx_snr(
                                    &mut measured_rx_snr,
                                    leaf_idx,
                                    repeater_idx,
                                    rx_snr,
                                    now_ms,
                                );
                                meshcore_route[leaf_idx] = Some(repeater_idx);
                                radios[leaf_idx].total_rx_ms += toa_ms;
                                for &e_idx in &ev_indices {
                                    bit_mark(&mut meshcore_seen_bits, ev_words, leaf_idx, e_idx);
                                    if mark_rx(
                                        &mut node_rx_bits,
                                        &mut node_rx_counts,
                                        ev_words,
                                        leaf_idx,
                                        e_idx,
                                    ) {
                                        event_delivered_nodes[e_idx] += 1;
                                        event_rx_times[e_idx].push(now_ms);
                                    }
                                }
                            }
                            Err("co_sf_collision") | Err("inter_sf_collision") => {
                                collisions += 1;
                                any_collision = true;
                            }
                            Err(_) => {}
                        }
                    }

                    AirAction::LinkAck {
                        dst_idx,
                        ev_idx,
                        head_seq,
                        is_direct_p2p,
                    } => {
                        let dst_nd = &scenario.nodes[dst_idx];
                        let dst_listening = dst_nd.join_time_ms <= now_ms
                            && (dst_nd.role == NodeRole::RepeaterHilltop
                                || dst_nd.is_micro_anchor
                                || radios[dst_idx].power_state == PowerState::Active);
                        if dst_listening {
                            if let Ok(ack_snr) = eval_rx(
                                dst_idx,
                                &radios,
                                &last_tx_start_ms,
                                n,
                                &rf.rssi,
                                &rf.rssi_mw,
                                &rf.snr,
                                &active_air,
                                &rx_phy_lease,
                            ) {
                                record_rx_snr(&mut measured_rx_snr, dst_idx, src, ack_snr, now_ms);
                                radios[dst_idx].total_rx_ms += toa_ms;
                                p2p_acked[ev_idx] = true;
                                uplink_acked[ev_idx] = true;
                                if is_direct_p2p {
                                    direct_p2p_recent_link.insert((dst_idx, src), now_ms);
                                }
                                if now_ms >= leaf_snoop_until_ms[dst_idx] {
                                    radios[dst_idx].release_lock(
                                        SleepLockKind::RadioRxWindow,
                                        now_ms,
                                        false,
                                    );
                                }
                                let e = uplink_ok_ewma[dst_idx].entry(src).or_insert(0.75);
                                *e = (*e * 0.7) + 0.3;
                                if head_seq > 0 {
                                    let prev_fp = leaf_seen_beacon_state[dst_idx]
                                        .get(&src)
                                        .map(|&(_, fp)| fp)
                                        .unwrap_or(0);
                                    leaf_seen_beacon_state[dst_idx]
                                        .entry(src)
                                        .and_modify(|(h, _)| {
                                            if head_seq > *h {
                                                *h = head_seq;
                                            }
                                        })
                                        .or_insert((head_seq, prev_fp));
                                    let known = leaf_cursor[dst_idx].get(&src).copied().unwrap_or(0);
                                    if head_seq == known + 1 {
                                        // Exact self-echo suppression: skip pulling our own message back
                                        leaf_cursor[dst_idx].insert(src, head_seq);
                                    }
                                }
                            }
                        }
                        if head_seq > 0 && scenario.nodes[src].role == NodeRole::RepeaterHilltop {
                            for &ma in &ma_indices {
                                if ma == dst_idx
                                    || scenario.nodes[ma].join_time_ms > now_ms
                                    || micro_upstream[ma] != Some(src)
                                {
                                    continue;
                                }
                                if let Ok(ma_snr) = eval_rx(
                                    ma,
                                    &radios,
                                    &last_tx_start_ms,
                                    n,
                                    &rf.rssi,
                                    &rf.rssi_mw,
                                    &rf.snr,
                                    &active_air,
                                    &rx_phy_lease,
                                ) {
                                    record_rx_snr(&mut measured_rx_snr, ma, src, ma_snr, now_ms);
                                    let prev_fp = leaf_seen_beacon_state[ma]
                                        .get(&src)
                                        .map(|&(_, fp)| fp)
                                        .unwrap_or(0);
                                    leaf_seen_beacon_state[ma]
                                        .entry(src)
                                        .and_modify(|(h, _)| {
                                            if head_seq > *h {
                                                *h = head_seq;
                                            }
                                        })
                                        .or_insert((head_seq, prev_fp));
                                    let ma_known = leaf_cursor[ma].get(&src).copied().unwrap_or(0);
                                    let last_sched = last_ma_sync_sched_ms[ma];
                                    if head_seq > ma_known && now_ms.saturating_sub(last_sched) >= 3_000
                                    {
                                        last_ma_sync_sched_ms[ma] = now_ms;
                                        next_seq += 1;
                                        heap.push(DesEvent {
                                            time_ms: now_ms + 1_200 + ((ma as u64 * 173) % 2_500),
                                            seq: next_seq,
                                            kind: DesEventKind::MicroAnchorUpstreamSync {
                                                micro_anchor_idx: ma,
                                            },
                                        });
                                    }
                                }
                            }
                        }
                    }
                }

                if tick_txs[tick_i].len() < 18 {
                    tick_txs[tick_i].push(TxFlash {
                        src,
                        dst: tx.dst_idx,
                        kind: flash_kind.to_string(),
                        collided: any_collision,
                        radius_m: flash_radius_m,
                    });
                }
            }
        }

        // Check NewClient 70% and 95% catch-up milestones
        if new_client_catchup_ms.is_none() || new_client_catchup_95_ms.is_none() {
            if let Some(nc) = new_client_idx {
                let join_ms = scenario.nodes[nc].join_time_ms;
                if now_ms > join_ms {
                    let issued_so_far = if legit_times_sorted {
                        legit_event_times.partition_point(|&t| t <= now_ms)
                    } else {
                        legit_event_times.iter().filter(|&&t| t <= now_ms).count()
                    };
                    if issued_so_far >= 10 {
                        let ratio = node_rx_counts[nc] as f64 / issued_so_far as f64;
                        if new_client_catchup_ms.is_none() && ratio >= 0.70 {
                            new_client_catchup_ms = Some(now_ms - join_ms);
                        }
                        if new_client_catchup_95_ms.is_none() && ratio >= 0.95 {
                            new_client_catchup_95_ms = Some(now_ms - join_ms);
                        }
                    }
                }
            }
        }
    }

    // Flush remaining genuine per-second snapshots through simulation end
    record_live_snapshots_up_to(
        total_ticks.saturating_sub(1),
        &mut next_snapshot_s,
        &mut tick_snapshots,
        &node_rx_bits,
        &mut issued_events_scratch,
        &mut active_leaf_scratch,
        airtime_p0_ms,
        airtime_p1_ms,
        airtime_p2_ms,
        airtime_ctrl_ms,
        collisions,
    );

    // Flush remaining power-state integration to `scenario.duration_ms` and record WoR CAD wakes
    let cad_interval = prof
        .leaf_handheld_battery
        .wor_cad_interval_ms
        .clamp(1_000, 10_000);
    let cad_wakes = scenario.duration_ms / cad_interval;
    for (i, r) in radios.iter_mut().enumerate() {
        let nd = &scenario.nodes[i];
        let is_infra = nd.role == NodeRole::RepeaterHilltop
            || (proto == ProtocolKind::AnchorBeaconed && nd.is_micro_anchor);
        r.integrate_power_to(scenario.duration_ms, is_infra);
        if proto == ProtocolKind::AnchorBeaconed && !is_infra {
            r.total_cad_wakes = cad_wakes;
        }
    }

    // Compute final summary metrics
    let legit_events: Vec<(usize, &AppEvent)> = scenario
        .events
        .iter()
        .enumerate()
        .filter(|&(_, e)| !is_spammer_node[e.origin_idx])
        .collect();
    let total_legit = legit_events.len().max(1);
    let leaf_count = leaf_total_denom;

    let calc_class_pdr = |prio: Option<AppPriority>| -> f64 {
        let mut sum_ratio = 0.0;
        let mut cnt = 0usize;
        for &(ev_idx, ev) in &legit_events {
            if prio.is_some() && Some(ev.priority) != prio {
                continue;
            }
            let got = event_delivered_nodes[ev_idx];
            let target = if ev.dest_idx.is_some() { 1 } else { leaf_count };
            sum_ratio += (got as f64 / target as f64).min(1.0);
            cnt += 1;
        }
        if cnt == 0 {
            100.0
        } else {
            (sum_ratio / cnt as f64) * 100.0
        }
    };

    let delivery_ratio_pct = calc_class_pdr(None);
    let p0_pdr_pct = calc_class_pdr(Some(AppPriority::P0));
    let p1_pdr_pct = calc_class_pdr(Some(AppPriority::P1));
    let p2_pdr_pct = calc_class_pdr(Some(AppPriority::P2));

    let mut lats: Vec<u64> = event_latencies.iter().filter_map(|&v| v).collect();
    lats.sort_unstable();
    let p95_latency_ms = if lats.is_empty() {
        0
    } else {
        lats[((lats.len() as f64 * 0.95) as usize).min(lats.len() - 1)]
    };

    // Genuine per-event time-to-convergence (p50 & p95 across broadcast events reaching >=95% of reachable leaves)
    let reachable_leaves = scenario
        .nodes
        .iter()
        .filter(|nd| {
            !matches!(nd.role, NodeRole::RepeaterHilltop | NodeRole::Spammer)
                && (rep_indices.iter().any(|&r| {
                    rf.snr[r * n + nd.id] >= demod_floor || rf.snr[nd.id * n + r] >= demod_floor
                }) || ma_indices.iter().any(|&m| {
                    rf.snr[m * n + nd.id] >= demod_floor && rf.snr[nd.id * n + m] >= demod_floor
                }))
        })
        .count()
        .max(1);
    let ttc_target = ((reachable_leaves as f64) * 0.95).ceil() as usize;
    let mut ttc_samples: Vec<u64> = Vec::new();
    for &(ev_idx, ev) in &legit_events {
        if ev.dest_idx.is_some() {
            let t = event_latencies[ev_idx]
                .unwrap_or_else(|| scenario.duration_ms.saturating_sub(ev.tx_time_ms));
            ttc_samples.push(t);
        } else {
            let times = &event_rx_times[ev_idx];
            if !times.is_empty() {
                if times.len() >= ttc_target.max(1) {
                    let t95 = times[ttc_target.saturating_sub(1).min(times.len() - 1)]
                        .saturating_sub(ev.tx_time_ms);
                    ttc_samples.push(t95);
                } else {
                    ttc_samples.push(scenario.duration_ms.saturating_sub(ev.tx_time_ms));
                }
            } else {
                ttc_samples.push(scenario.duration_ms.saturating_sub(ev.tx_time_ms));
            }
        }
    }
    ttc_samples.sort_unstable();
    let time_to_convergence_p50_ms = if ttc_samples.is_empty() {
        0
    } else {
        ttc_samples[ttc_samples.len() / 2]
    };
    let time_to_convergence_p95_ms = if ttc_samples.is_empty() {
        0
    } else {
        ttc_samples[((ttc_samples.len() as f64 * 0.95) as usize).min(ttc_samples.len() - 1)]
    };

    let total_airtime_ms = airtime_p0_ms + airtime_p1_ms + airtime_p2_ms + airtime_ctrl_ms;
    let channel_util_pct = (total_airtime_ms as f64 / scenario.duration_ms.max(1) as f64) * 100.0;
    let beacon_airtime_pct =
        (beacon_airtime_ms as f64 / scenario.duration_ms.max(1) as f64) * 100.0;

    // Mobile roadway vehicle recovery %
    let mobile_nodes: Vec<usize> = scenario
        .nodes
        .iter()
        .filter(|nd| nd.role == NodeRole::MobileVehicle)
        .map(|nd| nd.id)
        .collect();
    let dead_zone_recovery_pct = if mobile_nodes.is_empty() {
        delivery_ratio_pct
    } else {
        let avg_got: f64 = mobile_nodes
            .iter()
            .map(|&m| (node_rx_counts[m] as f64 / total_legit as f64).min(1.0))
            .sum::<f64>()
            / mobile_nodes.len() as f64;
        avg_got * 100.0
    };

    let continuous_rx_leaves = proto != ProtocolKind::AnchorBeaconed;
    let mut leaf_mah_sum = 0.0;
    let mut leaf_mah_cnt = 0usize;
    let mut rep_mah_sum = 0.0;
    let mut rep_mah_cnt = 0usize;
    let mut legal_tx_blocked = 0u64;

    for (i, r) in radios.iter().enumerate() {
        legal_tx_blocked += r.legal_tx_blocked;
        let nd = &scenario.nodes[i];
        let is_infra = nd.role == NodeRole::RepeaterHilltop
            || (proto == ProtocolKind::AnchorBeaconed && nd.is_micro_anchor);
        if is_infra {
            rep_mah_sum += r.estimate_mah_per_day(scenario.duration_ms, true);
            rep_mah_cnt += 1;
        } else if nd.role != NodeRole::Spammer {
            // Compare battery leaf `nRF52840 + SX1262` energy fairly across all 3 protocols
            leaf_mah_sum += r.estimate_mah_per_day_for_board(
                scenario.duration_ms,
                meshanthrope_core::boards::BoardTarget::XiaoNrf52840Sx1262,
                continuous_rx_leaves,
            );
            leaf_mah_cnt += 1;
        }
    }

    // Build genuine per-second playback frames
    let mobile_ids: Vec<usize> = scenario
        .nodes
        .iter()
        .filter(|nd| nd.role == NodeRole::MobileVehicle)
        .map(|nd| nd.id)
        .collect();
    let mut ticks = Vec::with_capacity(total_ticks);
    for t_s in 0..total_ticks {
        let t_ms = (t_s as u64) * 1000;
        let win_start = t_s.saturating_sub(15);
        let win_sum: u64 = tick_airtime_ms[win_start..=t_s].iter().sum();
        let win_util =
            ((win_sum as f64 / ((t_s - win_start + 1) as f64 * 1000.0)) * 100.0).min(100.0) as f32;
        let mobile_positions: Vec<(usize, f32, f32)> = mobile_ids
            .iter()
            .map(|&id| {
                let (x, y) = scenario.nodes[id].pos_at(t_ms);
                (id, x as f32, y as f32)
            })
            .collect();
        let snap = tick_snapshots[t_s].as_ref().unwrap();
        ticks.push(TickFrame {
            time_s: t_s as u32,
            util_pct: win_util,
            delivery_ratio_pct: snap.delivery_ratio_pct,
            airtime_p0_ms: snap.airtime_p0_ms,
            airtime_p1_ms: snap.airtime_p1_ms,
            airtime_p2_ms: snap.airtime_p2_ms,
            airtime_ctrl_ms: snap.airtime_ctrl_ms,
            collisions_total: snap.collisions_total,
            active_txs: tick_txs[t_s].clone(),
            mobile_positions,
            avg_convergence_pct: snap.avg_convergence_pct,
            new_client_convergence_pct: snap.new_client_convergence_pct,
        });
    }

    let label = match proto {
        ProtocolKind::ManagedFlooding => "Meshtastic Managed Flooding".to_string(),
        ProtocolKind::MeshCore => "MeshCore Source-Routing".to_string(),
        ProtocolKind::AnchorBeaconed => "Anchor-Beaconed Reconciliation".to_string(),
    };

    // Per-node reconstruction & freshness matrix
    let mut peer_latest_tx_ms: Vec<Option<u64>> = vec![None; n];
    for &(_, ev) in &legit_events {
        let entry = &mut peer_latest_tx_ms[ev.origin_idx];
        *entry = Some(entry.map_or(ev.tx_time_ms, |cur| cur.max(ev.tx_time_ms)));
    }
    let mut node_freshness_s: Vec<Vec<i16>> = vec![vec![-2i16; n]; n];
    let mut node_reconstructed_pct: Vec<u8> = vec![0u8; n];
    let mut node_reconstructed_f64: Vec<f64> = vec![0.0; n];

    for u in 0..n {
        let mut latest_rx_from: Vec<Option<u64>> = vec![None; n];
        let mut legit_rx_count = 0usize;
        for &(ev_idx, ev) in &legit_events {
            if bit_has(&node_rx_bits, ev_words, u, ev_idx) {
                legit_rx_count += 1;
                let entry = &mut latest_rx_from[ev.origin_idx];
                *entry = Some(entry.map_or(ev.tx_time_ms, |cur| cur.max(ev.tx_time_ms)));
            }
        }
        let pct_f = ((legit_rx_count as f64 * 100.0) / total_legit as f64).min(100.0);
        node_reconstructed_f64[u] = pct_f;
        node_reconstructed_pct[u] = pct_f.round() as u8;
        for v in 0..n {
            if u == v {
                node_freshness_s[u][v] = 0;
            } else if let Some(actual_ms) = peer_latest_tx_ms[v] {
                if let Some(rx_ms) = latest_rx_from[v] {
                    let lag_s = (actual_ms.saturating_sub(rx_ms) / 1000).min(30_000) as i16;
                    node_freshness_s[u][v] = lag_s;
                } else {
                    node_freshness_s[u][v] = -1;
                }
            } else {
                node_freshness_s[u][v] = -2;
            }
        }
    }

    // Rooftop home reconstruction metrics (avg, min, max)
    let rooftop_pcts: Vec<f64> = scenario
        .nodes
        .iter()
        .filter(|nd| nd.role == NodeRole::RooftopNode)
        .map(|nd| node_reconstructed_f64[nd.id])
        .collect();
    let (rooftop_reconstruction_pct, rooftop_min_pct, rooftop_max_pct) = if rooftop_pcts.is_empty()
    {
        (delivery_ratio_pct, delivery_ratio_pct, delivery_ratio_pct)
    } else {
        let avg = rooftop_pcts.iter().sum::<f64>() / rooftop_pcts.len() as f64;
        let min_v = rooftop_pcts.iter().copied().fold(f64::INFINITY, f64::min);
        let max_v = rooftop_pcts
            .iter()
            .copied()
            .fold(f64::NEG_INFINITY, f64::max);
        (avg, min_v, max_v)
    };

    // Shadowed indoor leaf reconstruction (indoor nodes lacking direct bidirectional hilltop link)
    let mut shadowed_pcts: Vec<f64> = scenario
        .nodes
        .iter()
        .filter(|nd| {
            nd.role == NodeRole::IndoorNode
                && !rep_indices.iter().any(|&r| {
                    rf.snr[nd.id * n + r] >= demod_floor && rf.snr[r * n + nd.id] >= demod_floor
                })
        })
        .map(|nd| node_reconstructed_f64[nd.id])
        .collect();
    if shadowed_pcts.is_empty() {
        shadowed_pcts = scenario
            .nodes
            .iter()
            .filter(|nd| nd.role == NodeRole::IndoorNode)
            .map(|nd| node_reconstructed_f64[nd.id])
            .collect();
    }
    let shadowed_indoor_reconstruction_pct = if shadowed_pcts.is_empty() {
        delivery_ratio_pct
    } else {
        shadowed_pcts.iter().sum::<f64>() / shadowed_pcts.len() as f64
    };

    if std::env::var_os("MESH_SIM_DEBUG").is_some() {
        let mut role_counts: HashMap<&'static str, (usize, f64)> = HashMap::new();
        for nd in &scenario.nodes {
            let key = match nd.role {
                NodeRole::RepeaterHilltop => "Repeater",
                NodeRole::RooftopNode if nd.is_micro_anchor => "RoofMA",
                NodeRole::RooftopNode => "RoofLeaf",
                NodeRole::HandheldOutdoor => "Handheld",
                NodeRole::IndoorNode => "Indoor",
                NodeRole::MobileVehicle => "Mobile",
                NodeRole::NewClient => "NewClient",
                NodeRole::Spammer => "Spammer",
            };
            let entry = role_counts.entry(key).or_insert((0, 0.0));
            entry.0 += 1;
            entry.1 += node_reconstructed_f64[nd.id];
        }
        eprintln!("[DEBUG {:?}] total_tx={} cols={} blk={} p0_ms={} p1_ms={} p2_ms={} ctrl_ms={} bcn_ms={}",
            proto, total_tx_count, collisions, legal_tx_blocked, airtime_p0_ms, airtime_p1_ms, airtime_p2_ms, airtime_ctrl_ms, beacon_airtime_ms);
        eprintln!("   tx_split: AppOrigin={} Beacon={} Disc={} CursorReq={} BundleLeaf={} BundleIA={} IANeg={} Ferry={} MAPull={} Other={}",
            dbg_counts[0], dbg_counts[1], dbg_counts[2], dbg_counts[3], dbg_counts[4], dbg_counts[5], dbg_counts[6], dbg_counts[7], dbg_counts[9], dbg_counts[8]);
        for (k, (c, s)) in role_counts {
            eprintln!(
                "   role {:<10}: n={:<3} avg_recon={:.1}%",
                k,
                c,
                s / c.max(1) as f64
            );
        }
    }

    ProtocolRunResult {
        summary: ProtocolSummary {
            protocol: proto,
            label,
            channel_util_pct,
            beacon_airtime_pct,
            delivery_ratio_pct,
            p0_pdr_pct,
            p1_pdr_pct,
            p2_pdr_pct,
            p95_latency_ms,
            new_client_catchup_ms,
            new_client_catchup_95_ms,
            dead_zone_recovery_pct,
            rooftop_reconstruction_pct,
            rooftop_min_pct,
            rooftop_max_pct,
            shadowed_indoor_reconstruction_pct,
            time_to_convergence_p50_ms,
            time_to_convergence_p95_ms,
            leaf_mah_per_day: leaf_mah_sum / leaf_mah_cnt.max(1) as f64,
            repeater_mah_per_day: rep_mah_sum / rep_mah_cnt.max(1) as f64,
            total_tx_count,
            collisions,
            legal_tx_violations,
            rf_compliance_violations: legal_tx_violations,
            legal_tx_blocked,
            spam_rejected,
            airtime_p0_ms,
            airtime_p1_ms,
            airtime_p2_ms,
            airtime_ctrl_ms,
        },
        ticks,
        node_freshness_s,
        node_reconstructed_pct,
    }
}
