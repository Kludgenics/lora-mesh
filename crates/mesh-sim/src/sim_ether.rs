//! Cheat-Proof Discrete-Event RF Ether (`SimEther`).
//!
//! `SimEther` owns ONLY:
//! - Physical RF terrain & continuous mobility matrices (`DynamicRfField`, `rayon`,
//!   `evaluate_reception_flat_mw`)
//! - Discrete-event clock (`BinaryHeap<EtherEvent>`)
//! - Per-node hardware radio state (`NodeRadioState`), `RadioMode`,
//!   `rx_listen_since_ms`, `tx_busy_until_ms`, power/battery integration, and
//!   fail-closed `check_tx_legal` compliance gate (`authorize_tx_at_freq`)
//!
//! `SimEther` NEVER inspects protocol frame headers, NEVER passes `AirAction`
//! structs, and NEVER forwards `TxTelemetry` or `AgentStats` between nodes.
//!
//! Spec: `docs/08-rf-physics-and-regulations.md`, `docs/10-prior-art-simulation-and-optuna.md`,
//!       `docs/15-upstream-firmware-sil-integration.md`

use crate::agents::SimProtocolAgent;
use crate::causal_sleep::{
    compute_catchup_report, wrap_agents_with_schedule, AtomicCausalSleepCounters,
    UserActionSchedule,
};
use crate::loss_diagnostics::StreamingPairLossObserver;
use crate::parquet_report::{
    DeliveryRow, EventReportRow, MembershipRow, MissingStateRow, NodeReportRow, RxOutcomeRow,
    SimTraceCollector, TxFrameRow, TxMultiChunkTracker,
};
use crate::protocols::{
    LiveTickSnapshot, ProtocolKind, ProtocolRunResult, ProtocolSummary, SimConfig, TickFrame,
    TxFlash,
};
use crate::radio::{
    evaluate_reception_flat_mw, AirTransmission, NodeRadioState, PhyPreset, RegionConfig,
};
use crate::repair_observer::RepairOpportunityObserver;
use crate::scoped_scoring::{AudienceMetadata, NodeEnergyInput, ScopedAudienceIndex};
use crate::terrain::TerrainGrid;
use crate::workload::{AppEvent, NodeRole, Scenario};
use mesh_sim_scoring::{bit_has, RxByteAttribution};
use meshanthrope_core::agent::{
    NodeInput, NodeOutput, OutputSink, RadioMode, TimerId, TxTrafficClass,
};
use meshanthrope_core::codec::MAX_INNER_MTU;
use meshanthrope_core::power::{PowerState, SleepLockKind};
use meshanthrope_core::records::RecordEnvelope;
use meshanthrope_core::regulatory::{subband_or_ch_for_freq, SimRegime};
use rayon::prelude::*;
use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap};
use std::sync::Arc;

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
pub(crate) struct MobileBucketPatch {
    rows_rssi: Vec<f32>,
    rows_snr: Vec<f32>,
    cols_rssi: Vec<f32>,
    cols_snr: Vec<f32>,
}

pub(crate) fn precompute_mobile_buckets(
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

            for (mi, &m_idx) in mobile_indices.iter().enumerate() {
                let a = &scenario.nodes[m_idx];
                let (ax, ay) = positions[m_idx];
                let nf_a = base_nf + a.noise_floor_offset_db;
                for j in 0..n {
                    if j == m_idx || (mobile_pos[j].is_some() && j < m_idx) {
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

#[derive(Clone, Debug)]
struct EtherEvent {
    time_ms: u64,
    seq: u64,
    kind: EtherEventKind,
}

#[derive(Clone, Debug)]
enum EtherEventKind {
    AppOrigin(usize),
    Timer {
        node_idx: usize,
        timer_id: TimerId,
    },
    AirEnd {
        tx: AirTransmission,
        agent_tx_id: meshanthrope_core::agent::TxId,
        bytes: Vec<u8>,
        flash_kind: &'static str,
        flash_dst: Option<usize>,
        flash_radius_m: f32,
        trace_tx_row_idx: Option<usize>,
    },
    CadActivity {
        node_idx: usize,
        freq_hz: u32,
        phy: meshanthrope_core::toa::PhyModulation,
    },
    LbtRetryTx {
        node_idx: usize,
        agent_tx_id: meshanthrope_core::agent::TxId,
        freq_hz: u32,
        phy: meshanthrope_core::toa::PhyModulation,
        tx_power_cb: i16,
        bytes: [u8; MAX_INNER_MTU],
        len: usize,
        attempt: u8,
    },
}

impl PartialEq for EtherEvent {
    fn eq(&self, other: &Self) -> bool {
        self.time_ms == other.time_ms && self.seq == other.seq
    }
}
impl Eq for EtherEvent {}
impl PartialOrd for EtherEvent {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for EtherEvent {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .time_ms
            .cmp(&self.time_ms)
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

struct VecOutputSink(Vec<NodeOutput>);

impl OutputSink for VecOutputSink {
    fn push(&mut self, output: NodeOutput) -> bool {
        self.0.push(output);
        true
    }
}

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

#[derive(Clone, Copy, Debug)]
struct NodeRadioTiming {
    mode: RadioMode,
    rx_listen_since_ms: Option<u64>,
    tx_busy_until_ms: u64,
    last_tx_start_ms: u64,
}

impl NodeRadioTiming {
    const IDLE: Self = Self {
        mode: RadioMode::Sleep,
        rx_listen_since_ms: None,
        tx_busy_until_ms: 0,
        last_tx_start_ms: 0,
    };

    fn set_mode(&mut self, now_ms: u64, mode: RadioMode) {
        match mode {
            RadioMode::RxListen {
                freq_hz,
                phy,
                until_ms: _,
            } => {
                let contiguous = matches!(
                    self.mode,
                    RadioMode::RxListen {
                        freq_hz: cur_f,
                        phy: cur_p,
                        until_ms: cur_u,
                    } if cur_f == freq_hz && cur_p == phy && cur_u >= now_ms
                );
                if !contiguous || self.rx_listen_since_ms.is_none() {
                    self.rx_listen_since_ms = Some(now_ms.max(self.tx_busy_until_ms));
                }
                self.mode = mode;
            }
            RadioMode::Sleep | RadioMode::Cad => {
                self.rx_listen_since_ms = None;
                self.mode = mode;
            }
        }
    }

    fn next_tx_start(&mut self, now_ms: u64) -> u64 {
        self.rx_listen_since_ms = None;
        now_ms.max(self.tx_busy_until_ms)
    }

    fn commit_tx(&mut self, start_ms: u64, end_ms: u64) {
        self.last_tx_start_ms = start_ms;
        self.tx_busy_until_ms = end_ms;
    }

    fn finish_tx(&mut self, now_ms: u64) {
        if let RadioMode::RxListen { until_ms, .. } = self.mode {
            if until_ms > now_ms && self.rx_listen_since_ms.is_none() {
                self.rx_listen_since_ms = Some(now_ms);
            }
        }
    }

    fn can_cad_wake(&self, start_ms: u64) -> bool {
        self.mode == RadioMode::Cad && self.tx_busy_until_ms <= start_ms
    }

    fn half_duplex_rx_busy(&self, tx: &AirTransmission) -> u64 {
        if self.last_tx_start_ms < tx.end_ms && self.tx_busy_until_ms > tx.start_ms {
            self.tx_busy_until_ms.max(tx.start_ms + 1)
        } else {
            0
        }
    }

    fn freq_matches(&self, rx_freq: u32, tx: &AirTransmission, region: RegionConfig) -> bool {
        match region {
            RegionConfig::Eu868 => rx_freq == tx.freq_hz,
            RegionConfig::Us915 => {
                rx_freq == tx.freq_hz
                    || (rx_freq == 906_875_000
                        && subband_or_ch_for_freq(
                            SimRegime::Us915,
                            tx.phy.bw_khz() as u32,
                            tx.phy.legal_fhss_channels(RegionConfig::Us915) as u8,
                            tx.freq_hz,
                        )
                        .is_some())
            }
        }
    }

    fn is_listening_for(&self, tx: &AirTransmission, region: RegionConfig) -> bool {
        let RadioMode::RxListen {
            freq_hz: rx_freq,
            phy: rx_phy,
            until_ms,
        } = self.mode
        else {
            return false;
        };
        let Some(since_ms) = self.rx_listen_since_ms else {
            return false;
        };
        since_ms <= tx.start_ms
            && until_ms >= tx.end_ms
            && PhyPreset::from_modulation(rx_phy) == tx.phy
            && self.freq_matches(rx_freq, tx, region)
    }

    fn is_phy_mismatch_for(&self, tx: &AirTransmission, region: RegionConfig) -> bool {
        let RadioMode::RxListen {
            freq_hz: rx_freq,
            phy: rx_phy,
            until_ms,
        } = self.mode
        else {
            return false;
        };
        let Some(since_ms) = self.rx_listen_since_ms else {
            return false;
        };
        since_ms <= tx.start_ms
            && until_ms >= tx.end_ms
            && PhyPreset::from_modulation(rx_phy) != tx.phy
            && (rx_freq == tx.freq_hz || (region == RegionConfig::Us915 && rx_freq == 906_875_000))
    }
}

/// Protocol-agnostic, cheat-proof discrete-event RF ether driving `Vec<Box<dyn SimProtocolAgent>>`.
type ObserveTx<'a> = Option<&'a mut dyn FnMut(usize, &[u8])>;
type ObserveRecordDeliver<'a> = Option<&'a mut dyn FnMut(usize, u64, u32, &RecordEnvelope)>;

pub struct SimEther<'a> {
    proto: ProtocolKind,
    node_protocols: Vec<ProtocolKind>,
    observe_tx: ObserveTx<'a>,
    observe_record_deliver: ObserveRecordDeliver<'a>,
    trace: Option<&'a mut SimTraceCollector>,
    scenario: &'a Scenario,
    cfg: &'a SimConfig,
    rf: DynamicRfField<'a>,
    agents: Vec<Box<dyn SimProtocolAgent>>,
    radios: Vec<NodeRadioState>,
    sim_devices: Vec<crate::sim_device::SimDevice>,
    node_timing: Vec<NodeRadioTiming>,
    active_air: Vec<AirTransmission>,
    heap: BinaryHeap<EtherEvent>,
    next_tx_id: u64,
    next_seq: u64,
    uid_to_idx: HashMap<u32, usize>,
    ev_id_to_idx: HashMap<u32, usize>,
    is_leaf_node: Vec<bool>,
    is_spammer_node: Vec<bool>,
    is_infra_node: Vec<bool>,
    ev_words: usize,
    node_rx_bits: Vec<u64>,
    node_rx_counts: Vec<usize>,
    event_latencies: Vec<Option<u64>>,
    event_delivered_nodes: Vec<usize>,
    event_rx_times: Vec<Vec<u64>>,
    total_tx_count: u64,
    collisions: u64,
    legal_tx_violations: u64,
    phy_mismatch_drops: u64,
    targeted_phy_mismatch_drops: u64,
    airtime_p0_ms: u64,
    airtime_p1_ms: u64,
    airtime_p2_ms: u64,
    airtime_ctrl_ms: u64,
    beacon_airtime_ms: u64,
    tick_txs: Vec<Vec<TxFlash>>,
    tick_airtime_ms: Vec<u64>,
    tick_snapshots: Vec<Option<LiveTickSnapshot>>,
    collect_ticks: bool,
    next_snapshot_s: usize,
    new_client_idx: Option<usize>,
    new_client_catchup_ms: Option<u64>,
    new_client_catchup_95_ms: Option<u64>,
    legit_event_times: Vec<u64>,
    legit_times_sorted: bool,
    leaf_total_denom: usize,
    issued_events_scratch: Vec<(usize, bool)>,
    active_leaf_scratch: Vec<usize>,
    out_buf: VecOutputSink,
    scoped_audience: Option<ScopedAudienceIndex>,
    audience_meta: Option<&'a AudienceMetadata>,
    scoped_rx_times: Option<HashMap<(usize, usize), u64>>,
    scoped_sample_ticks_ms: &'a [u64],
    record_id_to_ev_idx: HashMap<[u8; 16], usize>,
    per_node_rx_attr: Vec<RxByteAttribution>,
    tx_chunk_tracker: TxMultiChunkTracker,
    action_schedule: Option<&'a UserActionSchedule>,
    sleep_counters: Vec<Option<Arc<AtomicCausalSleepCounters>>>,
    scheduled_rx_on_ms: Vec<u64>,
    scheduled_rx_on_span: Vec<Option<(u64, u64)>>,
    repair_observer: Option<&'a mut RepairOpportunityObserver>,
    pair_loss_observer: Option<&'a mut StreamingPairLossObserver>,
}

impl<'a> SimEther<'a> {
    /// Run a custom/scripted set of `SimProtocolAgent` instances (`NodeAgent` + `bootstrap`)
    /// through `SimEther`'s terrain physics, continuous `RxListen` gate, and `check_tx_legal` gate.
    pub fn run_agents(
        proto: ProtocolKind,
        terrain: &'a TerrainGrid,
        scenario: &'a Scenario,
        cfg: &'a SimConfig,
        agents: Vec<Box<dyn SimProtocolAgent>>,
    ) -> ProtocolRunResult {
        Self::run_assigned_agents(
            proto,
            terrain,
            scenario,
            cfg,
            agents,
            vec![proto; scenario.nodes.len()],
            None,
        )
    }

    /// Run a custom/scripted set of `SimProtocolAgent` instances (`NodeAgent` + `bootstrap`)
    /// through `SimEther`'s terrain physics, continuous `RxListen` gate, and `check_tx_legal` gate,
    /// while invoking `observe_tx(node_idx, raw_frame_bytes)` for every admitted RF transmission
    /// and `observe_record_deliver(node_idx, now_ms, event_id, envelope)` for every delivered record.
    pub fn run_agents_with_observers(
        proto: ProtocolKind,
        terrain: &'a TerrainGrid,
        scenario: &'a Scenario,
        cfg: &'a SimConfig,
        agents: Vec<Box<dyn SimProtocolAgent>>,
        observe_tx: ObserveTx<'a>,
        observe_record_deliver: ObserveRecordDeliver<'a>,
    ) -> ProtocolRunResult {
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
        Self::run_with_record_observer(
            proto,
            terrain,
            scenario,
            cfg,
            base_rssi,
            base_snr,
            mobile_indices,
            mobile_patches,
            agents,
            vec![proto; scenario.nodes.len()],
            observe_tx,
            observe_record_deliver,
            None,
            true,
        )
    }

    /// Run a custom/scripted set of `SimProtocolAgent` instances with read-only scoped
    /// audience scoring. `audience` is never exposed to any `SimProtocolAgent`.
    pub fn run_agents_with_audience(
        proto: ProtocolKind,
        terrain: &'a TerrainGrid,
        scenario: &'a Scenario,
        cfg: &'a SimConfig,
        agents: Vec<Box<dyn SimProtocolAgent>>,
        audience: &'a AudienceMetadata,
        sample_ticks_ms: &'a [u64],
    ) -> ProtocolRunResult {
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
        Self::run_with_record_observer_and_audience(
            proto,
            terrain,
            scenario,
            cfg,
            base_rssi,
            base_snr,
            mobile_indices,
            mobile_patches,
            agents,
            vec![proto; scenario.nodes.len()],
            None,
            None,
            None,
            true,
            Some(audience),
            sample_ticks_ms,
            None,
        )
    }

    /// Run a custom/scripted set of `SimProtocolAgent` instances with the strictly passive
    /// `MA-45` two-record XOR repair opportunity observer.
    #[allow(clippy::too_many_arguments)]
    pub fn run_agents_with_repair_observer(
        proto: ProtocolKind,
        terrain: &'a TerrainGrid,
        scenario: &'a Scenario,
        cfg: &'a SimConfig,
        agents: Vec<Box<dyn SimProtocolAgent>>,
        audience: Option<&'a AudienceMetadata>,
        sample_ticks_ms: &'a [u64],
        repair_observer: &'a mut RepairOpportunityObserver,
    ) -> ProtocolRunResult {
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
        Self::run_with_record_observer_and_audience(
            proto,
            terrain,
            scenario,
            cfg,
            base_rssi,
            base_snr,
            mobile_indices,
            mobile_patches,
            agents,
            vec![proto; scenario.nodes.len()],
            None,
            None,
            None,
            true,
            audience,
            sample_ticks_ms,
            Some(repair_observer),
        )
    }

    /// Run a custom/scripted set of `SimProtocolAgent` instances while recording full post-hoc
    /// trace tables (`nodes`, `events`, `tx_frames`, `rx_outcomes`, `deliveries`, `missing_state`,
    /// `memberships`) into `trace` AND computing read-only scoped/extended metrics from `audience`.
    #[allow(clippy::too_many_arguments)]
    pub fn run_agents_with_trace_and_audience(
        proto: ProtocolKind,
        terrain: &'a TerrainGrid,
        scenario: &'a Scenario,
        cfg: &'a SimConfig,
        agents: Vec<Box<dyn SimProtocolAgent>>,
        trace: &'a mut SimTraceCollector,
        audience: &'a AudienceMetadata,
        sample_ticks_ms: &'a [u64],
    ) -> ProtocolRunResult {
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
        Self::run_with_record_observer_and_audience(
            proto,
            terrain,
            scenario,
            cfg,
            base_rssi,
            base_snr,
            mobile_indices,
            mobile_patches,
            agents,
            vec![proto; scenario.nodes.len()],
            None,
            None,
            Some(trace),
            true,
            Some(audience),
            sample_ticks_ms,
            None,
        )
    }

    /// Run a custom/scripted set of `SimProtocolAgent` instances while recording full post-hoc
    /// trace tables (`nodes`, `events`, `tx_frames`, `rx_outcomes`, `deliveries`, `missing_state`,
    /// `memberships`) into `trace` for Apache Parquet export.
    pub fn run_agents_with_trace(
        proto: ProtocolKind,
        terrain: &'a TerrainGrid,
        scenario: &'a Scenario,
        cfg: &'a SimConfig,
        agents: Vec<Box<dyn SimProtocolAgent>>,
        trace: &'a mut SimTraceCollector,
    ) -> ProtocolRunResult {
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
        Self::run_with_record_observer(
            proto,
            terrain,
            scenario,
            cfg,
            base_rssi,
            base_snr,
            mobile_indices,
            mobile_patches,
            agents,
            vec![proto; scenario.nodes.len()],
            None,
            None,
            Some(trace),
            true,
        )
    }

    pub fn run_agents_with_tx_observer(
        proto: ProtocolKind,
        terrain: &'a TerrainGrid,
        scenario: &'a Scenario,
        cfg: &'a SimConfig,
        agents: Vec<Box<dyn SimProtocolAgent>>,
        observe_tx: &'a mut dyn FnMut(usize, &[u8]),
    ) -> ProtocolRunResult {
        Self::run_agents_with_observers(
            proto,
            terrain,
            scenario,
            cfg,
            agents,
            Some(observe_tx),
            None,
        )
    }

    pub(crate) fn run_assigned_agents(
        proto: ProtocolKind,
        terrain: &'a TerrainGrid,
        scenario: &'a Scenario,
        cfg: &'a SimConfig,
        agents: Vec<Box<dyn SimProtocolAgent>>,
        node_protocols: Vec<ProtocolKind>,
        observe_tx: ObserveTx<'a>,
    ) -> ProtocolRunResult {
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
        Self::run(
            proto,
            terrain,
            scenario,
            cfg,
            base_rssi,
            base_snr,
            mobile_indices,
            mobile_patches,
            agents,
            node_protocols,
            observe_tx,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn run(
        proto: ProtocolKind,
        terrain: &'a TerrainGrid,
        scenario: &'a Scenario,
        cfg: &'a SimConfig,
        base_rssi: Vec<f32>,
        base_snr: Vec<f32>,
        mobile_indices: Vec<usize>,
        mobile_patches: Arc<Vec<MobileBucketPatch>>,
        agents: Vec<Box<dyn SimProtocolAgent>>,
        node_protocols: Vec<ProtocolKind>,
        observe_tx: ObserveTx<'a>,
    ) -> ProtocolRunResult {
        Self::run_with_record_observer(
            proto,
            terrain,
            scenario,
            cfg,
            base_rssi,
            base_snr,
            mobile_indices,
            mobile_patches,
            agents,
            node_protocols,
            observe_tx,
            None,
            None,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn run_summary_only(
        proto: ProtocolKind,
        terrain: &'a TerrainGrid,
        scenario: &'a Scenario,
        cfg: &'a SimConfig,
        base_rssi: Vec<f32>,
        base_snr: Vec<f32>,
        mobile_indices: Vec<usize>,
        mobile_patches: Arc<Vec<MobileBucketPatch>>,
        agents: Vec<Box<dyn SimProtocolAgent>>,
        node_protocols: Vec<ProtocolKind>,
    ) -> ProtocolSummary {
        Self::run_with_record_observer(
            proto,
            terrain,
            scenario,
            cfg,
            base_rssi,
            base_snr,
            mobile_indices,
            mobile_patches,
            agents,
            node_protocols,
            None,
            None,
            None,
            false,
        )
        .summary
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn run_with_audience(
        proto: ProtocolKind,
        terrain: &'a TerrainGrid,
        scenario: &'a Scenario,
        cfg: &'a SimConfig,
        base_rssi: Vec<f32>,
        base_snr: Vec<f32>,
        mobile_indices: Vec<usize>,
        mobile_patches: Arc<Vec<MobileBucketPatch>>,
        agents: Vec<Box<dyn SimProtocolAgent>>,
        node_protocols: Vec<ProtocolKind>,
        audience: Option<&'a AudienceMetadata>,
        sample_ticks_ms: &'a [u64],
    ) -> ProtocolRunResult {
        Self::run_with_record_observer_and_audience(
            proto,
            terrain,
            scenario,
            cfg,
            base_rssi,
            base_snr,
            mobile_indices,
            mobile_patches,
            agents,
            node_protocols,
            None,
            None,
            None,
            true,
            audience,
            sample_ticks_ms,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn run_with_repair_observer(
        proto: ProtocolKind,
        terrain: &'a TerrainGrid,
        scenario: &'a Scenario,
        cfg: &'a SimConfig,
        base_rssi: Vec<f32>,
        base_snr: Vec<f32>,
        mobile_indices: Vec<usize>,
        mobile_patches: Arc<Vec<MobileBucketPatch>>,
        agents: Vec<Box<dyn SimProtocolAgent>>,
        node_protocols: Vec<ProtocolKind>,
        audience: Option<&'a AudienceMetadata>,
        sample_ticks_ms: &'a [u64],
        repair_observer: &'a mut RepairOpportunityObserver,
    ) -> ProtocolRunResult {
        Self::run_with_record_observer_and_audience(
            proto,
            terrain,
            scenario,
            cfg,
            base_rssi,
            base_snr,
            mobile_indices,
            mobile_patches,
            agents,
            node_protocols,
            None,
            None,
            None,
            true,
            audience,
            sample_ticks_ms,
            Some(repair_observer),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn run_with_trace_and_audience(
        proto: ProtocolKind,
        terrain: &'a TerrainGrid,
        scenario: &'a Scenario,
        cfg: &'a SimConfig,
        base_rssi: Vec<f32>,
        base_snr: Vec<f32>,
        mobile_indices: Vec<usize>,
        mobile_patches: Arc<Vec<MobileBucketPatch>>,
        agents: Vec<Box<dyn SimProtocolAgent>>,
        node_protocols: Vec<ProtocolKind>,
        trace: &'a mut SimTraceCollector,
        audience: Option<&'a AudienceMetadata>,
        sample_ticks_ms: &'a [u64],
    ) -> ProtocolRunResult {
        Self::run_with_record_observer_and_audience(
            proto,
            terrain,
            scenario,
            cfg,
            base_rssi,
            base_snr,
            mobile_indices,
            mobile_patches,
            agents,
            node_protocols,
            None,
            None,
            Some(trace),
            true,
            audience,
            sample_ticks_ms,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn run_with_record_observer(
        proto: ProtocolKind,
        terrain: &'a TerrainGrid,
        scenario: &'a Scenario,
        cfg: &'a SimConfig,
        base_rssi: Vec<f32>,
        base_snr: Vec<f32>,
        mobile_indices: Vec<usize>,
        mobile_patches: Arc<Vec<MobileBucketPatch>>,
        agents: Vec<Box<dyn SimProtocolAgent>>,
        node_protocols: Vec<ProtocolKind>,
        observe_tx: ObserveTx<'a>,
        observe_record_deliver: ObserveRecordDeliver<'a>,
        trace: Option<&'a mut SimTraceCollector>,
        collect_ticks: bool,
    ) -> ProtocolRunResult {
        Self::run_with_record_observer_and_audience(
            proto,
            terrain,
            scenario,
            cfg,
            base_rssi,
            base_snr,
            mobile_indices,
            mobile_patches,
            agents,
            node_protocols,
            observe_tx,
            observe_record_deliver,
            trace,
            collect_ticks,
            None,
            &[],
            None,
        )
    }

    /// Run a custom/scripted set of `SimProtocolAgent` instances with a protocol-neutral
    /// [`UserActionSchedule`] (wrapping targeted nodes in [`crate::causal_sleep::CausalSleepAgent`])
    /// and optional read-only [`AudienceMetadata`].
    #[allow(clippy::too_many_arguments)]
    pub fn run_agents_with_schedule(
        proto: ProtocolKind,
        terrain: &'a TerrainGrid,
        scenario: &'a Scenario,
        cfg: &'a SimConfig,
        agents: Vec<Box<dyn SimProtocolAgent>>,
        audience: Option<&'a AudienceMetadata>,
        sample_ticks_ms: &'a [u64],
        schedule: &'a UserActionSchedule,
    ) -> ProtocolRunResult {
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
        let (wrapped, sleep_counters) = wrap_agents_with_schedule(agents, scenario, cfg, schedule);
        Self::run_with_record_observer_and_audience_and_schedule(
            proto,
            terrain,
            scenario,
            cfg,
            base_rssi,
            base_snr,
            mobile_indices,
            mobile_patches,
            wrapped,
            vec![proto; scenario.nodes.len()],
            None,
            None,
            None,
            true,
            audience,
            sample_ticks_ms,
            Some(schedule),
            sleep_counters,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn run_with_schedule(
        proto: ProtocolKind,
        terrain: &'a TerrainGrid,
        scenario: &'a Scenario,
        cfg: &'a SimConfig,
        base_rssi: Vec<f32>,
        base_snr: Vec<f32>,
        mobile_indices: Vec<usize>,
        mobile_patches: Arc<Vec<MobileBucketPatch>>,
        agents: Vec<Box<dyn SimProtocolAgent>>,
        node_protocols: Vec<ProtocolKind>,
        audience: Option<&'a AudienceMetadata>,
        sample_ticks_ms: &'a [u64],
        schedule: &'a UserActionSchedule,
    ) -> ProtocolRunResult {
        Self::run_with_observers_and_schedule(
            proto,
            terrain,
            scenario,
            cfg,
            base_rssi,
            base_snr,
            mobile_indices,
            mobile_patches,
            agents,
            node_protocols,
            None,
            audience,
            sample_ticks_ms,
            Some(schedule),
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn run_with_observers_and_schedule(
        proto: ProtocolKind,
        terrain: &'a TerrainGrid,
        scenario: &'a Scenario,
        cfg: &'a SimConfig,
        base_rssi: Vec<f32>,
        base_snr: Vec<f32>,
        mobile_indices: Vec<usize>,
        mobile_patches: Arc<Vec<MobileBucketPatch>>,
        agents: Vec<Box<dyn SimProtocolAgent>>,
        node_protocols: Vec<ProtocolKind>,
        trace: Option<&'a mut SimTraceCollector>,
        audience: Option<&'a AudienceMetadata>,
        sample_ticks_ms: &'a [u64],
        schedule: Option<&'a UserActionSchedule>,
        repair_observer: Option<&'a mut RepairOpportunityObserver>,
        pair_loss_observer: Option<&'a mut StreamingPairLossObserver>,
    ) -> ProtocolRunResult {
        let (final_agents, sleep_counters) = match schedule {
            Some(sched) => wrap_agents_with_schedule(agents, scenario, cfg, sched),
            None => (agents, Vec::new()),
        };
        Self::run_with_record_observer_and_audience_and_schedule(
            proto,
            terrain,
            scenario,
            cfg,
            base_rssi,
            base_snr,
            mobile_indices,
            mobile_patches,
            final_agents,
            node_protocols,
            None,
            None,
            trace,
            true,
            audience,
            sample_ticks_ms,
            schedule,
            sleep_counters,
            repair_observer,
            pair_loss_observer,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn run_with_record_observer_and_audience(
        proto: ProtocolKind,
        terrain: &'a TerrainGrid,
        scenario: &'a Scenario,
        cfg: &'a SimConfig,
        base_rssi: Vec<f32>,
        base_snr: Vec<f32>,
        mobile_indices: Vec<usize>,
        mobile_patches: Arc<Vec<MobileBucketPatch>>,
        agents: Vec<Box<dyn SimProtocolAgent>>,
        node_protocols: Vec<ProtocolKind>,
        observe_tx: ObserveTx<'a>,
        observe_record_deliver: ObserveRecordDeliver<'a>,
        trace: Option<&'a mut SimTraceCollector>,
        collect_ticks: bool,
        audience: Option<&'a AudienceMetadata>,
        sample_ticks_ms: &'a [u64],
        repair_observer: Option<&'a mut RepairOpportunityObserver>,
    ) -> ProtocolRunResult {
        Self::run_with_record_observer_and_audience_and_schedule(
            proto,
            terrain,
            scenario,
            cfg,
            base_rssi,
            base_snr,
            mobile_indices,
            mobile_patches,
            agents,
            node_protocols,
            observe_tx,
            observe_record_deliver,
            trace,
            collect_ticks,
            audience,
            sample_ticks_ms,
            None,
            Vec::new(),
            repair_observer,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn run_with_record_observer_and_audience_and_schedule(
        proto: ProtocolKind,
        terrain: &'a TerrainGrid,
        scenario: &'a Scenario,
        cfg: &'a SimConfig,
        base_rssi: Vec<f32>,
        base_snr: Vec<f32>,
        mobile_indices: Vec<usize>,
        mobile_patches: Arc<Vec<MobileBucketPatch>>,
        agents: Vec<Box<dyn SimProtocolAgent>>,
        node_protocols: Vec<ProtocolKind>,
        observe_tx: ObserveTx<'a>,
        observe_record_deliver: ObserveRecordDeliver<'a>,
        mut trace: Option<&'a mut SimTraceCollector>,
        collect_ticks: bool,
        audience: Option<&'a AudienceMetadata>,
        sample_ticks_ms: &'a [u64],
        action_schedule: Option<&'a UserActionSchedule>,
        sleep_counters: Vec<Option<Arc<AtomicCausalSleepCounters>>>,
        repair_observer: Option<&'a mut RepairOpportunityObserver>,
        pair_loss_observer: Option<&'a mut StreamingPairLossObserver>,
    ) -> ProtocolRunResult {
        let n = scenario.nodes.len();
        assert_eq!(agents.len(), n);
        assert_eq!(node_protocols.len(), n);
        if let Some(t) = trace.as_deref_mut() {
            t.init_nodes(n);
        }

        let rf = DynamicRfField::new(
            terrain,
            scenario,
            cfg,
            base_rssi,
            base_snr,
            mobile_indices,
            mobile_patches,
        );

        let is_infra_node: Vec<bool> = scenario
            .nodes
            .iter()
            .map(|nd| {
                nd.role == NodeRole::RepeaterHilltop
                    || (node_protocols[nd.id] == ProtocolKind::AnchorBeaconed && nd.is_micro_anchor)
            })
            .collect();
        let is_leaf_node: Vec<bool> = scenario
            .nodes
            .iter()
            .map(|nd| {
                agents[nd.id].participates_in_workload()
                    && !matches!(nd.role, NodeRole::RepeaterHilltop | NodeRole::Spammer)
            })
            .collect();
        let is_spammer_node: Vec<bool> = scenario
            .nodes
            .iter()
            .map(|nd| nd.role == NodeRole::Spammer)
            .collect();

        let radios: Vec<NodeRadioState> = scenario
            .nodes
            .iter()
            .enumerate()
            .map(|(i, nd)| {
                let ppm = 20 + ((nd.id as u32 * 7) % 31);
                let board = nd.board.to_core();
                let mut radio = NodeRadioState::with_profile(board, is_infra_node[i], ppm);
                radio.enable_mcu_sleep_caps(
                    meshanthrope_core::boards::McuSleepCapabilities::for_board(board),
                );
                radio
            })
            .collect();
        let sim_devices: Vec<crate::sim_device::SimDevice> = scenario
            .nodes
            .iter()
            .enumerate()
            .map(|(i, nd)| crate::sim_device::SimDevice::new(nd.board.to_core(), is_infra_node[i]))
            .collect();

        let mut uid_to_idx = HashMap::with_capacity(n);
        for nd in &scenario.nodes {
            uid_to_idx.insert(nd.node_uid, nd.id);
        }
        let num_events = scenario.events.len();
        let mut ev_id_to_idx = HashMap::with_capacity(num_events);
        for (idx, ev) in scenario.events.iter().enumerate() {
            ev_id_to_idx.insert(ev.event_id, idx);
        }

        let legit_event_times: Vec<u64> = scenario
            .events
            .iter()
            .filter(|e| !is_spammer_node[e.origin_idx])
            .map(|e| e.tx_time_ms)
            .collect();
        let legit_times_sorted = legit_event_times.windows(2).all(|w| w[0] <= w[1]);

        let leaf_total_denom = is_leaf_node.iter().filter(|&&b| b).count().max(1);
        let new_client_idx = scenario
            .nodes
            .iter()
            .find(|nd| nd.role == NodeRole::NewClient)
            .map(|nd| nd.id);

        let ev_words = num_events.div_ceil(64).max(1);
        let total_ticks = (scenario.duration_ms / 1000).max(1) as usize;
        let scoped_audience = audience.map(|meta| {
            ScopedAudienceIndex::build_with_active_leaves(scenario, meta, Some(&is_leaf_node))
        });
        let need_attr = scoped_audience.is_some() || trace.is_some();
        let mut record_id_to_ev_idx = HashMap::new();
        if need_attr {
            for (idx, ev) in scenario.events.iter().enumerate() {
                record_id_to_ev_idx.insert(ev.record_index.record_id, idx);
            }
        }
        let per_node_rx_attr = if need_attr {
            vec![RxByteAttribution::default(); n]
        } else {
            Vec::new()
        };

        let mut ether = Self {
            proto,
            node_protocols,
            observe_tx,
            observe_record_deliver,
            trace,
            scenario,
            cfg,
            rf,
            agents,
            radios,
            sim_devices,
            node_timing: vec![NodeRadioTiming::IDLE; n],
            active_air: Vec::new(),
            heap: BinaryHeap::new(),
            next_tx_id: 1,
            next_seq: 1,
            uid_to_idx,
            ev_id_to_idx,
            is_leaf_node,
            is_spammer_node,
            is_infra_node,
            ev_words,
            node_rx_bits: vec![0u64; n * ev_words],
            node_rx_counts: vec![0usize; n],
            event_latencies: vec![None; num_events],
            event_delivered_nodes: vec![0usize; num_events],
            event_rx_times: vec![Vec::new(); num_events],
            total_tx_count: 0,
            collisions: 0,
            legal_tx_violations: 0,
            phy_mismatch_drops: 0,
            targeted_phy_mismatch_drops: 0,
            airtime_p0_ms: 0,
            airtime_p1_ms: 0,
            airtime_p2_ms: 0,
            airtime_ctrl_ms: 0,
            beacon_airtime_ms: 0,
            tick_txs: if collect_ticks {
                vec![Vec::new(); total_ticks]
            } else {
                Vec::new()
            },
            tick_airtime_ms: vec![0; total_ticks],
            tick_snapshots: if collect_ticks {
                vec![None; total_ticks]
            } else {
                Vec::new()
            },
            collect_ticks,
            next_snapshot_s: 0,
            new_client_idx,
            new_client_catchup_ms: None,
            new_client_catchup_95_ms: None,
            legit_event_times,
            legit_times_sorted,
            leaf_total_denom,
            issued_events_scratch: Vec::with_capacity(num_events),
            active_leaf_scratch: Vec::with_capacity(n),
            out_buf: VecOutputSink(Vec::with_capacity(16)),
            scoped_audience,
            audience_meta: audience,
            scoped_rx_times: (audience.is_some() || action_schedule.is_some())
                .then_some(HashMap::new()),
            scoped_sample_ticks_ms: sample_ticks_ms,
            record_id_to_ev_idx,
            per_node_rx_attr,
            tx_chunk_tracker: TxMultiChunkTracker::default(),
            action_schedule,
            sleep_counters: sleep_counters.clone(),
            scheduled_rx_on_ms: if action_schedule.is_some() {
                vec![0u64; n]
            } else {
                Vec::new()
            },
            scheduled_rx_on_span: if action_schedule.is_some() {
                vec![None; n]
            } else {
                Vec::new()
            },
            repair_observer,
            pair_loss_observer,
        };

        ether.bootstrap_and_run();
        ether.build_result()
    }

    fn calc_util_pct(&self, now_ms: u64) -> u8 {
        let cur_s = (now_ms / 1000) as usize;
        let start_s = cur_s.saturating_sub(15);
        let span_s = (cur_s - start_s + 1).max(1) as u64;
        let num_ch = self.cfg.phy.legal_fhss_channels(self.cfg.region).max(1) as u64;
        let sum_ms: u64 = self.tick_airtime_ms[start_s..=cur_s.min(self.tick_airtime_ms.len() - 1)]
            .iter()
            .sum();
        ((sum_ms * 100) / (span_s * 1000 * num_ch)).min(100) as u8
    }

    fn bootstrap_and_run(&mut self) {
        let n = self.scenario.nodes.len();
        for idx in 0..n {
            self.out_buf.0.clear();
            let mut sink = std::mem::take(&mut self.out_buf.0);
            let mut wrapper = VecOutputSink(sink);
            self.agents[idx].bootstrap(0, &mut wrapper);
            sink = wrapper.0;
            self.process_outputs(idx, 0, &sink);
            sink.clear();
            self.out_buf.0 = sink;
        }

        for ev_idx in 0..self.scenario.events.len() {
            let t_ms = self.scenario.events[ev_idx].tx_time_ms;
            if t_ms < self.scenario.duration_ms {
                self.next_seq += 1;
                self.heap.push(EtherEvent {
                    time_ms: t_ms,
                    seq: self.next_seq,
                    kind: EtherEventKind::AppOrigin(ev_idx),
                });
            }
        }

        let mut payload_buf = [0u8; 216];
        let mut overlapping_air: Vec<AirTransmission> = Vec::with_capacity(32);
        let mut deliveries: Vec<(usize, f32)> = Vec::with_capacity(64);

        while let Some(ev) = self.heap.pop() {
            let now_ms = ev.time_ms;
            if now_ms >= self.scenario.duration_ms {
                break;
            }

            let cur_s = (now_ms / 1000) as usize;
            if cur_s > self.next_snapshot_s {
                self.record_live_snapshots_up_to(cur_s - 1);
            }

            self.rf.ensure_time(now_ms);
            self.active_air.retain(|a| a.end_ms + 3_000 > now_ms);

            match ev.kind {
                EtherEventKind::AppOrigin(ev_idx) => {
                    let app = &self.scenario.events[ev_idx];
                    let src = app.origin_idx;
                    self.sim_devices[src].on_local_app_wake(now_ms);
                    if let Some(clock_source) = self.sim_devices[src].take_clock_source_update() {
                        let mut clk_sink = VecOutputSink(Vec::new());
                        self.agents[src].step(
                            NodeInput::ClockSourceUpdated {
                                now_ms,
                                clock_source,
                            },
                            &mut clk_sink,
                        );
                    }
                    if let Some(obs) = self.repair_observer.as_deref_mut() {
                        if !self.is_spammer_node[src] {
                            obs.observe_app_origin(src, ev_idx);
                        }
                    }
                    let plen = app.effective_payload(&mut payload_buf);
                    let dst_uid = app.dest_idx.map(|d| self.scenario.nodes[d].node_uid);
                    let mut sink = std::mem::take(&mut self.out_buf.0);
                    sink.clear();
                    let mut wrapper = VecOutputSink(sink);
                    self.agents[src].step(
                        NodeInput::RecordTx {
                            now_ms,
                            event_id: app.event_id,
                            priority: app.priority.to_core(),
                            dst: dst_uid,
                            index: app.record_index,
                            body: &payload_buf[..plen],
                        },
                        &mut wrapper,
                    );
                    sink = wrapper.0;
                    self.process_outputs(src, now_ms, &sink);
                    sink.clear();
                    self.out_buf.0 = sink;
                }
                EtherEventKind::Timer { node_idx, timer_id } => {
                    self.sim_devices[node_idx].on_timer_fired(now_ms);
                    let mut sink = std::mem::take(&mut self.out_buf.0);
                    sink.clear();
                    let mut wrapper = VecOutputSink(sink);
                    if let Some(clock_source) =
                        self.sim_devices[node_idx].take_clock_source_update()
                    {
                        self.agents[node_idx].step(
                            NodeInput::ClockSourceUpdated {
                                now_ms,
                                clock_source,
                            },
                            &mut wrapper,
                        );
                    }
                    self.agents[node_idx].step(NodeInput::Timer { now_ms, timer_id }, &mut wrapper);
                    sink = wrapper.0;
                    self.process_outputs(node_idx, now_ms, &sink);
                    sink.clear();
                    self.out_buf.0 = sink;
                }
                EtherEventKind::CadActivity {
                    node_idx,
                    freq_hz,
                    phy,
                } => {
                    let mut sink = std::mem::take(&mut self.out_buf.0);
                    sink.clear();
                    let mut wrapper = VecOutputSink(sink);
                    self.agents[node_idx].step(
                        NodeInput::CadActivity {
                            now_ms,
                            freq_hz,
                            phy,
                        },
                        &mut wrapper,
                    );
                    sink = wrapper.0;
                    self.process_outputs(node_idx, now_ms, &sink);
                    sink.clear();
                    self.out_buf.0 = sink;
                }
                EtherEventKind::LbtRetryTx {
                    node_idx,
                    agent_tx_id,
                    freq_hz,
                    phy,
                    tx_power_cb,
                    bytes,
                    len,
                    attempt,
                } => {
                    self.submit_radio_tx(
                        node_idx,
                        now_ms,
                        agent_tx_id,
                        freq_hz,
                        phy,
                        tx_power_cb,
                        bytes,
                        len,
                        attempt,
                    );
                }
                EtherEventKind::AirEnd {
                    tx,
                    agent_tx_id,
                    bytes,
                    flash_kind,
                    flash_dst,
                    flash_radius_m,
                    trace_tx_row_idx,
                } => {
                    let src = tx.src_idx;

                    overlapping_air.clear();
                    for other in &self.active_air {
                        if other.tx_id != tx.tx_id
                            && other.freq_hz == tx.freq_hz
                            && other.start_ms < tx.end_ms
                            && other.end_ms > tx.start_ms
                        {
                            overlapping_air.push(other.clone());
                        }
                    }

                    deliveries.clear();
                    let mut any_collision = false;
                    let n_nodes = self.scenario.nodes.len();
                    let (proto_name, phy_name) = if self.trace.is_some() {
                        (format!("{:?}", self.proto), format!("{:?}", tx.phy))
                    } else {
                        (String::new(), String::new())
                    };
                    let trace_tx_seq = trace_tx_row_idx
                        .and_then(|idx| self.trace.as_deref().map(|t| t.tx_frames[idx].tx_seq))
                        .unwrap_or(0);
                    let audible_count = self.rf.audible[src].len() as u32;
                    let mut rx_deliv_cnt = 0u32;
                    let mut rx_coll_cnt = 0u32;
                    let mut rx_per_cnt = 0u32;
                    let mut rx_phy_mis_cnt = 0u32;
                    let mut rx_hd_cnt = 0u32;
                    let mut rx_asleep_cnt = 0u32;

                    if let Some(pl) = self.pair_loss_observer.as_deref_mut() {
                        let (msg_type, _, _, _, _) = SimTraceCollector::decode_wire_frame_meta(
                            self.node_protocols[src] == ProtocolKind::AnchorBeaconed,
                            &bytes,
                        );
                        pl.begin_frame(flash_kind == "beacon", msg_type);
                    }

                    for &rx in &self.rf.audible[src] {
                        let rx_mode_str = match self.node_timing[rx].mode {
                            RadioMode::Sleep => "Sleep",
                            RadioMode::Cad => "Cad",
                            RadioMode::RxListen { .. } => "RxListen",
                        };
                        let rssi_dbm = self.rf.rssi[src * n_nodes + rx];
                        let snr_db = self.rf.snr[src * n_nodes + rx];

                        if self.scenario.nodes[rx].join_time_ms > tx.start_ms {
                            if let Some(pl) = self.pair_loss_observer.as_deref_mut() {
                                pl.observe_rx(rx as u32, "NotJoined");
                            }
                            if let Some(t) = self.trace.as_deref_mut() {
                                t.rx_outcomes.push(RxOutcomeRow {
                                    protocol: proto_name.clone(),
                                    tx_seq: trace_tx_seq,
                                    tx_start_ms: tx.start_ms,
                                    src_idx: src as u32,
                                    rx_idx: rx as u32,
                                    rx_role: format!("{:?}", self.scenario.nodes[rx].role),
                                    freq_hz: tx.freq_hz,
                                    phy: phy_name.clone(),
                                    rssi_dbm,
                                    snr_db,
                                    outcome: "NotJoined".to_string(),
                                    rx_mode: rx_mode_str.to_string(),
                                    tx_end_ms: tx.end_ms,
                                    frame_bytes: bytes.len() as u16,
                                    attribution_kind: "not_received".to_string(),
                                    relevant_bytes: 0,
                                    irrelevant_bytes: 0,
                                    mixed_overhead_bytes: 0,
                                    control_bytes: 0,
                                    unknown_bytes: 0,
                                    bundle_item_count: 0,
                                    rx_wire_intent: None,
                                    rx_decode_outcome: "unavailable".to_string(),
                                });
                            }
                            continue;
                        }
                        let is_concentrator_rx =
                            self.cfg.is_hilltop_concentrator(self.scenario, rx);
                        if !is_concentrator_rx
                            && !self.node_timing[rx].is_listening_for(&tx, self.cfg.region)
                        {
                            let is_phy_mis =
                                self.node_timing[rx].is_phy_mismatch_for(&tx, self.cfg.region);
                            if is_phy_mis {
                                self.phy_mismatch_drops += 1;
                                if tx.dst_idx.is_none() || tx.dst_idx == Some(rx) {
                                    self.targeted_phy_mismatch_drops += 1;
                                }
                                rx_phy_mis_cnt += 1;
                            } else {
                                rx_asleep_cnt += 1;
                            }
                            if let Some(pl) = self.pair_loss_observer.as_deref_mut() {
                                pl.observe_rx(
                                    rx as u32,
                                    if is_phy_mis { "PhyMismatch" } else { "Asleep" },
                                );
                            }
                            if let Some(t) = self.trace.as_deref_mut() {
                                if is_phy_mis {
                                    t.per_node_phy_mismatch[rx] += 1;
                                } else {
                                    t.per_node_asleep_misses[rx] += 1;
                                }
                                t.rx_outcomes.push(RxOutcomeRow {
                                    protocol: proto_name.clone(),
                                    tx_seq: trace_tx_seq,
                                    tx_start_ms: tx.start_ms,
                                    src_idx: src as u32,
                                    rx_idx: rx as u32,
                                    rx_role: format!("{:?}", self.scenario.nodes[rx].role),
                                    freq_hz: tx.freq_hz,
                                    phy: phy_name.clone(),
                                    rssi_dbm,
                                    snr_db,
                                    outcome: if is_phy_mis {
                                        "PhyMismatch".to_string()
                                    } else {
                                        "Asleep".to_string()
                                    },
                                    rx_mode: rx_mode_str.to_string(),
                                    tx_end_ms: tx.end_ms,
                                    frame_bytes: bytes.len() as u16,
                                    attribution_kind: "not_received".to_string(),
                                    relevant_bytes: 0,
                                    irrelevant_bytes: 0,
                                    mixed_overhead_bytes: 0,
                                    control_bytes: 0,
                                    unknown_bytes: 0,
                                    bundle_item_count: 0,
                                    rx_wire_intent: None,
                                    rx_decode_outcome: "unavailable".to_string(),
                                });
                            }
                            continue;
                        }
                        let rx_busy = self.node_timing[rx].half_duplex_rx_busy(&tx);
                        #[derive(Clone, Copy, PartialEq, Eq)]
                        enum PhysicalRxOutcome {
                            Received,
                            Collision,
                            HalfDuplexTx,
                            PerLoss,
                        }
                        impl PhysicalRxOutcome {
                            const fn as_str(self) -> &'static str {
                                match self {
                                    Self::Received => "Received",
                                    Self::Collision => "Collision",
                                    Self::HalfDuplexTx => "HalfDuplexTx",
                                    Self::PerLoss => "PerLoss",
                                }
                            }
                            const fn is_received(self) -> bool {
                                matches!(self, Self::Received)
                            }
                        }
                        let rx_outcome = match evaluate_reception_flat_mw(
                            &tx,
                            rx,
                            rx_busy,
                            n_nodes,
                            &self.rf.rssi,
                            &self.rf.rssi_mw,
                            &self.rf.snr,
                            &overlapping_air,
                            tx.phy,
                            self.cfg.phy,
                        ) {
                            Ok(rx_snr) => {
                                self.radios[rx].record_rx_interval(tx.start_ms, tx.end_ms);
                                self.radios[rx].record_rx_attempt(tx.start_ms, tx.end_ms, true);
                                deliveries.push((rx, rx_snr));
                                rx_deliv_cnt += 1;
                                PhysicalRxOutcome::Received
                            }
                            Err("co_sf_collision") | Err("inter_sf_collision") => {
                                self.radios[rx].record_rx_attempt(tx.start_ms, tx.end_ms, false);
                                self.collisions += 1;
                                any_collision = true;
                                rx_coll_cnt += 1;
                                if let Some(t) = self.trace.as_deref_mut() {
                                    t.per_node_collisions[rx] += 1;
                                }
                                PhysicalRxOutcome::Collision
                            }
                            Err("half_duplex_deaf") | Err("half_duplex_tx") => {
                                self.radios[rx].record_rx_attempt(tx.start_ms, tx.end_ms, false);
                                rx_hd_cnt += 1;
                                if let Some(t) = self.trace.as_deref_mut() {
                                    t.per_node_half_duplex_misses[rx] += 1;
                                }
                                PhysicalRxOutcome::HalfDuplexTx
                            }
                            Err(_) => {
                                self.radios[rx].record_rx_attempt(tx.start_ms, tx.end_ms, false);
                                rx_per_cnt += 1;
                                PhysicalRxOutcome::PerLoss
                            }
                        };
                        let outcome_str = rx_outcome.as_str();
                        let pending_chunk =
                            if rx_outcome.is_received() && !self.per_node_rx_attr.is_empty() {
                                self.tx_chunk_tracker.lookup_air_tx(tx.tx_id)
                            } else {
                                None
                            };
                        let decoded_attr = if outcome_str == "Received"
                            && !self.per_node_rx_attr.is_empty()
                            && pending_chunk.is_none()
                        {
                            let d = SimTraceCollector::attribute_received_frame(
                                self.node_protocols[src],
                                src,
                                rx,
                                &bytes,
                                self.scenario,
                                &self.ev_id_to_idx,
                                &self.record_id_to_ev_idx,
                                self.scoped_audience.as_ref(),
                            );
                            self.per_node_rx_attr[rx] =
                                self.per_node_rx_attr[rx].merge(d.attribution);
                            Some(d)
                        } else {
                            None
                        };
                        let mut rx_outcome_row_idx = None;
                        if let Some(t) = self.trace.as_deref_mut() {
                            let (attr_kind, rb, ib, mb, cb, ub, item_cnt) = match decoded_attr {
                                Some(d) => (
                                    d.attribution.category_label(),
                                    d.attribution.relevant_app_bytes,
                                    d.attribution.irrelevant_app_bytes,
                                    d.attribution.mixed_frame_overhead_bytes,
                                    d.attribution.control_bytes,
                                    d.attribution.unknown_bytes,
                                    d.bundle_item_count,
                                ),
                                None if pending_chunk.is_some() => {
                                    ("pending_chunk", 0, 0, 0, 0, 0, 0)
                                }
                                None => ("not_received", 0, 0, 0, 0, 0, 0),
                            };
                            let (rx_intent_opt, rx_decode_str) =
                                SimTraceCollector::decode_rx_wire_semantics(
                                    rx_outcome.is_received(),
                                    self.node_protocols[rx] == ProtocolKind::AnchorBeaconed,
                                    &bytes,
                                );
                            rx_outcome_row_idx = Some(t.rx_outcomes.len());
                            t.rx_outcomes.push(RxOutcomeRow {
                                protocol: proto_name.clone(),
                                tx_seq: trace_tx_seq,
                                tx_start_ms: tx.start_ms,
                                src_idx: src as u32,
                                rx_idx: rx as u32,
                                rx_role: format!("{:?}", self.scenario.nodes[rx].role),
                                freq_hz: tx.freq_hz,
                                phy: phy_name.clone(),
                                rssi_dbm,
                                snr_db,
                                outcome: outcome_str.to_string(),
                                rx_mode: rx_mode_str.to_string(),
                                tx_end_ms: tx.end_ms,
                                frame_bytes: bytes.len() as u16,
                                attribution_kind: attr_kind.to_string(),
                                relevant_bytes: rb,
                                irrelevant_bytes: ib,
                                mixed_overhead_bytes: mb,
                                control_bytes: cb,
                                unknown_bytes: ub,
                                bundle_item_count: item_cnt,
                                rx_wire_intent: rx_intent_opt.map(str::to_string),
                                rx_decode_outcome: rx_decode_str.to_string(),
                            });
                        }
                        if let Some(pl) = self.pair_loss_observer.as_deref_mut() {
                            pl.observe_rx(rx as u32, outcome_str);
                        }
                        if let Some((bundle_rec_id, chunk_idx)) = pending_chunk {
                            self.tx_chunk_tracker.record_rx(
                                bundle_rec_id,
                                chunk_idx,
                                rx,
                                bytes.len() as u64,
                                rx_outcome_row_idx,
                            );
                        }
                    }

                    if let Some(pl) = self.pair_loss_observer.as_deref_mut() {
                        pl.finish_frame();
                    }

                    if let (Some(row_idx), Some(t)) = (trace_tx_row_idx, self.trace.as_deref_mut())
                    {
                        let row = &mut t.tx_frames[row_idx];
                        row.audible_neighbors = audible_count;
                        row.rx_delivered_count = rx_deliv_cnt;
                        row.rx_collision_count = rx_coll_cnt;
                        row.rx_per_loss_count = rx_per_cnt;
                        row.rx_phy_mismatch_count = rx_phy_mis_cnt;
                        row.rx_half_duplex_count = rx_hd_cnt;
                        row.rx_asleep_count = rx_asleep_cnt;
                    }

                    // Release TX lock on `src` and return to configured `RxListen` if still active
                    self.radios[src].release_lock(
                        SleepLockKind::RadioTxActive,
                        now_ms,
                        self.is_infra_node[src],
                    );
                    self.node_timing[src].finish_tx(now_ms);
                    self.sim_devices[src].on_tx_complete_or_rejected(now_ms, agent_tx_id);
                    let src_hr = self.sim_devices[src].radio_headroom_us(now_ms);
                    self.sim_devices[src].on_forced_wake_opt(now_ms, src_hr);

                    {
                        let mut sink = std::mem::take(&mut self.out_buf.0);
                        sink.clear();
                        let mut wrapper = VecOutputSink(sink);
                        if let Some(clock_source) = self.sim_devices[src].take_clock_source_update()
                        {
                            self.agents[src].step(
                                NodeInput::ClockSourceUpdated {
                                    now_ms,
                                    clock_source,
                                },
                                &mut wrapper,
                            );
                        }
                        self.agents[src].step(
                            NodeInput::TxDone {
                                now_ms,
                                tx_id: agent_tx_id,
                            },
                            &mut wrapper,
                        );
                        sink = wrapper.0;
                        self.process_outputs(src, now_ms, &sink);
                        sink.clear();
                        self.out_buf.0 = sink;
                    }

                    let tx_mod = tx.phy.to_modulation();
                    let channel_util = self.calc_util_pct(now_ms);
                    for &(rx, rx_snr) in &deliveries {
                        if let Some(obs) = self.repair_observer.as_deref_mut() {
                            obs.observe_rx_frame(src, rx, &bytes);
                        }
                        let rx_hr = self.sim_devices[rx].radio_headroom_us(now_ms);
                        self.sim_devices[rx].on_forced_wake_opt(now_ms, rx_hr);
                        self.agents[rx].channel_utilization(channel_util);
                        let rssi_dbm = self.rf.rssi[src * n_nodes + rx].round() as i16;
                        let snr_db_x4 = (rx_snr * 4.0).round() as i16;
                        let mut sink = std::mem::take(&mut self.out_buf.0);
                        sink.clear();
                        let mut wrapper = VecOutputSink(sink);
                        if let Some(clock_source) = self.sim_devices[rx].take_clock_source_update()
                        {
                            self.agents[rx].step(
                                NodeInput::ClockSourceUpdated {
                                    now_ms,
                                    clock_source,
                                },
                                &mut wrapper,
                            );
                        }
                        self.agents[rx].step(
                            NodeInput::RadioRx {
                                now_ms,
                                freq_hz: tx.freq_hz,
                                phy: tx_mod,
                                rssi_dbm,
                                snr_db_x4,
                                bytes: &bytes,
                            },
                            &mut wrapper,
                        );
                        sink = wrapper.0;
                        self.process_outputs(rx, now_ms, &sink);
                        sink.clear();
                        self.out_buf.0 = sink;
                    }

                    if self.collect_ticks {
                        let tick_i = cur_s.min(self.tick_txs.len() - 1);
                        if self.tick_txs[tick_i].len() < 18 {
                            self.tick_txs[tick_i].push(TxFlash {
                                src,
                                dst: flash_dst,
                                kind: flash_kind.to_string(),
                                collided: any_collision,
                                radius_m: flash_radius_m,
                            });
                        }
                    }
                }
            }

            self.check_new_client_catchup(now_ms);
        }

        let total_ticks = self.tick_snapshots.len();
        self.record_live_snapshots_up_to(total_ticks.saturating_sub(1));

        let cad_wakes = if self.cfg.enable_cad_wake {
            let cad_interval = self
                .cfg
                .profiles
                .leaf_handheld_battery
                .wor_cad_interval_ms
                .clamp(1_000, 10_000);
            self.scenario.duration_ms / cad_interval
        } else {
            0
        };
        for (i, r) in self.radios.iter_mut().enumerate() {
            r.integrate_power_to(self.scenario.duration_ms, self.is_infra_node[i]);
            if self.cfg.enable_cad_wake
                && self.node_protocols[i] == ProtocolKind::AnchorBeaconed
                && !self.is_infra_node[i]
            {
                r.total_cad_wakes = r.total_cad_wakes.max(cad_wakes);
            }
        }
        if !self.scheduled_rx_on_span.is_empty() {
            for i in 0..self.scheduled_rx_on_span.len() {
                self.flush_scheduled_rx_on(i, self.scenario.duration_ms);
            }
        }
        for dev in &mut self.sim_devices {
            dev.finalize(self.scenario.duration_ms);
        }
    }

    fn flush_scheduled_rx_on(&mut self, node_idx: usize, now_ms: u64) {
        if let Some((since_ms, until_ms)) = self
            .scheduled_rx_on_span
            .get_mut(node_idx)
            .and_then(Option::take)
        {
            let end_ms = now_ms.min(until_ms);
            if end_ms > since_ms {
                self.scheduled_rx_on_ms[node_idx] =
                    self.scheduled_rx_on_ms[node_idx].saturating_add(end_ms - since_ms);
            }
        }
    }

    fn node_mah_per_day(&self, i: usize) -> f64 {
        let r = &self.radios[i];
        let is_always_on =
            self.is_infra_node[i] || self.node_protocols[i] != ProtocolKind::AnchorBeaconed;
        let is_scheduled_always_on_leaf = !self.is_infra_node[i]
            && self.node_protocols[i] != ProtocolKind::AnchorBeaconed
            && self.sleep_counters.get(i).is_some_and(Option::is_some);
        if is_scheduled_always_on_leaf {
            let p = r.board.profile();
            let dur_s = (self.scenario.duration_ms.max(1) as f64) / 1000.0;
            let scale_to_day = 86_400.0 / dur_s;
            let tx_ma = (p.active_tx_22dbm_tenths_ma as f64) / 10.0;
            let rx_ma = (p.active_rx_tenths_ma as f64) / 10.0;
            let cont_rx_ma = if p.active_rx_tenths_ma < 100 {
                rx_ma + 1.5
            } else {
                rx_ma
            };
            let deep_ma = (p.deep_sleep_tenths_ua as f64) / 10_000.0;
            let rx_on_ms = self
                .scheduled_rx_on_ms
                .get(i)
                .copied()
                .unwrap_or(0)
                .min(self.scenario.duration_ms);
            let tx_ms = r.total_tx_ms.min(self.scenario.duration_ms);
            let active_rx_ms = rx_on_ms.saturating_sub(tx_ms);
            let sleep_ms = self
                .scenario
                .duration_ms
                .saturating_sub(tx_ms.saturating_add(active_rx_ms));
            let tx_h = (tx_ms as f64 / 3_600_000.0) * scale_to_day;
            let tx_mah = if r.total_tx_ma_ms > 0.0 {
                let clamped_ma_ms =
                    if r.total_tx_ms > self.scenario.duration_ms && r.total_tx_ms > 0 {
                        r.total_tx_ma_ms * (self.scenario.duration_ms as f64 / r.total_tx_ms as f64)
                    } else {
                        r.total_tx_ma_ms
                    };
                (clamped_ma_ms / 3_600_000.0) * scale_to_day
            } else {
                tx_h * tx_ma
            };
            let rx_h = (active_rx_ms as f64 / 3_600_000.0) * scale_to_day;
            let sleep_h = (sleep_ms as f64 / 3_600_000.0) * scale_to_day;
            tx_mah + rx_h * cont_rx_ma + sleep_h * deep_ma
        } else if self.is_infra_node[i] {
            self.sim_devices[i].estimate_autonomous_rx_mah_per_day_with_tx_ma_ms(
                self.scenario.duration_ms,
                r.total_tx_ms,
                r.total_tx_ma_ms,
            )
        } else {
            let base = r.estimate_mah_per_day(self.scenario.duration_ms, is_always_on);
            if !is_always_on {
                base + self.sim_devices[i].extra_sleepy_mcu_mah_per_day(self.scenario.duration_ms)
            } else {
                base
            }
        }
    }

    fn record_app_delivery(
        &mut self,
        node_idx: usize,
        now_ms: u64,
        event_id: u32,
        record_env: Option<&RecordEnvelope>,
    ) {
        if let Some(&ev_idx) = self.ev_id_to_idx.get(&event_id) {
            let app = &self.scenario.events[ev_idx];
            if self.is_spammer_node[app.origin_idx] {
                return;
            }
            if let Some(obs) = self.repair_observer.as_deref_mut() {
                obs.observe_app_delivery(node_idx, ev_idx);
            }
            if mark_rx(
                &mut self.node_rx_bits,
                &mut self.node_rx_counts,
                self.ev_words,
                node_idx,
                ev_idx,
            ) {
                let lat = now_ms.saturating_sub(app.tx_time_ms);
                if let Some(rx_times) = self.scoped_rx_times.as_mut() {
                    rx_times.insert((node_idx, ev_idx), now_ms);
                }
                if node_idx != app.origin_idx {
                    if self.event_latencies[ev_idx].is_none() {
                        self.event_latencies[ev_idx] = Some(lat);
                    }
                    self.event_delivered_nodes[ev_idx] += 1;
                    self.event_rx_times[ev_idx].push(now_ms);
                }
                if let Some(t) = self.trace.as_deref_mut() {
                    t.deliveries.push(DeliveryRow {
                        protocol: format!("{:?}", self.proto),
                        node_idx: node_idx as u32,
                        node_role: format!("{:?}", self.scenario.nodes[node_idx].role),
                        event_id,
                        delivered_ms: now_ms,
                        latency_ms: lat,
                        via_record_deliver: record_env.is_some(),
                        record_kind: record_env.map(|e| e.index.kind),
                        record_scope_id: record_env.map(|e| e.index.scope_id),
                        record_body_len: record_env.map(|e| e.index.body_len),
                    });
                }
            }
        }
    }

    fn report_radio_admission(
        &mut self,
        node_idx: usize,
        now_ms: u64,
        tx_id: meshanthrope_core::agent::TxId,
        result: crate::agents::RadioAdmission,
    ) {
        let mut sink = std::mem::take(&mut self.out_buf.0);
        sink.clear();
        let mut wrapper = VecOutputSink(sink);
        self.agents[node_idx].radio_admission(now_ms, tx_id, result, &mut wrapper);
        sink = wrapper.0;
        self.process_outputs(node_idx, now_ms, &sink);
        sink.clear();
        self.out_buf.0 = sink;
    }

    fn process_outputs(&mut self, node_idx: usize, now_ms: u64, outputs: &[NodeOutput]) {
        for out in outputs {
            self.sim_devices[node_idx].on_node_output(now_ms, out);
            match *out {
                NodeOutput::RecordDeliver { event_id, envelope } => {
                    self.record_app_delivery(node_idx, now_ms, event_id, Some(&envelope));
                    if let Some(obs) = &mut self.observe_record_deliver {
                        obs(node_idx, now_ms, event_id, &envelope);
                    }
                }
                NodeOutput::SetRadioMode(mode) => {
                    let is_infra = self.is_infra_node[node_idx];
                    self.radios[node_idx].integrate_power_to(now_ms, is_infra);
                    if !self.scheduled_rx_on_span.is_empty() {
                        match mode {
                            RadioMode::RxListen { until_ms, .. } => {
                                if let Some((since_ms, prev_until)) =
                                    self.scheduled_rx_on_span[node_idx]
                                {
                                    if now_ms > prev_until {
                                        self.flush_scheduled_rx_on(node_idx, now_ms);
                                        self.scheduled_rx_on_span[node_idx] =
                                            Some((now_ms, until_ms.max(now_ms)));
                                    } else {
                                        self.scheduled_rx_on_span[node_idx] =
                                            Some((since_ms, until_ms.max(prev_until)));
                                    }
                                } else {
                                    self.scheduled_rx_on_span[node_idx] =
                                        Some((now_ms, until_ms.max(now_ms)));
                                }
                            }
                            RadioMode::Sleep | RadioMode::Cad => {
                                self.flush_scheduled_rx_on(node_idx, now_ms);
                            }
                        }
                    }
                    self.node_timing[node_idx].set_mode(now_ms, mode);
                    match mode {
                        RadioMode::RxListen { until_ms, .. } => {
                            if !is_infra {
                                let dur_ms = until_ms
                                    .saturating_sub(now_ms)
                                    .min(SleepLockKind::RadioRxWindow.max_ttl_ms() as u64)
                                    as u32;
                                if dur_ms > 0 {
                                    self.radios[node_idx].acquire_lock(
                                        SleepLockKind::RadioRxWindow,
                                        now_ms,
                                        dur_ms,
                                        false,
                                    );
                                }
                            }
                        }
                        RadioMode::Sleep => {
                            self.radios[node_idx].release_lock(
                                SleepLockKind::RadioRxWindow,
                                now_ms,
                                is_infra,
                            );
                            self.radios[node_idx].release_lock(
                                SleepLockKind::DiscoveryDwell,
                                now_ms,
                                is_infra,
                            );
                            self.radios[node_idx].release_lock(
                                SleepLockKind::CadWorArmed,
                                now_ms,
                                is_infra,
                            );
                        }
                        RadioMode::Cad => {
                            self.radios[node_idx].total_cad_wakes += 1;
                            self.radios[node_idx].release_lock(
                                SleepLockKind::RadioRxWindow,
                                now_ms,
                                is_infra,
                            );
                            self.radios[node_idx].release_lock(
                                SleepLockKind::DiscoveryDwell,
                                now_ms,
                                is_infra,
                            );
                            self.radios[node_idx].acquire_lock(
                                SleepLockKind::CadWorArmed,
                                now_ms,
                                5,
                                is_infra,
                            );
                        }
                    }
                }
                NodeOutput::SetTimer { at_ms, timer_id } => {
                    if at_ms < self.scenario.duration_ms {
                        self.next_seq += 1;
                        self.heap.push(EtherEvent {
                            time_ms: at_ms.max(now_ms),
                            seq: self.next_seq,
                            kind: EtherEventKind::Timer { node_idx, timer_id },
                        });
                    }
                }
                NodeOutput::RadioTx {
                    tx_id: agent_tx_id,
                    freq_hz,
                    phy,
                    tx_power_cb,
                    bytes,
                    len,
                } => {
                    self.submit_radio_tx(
                        node_idx,
                        now_ms,
                        agent_tx_id,
                        freq_hz,
                        phy,
                        tx_power_cb,
                        bytes,
                        len,
                        0,
                    );
                }
                NodeOutput::HistoryGap { .. }
                | NodeOutput::RecordBodyMissing { .. }
                | NodeOutput::UplinkStatus { .. } => {}
            }
        }
    }

    fn is_channel_busy_at(
        &self,
        node_idx: usize,
        freq_hz: u32,
        phy: PhyPreset,
        now_ms: u64,
    ) -> bool {
        let n_nodes = self.scenario.nodes.len();
        let cad_floor = (phy.noise_floor_dbm(6.0) + phy.demod_snr_db()) as f32;
        for other in &self.active_air {
            if other.src_idx != node_idx
                && other.freq_hz == freq_hz
                && other.start_ms <= now_ms
                && now_ms < other.end_ms
            {
                let rssi = self.rf.rssi[other.src_idx * n_nodes + node_idx]
                    + other.tx_power_delta_db as f32;
                if rssi >= cad_floor {
                    return true;
                }
            }
        }
        false
    }

    #[allow(clippy::too_many_arguments)]
    fn submit_radio_tx(
        &mut self,
        node_idx: usize,
        now_ms: u64,
        agent_tx_id: meshanthrope_core::agent::TxId,
        freq_hz: u32,
        phy: meshanthrope_core::toa::PhyModulation,
        tx_power_cb: i16,
        bytes: [u8; MAX_INNER_MTU],
        len: usize,
        lbt_attempt: u8,
    ) {
        let start_ms = self.node_timing[node_idx].next_tx_start(now_ms);
        if len == 0 || len > MAX_INNER_MTU {
            self.sim_devices[node_idx].on_tx_complete_or_rejected(now_ms, agent_tx_id);
            self.legal_tx_violations += 1;
            self.report_radio_admission(
                node_idx,
                now_ms,
                agent_tx_id,
                crate::agents::RadioAdmission::InvalidFrame,
            );
            return;
        }
        if start_ms >= self.scenario.duration_ms {
            self.sim_devices[node_idx].on_tx_complete_or_rejected(now_ms, agent_tx_id);
            self.report_radio_admission(
                node_idx,
                now_ms,
                agent_tx_id,
                crate::agents::RadioAdmission::BeyondSimulation,
            );
            return;
        }
        let phy_preset = PhyPreset::from_modulation(phy);
        let is_beacon = self.agents[node_idx]
            .last_tx_telemetry()
            .is_some_and(|t| t.class == TxTrafficClass::Beacon);
        if meshanthrope_core::agent::should_apply_lbt_cad(
            self.cfg.enable_lbt_cad,
            is_beacon || self.is_infra_node[node_idx],
        ) {
            self.radios[node_idx].total_cad_wakes += 1;
            let max_retries = self.cfg.lbt_max_retries.clamp(1, 8);
            if lbt_attempt < max_retries
                && self.is_channel_busy_at(node_idx, freq_hz, phy_preset, start_ms)
            {
                let salt = (agent_tx_id.raw() as u32).wrapping_mul(0x9E37_79B9)
                    ^ (node_idx as u32)
                    ^ (start_ms as u32);
                let backoff_ms = meshanthrope_core::agent::compute_lbt_backoff_ms(
                    lbt_attempt,
                    self.cfg.lbt_backoff_max_ms,
                    salt,
                );
                let retry_at = start_ms.saturating_add(backoff_ms);
                if retry_at < self.scenario.duration_ms {
                    // During CSMA/LBT backoff the radio is NOT transmitting (it remains able to
                    // receive on-air frames). Shift any pre-opened post-TX ACK RX window forward
                    // by `backoff_ms`, matching firmware that starts its RX1 timer at `TxDone`.
                    if let RadioMode::RxListen { until_ms, .. } =
                        &mut self.node_timing[node_idx].mode
                    {
                        *until_ms = until_ms.saturating_add(backoff_ms);
                    }
                    self.next_seq += 1;
                    self.heap.push(EtherEvent {
                        time_ms: retry_at,
                        seq: self.next_seq,
                        kind: EtherEventKind::LbtRetryTx {
                            node_idx,
                            agent_tx_id,
                            freq_hz,
                            phy,
                            tx_power_cb,
                            bytes,
                            len,
                            attempt: lbt_attempt + 1,
                        },
                    });
                    return;
                }
            }
        }
        let nd = &self.scenario.nodes[node_idx];
        let util_pct = self.calc_util_pct(start_ms);
        let req_power_cb = i32::from(tx_power_cb);
        let max_node_power_cb = nd.tx_power_dbm * 100;
        let eff_power_dbm = f64::from(tx_power_cb) / 100.0;
        let logged_power_dbm = eff_power_dbm
            .round()
            .clamp(f64::from(i8::MIN), f64::from(i8::MAX)) as i8;
        let tx_power_delta_db = eff_power_dbm - (nd.tx_power_dbm as f64);

        let grant = if req_power_cb < 0 || req_power_cb > max_node_power_cb {
            self.radios[node_idx].legal_tx_blocked += 1;
            Err(match self.cfg.region {
                RegionConfig::Eu868 => {
                    if (869_400_000..=869_650_000).contains(&freq_hz) {
                        meshanthrope_core::regulatory::TxLegalError::EuH17ErpGt27Dbm
                    } else {
                        meshanthrope_core::regulatory::TxLegalError::EuErpGt14Dbm
                    }
                }
                RegionConfig::Us915 => {
                    meshanthrope_core::regulatory::TxLegalError::Us915EirpGt36Dbm
                }
            })
        } else {
            self.radios[node_idx].authorize_tx_at_freq_cb(
                start_ms,
                self.cfg.region,
                freq_hz,
                phy_preset,
                len,
                req_power_cb,
                nd.antenna_gain_dbi,
                util_pct,
                false,
            )
        };
        let grant = match grant {
            Ok(g) => g,
            Err(error) => {
                self.legal_tx_violations += 1;
                if let Some(t) = self.trace.as_deref_mut() {
                    t.per_node_tx_denied[node_idx] += 1;
                    t.next_tx_seq += 1;
                    let is_anchor = self.node_protocols[node_idx] == ProtocolKind::AnchorBeaconed;
                    let (msg_type, proto_ver, cursor_base_seq, cursor_end_seq, bundle_flags) =
                        SimTraceCollector::decode_wire_frame_meta(is_anchor, &bytes[..len]);
                    let wire_intent =
                        SimTraceCollector::decode_wire_intent(is_anchor, &bytes[..len]);
                    t.tx_frames.push(TxFrameRow {
                        protocol: format!("{:?}", self.proto),
                        tx_seq: t.next_tx_seq,
                        agent_tx_id: agent_tx_id.raw(),
                        src_idx: node_idx as u32,
                        src_uid: nd.node_uid,
                        src_label: nd.label.clone(),
                        src_role: format!("{:?}", nd.role),
                        dst_idx: None,
                        start_ms,
                        end_ms: start_ms,
                        toa_ms: 0,
                        freq_hz,
                        phy: format!("{:?}", phy_preset),
                        frame_bytes: len as u16,
                        tx_power_dbm: logged_power_dbm,
                        admitted: false,
                        denial_reason: Some(format!("{error:?}")),
                        msg_type: msg_type.to_string(),
                        wire_intent: wire_intent.to_string(),
                        proto_ver,
                        is_beacon: msg_type == "Beacon",
                        cursor_base_seq,
                        cursor_end_seq,
                        bundle_flags,
                        audible_neighbors: 0,
                        rx_delivered_count: 0,
                        rx_collision_count: 0,
                        rx_per_loss_count: 0,
                        rx_phy_mismatch_count: 0,
                        rx_half_duplex_count: 0,
                        rx_asleep_count: 0,
                    });
                }
                self.sim_devices[node_idx].on_tx_complete_or_rejected(now_ms, agent_tx_id);
                self.report_radio_admission(
                    node_idx,
                    now_ms,
                    agent_tx_id,
                    crate::agents::RadioAdmission::Rejected(error),
                );
                return;
            }
        };

        let toa_ms = (grant.toa_us / 1000).max(1);
        let end_ms = start_ms + toa_ms;
        let is_infra = self.is_infra_node[node_idx];
        if self.node_protocols[node_idx] == ProtocolKind::AnchorBeaconed
            && !is_infra
            && matches!(
                self.radios[node_idx].power_state,
                PowerState::DeepSleep | PowerState::PowerDown
            )
        {
            let mut c = self.radios[node_idx].cold;
            self.radios[node_idx].wake_from_sleep(&mut c, start_ms, false);
            self.radios[node_idx].cold = c;
        }
        self.radios[node_idx].acquire_lock(
            SleepLockKind::RadioTxActive,
            start_ms,
            (toa_ms as u32 + 2).min(SleepLockKind::RadioTxActive.max_ttl_ms()),
            is_infra,
        );
        self.node_timing[node_idx].commit_tx(start_ms, end_ms);
        self.radios[node_idx].tx_busy_until_ms = end_ms;
        self.radios[node_idx].record_tx_energy(toa_ms, eff_power_dbm);
        self.total_tx_count += 1;
        self.next_tx_id += 1;
        let air_tx_id = self.next_tx_id;
        if !self.per_node_rx_attr.is_empty() {
            let deferred_chunk = self.node_protocols[node_idx] == ProtocolKind::AnchorBeaconed
                && self
                    .tx_chunk_tracker
                    .record_tx(air_tx_id, node_idx, &bytes[..len]);
            if !deferred_chunk {
                let tx_attr = SimTraceCollector::attribute_received_frame(
                    self.node_protocols[node_idx],
                    node_idx,
                    node_idx,
                    &bytes[..len],
                    self.scenario,
                    &self.ev_id_to_idx,
                    &self.record_id_to_ev_idx,
                    None,
                );
                if tx_attr.carries_relayed_item {
                    self.per_node_rx_attr[node_idx].forwarding_relays = self.per_node_rx_attr
                        [node_idx]
                        .forwarding_relays
                        .saturating_add(1);
                }
            }
        }
        if let Some(observe) = &mut self.observe_tx {
            observe(node_idx, &bytes[..len]);
        }
        if let Some(obs) = self.repair_observer.as_deref_mut() {
            if !self.is_spammer_node[node_idx] {
                let probe_tx = AirTransmission {
                    tx_id: 0,
                    src_idx: node_idx,
                    dst_idx: None,
                    start_ms,
                    end_ms,
                    freq_hz: grant.freq_hz,
                    phy: phy_preset,
                    payload_bytes: len,
                    tx_power_delta_db,
                };
                let mut audible_awake = Vec::new();
                for &rx in &self.rf.audible[node_idx] {
                    if self.scenario.nodes[rx].join_time_ms <= start_ms {
                        let is_conc = self.cfg.is_hilltop_concentrator(self.scenario, rx);
                        let listening = is_conc
                            || self.node_timing[rx].is_listening_for(&probe_tx, self.cfg.region);
                        let hd_busy = self.node_timing[rx].half_duplex_rx_busy(&probe_tx) != 0;
                        if listening && !hd_busy {
                            audible_awake.push(rx);
                        }
                    }
                }
                obs.observe_tx_frame(
                    node_idx,
                    start_ms,
                    phy_preset.to_modulation(),
                    grant.freq_hz,
                    &bytes[..len],
                    audible_awake,
                );
            }
        }

        let telem = self.agents[node_idx].last_tx_telemetry();
        let is_discovery = telem.is_some_and(|t| t.is_discovery);
        if !(is_discovery && matches!(self.cfg.region, RegionConfig::Eu868)) {
            let ti = ((start_ms / 1000) as usize).min(self.tick_airtime_ms.len() - 1);
            self.tick_airtime_ms[ti] += toa_ms;
        }

        let flash_dst = telem
            .and_then(|t| t.dst_uid)
            .and_then(|uid| self.uid_to_idx.get(&uid).copied());
        let flash_kind: &'static str = match telem.map(|t| t.class) {
            Some(TxTrafficClass::Beacon) => {
                self.beacon_airtime_ms += toa_ms;
                self.airtime_ctrl_ms += toa_ms;
                "beacon"
            }
            Some(TxTrafficClass::Discovery) | Some(TxTrafficClass::ControlSync) => {
                self.airtime_ctrl_ms += toa_ms;
                "sync"
            }
            Some(TxTrafficClass::P0) => {
                self.airtime_p0_ms += toa_ms;
                "p0"
            }
            Some(TxTrafficClass::P1) => {
                self.airtime_p1_ms += toa_ms;
                "p1"
            }
            Some(TxTrafficClass::P2) => {
                self.airtime_p2_ms += toa_ms;
                "p2"
            }
            Some(TxTrafficClass::Flood) => {
                self.airtime_ctrl_ms += toa_ms;
                "flood"
            }
            Some(TxTrafficClass::Ferry) => {
                self.airtime_ctrl_ms += toa_ms;
                "ferry"
            }
            None => {
                self.airtime_ctrl_ms += toa_ms;
                "sync"
            }
        };
        let flash_radius_m = match (nd.role, flash_kind) {
            (NodeRole::RepeaterHilltop, _) => 2200.0,
            (_, "ferry") => 1500.0,
            (_, "flood") => 800.0,
            _ => 950.0,
        };

        let tx_mod = phy_preset.to_modulation();
        let n_nodes = self.scenario.nodes.len();
        let cad_bw_delta_db =
            (phy_preset.noise_floor_dbm(6.0) - self.cfg.phy.noise_floor_dbm(6.0)) as f32;
        let cad_demod_floor = phy_preset.demod_snr_db() as f32;
        for &rx in &self.rf.audible[node_idx] {
            if tx_power_delta_db < 0.0 {
                let adj_snr = self.rf.snr[node_idx * n_nodes + rx] + tx_power_delta_db as f32
                    - cad_bw_delta_db;
                if adj_snr < cad_demod_floor {
                    continue;
                }
            }
            if self.scenario.nodes[rx].join_time_ms <= start_ms
                && self.node_timing[rx].can_cad_wake(start_ms)
            {
                self.next_seq += 1;
                self.heap.push(EtherEvent {
                    time_ms: start_ms,
                    seq: self.next_seq,
                    kind: EtherEventKind::CadActivity {
                        node_idx: rx,
                        freq_hz: grant.freq_hz,
                        phy: tx_mod,
                    },
                });
            }
        }
        let tx = AirTransmission {
            tx_id: air_tx_id,
            src_idx: node_idx,
            dst_idx: flash_dst,
            start_ms,
            end_ms,
            freq_hz: grant.freq_hz,
            phy: phy_preset,
            payload_bytes: len,
            tx_power_delta_db,
        };
        self.active_air.push(tx.clone());
        let trace_tx_row_idx = if let Some(t) = self.trace.as_deref_mut() {
            t.per_node_tx_count[node_idx] += 1;
            t.next_tx_seq += 1;
            let is_anchor = self.node_protocols[node_idx] == ProtocolKind::AnchorBeaconed;
            let (msg_type, proto_ver, cursor_base_seq, cursor_end_seq, bundle_flags) =
                SimTraceCollector::decode_wire_frame_meta(is_anchor, &bytes[..len]);
            let wire_intent = SimTraceCollector::decode_wire_intent(is_anchor, &bytes[..len]);
            let row_idx = t.tx_frames.len();
            t.tx_frames.push(TxFrameRow {
                protocol: format!("{:?}", self.proto),
                tx_seq: t.next_tx_seq,
                agent_tx_id: agent_tx_id.raw(),
                src_idx: node_idx as u32,
                src_uid: nd.node_uid,
                src_label: nd.label.clone(),
                src_role: format!("{:?}", nd.role),
                dst_idx: flash_dst.map(|d| d as u32),
                start_ms,
                end_ms,
                toa_ms,
                freq_hz,
                phy: format!("{:?}", phy_preset),
                frame_bytes: len as u16,
                tx_power_dbm: logged_power_dbm,
                admitted: true,
                denial_reason: None,
                msg_type: msg_type.to_string(),
                wire_intent: wire_intent.to_string(),
                proto_ver,
                is_beacon: flash_kind == "beacon",
                cursor_base_seq,
                cursor_end_seq,
                bundle_flags,
                audible_neighbors: 0,
                rx_delivered_count: 0,
                rx_collision_count: 0,
                rx_per_loss_count: 0,
                rx_phy_mismatch_count: 0,
                rx_half_duplex_count: 0,
                rx_asleep_count: 0,
            });
            Some(row_idx)
        } else {
            None
        };

        self.next_seq += 1;
        self.heap.push(EtherEvent {
            time_ms: end_ms,
            seq: self.next_seq,
            kind: EtherEventKind::AirEnd {
                tx,
                agent_tx_id,
                bytes: bytes[..len].to_vec(),
                flash_kind,
                flash_dst,
                flash_radius_m,
                trace_tx_row_idx,
            },
        });
        self.report_radio_admission(
            node_idx,
            now_ms,
            agent_tx_id,
            crate::agents::RadioAdmission::Accepted,
        );
    }

    fn check_new_client_catchup(&mut self, now_ms: u64) {
        if self.new_client_catchup_ms.is_some() && self.new_client_catchup_95_ms.is_some() {
            return;
        }
        let Some(nc) = self.new_client_idx else {
            return;
        };
        let join_ms = self.scenario.nodes[nc].join_time_ms;
        if now_ms <= join_ms {
            return;
        }
        let issued_so_far = if self.legit_times_sorted {
            self.legit_event_times.partition_point(|&t| t <= now_ms)
        } else {
            self.legit_event_times
                .iter()
                .filter(|&&t| t <= now_ms)
                .count()
        };
        if issued_so_far >= 10 {
            let ratio = self.node_rx_counts[nc] as f64 / issued_so_far as f64;
            if self.new_client_catchup_ms.is_none() && ratio >= 0.70 {
                self.new_client_catchup_ms = Some(now_ms - join_ms);
            }
            if self.new_client_catchup_95_ms.is_none() && ratio >= 0.95 {
                self.new_client_catchup_95_ms = Some(now_ms - join_ms);
            }
        }
    }

    fn record_live_snapshots_up_to(&mut self, up_to_s: usize) {
        if !self.collect_ticks {
            return;
        }
        let limit = up_to_s.min(self.tick_snapshots.len().saturating_sub(1));
        while self.next_snapshot_s <= limit {
            let t_ms = (self.next_snapshot_s as u64 + 1) * 1000;
            self.issued_events_scratch.clear();
            for (ev_idx, e) in self.scenario.events.iter().enumerate() {
                if e.tx_time_ms < t_ms && !self.is_spammer_node[e.origin_idx] {
                    self.issued_events_scratch
                        .push((ev_idx, e.dest_idx.is_some()));
                }
            }
            self.active_leaf_scratch.clear();
            for (i, nd) in self.scenario.nodes.iter().enumerate() {
                if self.is_leaf_node[i] && nd.join_time_ms < t_ms {
                    self.active_leaf_scratch.push(i);
                }
            }
            let (delivery_ratio_pct, avg_convergence_pct) = if self.issued_events_scratch.is_empty()
            {
                (100.0f32, 100.0f32)
            } else {
                let mut sum_pdr = 0.0f64;
                for &(ev_idx, has_dest) in &self.issued_events_scratch {
                    let target = if has_dest {
                        1.0
                    } else {
                        self.leaf_total_denom as f64
                    };
                    let mut got = 0usize;
                    for &i in &self.active_leaf_scratch {
                        if bit_has(&self.node_rx_bits, self.ev_words, i, ev_idx) {
                            got += 1;
                        }
                    }
                    sum_pdr += (got as f64 / target).min(1.0);
                }
                let pdr = ((sum_pdr / self.issued_events_scratch.len() as f64) * 100.0) as f32;
                let mut leaf_conv_sum = 0.0f64;
                let active_leaf_cnt = self.active_leaf_scratch.len();
                for &i in &self.active_leaf_scratch {
                    let mut got = 0usize;
                    for &(ev_idx, _) in &self.issued_events_scratch {
                        if bit_has(&self.node_rx_bits, self.ev_words, i, ev_idx) {
                            got += 1;
                        }
                    }
                    leaf_conv_sum += got as f64 / self.issued_events_scratch.len() as f64;
                }
                let avg_c = ((leaf_conv_sum / active_leaf_cnt.max(1) as f64) * 100.0) as f32;
                (pdr, avg_c)
            };

            let nc_conv = if let Some(nc) = self.new_client_idx {
                let join_ms = self.scenario.nodes[nc].join_time_ms;
                if t_ms <= join_ms || self.issued_events_scratch.is_empty() {
                    0.0
                } else {
                    let mut got = 0usize;
                    for &(ev_idx, _) in &self.issued_events_scratch {
                        if bit_has(&self.node_rx_bits, self.ev_words, nc, ev_idx) {
                            got += 1;
                        }
                    }
                    ((got as f32 / self.issued_events_scratch.len() as f32) * 100.0).min(100.0)
                }
            } else {
                0.0
            };

            self.tick_snapshots[self.next_snapshot_s] = Some(LiveTickSnapshot {
                delivery_ratio_pct,
                avg_convergence_pct,
                new_client_convergence_pct: nc_conv,
                airtime_p0_ms: self.airtime_p0_ms,
                airtime_p1_ms: self.airtime_p1_ms,
                airtime_p2_ms: self.airtime_p2_ms,
                airtime_ctrl_ms: self.airtime_ctrl_ms,
                collisions_total: self.collisions,
            });
            self.next_snapshot_s += 1;
        }
    }

    fn build_result(mut self) -> ProtocolRunResult {
        if !self.per_node_rx_attr.is_empty() {
            self.tx_chunk_tracker.resolve_all(
                self.scenario,
                &self.ev_id_to_idx,
                self.scoped_audience.as_ref(),
                &mut self.per_node_rx_attr,
                self.trace.as_deref_mut(),
            );
        }
        let n = self.scenario.nodes.len();
        let demod_floor = self.cfg.phy.demod_snr_db() as f32;
        let rep_indices: Vec<usize> = self
            .scenario
            .nodes
            .iter()
            .filter(|nd| nd.role == NodeRole::RepeaterHilltop)
            .map(|nd| nd.id)
            .collect();
        let ma_indices: Vec<usize> = self
            .scenario
            .nodes
            .iter()
            .filter(|nd| nd.is_micro_anchor)
            .map(|nd| nd.id)
            .collect();

        let legit_events: Vec<(usize, &AppEvent)> = self
            .scenario
            .events
            .iter()
            .enumerate()
            .filter(|&(_, e)| !self.is_spammer_node[e.origin_idx])
            .collect();
        let total_legit = legit_events.len().max(1);
        let leaf_count = self.leaf_total_denom;

        let calc_class_pdr = |prio: Option<crate::workload::AppPriority>| -> f64 {
            let mut sum_ratio = 0.0;
            let mut cnt = 0usize;
            for &(ev_idx, ev) in &legit_events {
                if prio.is_some() && Some(ev.priority) != prio {
                    continue;
                }
                let got = self.event_delivered_nodes[ev_idx];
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
        let p0_pdr_pct = calc_class_pdr(Some(crate::workload::AppPriority::P0));
        let p1_pdr_pct = calc_class_pdr(Some(crate::workload::AppPriority::P1));
        let p2_pdr_pct = calc_class_pdr(Some(crate::workload::AppPriority::P2));

        let mut lats: Vec<u64> = self.event_latencies.iter().filter_map(|&v| v).collect();
        lats.sort_unstable();
        let p95_latency_ms = if lats.is_empty() {
            0
        } else {
            lats[((lats.len() as f64 * 0.95) as usize).min(lats.len() - 1)]
        };

        let reachable_leaves = self
            .scenario
            .nodes
            .iter()
            .filter(|nd| {
                !matches!(nd.role, NodeRole::RepeaterHilltop | NodeRole::Spammer)
                    && (rep_indices.iter().any(|&r| {
                        self.rf.snr[r * n + nd.id] >= demod_floor
                            || self.rf.snr[nd.id * n + r] >= demod_floor
                    }) || ma_indices.iter().any(|&m| {
                        self.rf.snr[m * n + nd.id] >= demod_floor
                            && self.rf.snr[nd.id * n + m] >= demod_floor
                    }))
            })
            .count()
            .max(1);
        let ttc_target = ((reachable_leaves as f64) * 0.95).ceil() as usize;
        let mut ttc_samples: Vec<u64> = Vec::new();
        for &(ev_idx, ev) in &legit_events {
            if ev.dest_idx.is_some() {
                let t = self.event_latencies[ev_idx]
                    .unwrap_or_else(|| self.scenario.duration_ms.saturating_sub(ev.tx_time_ms));
                ttc_samples.push(t);
            } else {
                let times = &self.event_rx_times[ev_idx];
                if !times.is_empty() && times.len() >= ttc_target.max(1) {
                    let t95 = times[ttc_target.saturating_sub(1).min(times.len() - 1)]
                        .saturating_sub(ev.tx_time_ms);
                    ttc_samples.push(t95);
                } else {
                    ttc_samples.push(self.scenario.duration_ms.saturating_sub(ev.tx_time_ms));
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

        let total_airtime_ms =
            self.airtime_p0_ms + self.airtime_p1_ms + self.airtime_p2_ms + self.airtime_ctrl_ms;
        let channel_util_pct =
            (total_airtime_ms as f64 / self.scenario.duration_ms.max(1) as f64) * 100.0;
        let beacon_airtime_pct =
            (self.beacon_airtime_ms as f64 / self.scenario.duration_ms.max(1) as f64) * 100.0;

        let mobile_nodes: Vec<usize> = self
            .scenario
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
                .map(|&m| (self.node_rx_counts[m] as f64 / total_legit as f64).min(1.0))
                .sum::<f64>()
                / mobile_nodes.len() as f64;
            avg_got * 100.0
        };

        let per_node_mah_day: Vec<f64> = (0..n).map(|i| self.node_mah_per_day(i)).collect();
        let mut leaf_mah_sum = 0.0;
        let mut leaf_mah_cnt = 0usize;
        let mut rep_mah_sum = 0.0;
        let mut rep_mah_cnt = 0usize;
        let mut legal_tx_blocked = 0u64;
        let mut spam_rejected = 0u64;
        let mut agent_totals = meshanthrope_core::agent::AgentStats::new();

        for (i, r) in self.radios.iter().enumerate() {
            let st = self.agents[i].telemetry_stats();
            legal_tx_blocked += r.legal_tx_blocked + st.legal_tx_blocked;
            spam_rejected += st.spam_rejected;
            agent_totals.merge(&st);
            let nd = &self.scenario.nodes[i];
            if self.is_infra_node[i] {
                rep_mah_sum += per_node_mah_day[i];
                rep_mah_cnt += 1;
            } else if nd.role != NodeRole::Spammer {
                leaf_mah_sum += per_node_mah_day[i];
                leaf_mah_cnt += 1;
            }
        }

        let mobile_ids: Vec<usize> = self
            .scenario
            .nodes
            .iter()
            .filter(|nd| nd.role == NodeRole::MobileVehicle)
            .map(|nd| nd.id)
            .collect();
        let total_ticks = if self.collect_ticks {
            self.tick_snapshots.len()
        } else {
            0
        };
        let mut ticks = Vec::with_capacity(total_ticks);
        for t_s in 0..total_ticks {
            let t_ms = (t_s as u64) * 1000;
            let win_start = t_s.saturating_sub(15);
            let win_sum: u64 = self.tick_airtime_ms[win_start..=t_s].iter().sum();
            let win_util = ((win_sum as f64 / ((t_s - win_start + 1) as f64 * 1000.0)) * 100.0)
                .min(100.0) as f32;
            let mobile_positions: Vec<(usize, f32, f32)> = mobile_ids
                .iter()
                .map(|&id| {
                    let (x, y) = self.scenario.nodes[id].pos_at(t_ms);
                    (id, x as f32, y as f32)
                })
                .collect();
            let snap = self.tick_snapshots[t_s].as_ref().unwrap();
            ticks.push(TickFrame {
                time_s: t_s as u32,
                util_pct: win_util,
                delivery_ratio_pct: snap.delivery_ratio_pct,
                airtime_p0_ms: snap.airtime_p0_ms,
                airtime_p1_ms: snap.airtime_p1_ms,
                airtime_p2_ms: snap.airtime_p2_ms,
                airtime_ctrl_ms: snap.airtime_ctrl_ms,
                collisions_total: snap.collisions_total,
                active_txs: self.tick_txs[t_s].clone(),
                mobile_positions,
                avg_convergence_pct: snap.avg_convergence_pct,
                new_client_convergence_pct: snap.new_client_convergence_pct,
            });
        }

        let label = match self.proto {
            ProtocolKind::ManagedFlooding => "Meshtastic Managed Flooding".to_string(),
            ProtocolKind::ExperimentalMeshtastic => {
                "Experimental Meshtastic forwarding".to_string()
            }
            ProtocolKind::MeshCore => "MeshCore Source-Routing".to_string(),
            ProtocolKind::AnchorBeaconed => "Anchor-Beaconed Reconciliation".to_string(),
        };

        let mut peer_latest_tx_ms: Vec<Option<u64>> = vec![None; n];
        // Track latest-wins state events per (origin_idx, is_nodeinfo) for `state_fresh_pct`,
        // and immutable (non-latest-wins) message delivery for `msg_pdr_pct` + `goodput_per_toa_s`.
        let mut latest_pos_ev: Vec<Option<(u64, usize)>> = vec![None; n];
        let mut latest_ni_ev: Vec<Option<(u64, usize)>> = vec![None; n];
        let mut msg_deliveries = 0u64;
        let mut msg_eligible = 0u64;
        for &(ev_idx, ev) in &legit_events {
            let entry = &mut peer_latest_tx_ms[ev.origin_idx];
            *entry = Some(entry.map_or(ev.tx_time_ms, |cur| cur.max(ev.tx_time_ms)));
            let is_pos = ev.portnum == "POSITION_APP" || ev.is_pli && ev.portnum != "NODEINFO_APP";
            let is_ni = ev.portnum == "NODEINFO_APP";
            if is_pos {
                let slot = &mut latest_pos_ev[ev.origin_idx];
                if slot.is_none_or(|(t, _)| ev.tx_time_ms >= t) {
                    *slot = Some((ev.tx_time_ms, ev_idx));
                }
            } else if is_ni {
                let slot = &mut latest_ni_ev[ev.origin_idx];
                if slot.is_none_or(|(t, _)| ev.tx_time_ms >= t) {
                    *slot = Some((ev.tx_time_ms, ev_idx));
                }
            } else {
                let elig = if ev.dest_idx.is_some() {
                    1u64
                } else {
                    self.leaf_total_denom as u64
                };
                msg_eligible += elig;
                msg_deliveries += (self.event_delivered_nodes[ev_idx] as u64).min(elig);
            }
        }
        let msg_pdr_pct = if msg_eligible > 0 {
            ((msg_deliveries as f64 / msg_eligible as f64) * 100.0).min(100.0)
        } else {
            delivery_ratio_pct
        };
        let mut state_fresh_hits = 0u64;
        let mut state_fresh_total = 0u64;
        let active_latest_state: Vec<usize> = latest_pos_ev
            .iter()
            .chain(latest_ni_ev.iter())
            .filter_map(|opt| opt.map(|(_, idx)| idx))
            .collect();
        for u in 0..n {
            if matches!(
                self.scenario.nodes[u].role,
                NodeRole::RepeaterHilltop | NodeRole::Spammer
            ) {
                continue;
            }
            for &ev_idx in &active_latest_state {
                state_fresh_total += 1;
                if bit_has(&self.node_rx_bits, self.ev_words, u, ev_idx) {
                    state_fresh_hits += 1;
                }
            }
        }
        let state_fresh_pct = if state_fresh_total > 0 {
            ((state_fresh_hits as f64 / state_fresh_total as f64) * 100.0).min(100.0)
        } else {
            delivery_ratio_pct
        };
        let total_airtime_s =
            (self.airtime_p0_ms + self.airtime_p1_ms + self.airtime_p2_ms + self.airtime_ctrl_ms)
                as f64
                / 1000.0;
        let goodput_per_toa_s = if total_airtime_s > 0.0 {
            (msg_deliveries + state_fresh_hits) as f64 / total_airtime_s
        } else {
            0.0
        };
        let mut node_freshness_s: Vec<Vec<i16>> = vec![vec![-2i16; n]; n];
        let mut node_reconstructed_pct: Vec<u8> = vec![0u8; n];
        let mut node_reconstructed_f64: Vec<f64> = vec![0.0; n];

        for u in 0..n {
            let mut latest_rx_from: Vec<Option<u64>> = vec![None; n];
            let mut legit_rx_count = 0usize;
            for &(ev_idx, ev) in &legit_events {
                if bit_has(&self.node_rx_bits, self.ev_words, u, ev_idx) {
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

        let rooftop_pcts: Vec<f64> = self
            .scenario
            .nodes
            .iter()
            .filter(|nd| nd.role == NodeRole::RooftopNode)
            .map(|nd| node_reconstructed_f64[nd.id])
            .collect();
        let (rooftop_reconstruction_pct, rooftop_min_pct, rooftop_max_pct) =
            if rooftop_pcts.is_empty() {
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

        let mut shadowed_pcts: Vec<f64> = self
            .scenario
            .nodes
            .iter()
            .filter(|nd| {
                nd.role == NodeRole::IndoorNode
                    && !rep_indices.iter().any(|&r| {
                        self.rf.snr[nd.id * n + r] >= demod_floor
                            && self.rf.snr[r * n + nd.id] >= demod_floor
                    })
            })
            .map(|nd| node_reconstructed_f64[nd.id])
            .collect();
        if shadowed_pcts.is_empty() {
            shadowed_pcts = self
                .scenario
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

        if let Some(t) = self.trace.as_deref_mut() {
            let proto_name = format!("{:?}", self.proto);
            // 1. nodes.parquet
            for (i, nd) in self.scenario.nodes.iter().enumerate() {
                let r = &self.radios[i];
                let st = self.agents[i].telemetry_stats();
                let brain = self.agents[i].inspect_brain();
                let mah_day = per_node_mah_day[i];
                let cohort_str = self
                    .audience_meta
                    .and_then(|m| m.node_cohorts().get(i))
                    .map(|c| format!("{c:?}"));
                let rx_attr = self.per_node_rx_attr.get(i).copied().unwrap_or_default();
                let relays = rx_attr.forwarding_relays;
                t.nodes.push(NodeReportRow {
                    protocol: proto_name.clone(),
                    node_idx: i as u32,
                    node_uid: nd.node_uid,
                    label: nd.label.clone(),
                    role: format!("{:?}", nd.role),
                    board: format!("{:?}", nd.board),
                    is_micro_anchor: nd.is_micro_anchor,
                    x_m: nd.x_m as f32,
                    y_m: nd.y_m as f32,
                    elev_m: nd.elev_m as f32,
                    join_time_ms: nd.join_time_ms,
                    tx_power_dbm: nd.tx_power_dbm as i8,
                    antenna_gain_dbi: nd.antenna_gain_dbi as f32,
                    reconstructed_pct: node_reconstructed_pct[i],
                    tx_count: t.per_node_tx_count[i],
                    tx_denied_count: t.per_node_tx_denied[i],
                    tx_ms: r.total_tx_ms,
                    rx_ms: r.total_rx_ms,
                    cad_wakes: r.total_cad_wakes,
                    energy_mah: mah_day * (self.scenario.duration_ms as f64 / 86_400_000.0),
                    battery_mah_per_day: mah_day,
                    phy_mismatch_drops: t.per_node_phy_mismatch[i],
                    collisions_experienced: t.per_node_collisions[i],
                    asleep_misses: t.per_node_asleep_misses[i],
                    half_duplex_misses: t.per_node_half_duplex_misses[i],
                    ulp_silent_skips: st.ulp_silent_skips,
                    ulp_main_wakes: st.ulp_main_wakes,
                    drift_sync_losses: st.drift_sync_losses,
                    spam_rejected: st.spam_rejected,
                    legal_tx_blocked: r.legal_tx_blocked + st.legal_tx_blocked,
                    ctrl_queue_full_drops: st.ctrl_queue_full_drops,
                    phy_lease_rejected: st.phy_lease_rejected,
                    radio_output_rejected: st.radio_output_rejected,
                    anchor_switches: st.anchor_switches,
                    cursor_timeouts: st.cursor_timeouts,
                    record_store_live: brain.record_store_live,
                    record_store_arena_used: brain.record_store_arena_used,
                    record_store_inserts: brain.record_store_inserts,
                    record_store_supersedes: brain.record_store_supersedes,
                    record_store_tombstones: brain.record_store_tombstones,
                    record_store_stale_rejects: brain.record_store_stale_rejects,
                    record_store_evictions_cap: brain.record_store_evictions_cap,
                    record_store_evictions_arena: brain.record_store_evictions_arena,
                    cohort: cohort_str,
                    rx_attempt_ms: r.total_rx_attempt_ms,
                    failed_rx_attempt_ms: r.failed_rx_attempt_ms,
                    relevant_rx_bytes: rx_attr.relevant_app_bytes,
                    irrelevant_rx_bytes: rx_attr.irrelevant_app_bytes,
                    mixed_overhead_rx_bytes: rx_attr.mixed_frame_overhead_bytes,
                    control_rx_bytes: rx_attr.control_bytes,
                    unknown_rx_bytes: rx_attr.unknown_bytes,
                    forwarding_relays: relays,
                    uses_ext_xtal32k: self.sim_devices[i].uses_ext_xtal32k(),
                    packed_wake_jobs: self.sim_devices[i].packed_wake_jobs,
                    standalone_wakes: self.sim_devices[i].standalone_wakes,
                    rc_cal_runs: self.sim_devices[i].rc_cal_runs,
                    wake_hook_active_us: self.sim_devices[i].wake_hook_active_us,
                    mcu_high_mhz_us: self.sim_devices[i].mcu_high_mhz_us,
                });
            }

            // 1b. memberships.parquet (when AudienceMetadata is attached)
            if let Some(meta) = self.audience_meta {
                for (i, nd) in self.scenario.nodes.iter().enumerate() {
                    let cohort_str = format!("{:?}", meta.node_cohorts()[i]);
                    for &scope_id in meta.node_scopes(i) {
                        t.memberships.push(MembershipRow {
                            protocol: proto_name.clone(),
                            node_idx: i as u32,
                            cohort: cohort_str.clone(),
                            scope_id,
                            join_time_ms: nd.join_time_ms,
                            active_leaf: self.is_leaf_node[i],
                        });
                    }
                }
            }

            // 2. events.parquet & missing_state.parquet
            for (ev_idx, ev) in self.scenario.events.iter().enumerate() {
                let is_spam = self.is_spammer_node[ev.origin_idx];
                let orig = &self.scenario.nodes[ev.origin_idx];
                let eligible = if is_spam {
                    0u32
                } else if ev.dest_idx.is_some() {
                    1u32
                } else {
                    self.leaf_total_denom as u32
                };
                let delivered = self.event_delivered_nodes[ev_idx] as u32;
                let ratio_pct = if eligible > 0 {
                    ((delivered as f64 / eligible as f64) * 100.0).min(100.0)
                } else {
                    0.0
                };
                let mut rx_lats: Vec<u64> = self.event_rx_times[ev_idx]
                    .iter()
                    .map(|&tm| tm.saturating_sub(ev.tx_time_ms))
                    .collect();
                rx_lats.sort_unstable();
                let ttc50_ms = if rx_lats.is_empty() {
                    None
                } else {
                    Some(rx_lats[rx_lats.len() / 2])
                };
                let ttc95_ms = if rx_lats.is_empty() {
                    None
                } else {
                    Some(rx_lats[((rx_lats.len() as f64 * 0.95) as usize).min(rx_lats.len() - 1)])
                };
                let (
                    eligible_scoped_nodes,
                    delivered_scoped_nodes,
                    pre_join_eligible_nodes,
                    pre_join_delivered_nodes,
                    event_scope_id_resolved,
                    is_chat_deadline_eligible,
                ) = if let Some(aud) = self.scoped_audience.as_ref() {
                    let (es, ds, pe, pd) =
                        aud.extended_event_counts(ev_idx, &self.node_rx_bits, self.ev_words);
                    let ea = &aud.events()[ev_idx];
                    (
                        Some(es),
                        Some(ds),
                        Some(pe),
                        Some(pd),
                        Some(ea.scope_id()),
                        Some(ea.is_chat_deadline_eligible()),
                    )
                } else {
                    (None, None, None, None, None, None)
                };

                t.events.push(EventReportRow {
                    protocol: proto_name.clone(),
                    event_id: ev.event_id,
                    tx_time_ms: ev.tx_time_ms,
                    origin_idx: ev.origin_idx as u32,
                    origin_uid: orig.node_uid,
                    origin_label: orig.label.clone(),
                    origin_role: format!("{:?}", orig.role),
                    dest_idx: ev.dest_idx.map(|d| d as u32),
                    priority: format!("{:?}", ev.priority),
                    portnum: ev.portnum.clone(),
                    payload_bytes: ev.payload_bytes as u32,
                    is_pli: ev.is_pli,
                    record_kind: Some(ev.record_index.kind),
                    record_scope_id: Some(ev.record_index.scope_id),
                    record_key: ev.record_index.has_key().then_some(ev.record_index.key),
                    record_version: ev.record_index.has_key().then_some(ev.record_index.version),
                    record_is_encrypted: ev.record_index.is_encrypted(),
                    record_is_tombstone: ev.record_index.is_tombstone(),
                    delivered_nodes: delivered,
                    eligible_nodes: eligible,
                    delivery_ratio_pct: ratio_pct,
                    ttc50_ms,
                    ttc95_ms,
                    eligible_scoped_nodes,
                    delivered_scoped_nodes,
                    pre_join_eligible_nodes,
                    pre_join_delivered_nodes,
                    event_scope_id_resolved,
                    is_chat_deadline_eligible,
                });

                if !is_spam {
                    if let Some(d_idx) = ev.dest_idx {
                        if !bit_has(&self.node_rx_bits, self.ev_words, d_idx, ev_idx) {
                            let nd = &self.scenario.nodes[d_idx];
                            t.missing_state.push(MissingStateRow {
                                protocol: proto_name.clone(),
                                node_idx: d_idx as u32,
                                node_label: nd.label.clone(),
                                node_role: format!("{:?}", nd.role),
                                node_join_time_ms: nd.join_time_ms,
                                event_id: ev.event_id,
                                origin_idx: ev.origin_idx as u32,
                                origin_role: format!("{:?}", orig.role),
                                portnum: ev.portnum.clone(),
                                priority: format!("{:?}", ev.priority),
                                tx_time_ms: ev.tx_time_ms,
                                node_reconstructed_pct: node_reconstructed_pct[d_idx],
                                node_phy_mismatch_drops: t.per_node_phy_mismatch[d_idx],
                                node_collisions_experienced: t.per_node_collisions[d_idx],
                            });
                        }
                    } else {
                        for (u, nd) in self.scenario.nodes.iter().enumerate() {
                            if self.is_leaf_node[u]
                                && !bit_has(&self.node_rx_bits, self.ev_words, u, ev_idx)
                            {
                                t.missing_state.push(MissingStateRow {
                                    protocol: proto_name.clone(),
                                    node_idx: u as u32,
                                    node_label: nd.label.clone(),
                                    node_role: format!("{:?}", nd.role),
                                    node_join_time_ms: nd.join_time_ms,
                                    event_id: ev.event_id,
                                    origin_idx: ev.origin_idx as u32,
                                    origin_role: format!("{:?}", orig.role),
                                    portnum: ev.portnum.clone(),
                                    priority: format!("{:?}", ev.priority),
                                    tx_time_ms: ev.tx_time_ms,
                                    node_reconstructed_pct: node_reconstructed_pct[u],
                                    node_phy_mismatch_drops: t.per_node_phy_mismatch[u],
                                    node_collisions_experienced: t.per_node_collisions[u],
                                });
                            }
                        }
                    }
                }
            }
        }

        let scoped_score = self.scoped_audience.as_ref().map(|aud| {
            let mut report = if let (Some(rx_times), false) = (
                self.scoped_rx_times.as_ref(),
                self.scoped_sample_ticks_ms.is_empty(),
            ) {
                aud.score_at_ticks(
                    &self.node_rx_bits,
                    self.ev_words,
                    rx_times,
                    self.scoped_sample_ticks_ms,
                    self.scenario.duration_ms,
                )
            } else {
                aud.score_end_of_run(&self.node_rx_bits, self.ev_words)
            };
            if let Some(rx_times) = self.scoped_rx_times.as_ref() {
                let per_node_energy: Vec<NodeEnergyInput> = self
                    .radios
                    .iter()
                    .enumerate()
                    .map(|(i, r)| NodeEnergyInput {
                        mah_per_day: per_node_mah_day[i],
                        rx_attempt_ms: r.total_rx_attempt_ms,
                        failed_rx_attempt_ms: r.failed_rx_attempt_ms,
                        rx_attempt_energy_mah: r.rx_attempt_energy_mah(r.total_rx_attempt_ms),
                        is_infra_node: self.is_infra_node[i],
                    })
                    .collect();
                report.extended_metrics = Some(aud.score_extended(
                    &self.node_rx_bits,
                    self.ev_words,
                    rx_times,
                    &self.per_node_rx_attr,
                    &per_node_energy,
                    self.scenario.duration_ms,
                ));
            }
            report
        });

        let catchup_report = self.action_schedule.map(|schedule| {
            let rx_times = self
                .scoped_rx_times
                .as_ref()
                .expect("allocated for schedule");
            compute_catchup_report(
                self.scenario,
                self.audience_meta,
                self.scoped_audience.as_ref(),
                &self.is_leaf_node,
                schedule,
                &self.node_rx_bits,
                self.ev_words,
                rx_times,
                &self.sleep_counters,
                None,
            )
        });

        ProtocolRunResult {
            summary: ProtocolSummary {
                protocol: self.proto,
                label,
                channel_util_pct,
                beacon_airtime_pct,
                delivery_ratio_pct,
                p0_pdr_pct,
                p1_pdr_pct,
                p2_pdr_pct,
                p95_latency_ms,
                new_client_catchup_ms: self.new_client_catchup_ms,
                new_client_catchup_95_ms: self.new_client_catchup_95_ms,
                dead_zone_recovery_pct,
                rooftop_reconstruction_pct,
                rooftop_min_pct,
                rooftop_max_pct,
                shadowed_indoor_reconstruction_pct,
                time_to_convergence_p50_ms,
                time_to_convergence_p95_ms,
                leaf_mah_per_day: leaf_mah_sum / leaf_mah_cnt.max(1) as f64,
                repeater_mah_per_day: rep_mah_sum / rep_mah_cnt.max(1) as f64,
                total_tx_count: self.total_tx_count,
                collisions: self.collisions,
                legal_tx_violations: self.legal_tx_violations,
                rf_compliance_violations: self.legal_tx_violations,
                legal_tx_blocked,
                spam_rejected,
                agent_stats: agent_totals
                    .fields()
                    .map(|(k, v)| (k.to_string(), v))
                    .collect(),
                agent_stat_arrays: agent_totals
                    .arrays()
                    .map(|(name, vals)| {
                        let by_type = vals
                            .iter()
                            .enumerate()
                            .filter(|(_, v)| **v != 0)
                            .map(|(i, v)| {
                                let label = meshanthrope_core::codec::MsgType::from_u8(i as u8)
                                    .map(|m| format!("{m:?}"))
                                    .unwrap_or_else(|| format!("unknown_{i:#04x}"));
                                (label, u64::from(*v))
                            })
                            .collect();
                        (name.to_string(), by_type)
                    })
                    .collect(),
                airtime_p0_ms: self.airtime_p0_ms,
                airtime_p1_ms: self.airtime_p1_ms,
                airtime_p2_ms: self.airtime_p2_ms,
                airtime_ctrl_ms: self.airtime_ctrl_ms,
                phy_mismatch_drops: self.phy_mismatch_drops,
                targeted_phy_mismatch_drops: self.targeted_phy_mismatch_drops,
                msg_pdr_pct,
                state_fresh_pct,
                goodput_per_toa_s,
            },
            ticks,
            node_freshness_s,
            node_reconstructed_pct,
            scoped_score,
            pair_loss: None,
            catchup_report,
            repair_opportunities: self.repair_observer.map(|obs| obs.build_report()),
        }
    }
}
