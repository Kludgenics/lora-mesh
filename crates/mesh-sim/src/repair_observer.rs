//! Strictly passive read-only observer for two-record XOR repair opportunities (`MA-45`, `Plan §6`).
//!
//! `RepairOpportunityObserver` observes uncoded repair transmissions, ground-truth receiver
//! inventories, and causally received RF feedback frames from `SimEther` without ever exposing
//! state back to any `SimProtocolAgent` or mutating simulation physics, timers, or queues.
//!
//! All feasibility decisions, MTU checks (`<= 237 B`), integer microsecond airtime savings,
//! and disjoint-record invariants delegate to the Kani-verified
//! [`mesh_sim_scoring::repair_opportunity`] kernel.

use std::collections::{HashMap, HashSet};

use mesh_sim_scoring::{
    classify_two_record_opportunity, coded_frame_len_bytes, estimate_two_record_xor_savings_us,
    OpportunityClassification, OpportunityRejection, TwoRecordOpportunityInput, XorOverheadParams,
    DEFAULT_CODED_OUTER_HEADER_BYTES, XOR_OVERHEAD_BASELINE, XOR_OVERHEAD_SENSITIVITY_SWEEP,
};
use meshanthrope_core::codec::{
    decode_frame, decode_varint_u32, ChunkHeader, DataBundleHeader, DataBundleReassembler,
    HeaderProfile, MsgType, APP_UPLINK_HDR_LEN, BEACON_EXT_LEN, BEACON_MIN_LEN, BEACON_STD_LEN,
    CHUNK_HDR_LEN, DATA_BUNDLE_HDR_LEN, DIRECT_P2P_DATA_HDR_LEN, FLAG_CHUNKED,
};
use meshanthrope_core::records::{
    BodyChunk, BodyReq, RecordIndex, SUBTYPE_BODY_CHUNK, SUBTYPE_BODY_REQ,
};
use meshanthrope_core::toa::PhyModulation;
use meshanthrope_crypto::RustCryptoProvider;
use serde::{Deserialize, Serialize};

use crate::protocols::ProtocolKind;
use crate::scoped_scoring::{AudienceMetadata, SCOPE_PUBLIC};
use crate::workload::{AppPriority, NodeRole, Scenario};

/// Baseline label for an unfiltered uncoded protocol run (`Plan §6`).
pub const BASELINE_MODE_UNCODED: &str = "uncoded";
/// Baseline label for a Phase-0A filtered uncoded protocol run (`Plan §6`).
pub const BASELINE_MODE_FILTERED_UNCODED: &str = "filtered_uncoded";

const BUNDLE_PAD_RECORD_V1: u8 = 0xFE;
const BUNDLE_PAD_COMPACT_V1: u8 = 0xFD;
const FLOOD_BODY_HDR_LEN: usize = 6;
const MC_SUBTYPE_DATA: u8 = 0x01;
const MC_SUBTYPE_ROOM_POLL_REQ: u8 = 0x02;
const MC_SUBTYPE_ROOM_POLL_RESP: u8 = 0x03;
const MC_DATA_HDR_LEN: usize = 7;
const DIRECT_P2P_SUBTYPE_DATA: u8 = 0x01;
const DIRECT_P2P_SUBTYPE_LINK_ACK: u8 = 0x02;
const MAX_RECENT_REPAIRS_PER_SENDER: usize = 64;
const MAX_RX_PAIR_SCANS_PER_CANDIDATE: usize = 64;

/// Configuration controlling passive repair-opportunity observation windows and TTLs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairObserverConfig {
    /// `"uncoded"` or `"filtered_uncoded"` (`Plan §6`).
    pub baseline_mode: String,
    pub p0_deadline_ms: u64,
    pub p1_deadline_ms: u64,
    pub p2_deadline_ms: u64,
    pub default_ttl_ms: u64,
    /// Maximum time gap between two uncoded single-record repair TXs from the same sender
    /// on matching `(phy, freq_hz)` to count as sharing a common TX window.
    pub common_tx_slack_ms: u64,
    /// Outer header size assumed for a hypothetical coded broadcast frame.
    pub coded_outer_header_bytes: usize,
}

impl Default for RepairObserverConfig {
    fn default() -> Self {
        Self {
            baseline_mode: BASELINE_MODE_UNCODED.to_string(),
            p0_deadline_ms: 60_000,
            p1_deadline_ms: 120_000,
            p2_deadline_ms: 300_000,
            default_ttl_ms: 600_000,
            common_tx_slack_ms: 5_000,
            coded_outer_header_bytes: DEFAULT_CODED_OUTER_HEADER_BYTES,
        }
    }
}

impl RepairObserverConfig {
    pub fn with_baseline_mode(mut self, mode: &str) -> Self {
        self.baseline_mode = mode.to_string();
        self
    }

    fn deadline_offset_ms(&self, prio: AppPriority) -> u64 {
        match prio {
            AppPriority::P0 => self.p0_deadline_ms,
            AppPriority::P1 => self.p1_deadline_ms,
            AppPriority::P2 => self.p2_deadline_ms,
        }
    }
}

/// Histogram of rejection reasons across evaluated candidate repair pairs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpportunityRejectionHistogram {
    pub identical: u64,
    pub same_receiver: u64,
    pub already_claimed: u64,
    pub sender_lacks_record: u64,
    pub not_complementary: u64,
    /// Omniscient-feasible pairs lacking complete causal sender-observed feedback.
    pub unknown_feedback: u64,
    pub disjoint_scope_or_unauthorized: u64,
    pub expired_or_past_deadline: u64,
    pub missing_common_tx: u64,
    pub oversized_coded_frame: u64,
}

impl OpportunityRejectionHistogram {
    fn record_rejection(&mut self, reason: OpportunityRejection) {
        match reason {
            OpportunityRejection::IdenticalRecords => {
                self.identical = self.identical.saturating_add(1);
            }
            OpportunityRejection::SameReceiver => {
                self.same_receiver = self.same_receiver.saturating_add(1);
            }
            OpportunityRejection::AlreadyClaimed => {
                self.already_claimed = self.already_claimed.saturating_add(1);
            }
            OpportunityRejection::SenderLacksRecord => {
                self.sender_lacks_record = self.sender_lacks_record.saturating_add(1);
            }
            OpportunityRejection::NotComplementary => {
                self.not_complementary = self.not_complementary.saturating_add(1);
            }
            OpportunityRejection::DisjointScopeOrUnauthorized => {
                self.disjoint_scope_or_unauthorized =
                    self.disjoint_scope_or_unauthorized.saturating_add(1);
            }
            OpportunityRejection::ExpiredOrPastDeadline => {
                self.expired_or_past_deadline = self.expired_or_past_deadline.saturating_add(1);
            }
            OpportunityRejection::MissingCommonTxWindow => {
                self.missing_common_tx = self.missing_common_tx.saturating_add(1);
            }
            OpportunityRejection::OversizedCodedFrame => {
                self.oversized_coded_frame = self.oversized_coded_frame.saturating_add(1);
            }
        }
    }
}

/// Summary statistics of remaining usable opportunity lifetime at decision time (`ms`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct OpportunityLifetimeStats {
    pub samples: u64,
    pub min_ms: Option<u64>,
    pub p50_ms: Option<u64>,
    pub p95_ms: Option<u64>,
    pub max_ms: Option<u64>,
    pub mean_ms: Option<f64>,
}

impl OpportunityLifetimeStats {
    fn from_samples(mut samples: Vec<u64>) -> Self {
        if samples.is_empty() {
            return Self::default();
        }
        samples.sort_unstable();
        let n = samples.len();
        let sum: u128 = samples.iter().map(|&v| u128::from(v)).sum();
        let p50_idx = (n - 1) / 2;
        let p95_idx = n.saturating_sub(n / 20).saturating_sub(1).min(n - 1);
        Self {
            samples: n as u64,
            min_ms: Some(samples[0]),
            p50_ms: Some(samples[p50_idx]),
            p95_ms: Some(samples[p95_idx]),
            max_ms: Some(samples[n - 1]),
            mean_ms: Some((sum as f64) / (n as f64)),
        }
    }
}

/// Net airtime savings summary for one overhead profile (`low` / `baseline` / `high`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SavingsSensitivityPoint {
    pub label: String,
    pub outer_header_bytes: usize,
    pub xor_meta_bytes: usize,
    pub padding_bytes: usize,
    pub feedback_overhead_us: u64,
    pub retry_overhead_us: u64,
    pub pairs_claimed: u64,
    pub pairs_evaluated: u64,
    pub pairs_coding_wins: u64,
    pub pairs_coding_loses: u64,
    pub pairs_break_even: u64,
    pub pairs_oversized: u64,
    pub uncoded_total_us: u64,
    pub coded_total_us: u64,
    pub net_savings_us: i64,
    pub net_savings_pct: Option<f64>,
}

#[derive(Clone, Debug)]
struct SensitivityAccum {
    params: XorOverheadParams,
    pairs_claimed: u64,
    pairs_evaluated: u64,
    pairs_coding_wins: u64,
    pairs_coding_loses: u64,
    pairs_break_even: u64,
    pairs_oversized: u64,
    uncoded_total_us: u64,
    coded_total_us: u64,
    net_savings_i128: i128,
}

impl SensitivityAccum {
    fn new(params: XorOverheadParams, coded_outer_header_bytes: usize) -> Self {
        let extra = params
            .outer_header_bytes
            .saturating_sub(DEFAULT_CODED_OUTER_HEADER_BYTES);
        let mut adjusted = params;
        adjusted.outer_header_bytes = coded_outer_header_bytes.saturating_add(extra);
        Self {
            params: adjusted,
            pairs_claimed: 0,
            pairs_evaluated: 0,
            pairs_coding_wins: 0,
            pairs_coding_loses: 0,
            pairs_break_even: 0,
            pairs_oversized: 0,
            uncoded_total_us: 0,
            coded_total_us: 0,
            net_savings_i128: 0,
        }
    }

    fn record_pair(
        &mut self,
        phy: PhyModulation,
        uncoded_len_a: usize,
        uncoded_len_b: usize,
        body_len_a: usize,
        body_len_b: usize,
    ) {
        self.pairs_claimed = self.pairs_claimed.saturating_add(1);
        let Some(coded_len) = coded_frame_len_bytes(
            self.params.outer_header_bytes,
            self.params.xor_meta_bytes,
            self.params.padding_bytes,
            body_len_a,
            body_len_b,
        ) else {
            self.pairs_oversized = self.pairs_oversized.saturating_add(1);
            return;
        };
        let Some(est) = estimate_two_record_xor_savings_us(
            phy,
            uncoded_len_a,
            uncoded_len_b,
            coded_len,
            self.params.feedback_overhead_us,
            self.params.retry_overhead_us,
        ) else {
            self.pairs_oversized = self.pairs_oversized.saturating_add(1);
            return;
        };
        self.pairs_evaluated = self.pairs_evaluated.saturating_add(1);
        self.uncoded_total_us = self.uncoded_total_us.saturating_add(est.uncoded_total_us);
        self.coded_total_us = self.coded_total_us.saturating_add(est.coded_total_us);
        self.net_savings_i128 = self
            .net_savings_i128
            .saturating_add(i128::from(est.net_savings_us));
        if est.net_savings_us > 0 {
            self.pairs_coding_wins = self.pairs_coding_wins.saturating_add(1);
        } else if est.net_savings_us < 0 {
            self.pairs_coding_loses = self.pairs_coding_loses.saturating_add(1);
        } else {
            self.pairs_break_even = self.pairs_break_even.saturating_add(1);
        }
    }

    fn finish(&self) -> SavingsSensitivityPoint {
        let clamped_net = self
            .net_savings_i128
            .clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
        let net_savings_pct = if self.uncoded_total_us == 0 {
            None
        } else {
            Some((self.net_savings_i128 as f64 / self.uncoded_total_us as f64) * 100.0)
        };
        SavingsSensitivityPoint {
            label: self.params.label.to_string(),
            outer_header_bytes: self.params.outer_header_bytes,
            xor_meta_bytes: self.params.xor_meta_bytes,
            padding_bytes: self.params.padding_bytes,
            feedback_overhead_us: self.params.feedback_overhead_us,
            retry_overhead_us: self.params.retry_overhead_us,
            pairs_claimed: self.pairs_claimed,
            pairs_evaluated: self.pairs_evaluated,
            pairs_coding_wins: self.pairs_coding_wins,
            pairs_coding_loses: self.pairs_coding_loses,
            pairs_break_even: self.pairs_break_even,
            pairs_oversized: self.pairs_oversized,
            uncoded_total_us: self.uncoded_total_us,
            coded_total_us: self.coded_total_us,
            net_savings_us: clamped_net,
            net_savings_pct,
        }
    }
}

/// Complete passive two-record XOR repair opportunity report (`MA-45`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RepairOpportunityReport {
    pub protocol: String,
    pub baseline_mode: String,
    pub records_seen: u64,
    pub uncoded_repair_txs_observed: u64,
    pub candidate_pair_evaluations: u64,
    pub omniscient_feasible_candidates: u64,
    pub feedback_actionable_candidates: u64,
    pub omniscient_only_candidates: u64,
    pub disjoint_omniscient_pairs: u64,
    pub disjoint_feedback_actionable_pairs: u64,
    pub disjoint_invariant_ok: bool,
    pub feedback_events_observed: u64,
    pub feedback_has_entries: u64,
    pub feedback_lacks_entries: u64,
    pub omitted_frames_unparseable: u64,
    pub omitted_multi_item_frames: u64,
    pub rejections: OpportunityRejectionHistogram,
    pub omniscient_lifetime_ms: OpportunityLifetimeStats,
    pub feedback_lifetime_ms: OpportunityLifetimeStats,
    pub omniscient_sensitivity: Vec<SavingsSensitivityPoint>,
    pub feedback_actionable_sensitivity: Vec<SavingsSensitivityPoint>,
    pub methodology_note: String,
}

#[derive(Clone, Copy, Debug)]
struct RecordMeta {
    dest_idx: Option<usize>,
    scope_id: u32,
    expires_ms: u64,
    deadline_ms: u64,
}

#[derive(Clone, Debug)]
struct RecentRepairTx {
    ev_idx: usize,
    tx_ms: u64,
    phy: PhyModulation,
    freq_hz: u32,
    frame_len: usize,
    body_len: usize,
    audible_awake: Vec<usize>,
}

struct DecodedRepairFrame {
    is_control_only: bool,
    wire_item_count: usize,
    carried: Vec<(usize, usize)>,
    requested: Vec<usize>,
    unparseable: bool,
}

const MAX_REPAIR_REASM_SLOTS: usize = 4;

struct RepairReasmSlot {
    occupied: bool,
    bundle_id: u16,
    last_seq: u64,
    reasm: DataBundleReassembler<1024, 4>,
}

impl Default for RepairReasmSlot {
    fn default() -> Self {
        Self {
            occupied: false,
            bundle_id: 0,
            last_seq: 0,
            reasm: DataBundleReassembler::new(),
        }
    }
}

fn ingest_chunk_into_slots(
    slots: &mut [RepairReasmSlot; MAX_REPAIR_REASM_SLOTS],
    seq: &mut u64,
    bundle_id: u16,
    body: &[u8],
) -> Result<Option<Vec<u8>>, ()> {
    let pick = slots
        .iter()
        .position(|s| s.occupied && s.bundle_id == bundle_id)
        .or_else(|| slots.iter().position(|s| !s.occupied))
        .unwrap_or_else(|| {
            slots
                .iter()
                .enumerate()
                .min_by_key(|(_, s)| s.last_seq)
                .map(|(idx, _)| idx)
                .unwrap_or(0)
        });
    *seq = seq.saturating_add(1);
    let slot = &mut slots[pick];
    if !slot.occupied || slot.bundle_id != bundle_id {
        slot.reasm.reset();
        slot.occupied = true;
        slot.bundle_id = bundle_id;
    }
    slot.last_seq = *seq;
    match slot.reasm.ingest_body(body) {
        Ok(Some(len)) => {
            let data = slot.reasm.reassembled_bytes()[..len].to_vec();
            slot.occupied = false;
            slot.reasm.reset();
            Ok(Some(data))
        }
        Ok(None) => Ok(None),
        Err(_) => {
            slot.occupied = false;
            slot.reasm.reset();
            Err(())
        }
    }
}

/// Strictly passive read-only observer attached to `SimEther` when requested.
pub struct RepairOpportunityObserver {
    protocol: ProtocolKind,
    config: RepairObserverConfig,
    num_nodes: usize,
    node_join_ms: Vec<u64>,
    node_is_eligible_leaf: Vec<bool>,
    node_scopes: Vec<Vec<u32>>,
    has_audience: bool,
    ev_id_to_idx: HashMap<u32, usize>,
    record_id_to_ev_idx: HashMap<[u8; 16], usize>,
    record_meta: HashMap<usize, RecordMeta>,
    /// Ground-truth inventory: `ground_truth_has[node_idx]` = set of `ev_idx` held.
    ground_truth_has: Vec<HashSet<usize>>,
    /// Strictly causal sender feedback: `feedback_has[sender]` = `(peer, ev_idx)` pairs
    /// learned by `sender` physically receiving a frame from `peer` carrying `ev_idx`.
    feedback_has: Vec<HashSet<(usize, usize)>>,
    /// Strictly causal negative feedback: `feedback_lacks[sender]` = `(peer, ev_idx)` pairs
    /// learned from `SUBTYPE_BODY_REQ` or `SyncCursorReq(last_seq == 0)` received by `sender`.
    feedback_lacks: Vec<HashSet<(usize, usize)>>,
    recent_repairs: Vec<Vec<RecentRepairTx>>,
    tx_reasm: Vec<[RepairReasmSlot; MAX_REPAIR_REASM_SLOTS]>,
    rx_reasm: HashMap<(usize, usize), [RepairReasmSlot; MAX_REPAIR_REASM_SLOTS]>,
    reasm_seq: u64,
    omniscient_claimed: HashSet<u64>,
    feedback_claimed: HashSet<u64>,
    omniscient_lifetimes: Vec<u64>,
    feedback_lifetimes: Vec<u64>,
    omniscient_sens: Vec<SensitivityAccum>,
    feedback_sens: Vec<SensitivityAccum>,
    records_seen: u64,
    uncoded_repair_txs_observed: u64,
    candidate_pair_evaluations: u64,
    omniscient_feasible_candidates: u64,
    feedback_actionable_candidates: u64,
    omniscient_only_candidates: u64,
    disjoint_omniscient_pairs: u64,
    disjoint_feedback_actionable_pairs: u64,
    feedback_events_observed: u64,
    feedback_has_entries: u64,
    feedback_lacks_entries: u64,
    omitted_frames_unparseable: u64,
    omitted_multi_item_frames: u64,
    rejections: OpportunityRejectionHistogram,
}

impl RepairOpportunityObserver {
    /// Construct a new passive observer for `scenario` and optional read-only `audience`.
    pub fn new(
        protocol: ProtocolKind,
        scenario: &Scenario,
        audience: Option<&AudienceMetadata>,
        config: RepairObserverConfig,
    ) -> Self {
        let n = scenario.nodes.len();
        let mut node_join_ms = Vec::with_capacity(n);
        let mut node_is_eligible_leaf = Vec::with_capacity(n);
        let mut node_scopes = Vec::with_capacity(n);
        for (i, nd) in scenario.nodes.iter().enumerate() {
            node_join_ms.push(nd.join_time_ms);
            node_is_eligible_leaf.push(!matches!(
                nd.role,
                NodeRole::RepeaterHilltop | NodeRole::Spammer
            ));
            if let Some(meta) = audience {
                node_scopes.push(meta.node_scopes(i).to_vec());
            } else {
                node_scopes.push(Vec::new());
            }
        }

        let mut ev_id_to_idx = HashMap::with_capacity(scenario.events.len());
        let mut record_id_to_ev_idx = HashMap::new();
        let mut record_meta = HashMap::with_capacity(scenario.events.len());
        for (idx, ev) in scenario.events.iter().enumerate() {
            ev_id_to_idx.insert(ev.event_id, idx);
            if let Some(ri) = ev.record_index {
                record_id_to_ev_idx.insert(ri.record_id, idx);
            }
            let scope_id = audience
                .map(|m| m.scope_for_event(idx, ev))
                .or_else(|| ev.record_index.map(|ri| ri.scope_id))
                .unwrap_or(SCOPE_PUBLIC);
            let expires_ms = ev.tx_time_ms.saturating_add(config.default_ttl_ms);
            let deadline_ms = ev
                .tx_time_ms
                .saturating_add(config.deadline_offset_ms(ev.priority))
                .min(expires_ms);
            record_meta.insert(
                idx,
                RecordMeta {
                    dest_idx: ev.dest_idx,
                    scope_id,
                    expires_ms,
                    deadline_ms,
                },
            );
        }

        let omniscient_sens = XOR_OVERHEAD_SENSITIVITY_SWEEP
            .iter()
            .map(|&p| SensitivityAccum::new(p, config.coded_outer_header_bytes))
            .collect();
        let feedback_sens = XOR_OVERHEAD_SENSITIVITY_SWEEP
            .iter()
            .map(|&p| SensitivityAccum::new(p, config.coded_outer_header_bytes))
            .collect();

        Self {
            protocol,
            config,
            num_nodes: n,
            node_join_ms,
            node_is_eligible_leaf,
            node_scopes,
            has_audience: audience.is_some(),
            ev_id_to_idx,
            record_id_to_ev_idx,
            record_meta,
            ground_truth_has: (0..n).map(|_| HashSet::new()).collect(),
            feedback_has: (0..n).map(|_| HashSet::new()).collect(),
            feedback_lacks: (0..n).map(|_| HashSet::new()).collect(),
            recent_repairs: (0..n).map(|_| Vec::new()).collect(),
            tx_reasm: (0..n).map(|_| Default::default()).collect(),
            rx_reasm: HashMap::new(),
            reasm_seq: 0,
            omniscient_claimed: HashSet::new(),
            feedback_claimed: HashSet::new(),
            omniscient_lifetimes: Vec::new(),
            feedback_lifetimes: Vec::new(),
            omniscient_sens,
            feedback_sens,
            records_seen: 0,
            uncoded_repair_txs_observed: 0,
            candidate_pair_evaluations: 0,
            omniscient_feasible_candidates: 0,
            feedback_actionable_candidates: 0,
            omniscient_only_candidates: 0,
            disjoint_omniscient_pairs: 0,
            disjoint_feedback_actionable_pairs: 0,
            feedback_events_observed: 0,
            feedback_has_entries: 0,
            feedback_lacks_entries: 0,
            omitted_frames_unparseable: 0,
            omitted_multi_item_frames: 0,
            rejections: OpportunityRejectionHistogram::default(),
        }
    }

    /// Record ground-truth origination of `ev_idx` at `src_idx`.
    pub fn observe_app_origin(&mut self, src_idx: usize, ev_idx: usize) {
        if src_idx >= self.num_nodes {
            return;
        }
        if self.ground_truth_has[src_idx].insert(ev_idx) {
            self.records_seen = self.records_seen.saturating_add(1);
        }
    }

    /// Record ground-truth delivery of `ev_idx` to `rx_idx`.
    pub fn observe_app_delivery(&mut self, rx_idx: usize, ev_idx: usize) {
        if rx_idx >= self.num_nodes {
            return;
        }
        self.ground_truth_has[rx_idx].insert(ev_idx);
    }

    /// Record explicit causal positive feedback learned by `sender_idx` about `peer_idx`.
    pub fn record_feedback_has(&mut self, sender_idx: usize, peer_idx: usize, ev_idx: usize) {
        if sender_idx >= self.num_nodes || peer_idx >= self.num_nodes {
            return;
        }
        self.feedback_lacks[sender_idx].remove(&(peer_idx, ev_idx));
        if self.feedback_has[sender_idx].insert((peer_idx, ev_idx)) {
            self.feedback_has_entries = self.feedback_has_entries.saturating_add(1);
            self.feedback_events_observed = self.feedback_events_observed.saturating_add(1);
        }
    }

    /// Record explicit causal negative feedback learned by `sender_idx` about `peer_idx`.
    pub fn record_feedback_lacks(&mut self, sender_idx: usize, peer_idx: usize, ev_idx: usize) {
        if sender_idx >= self.num_nodes || peer_idx >= self.num_nodes {
            return;
        }
        if !self.feedback_has[sender_idx].contains(&(peer_idx, ev_idx))
            && self.feedback_lacks[sender_idx].insert((peer_idx, ev_idx))
        {
            self.feedback_lacks_entries = self.feedback_lacks_entries.saturating_add(1);
            self.feedback_events_observed = self.feedback_events_observed.saturating_add(1);
        }
    }

    /// Observe a physically received wire frame at `rx_idx` from `src_idx`, updating causal
    /// sender feedback strictly from what crossed RF.
    ///
    /// Note: `SyncCursorReq` (including `last_seq == 0`) fails closed because it is unicast and
    /// cell/anchor-scoped; inferring global absence from it would fabricate feedback.
    pub fn observe_rx_frame(&mut self, src_idx: usize, rx_idx: usize, bytes: &[u8]) {
        if src_idx >= self.num_nodes || rx_idx >= self.num_nodes {
            return;
        }
        if let Some((bundle_id, body)) = self.extract_anchor_multichunk_bundle(bytes) {
            let slots = self.rx_reasm.entry((rx_idx, src_idx)).or_default();
            if let Ok(Some(raw)) =
                ingest_chunk_into_slots(slots, &mut self.reasm_seq, bundle_id, body)
            {
                let decoded = self.parse_reassembled_databundle_events(&raw);
                if !decoded.unparseable {
                    for (ev_idx, _) in decoded.carried {
                        self.record_feedback_has(rx_idx, src_idx, ev_idx);
                    }
                }
            }
            return;
        }
        let decoded = self.decode_frame_events(bytes);
        if decoded.unparseable {
            return;
        }
        for (ev_idx, _) in decoded.carried {
            self.record_feedback_has(rx_idx, src_idx, ev_idx);
        }
        for ev_idx in decoded.requested {
            self.record_feedback_lacks(rx_idx, src_idx, ev_idx);
        }
    }

    /// Observe an admitted RF transmission from `src_idx` at `now_ms`, evaluating candidate
    /// two-record XOR opportunities against recent uncoded repairs from the same sender.
    pub fn observe_tx_frame(
        &mut self,
        src_idx: usize,
        now_ms: u64,
        phy: PhyModulation,
        freq_hz: u32,
        bytes: &[u8],
        audible_awake: Vec<usize>,
    ) {
        if src_idx >= self.num_nodes {
            return;
        }
        if let Some((bundle_id, body)) = self.extract_anchor_multichunk_bundle(bytes) {
            match ingest_chunk_into_slots(
                &mut self.tx_reasm[src_idx],
                &mut self.reasm_seq,
                bundle_id,
                body,
            ) {
                Ok(Some(raw)) => {
                    let decoded = self.parse_reassembled_databundle_events(&raw);
                    if !decoded.unparseable {
                        for &(ev_idx, _) in &decoded.carried {
                            self.ground_truth_has[src_idx].insert(ev_idx);
                        }
                    }
                    self.omitted_multi_item_frames =
                        self.omitted_multi_item_frames.saturating_add(1);
                }
                Ok(None) => {
                    self.omitted_multi_item_frames =
                        self.omitted_multi_item_frames.saturating_add(1);
                }
                Err(()) => {
                    self.omitted_frames_unparseable =
                        self.omitted_frames_unparseable.saturating_add(1);
                }
            }
            return;
        }
        let decoded = self.decode_frame_events(bytes);
        if decoded.unparseable {
            self.omitted_frames_unparseable = self.omitted_frames_unparseable.saturating_add(1);
            return;
        }
        if decoded.is_control_only {
            return;
        }
        for &(ev_idx, _) in &decoded.carried {
            self.ground_truth_has[src_idx].insert(ev_idx);
        }
        if decoded.wire_item_count > 1 {
            // Multi-item uncoded bundles already amortize outer header overhead into 1 TX
            // (including mixed bundles with index-only, unknown, or spammer entries).
            self.omitted_multi_item_frames = self.omitted_multi_item_frames.saturating_add(1);
            return;
        }
        if decoded.carried.is_empty() {
            return;
        }

        let (ev_idx, body_len) = decoded.carried[0];
        self.uncoded_repair_txs_observed = self.uncoded_repair_txs_observed.saturating_add(1);

        let cutoff = now_ms.saturating_sub(self.config.common_tx_slack_ms);
        self.recent_repairs[src_idx].retain(|r| r.tx_ms >= cutoff);

        let current = RecentRepairTx {
            ev_idx,
            tx_ms: now_ms,
            phy,
            freq_hz,
            frame_len: bytes.len(),
            body_len,
            audible_awake,
        };

        let snapshot: Vec<RecentRepairTx> = self.recent_repairs[src_idx].clone();
        for prev in &snapshot {
            self.evaluate_candidate_pair(src_idx, prev, &current);
        }

        let list = &mut self.recent_repairs[src_idx];
        if list.len() >= MAX_RECENT_REPAIRS_PER_SENDER {
            list.remove(0);
        }
        list.push(current);
    }

    fn is_authorized(&self, rx_idx: usize, meta: RecordMeta) -> bool {
        if rx_idx >= self.num_nodes || !self.node_is_eligible_leaf[rx_idx] {
            return false;
        }
        if let Some(dest) = meta.dest_idx {
            return rx_idx == dest;
        }
        if !self.has_audience {
            return true;
        }
        self.node_scopes[rx_idx]
            .binary_search(&meta.scope_id)
            .is_ok()
    }

    fn evaluate_candidate_pair(&mut self, src_idx: usize, a: &RecentRepairTx, b: &RecentRepairTx) {
        self.candidate_pair_evaluations = self.candidate_pair_evaluations.saturating_add(1);
        let baseline_meta = XOR_OVERHEAD_BASELINE;
        let common_tx_ms = a.tx_ms.max(b.tx_ms);
        let now_ms = common_tx_ms;

        let Some(&meta_a) = self.record_meta.get(&a.ev_idx) else {
            return;
        };
        let Some(&meta_b) = self.record_meta.get(&b.ev_idx) else {
            return;
        };

        // Fast path for identical records (same event re-transmitted).
        if a.ev_idx == b.ev_idx {
            let inp = TwoRecordOpportunityInput {
                rec_a: a.ev_idx as u64,
                rec_b: b.ev_idx as u64,
                rx_1: 0,
                rx_2: 1,
                sender_has_a: true,
                sender_has_b: true,
                rx1_has_a: false,
                rx1_has_b: false,
                rx2_has_a: false,
                rx2_has_b: false,
                feedback_confirms_rx1_has_a: false,
                feedback_rx1_has_b: false,
                feedback_confirms_rx1_lacks_b: false,
                feedback_confirms_rx2_has_b: false,
                feedback_rx2_has_a: false,
                feedback_confirms_rx2_lacks_a: false,
                rx1_authorized_a: true,
                rx1_authorized_b: true,
                rx2_authorized_a: true,
                rx2_authorized_b: true,
                scope_compatible: true,
                now_ms,
                expires_a_ms: meta_a.expires_ms,
                expires_b_ms: meta_b.expires_ms,
                deadline_a_ms: meta_a.deadline_ms,
                deadline_b_ms: meta_b.deadline_ms,
                common_tx_window: false,
                common_tx_ms,
                payload_len_a: a.body_len,
                payload_len_b: b.body_len,
                outer_header_bytes: self.config.coded_outer_header_bytes,
                xor_meta_bytes: baseline_meta.xor_meta_bytes,
                padding_bytes: baseline_meta.padding_bytes,
                rec_a_already_claimed: false,
                rec_b_already_claimed: false,
            };
            if let OpportunityClassification::Rejected(reason) =
                classify_two_record_opportunity(inp)
            {
                self.rejections.record_rejection(reason);
            }
            return;
        }

        let sender_has_a = self.ground_truth_has[src_idx].contains(&a.ev_idx);
        let sender_has_b = self.ground_truth_has[src_idx].contains(&b.ev_idx);
        let same_rf = a.phy == b.phy
            && a.freq_hz == b.freq_hz
            && b.tx_ms.saturating_sub(a.tx_ms) <= self.config.common_tx_slack_ms;
        let awake_set: HashSet<usize> = b.audible_awake.iter().copied().collect();

        // Partition joined non-sender leaf receivers holding strictly A vs. strictly B.
        let mut only_a: Vec<usize> = Vec::new();
        let mut only_b: Vec<usize> = Vec::new();
        for u in 0..self.num_nodes {
            if u == src_idx || !self.node_is_eligible_leaf[u] || self.node_join_ms[u] > common_tx_ms
            {
                continue;
            }
            let has_a = self.ground_truth_has[u].contains(&a.ev_idx);
            let has_b = self.ground_truth_has[u].contains(&b.ev_idx);
            if has_a && !has_b {
                only_a.push(u);
            } else if has_b && !has_a {
                only_b.push(u);
            }
        }

        // Prioritize feedback-confirmed candidates first so actionable pairs are never shadowed.
        let fb_has = &self.feedback_has[src_idx];
        let fb_lacks = &self.feedback_lacks[src_idx];
        only_a.sort_by_key(|&u| {
            let score = u8::from(fb_has.contains(&(u, a.ev_idx)))
                + u8::from(fb_lacks.contains(&(u, b.ev_idx)));
            std::cmp::Reverse(score)
        });
        only_b.sort_by_key(|&u| {
            let score = u8::from(fb_has.contains(&(u, b.ev_idx)))
                + u8::from(fb_lacks.contains(&(u, a.ev_idx)));
            std::cmp::Reverse(score)
        });

        let scope_compatible = meta_a.scope_id == meta_b.scope_id;
        let mut best_cls: Option<OpportunityClassification> = None;

        if only_a.is_empty() || only_b.is_empty() {
            let inp = TwoRecordOpportunityInput {
                rec_a: a.ev_idx as u64,
                rec_b: b.ev_idx as u64,
                rx_1: 0,
                rx_2: 1,
                sender_has_a,
                sender_has_b,
                rx1_has_a: !only_a.is_empty(),
                rx1_has_b: false,
                rx2_has_a: false,
                rx2_has_b: !only_b.is_empty(),
                feedback_confirms_rx1_has_a: false,
                feedback_rx1_has_b: false,
                feedback_confirms_rx1_lacks_b: false,
                feedback_confirms_rx2_has_b: false,
                feedback_rx2_has_a: false,
                feedback_confirms_rx2_lacks_a: false,
                rx1_authorized_a: true,
                rx1_authorized_b: true,
                rx2_authorized_a: true,
                rx2_authorized_b: true,
                scope_compatible,
                now_ms,
                expires_a_ms: meta_a.expires_ms,
                expires_b_ms: meta_b.expires_ms,
                deadline_a_ms: meta_a.deadline_ms,
                deadline_b_ms: meta_b.deadline_ms,
                common_tx_window: same_rf,
                common_tx_ms,
                payload_len_a: a.body_len,
                payload_len_b: b.body_len,
                outer_header_bytes: self.config.coded_outer_header_bytes,
                xor_meta_bytes: baseline_meta.xor_meta_bytes,
                padding_bytes: baseline_meta.padding_bytes,
                rec_a_already_claimed: false,
                rec_b_already_claimed: false,
            };
            best_cls = Some(classify_two_record_opportunity(inp));
        } else {
            let mut scans = 0usize;
            'outer: for &rx_1 in &only_a {
                for &rx_2 in &only_b {
                    if scans >= MAX_RX_PAIR_SCANS_PER_CANDIDATE {
                        break 'outer;
                    }
                    scans += 1;
                    let common_tx_window =
                        same_rf && awake_set.contains(&rx_1) && awake_set.contains(&rx_2);
                    let inp = TwoRecordOpportunityInput {
                        rec_a: a.ev_idx as u64,
                        rec_b: b.ev_idx as u64,
                        rx_1: rx_1.min(u16::MAX as usize) as u16,
                        rx_2: rx_2.min(u16::MAX as usize) as u16,
                        sender_has_a,
                        sender_has_b,
                        rx1_has_a: true,
                        rx1_has_b: false,
                        rx2_has_a: false,
                        rx2_has_b: true,
                        feedback_confirms_rx1_has_a: fb_has.contains(&(rx_1, a.ev_idx)),
                        feedback_rx1_has_b: fb_has.contains(&(rx_1, b.ev_idx)),
                        feedback_confirms_rx1_lacks_b: fb_lacks.contains(&(rx_1, b.ev_idx)),
                        feedback_confirms_rx2_has_b: fb_has.contains(&(rx_2, b.ev_idx)),
                        feedback_rx2_has_a: fb_has.contains(&(rx_2, a.ev_idx)),
                        feedback_confirms_rx2_lacks_a: fb_lacks.contains(&(rx_2, a.ev_idx)),
                        rx1_authorized_a: self.is_authorized(rx_1, meta_a),
                        rx1_authorized_b: self.is_authorized(rx_1, meta_b),
                        rx2_authorized_a: self.is_authorized(rx_2, meta_a),
                        rx2_authorized_b: self.is_authorized(rx_2, meta_b),
                        scope_compatible,
                        now_ms,
                        expires_a_ms: meta_a.expires_ms,
                        expires_b_ms: meta_b.expires_ms,
                        deadline_a_ms: meta_a.deadline_ms,
                        deadline_b_ms: meta_b.deadline_ms,
                        common_tx_window,
                        common_tx_ms,
                        payload_len_a: a.body_len,
                        payload_len_b: b.body_len,
                        outer_header_bytes: self.config.coded_outer_header_bytes,
                        xor_meta_bytes: baseline_meta.xor_meta_bytes,
                        padding_bytes: baseline_meta.padding_bytes,
                        rec_a_already_claimed: false,
                        rec_b_already_claimed: false,
                    };
                    let cls = classify_two_record_opportunity(inp);
                    match cls {
                        OpportunityClassification::FeasibleFeedbackActionable => {
                            best_cls = Some(cls);
                            break 'outer;
                        }
                        OpportunityClassification::FeasibleOmniscientOnly => {
                            best_cls = Some(cls);
                        }
                        OpportunityClassification::Rejected(_) => {
                            if best_cls.is_none() {
                                best_cls = Some(cls);
                            }
                        }
                    }
                }
            }
        }

        let Some(cls) = best_cls else {
            return;
        };
        let lifetime_ms = meta_a
            .expires_ms
            .min(meta_b.expires_ms)
            .min(meta_a.deadline_ms)
            .min(meta_b.deadline_ms)
            .saturating_sub(common_tx_ms);
        let rec_a = a.ev_idx as u64;
        let rec_b = b.ev_idx as u64;

        match cls {
            OpportunityClassification::Rejected(reason) => {
                self.rejections.record_rejection(reason);
            }
            OpportunityClassification::FeasibleOmniscientOnly => {
                self.omniscient_feasible_candidates =
                    self.omniscient_feasible_candidates.saturating_add(1);
                self.omniscient_only_candidates = self.omniscient_only_candidates.saturating_add(1);
                self.rejections.unknown_feedback =
                    self.rejections.unknown_feedback.saturating_add(1);
                self.claim_omniscient_if_disjoint(rec_a, rec_b, lifetime_ms, a, b);
            }
            OpportunityClassification::FeasibleFeedbackActionable => {
                self.omniscient_feasible_candidates =
                    self.omniscient_feasible_candidates.saturating_add(1);
                self.feedback_actionable_candidates =
                    self.feedback_actionable_candidates.saturating_add(1);
                self.claim_omniscient_if_disjoint(rec_a, rec_b, lifetime_ms, a, b);
                if !self.feedback_claimed.contains(&rec_a)
                    && !self.feedback_claimed.contains(&rec_b)
                {
                    self.feedback_claimed.insert(rec_a);
                    self.feedback_claimed.insert(rec_b);
                    self.disjoint_feedback_actionable_pairs =
                        self.disjoint_feedback_actionable_pairs.saturating_add(1);
                    self.feedback_lifetimes.push(lifetime_ms);
                    for s in &mut self.feedback_sens {
                        s.record_pair(b.phy, a.frame_len, b.frame_len, a.body_len, b.body_len);
                    }
                }
            }
        }
    }

    fn claim_omniscient_if_disjoint(
        &mut self,
        rec_a: u64,
        rec_b: u64,
        lifetime_ms: u64,
        a: &RecentRepairTx,
        b: &RecentRepairTx,
    ) {
        if self.omniscient_claimed.contains(&rec_a) || self.omniscient_claimed.contains(&rec_b) {
            self.rejections.already_claimed = self.rejections.already_claimed.saturating_add(1);
            return;
        }
        self.omniscient_claimed.insert(rec_a);
        self.omniscient_claimed.insert(rec_b);
        self.disjoint_omniscient_pairs = self.disjoint_omniscient_pairs.saturating_add(1);
        self.omniscient_lifetimes.push(lifetime_ms);
        for s in &mut self.omniscient_sens {
            s.record_pair(b.phy, a.frame_len, b.frame_len, a.body_len, b.body_len);
        }
    }

    fn extract_anchor_multichunk_bundle<'a>(&self, bytes: &'a [u8]) -> Option<(u16, &'a [u8])> {
        if self.protocol != ProtocolKind::AnchorBeaconed || bytes.is_empty() {
            return None;
        }
        if matches!(
            bytes.len(),
            BEACON_MIN_LEN | BEACON_STD_LEN | BEACON_EXT_LEN
        ) && (bytes[0] & 0xF0) == 0x10
        {
            return None;
        }
        let Ok((hdr, body)) = decode_frame(HeaderProfile::Baseline, bytes) else {
            return None;
        };
        if MsgType::from_u8(hdr.msg_type) != Some(MsgType::DataBundle) {
            return None;
        }
        let Ok(bh) = DataBundleHeader::decode(body) else {
            return None;
        };
        if (bh.flags & FLAG_CHUNKED) == 0 {
            return None;
        }
        let Ok(ch) = ChunkHeader::decode(&body[DATA_BUNDLE_HDR_LEN..]) else {
            return None;
        };
        if (2..=4).contains(&ch.total_chunks) {
            Some((ch.bundle_id, body))
        } else {
            None
        }
    }

    fn parse_reassembled_databundle_events(&self, raw: &[u8]) -> DecodedRepairFrame {
        let empty_ctrl = DecodedRepairFrame {
            is_control_only: true,
            wire_item_count: 0,
            carried: Vec::new(),
            requested: Vec::new(),
            unparseable: false,
        };
        let unparseable = DecodedRepairFrame {
            is_control_only: false,
            wire_item_count: 0,
            carried: Vec::new(),
            requested: Vec::new(),
            unparseable: true,
        };
        if raw.len() < 7 {
            return unparseable;
        }
        let cnt = u16::from_le_bytes([raw[4], raw[5]]) as usize;
        let pad = raw[6] as usize;
        if cnt == 0 {
            return empty_ctrl;
        }
        let mut carried = Vec::new();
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
                let mut has_inline_body = false;
                match entry_kind {
                    0 => {
                        if pos + 9 > raw.len() {
                            break;
                        }
                        pos += 9;
                        has_inline_body = true;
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
                            has_inline_body = true;
                        }
                    }
                    _ => break,
                }
                if has_inline_body {
                    if let Some(&ev_idx) = self.ev_id_to_idx.get(&eid) {
                        carried.push((ev_idx, pos - item_start));
                    }
                }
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
                if let Some(&ev_idx) = self.ev_id_to_idx.get(&eid) {
                    carried.push((ev_idx, pos - item_start));
                }
                parsed += 1;
            }
        } else {
            let stride = 4usize.saturating_add(pad);
            while parsed < cnt && parsed < 24 && pos + stride <= raw.len() {
                let eid = u32::from_le_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]);
                pos += stride;
                if let Some(&ev_idx) = self.ev_id_to_idx.get(&eid) {
                    carried.push((ev_idx, stride));
                }
                parsed += 1;
            }
        }
        if parsed != cnt {
            return unparseable;
        }
        DecodedRepairFrame {
            is_control_only: false,
            wire_item_count: cnt,
            carried,
            requested: Vec::new(),
            unparseable: false,
        }
    }

    fn decode_frame_events(&self, bytes: &[u8]) -> DecodedRepairFrame {
        let empty_ctrl = DecodedRepairFrame {
            is_control_only: true,
            wire_item_count: 0,
            carried: Vec::new(),
            requested: Vec::new(),
            unparseable: false,
        };
        let unparseable = DecodedRepairFrame {
            is_control_only: false,
            wire_item_count: 0,
            carried: Vec::new(),
            requested: Vec::new(),
            unparseable: true,
        };
        if bytes.is_empty() {
            return unparseable;
        }
        let mut carried = Vec::new();
        let mut requested = Vec::new();
        let wire_item_count;

        match self.protocol {
            ProtocolKind::ManagedFlooding => {
                let Ok((_hdr, body)) = decode_frame(HeaderProfile::Baseline, bytes) else {
                    return unparseable;
                };
                if body.len() < FLOOD_BODY_HDR_LEN {
                    return unparseable;
                }
                wire_item_count = 1;
                let eid = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
                let plen = body.len() - FLOOD_BODY_HDR_LEN;
                if let Some(&ev_idx) = self.ev_id_to_idx.get(&eid) {
                    carried.push((ev_idx, plen));
                }
            }
            ProtocolKind::MeshCore => {
                let Ok((hdr, body)) = decode_frame(HeaderProfile::Baseline, bytes) else {
                    return unparseable;
                };
                match MsgType::from_u8(hdr.msg_type) {
                    Some(MsgType::SyncCursorReq | MsgType::Beacon) => return empty_ctrl,
                    Some(MsgType::DataBundle) if !body.is_empty() => match body[0] {
                        MC_SUBTYPE_DATA if body.len() >= MC_DATA_HDR_LEN => {
                            wire_item_count = 1;
                            let eid = u32::from_le_bytes([body[1], body[2], body[3], body[4]]);
                            let plen = body.len() - MC_DATA_HDR_LEN;
                            if let Some(&ev_idx) = self.ev_id_to_idx.get(&eid) {
                                carried.push((ev_idx, plen));
                            }
                        }
                        MC_SUBTYPE_ROOM_POLL_REQ => return empty_ctrl,
                        MC_SUBTYPE_ROOM_POLL_RESP if body.len() >= 2 => {
                            let cnt = body[1] as usize;
                            if cnt == 0 {
                                return empty_ctrl;
                            }
                            wire_item_count = cnt;
                            let mut pos = 2usize;
                            let mut parsed = 0usize;
                            while parsed < cnt && pos + 5 <= body.len() {
                                let eid = u32::from_le_bytes([
                                    body[pos],
                                    body[pos + 1],
                                    body[pos + 2],
                                    body[pos + 3],
                                ]);
                                let plen = body[pos + 4] as usize;
                                if pos + 5 + plen > body.len() {
                                    return unparseable;
                                }
                                pos += 5 + plen;
                                if let Some(&ev_idx) = self.ev_id_to_idx.get(&eid) {
                                    carried.push((ev_idx, 5 + plen));
                                }
                                parsed += 1;
                            }
                            if parsed != cnt {
                                return unparseable;
                            }
                        }
                        _ => return unparseable,
                    },
                    _ => return unparseable,
                }
            }
            ProtocolKind::AnchorBeaconed => {
                if matches!(
                    bytes.len(),
                    BEACON_MIN_LEN | BEACON_STD_LEN | BEACON_EXT_LEN
                ) && (bytes[0] & 0xF0) == 0x10
                {
                    return empty_ctrl;
                }
                let Ok((hdr, body)) = decode_frame(HeaderProfile::Baseline, bytes) else {
                    return unparseable;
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
                    ) => return empty_ctrl,
                    Some(MsgType::AppUplink) if body.len() >= APP_UPLINK_HDR_LEN => {
                        wire_item_count = 1;
                        let eid = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
                        let plen = body.len() - APP_UPLINK_HDR_LEN;
                        if let Some(&ev_idx) = self.ev_id_to_idx.get(&eid) {
                            carried.push((ev_idx, plen));
                        }
                    }
                    Some(MsgType::DirectP2p) if !body.is_empty() => match body[0] {
                        DIRECT_P2P_SUBTYPE_LINK_ACK => return empty_ctrl,
                        SUBTYPE_BODY_REQ => {
                            if let Ok(req) = BodyReq::decode(body) {
                                if let Some(&ev_idx) = self.record_id_to_ev_idx.get(&req.record_id)
                                {
                                    requested.push(ev_idx);
                                }
                            }
                            return DecodedRepairFrame {
                                is_control_only: true,
                                wire_item_count: 0,
                                carried,
                                requested,
                                unparseable: false,
                            };
                        }
                        DIRECT_P2P_SUBTYPE_DATA if body.len() >= DIRECT_P2P_DATA_HDR_LEN => {
                            wire_item_count = 1;
                            let eid = u32::from_le_bytes([body[1], body[2], body[3], body[4]]);
                            let plen = body.len() - DIRECT_P2P_DATA_HDR_LEN;
                            if let Some(&ev_idx) = self.ev_id_to_idx.get(&eid) {
                                carried.push((ev_idx, plen));
                            }
                        }
                        SUBTYPE_BODY_CHUNK => {
                            let Ok((chunk, data)) = BodyChunk::decode_with_data(body) else {
                                return unparseable;
                            };
                            wire_item_count = 1;
                            if let Some(&ev_idx) = self.record_id_to_ev_idx.get(&chunk.record_id) {
                                carried.push((ev_idx, data.len()));
                            }
                        }
                        _ => return unparseable,
                    },
                    Some(MsgType::DataBundle) => {
                        let Ok(bh) = DataBundleHeader::decode(body) else {
                            return unparseable;
                        };
                        let raw: &[u8] = if (bh.flags & FLAG_CHUNKED) == 0 {
                            &body[DATA_BUNDLE_HDR_LEN..]
                        } else {
                            let Ok(ch) = ChunkHeader::decode(&body[DATA_BUNDLE_HDR_LEN..]) else {
                                return unparseable;
                            };
                            if ch.total_chunks != 1 {
                                return unparseable;
                            }
                            &body[DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN..]
                        };
                        return self.parse_reassembled_databundle_events(raw);
                    }
                    _ => return unparseable,
                }
            }
            ProtocolKind::ExperimentalMeshtastic => return unparseable,
        }

        DecodedRepairFrame {
            is_control_only: false,
            wire_item_count,
            carried,
            requested,
            unparseable: false,
        }
    }

    /// Finalize the read-only passive report.
    pub fn build_report(&self) -> RepairOpportunityReport {
        let disjoint_invariant_ok = (self.omniscient_claimed.len() as u64)
            == self.disjoint_omniscient_pairs.saturating_mul(2)
            && (self.feedback_claimed.len() as u64)
                == self.disjoint_feedback_actionable_pairs.saturating_mul(2);

        let methodology_note = format!(
            "baseline_mode='{}'. Strictly passive observer; zero state exposed to SimProtocolAgent. \
             Compares pairs of single-record uncoded repair TXs from the same sender within {} ms \
             on matching (phy, freq_hz); multi-item bundles (wire_item_count > 1, incl. index-only \
             or unknown/spammer entries) are excluded (omitted_multi_item_frames). Index-only \
             DataBundle entries (entry_kind 2/4) do not prove body transfer. Ground-truth omniscient \
             opportunities are separated from sender feedback-actionable opportunities; causal \
             feedback derives strictly from physically received RF frames (carried inline records \
             and valid BodyReq::decode 20 B frames). All SyncCursorReq frames (including \
             last_seq==0) and FullAead/ScopedAead AnchorBeaconed headers fail closed (conservative \
             under-estimate of actionable pairs, never fabricating knowledge). audible_awake probes \
             b.frame_len (slightly shorter than a larger coded frame), and SUBTYPE_BODY_CHUNK uses \
             data.len() while xor_meta_bytes assumes short IDs. Remaining lifetime = \
             min(expires, deadline) - common_tx_ms. Phase 0B XOR coding itself is NOT implemented \
             (Plan §6).",
            self.config.baseline_mode, self.config.common_tx_slack_ms
        );

        RepairOpportunityReport {
            protocol: format!("{:?}", self.protocol),
            baseline_mode: self.config.baseline_mode.clone(),
            records_seen: self.records_seen,
            uncoded_repair_txs_observed: self.uncoded_repair_txs_observed,
            candidate_pair_evaluations: self.candidate_pair_evaluations,
            omniscient_feasible_candidates: self.omniscient_feasible_candidates,
            feedback_actionable_candidates: self.feedback_actionable_candidates,
            omniscient_only_candidates: self.omniscient_only_candidates,
            disjoint_omniscient_pairs: self.disjoint_omniscient_pairs,
            disjoint_feedback_actionable_pairs: self.disjoint_feedback_actionable_pairs,
            disjoint_invariant_ok,
            feedback_events_observed: self.feedback_events_observed,
            feedback_has_entries: self.feedback_has_entries,
            feedback_lacks_entries: self.feedback_lacks_entries,
            omitted_frames_unparseable: self.omitted_frames_unparseable,
            omitted_multi_item_frames: self.omitted_multi_item_frames,
            rejections: self.rejections,
            omniscient_lifetime_ms: OpportunityLifetimeStats::from_samples(
                self.omniscient_lifetimes.clone(),
            ),
            feedback_lifetime_ms: OpportunityLifetimeStats::from_samples(
                self.feedback_lifetimes.clone(),
            ),
            omniscient_sensitivity: self
                .omniscient_sens
                .iter()
                .map(SensitivityAccum::finish)
                .collect(),
            feedback_actionable_sensitivity: self
                .feedback_sens
                .iter()
                .map(SensitivityAccum::finish)
                .collect(),
            methodology_note,
        }
    }
}
