//! Strictly passive awake-pair loss diagnostics (`MA-44`).
//!
//! Reads post-hoc `SimTraceCollector::{tx_frames, rx_outcomes}` (and optional
//! `AudienceMetadata`) without touching `SimEther`, RF physics, or protocol agents.
//! Delegates pair-outcome partitioning strictly to the Kani-verified
//! [`mesh_sim_scoring::classify_pair_loss`] / [`mesh_sim_scoring::PairLossCounts`] kernel.

use std::collections::HashMap;

use mesh_sim_scoring::{classify_pair_loss, PairLossCounts};
use serde::{Deserialize, Serialize};

use crate::causal_sleep::CatchUpReport;
use crate::cohorts::CohortScenarioMeta;
use crate::parquet_report::SimTraceCollector;
use crate::protocols::{ProtocolKind, ProtocolSummary, ScenarioDigests};
use crate::radio::{PhyPreset, RegionConfig};
use crate::repair_observer::RepairOpportunityReport;
use crate::scoped_scoring::{AudienceMetadata, ScopedScoreReport, UserCohort};
use crate::terrain::TerrainSource;

/// Honest note documenting wake eligibility for `MA-44` paired controls.
pub const AWAKE_CONTROL_NOTE: &str =
    "ManagedFlooding and MeshCore keep all radios in continuous RxListen. AnchorBeaconed executes \
     its existing meshanthrope-core radio state machine with no MA-46 offline-sleep schedule added. \
     classify_pair_loss evaluates only receiver pairs where BOTH receivers were awake, tuned to the \
     same PHY/frequency, and not half-duplex transmitting (outcomes in {Received, Collision, PerLoss}); \
     Asleep, PhyMismatch, HalfDuplexTx, and NotJoined outcomes are excluded and counted in \
     skipped_not_both_awake and not_awake_breakdown.";

/// Serializable summary of [`PairLossCounts`] over canonical ordered receiver pairs `(a < b)`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct PairLossCountsSummary {
    pub comparable_pairs: u64,
    pub both_received: u64,
    pub common_miss: u64,
    pub complementary_a_only: u64,
    pub complementary_b_only: u64,
    pub complementary_total: u64,
    pub skipped_not_both_awake: u64,
    pub complementary_fraction_pct: Option<f64>,
    pub common_miss_fraction_pct: Option<f64>,
    pub complementary_of_misses_pct: Option<f64>,
    pub zero_coding_opportunities: bool,
    pub conserved: bool,
}

impl From<PairLossCounts> for PairLossCountsSummary {
    fn from(c: PairLossCounts) -> Self {
        let comp = c.complementary_total();
        Self {
            comparable_pairs: c.comparable_pairs,
            both_received: c.both_received,
            common_miss: c.common_miss,
            complementary_a_only: c.complementary_a_only,
            complementary_b_only: c.complementary_b_only,
            complementary_total: comp,
            skipped_not_both_awake: c.skipped_not_both_awake,
            complementary_fraction_pct: c.complementary_fraction_pct(),
            common_miss_fraction_pct: c.common_miss_fraction_pct(),
            complementary_of_misses_pct: c.complementary_of_misses_pct(),
            zero_coding_opportunities: comp == 0,
            conserved: c.is_conserved(),
        }
    }
}

/// Counts of non-awake/non-tuned `RxOutcome` rows excluded from awake-pair loss comparisons.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotAwakeBreakdown {
    pub asleep: u64,
    pub phy_mismatch: u64,
    pub half_duplex_tx: u64,
    pub not_joined: u64,
    pub other: u64,
}

/// Passive observed awake-pair loss diagnostics computed from `SimTraceCollector`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PairLossReport {
    pub protocol: String,
    pub transmitted_frames_observed: u64,
    pub frames_with_comparable_pairs: u64,
    pub frames_with_zero_complementary: u64,
    pub awake_eligible_rx_count: u64,
    pub not_awake_rx_count: u64,
    pub not_awake_breakdown: NotAwakeBreakdown,
    pub duplicate_rx_rows_skipped: u64,
    pub all_frames: PairLossCountsSummary,
    pub non_beacon_frames: PairLossCountsSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tactical_non_beacon_frames: Option<PairLossCountsSummary>,
    pub all_receivers_awake_only: bool,
    pub zero_coding_opportunities: bool,
    pub awake_control_note: String,
}

/// Compact per-protocol entry inside [`PairedControlsReport`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProtocolControlResult {
    pub summary: ProtocolSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scoped_score: Option<ScopedScoreReport>,
    pub pair_loss: PairLossReport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catchup_report: Option<CatchUpReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repair_opportunities: Option<RepairOpportunityReport>,
}

/// Compact paired-control JSON report emitted by `mesh-sim benchmark --controls-out-json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PairedControlsReport {
    pub duration_s: u64,
    pub seed: u64,
    pub region: RegionConfig,
    pub phy: PhyPreset,
    pub terrain_source: TerrainSource,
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
    #[serde(default)]
    pub iblt_profile_enabled: bool,
    pub cohort_meta: CohortScenarioMeta,
    pub protocol_results: Vec<ProtocolControlResult>,
}

/// Return `(awake, received)` for a `SimEther` `RxOutcomeRow.outcome` label.
#[inline]
pub fn rx_outcome_awake_status(outcome: &str) -> (bool, bool) {
    match outcome {
        "Received" => (true, true),
        "Collision" | "PerLoss" => (true, false),
        _ => (false, false),
    }
}

fn is_control_only_tx(is_beacon: bool, msg_type: &str) -> bool {
    is_beacon
        || matches!(
            msg_type,
            "Beacon"
                | "SyncCursorReq"
                | "NegSyncFrame"
                | "DiscoveryAdvert"
                | "MailboxIndex"
                | "JoinReq"
                | "JoinAck"
                | "ConfigEpoch"
                | "PhyLease"
                | "OwnerControl"
                | "KemHandshake"
        )
}

/// Accumulate canonical ordered `(a < b)` pair-loss counts over a sorted, deduplicated
/// slice of `(awake, rx)` receiver states in `O(k)` time via `PairLossCounts::observe_many`.
///
/// Every transition delegates classification to [`mesh_sim_scoring::classify_pair_loss`].
pub fn accumulate_frame_pair_loss(states: &[(bool, bool)], counts: &mut PairLossCounts) {
    let mut seen_rx = 0u64;
    let mut seen_miss = 0u64;
    let mut seen_unawake = 0u64;
    for &(awake_b, rx_b) in states {
        debug_assert!(classify_pair_loss(true, awake_b, true, rx_b).is_some() == awake_b);
        counts.observe_many(true, awake_b, true, rx_b, seen_rx);
        counts.observe_many(true, awake_b, false, rx_b, seen_miss);
        counts.observe_many(false, awake_b, false, rx_b, seen_unawake);
        if !awake_b {
            seen_unawake = seen_unawake.saturating_add(1);
        } else if rx_b {
            seen_rx = seen_rx.saturating_add(1);
        } else {
            seen_miss = seen_miss.saturating_add(1);
        }
    }
}

type RxOutcomeEntry = (u32, (bool, bool));

/// Streaming `O(N_nodes)`-RAM observer that computes the exact same [`PairLossReport`] as
/// [`compute_pair_loss_report`] directly at each `AirEnd` without buffering `SimTraceCollector`.
#[derive(Clone, Debug)]
pub struct StreamingPairLossObserver {
    protocol: ProtocolKind,
    cohorts: Option<Vec<UserCohort>>,
    transmitted_frames_observed: u64,
    frames_with_comparable_pairs: u64,
    frames_with_zero_complementary: u64,
    awake_eligible_rx_count: u64,
    not_awake_rx_count: u64,
    breakdown: NotAwakeBreakdown,
    duplicate_rx_rows_skipped: u64,
    all_counts: PairLossCounts,
    non_beacon_counts: PairLossCounts,
    tactical_counts: PairLossCounts,
    cur_is_control: bool,
    cur_rows: Vec<RxOutcomeEntry>,
    all_states: Vec<(bool, bool)>,
    tactical_states: Vec<(bool, bool)>,
}

impl StreamingPairLossObserver {
    pub fn new(protocol: ProtocolKind, audience: Option<&AudienceMetadata>) -> Self {
        Self {
            protocol,
            cohorts: audience.map(|a| a.node_cohorts().to_vec()),
            transmitted_frames_observed: 0,
            frames_with_comparable_pairs: 0,
            frames_with_zero_complementary: 0,
            awake_eligible_rx_count: 0,
            not_awake_rx_count: 0,
            breakdown: NotAwakeBreakdown::default(),
            duplicate_rx_rows_skipped: 0,
            all_counts: PairLossCounts::default(),
            non_beacon_counts: PairLossCounts::default(),
            tactical_counts: PairLossCounts::default(),
            cur_is_control: false,
            cur_rows: Vec::with_capacity(256),
            all_states: Vec::with_capacity(256),
            tactical_states: Vec::with_capacity(64),
        }
    }

    pub fn begin_frame(&mut self, is_beacon: bool, msg_type: &str) {
        self.cur_is_control = is_control_only_tx(is_beacon, msg_type);
        self.cur_rows.clear();
    }

    pub fn observe_rx(&mut self, rx_idx: u32, outcome: &str) {
        let status = rx_outcome_awake_status(outcome);
        if status.0 {
            self.awake_eligible_rx_count = self.awake_eligible_rx_count.saturating_add(1);
        } else {
            self.not_awake_rx_count = self.not_awake_rx_count.saturating_add(1);
            match outcome {
                "Asleep" => self.breakdown.asleep = self.breakdown.asleep.saturating_add(1),
                "PhyMismatch" => {
                    self.breakdown.phy_mismatch = self.breakdown.phy_mismatch.saturating_add(1)
                }
                "HalfDuplexTx" => {
                    self.breakdown.half_duplex_tx = self.breakdown.half_duplex_tx.saturating_add(1)
                }
                "NotJoined" => {
                    self.breakdown.not_joined = self.breakdown.not_joined.saturating_add(1)
                }
                _ => self.breakdown.other = self.breakdown.other.saturating_add(1),
            }
        }
        self.cur_rows.push((rx_idx, status));
    }

    pub fn finish_frame(&mut self) {
        if self.cur_rows.is_empty() {
            return;
        }
        self.transmitted_frames_observed = self.transmitted_frames_observed.saturating_add(1);
        self.cur_rows.sort_unstable_by_key(|&(rx_idx, _)| rx_idx);
        self.all_states.clear();
        self.tactical_states.clear();
        let mut prev_rx: Option<u32> = None;
        for &(rx_idx, status) in &self.cur_rows {
            if prev_rx == Some(rx_idx) {
                self.duplicate_rx_rows_skipped = self.duplicate_rx_rows_skipped.saturating_add(1);
                continue;
            }
            prev_rx = Some(rx_idx);
            self.all_states.push(status);
            if let Some(ref c) = self.cohorts {
                if matches!(c.get(rx_idx as usize), Some(UserCohort::TacticalSquad(_))) {
                    self.tactical_states.push(status);
                }
            }
        }

        let mut frame_all = PairLossCounts::default();
        accumulate_frame_pair_loss(&self.all_states, &mut frame_all);
        self.all_counts = self.all_counts.merge(frame_all);

        if !self.cur_is_control {
            self.non_beacon_counts = self.non_beacon_counts.merge(frame_all);
            if frame_all.comparable_pairs > 0 {
                self.frames_with_comparable_pairs =
                    self.frames_with_comparable_pairs.saturating_add(1);
                if frame_all.complementary_total() == 0 {
                    self.frames_with_zero_complementary =
                        self.frames_with_zero_complementary.saturating_add(1);
                }
            }
            if self.cohorts.is_some() {
                accumulate_frame_pair_loss(&self.tactical_states, &mut self.tactical_counts);
            }
        }
    }

    pub fn into_report(self) -> PairLossReport {
        let non_beacon_summary = PairLossCountsSummary::from(self.non_beacon_counts);
        let zero_coding_opportunities = non_beacon_summary.zero_coding_opportunities;
        PairLossReport {
            protocol: format!("{:?}", self.protocol),
            transmitted_frames_observed: self.transmitted_frames_observed,
            frames_with_comparable_pairs: self.frames_with_comparable_pairs,
            frames_with_zero_complementary: self.frames_with_zero_complementary,
            awake_eligible_rx_count: self.awake_eligible_rx_count,
            not_awake_rx_count: self.not_awake_rx_count,
            not_awake_breakdown: self.breakdown,
            duplicate_rx_rows_skipped: self.duplicate_rx_rows_skipped,
            all_frames: PairLossCountsSummary::from(self.all_counts),
            non_beacon_frames: non_beacon_summary,
            tactical_non_beacon_frames: self
                .cohorts
                .map(|_| PairLossCountsSummary::from(self.tactical_counts)),
            all_receivers_awake_only: self.not_awake_rx_count == 0,
            zero_coding_opportunities,
            awake_control_note: AWAKE_CONTROL_NOTE.to_string(),
        }
    }
}

/// Compute strictly passive [`PairLossReport`] from `trace` and optional `audience`.
pub fn compute_pair_loss_report(
    protocol: ProtocolKind,
    trace: &SimTraceCollector,
    audience: Option<&AudienceMetadata>,
) -> PairLossReport {
    let mut tx_is_control: HashMap<u64, bool> = HashMap::with_capacity(trace.tx_frames.len());
    for tx in &trace.tx_frames {
        tx_is_control.insert(tx.tx_seq, is_control_only_tx(tx.is_beacon, &tx.msg_type));
    }

    let mut by_tx: HashMap<u64, Vec<RxOutcomeEntry>> = HashMap::new();
    let mut awake_eligible_rx_count = 0u64;
    let mut not_awake_rx_count = 0u64;
    let mut breakdown = NotAwakeBreakdown::default();

    for row in &trace.rx_outcomes {
        let status = rx_outcome_awake_status(&row.outcome);
        if status.0 {
            awake_eligible_rx_count = awake_eligible_rx_count.saturating_add(1);
        } else {
            not_awake_rx_count = not_awake_rx_count.saturating_add(1);
            match row.outcome.as_str() {
                "Asleep" => breakdown.asleep = breakdown.asleep.saturating_add(1),
                "PhyMismatch" => breakdown.phy_mismatch = breakdown.phy_mismatch.saturating_add(1),
                "HalfDuplexTx" => {
                    breakdown.half_duplex_tx = breakdown.half_duplex_tx.saturating_add(1)
                }
                "NotJoined" => breakdown.not_joined = breakdown.not_joined.saturating_add(1),
                _ => breakdown.other = breakdown.other.saturating_add(1),
            }
        }
        by_tx
            .entry(row.tx_seq)
            .or_default()
            .push((row.rx_idx, status));
    }

    let mut tx_seqs: Vec<u64> = by_tx.keys().copied().collect();
    tx_seqs.sort_unstable();
    let transmitted_frames_observed = tx_seqs.len() as u64;

    let cohorts = audience.map(AudienceMetadata::node_cohorts);
    let mut all_counts = PairLossCounts::default();
    let mut non_beacon_counts = PairLossCounts::default();
    let mut tactical_counts = PairLossCounts::default();
    let mut frames_with_comparable_pairs = 0u64;
    let mut frames_with_zero_complementary = 0u64;
    let mut duplicate_rx_rows_skipped = 0u64;

    let mut all_states = Vec::new();
    let mut tactical_states = Vec::new();

    for tx_seq in tx_seqs {
        let Some(mut rows) = by_tx.remove(&tx_seq) else {
            continue;
        };
        rows.sort_unstable_by_key(|&(rx_idx, _)| rx_idx);

        all_states.clear();
        tactical_states.clear();
        let mut prev_rx: Option<u32> = None;
        for (rx_idx, status) in rows {
            if prev_rx == Some(rx_idx) {
                duplicate_rx_rows_skipped = duplicate_rx_rows_skipped.saturating_add(1);
                continue;
            }
            prev_rx = Some(rx_idx);
            all_states.push(status);
            if let Some(c) = cohorts {
                if matches!(c.get(rx_idx as usize), Some(UserCohort::TacticalSquad(_))) {
                    tactical_states.push(status);
                }
            }
        }

        let mut frame_all = PairLossCounts::default();
        accumulate_frame_pair_loss(&all_states, &mut frame_all);
        all_counts = all_counts.merge(frame_all);

        let is_ctrl = tx_is_control.get(&tx_seq).copied().unwrap_or(false);
        if !is_ctrl {
            non_beacon_counts = non_beacon_counts.merge(frame_all);
            if frame_all.comparable_pairs > 0 {
                frames_with_comparable_pairs = frames_with_comparable_pairs.saturating_add(1);
                if frame_all.complementary_total() == 0 {
                    frames_with_zero_complementary =
                        frames_with_zero_complementary.saturating_add(1);
                }
            }
            if cohorts.is_some() {
                accumulate_frame_pair_loss(&tactical_states, &mut tactical_counts);
            }
        }
    }

    let non_beacon_summary = PairLossCountsSummary::from(non_beacon_counts);
    let zero_coding_opportunities = non_beacon_summary.zero_coding_opportunities;
    PairLossReport {
        protocol: format!("{protocol:?}"),
        transmitted_frames_observed,
        frames_with_comparable_pairs,
        frames_with_zero_complementary,
        awake_eligible_rx_count,
        not_awake_rx_count,
        not_awake_breakdown: breakdown,
        duplicate_rx_rows_skipped,
        all_frames: PairLossCountsSummary::from(all_counts),
        non_beacon_frames: non_beacon_summary,
        tactical_non_beacon_frames: cohorts.map(|_| PairLossCountsSummary::from(tactical_counts)),
        all_receivers_awake_only: not_awake_rx_count == 0,
        zero_coding_opportunities,
        awake_control_note: AWAKE_CONTROL_NOTE.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linear_pair_loss_matches_naive_quadratic_classifier() {
        let states = [
            (true, true),
            (true, false),
            (false, false),
            (true, true),
            (true, false),
            (false, false),
            (true, true),
        ];
        let mut fast = PairLossCounts::default();
        accumulate_frame_pair_loss(&states, &mut fast);

        let mut naive = PairLossCounts::default();
        for a in 0..states.len() {
            for b in (a + 1)..states.len() {
                naive.observe(states[a].0, states[b].0, states[a].1, states[b].1);
            }
        }
        assert_eq!(fast, naive);
        assert!(fast.is_conserved());
    }
}
